"""AI Recon hatókör-szabályai – a kód tartja be, nem a prompt.

- Bővítés: az ügynök szabadon vehet fel új hostot / domaint / IP-t, de a seedtől legfeljebb `max_depth`
  lépésre (a seed mélysége 0; amit egy d mélységű host alapján talál, az d+1).
- Portscan: CDN- és nagy felhőszolgáltatói IP-n NEM fut (megosztott edge-infrastruktúra, más ügyfeleké is).
  Tárhelyszolgáltatók (OVH, Hetzner, DigitalOcean, …) szkennelhetők (Krisz döntése, 2026-11-29).
  Felismerés az IP ASN-je (Team Cymru enrich) és szervezetneve alapján. A lista karbantartandó.
- Privát / nem nyilvános cím: a meglévő `engine.scannable()` dönt (alapból tiltva).
"""
from __future__ import annotations

import ipaddress
import re

# Jól ismert CDN / edge / nagy felhő ASN-ek.
CDN_ASNS = {
    13335: "Cloudflare", 209242: "Cloudflare",
    20940: "Akamai", 16625: "Akamai", 32787: "Akamai (Prolexic)",
    54113: "Fastly",
    19551: "Imperva/Incapsula",
    15133: "Edgio/Edgecast",
    22822: "Limelight",
    60068: "CDN77",
    30148: "Sucuri",
}
CLOUD_ASNS = {
    16509: "Amazon AWS", 14618: "Amazon AWS",
    8075: "Microsoft Azure", 8068: "Microsoft", 8069: "Microsoft",
    15169: "Google", 396982: "Google Cloud",
    31898: "Oracle Cloud",
    45102: "Alibaba Cloud", 37963: "Alibaba Cloud",
    132203: "Tencent Cloud",
    36351: "IBM Cloud (SoftLayer)",
}
# Szervezetnév-minta tartaléknak (ha az ASN nincs a listában, de a név egyértelmű).
_CDN_RE = re.compile(r"cloudflare|akamai|fastly|incapsula|imperva|edgecast|edgio|limelight|cdn77|"
                     r"stackpath|highwinds|sucuri|bunny", re.I)
_CLOUD_RE = re.compile(r"amazon|\baws\b|microsoft|azure|google|oracle|alibaba|aliyun|tencent|softlayer", re.I)

DEFAULT_MAX_DEPTH = 3


def _asn(v) -> int | None:
    try:
        return int(str(v).upper().removeprefix("AS").split()[0])
    except (TypeError, ValueError, IndexError):
        return None


def classify(info: dict | None) -> tuple[str, str] | None:
    """Egy `ips_info` elem (ip, asn, org, …) → ("cdn"|"cloud", szolgáltató) vagy None (szkennelhető)."""
    if not info:
        return None
    asn = _asn(info.get("asn"))
    if asn in CDN_ASNS:
        return "cdn", CDN_ASNS[asn]
    if asn in CLOUD_ASNS:
        return "cloud", CLOUD_ASNS[asn]
    org = str(info.get("org") or "")
    if _CDN_RE.search(org):
        return "cdn", org[:60]
    if _CLOUD_RE.search(org):
        return "cloud", org[:60]
    return None


def ip_class(ip: str, host: dict) -> tuple[str, str] | None:
    """A host adatából az adott IP besorolása (az `ips_info` alapján)."""
    for i in host.get("ips_info") or []:
        if i.get("ip") == ip:
            return classify(i)
    return None


def may_portscan(ip: str, host: dict) -> bool:
    """Engine `ip_allowed` szűrő: CDN/felhő-IP-t nem szkennelünk."""
    return ip_class(ip, host) is None


def normalize_target(t: str) -> tuple[str, str] | None:
    """Szabad szöveges cél → ("host"|"ip", érték) vagy None, ha érvénytelen. URL-ből a hostot veszi."""
    t = (t or "").strip().lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t).split("/")[0].split("?")[0]
    if t.startswith("[") and "]" in t:                      # [ipv6]:port
        t = t[1:t.index("]")]
    elif t.count(":") == 1:                                 # host:port
        t = t.split(":")[0]
    t = t.rstrip(".")
    try:
        return "ip", str(ipaddress.ip_address(t))
    except ValueError:
        pass
    if re.fullmatch(r"(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(\.(?!-)[a-z0-9_-]{1,63})+", t) and not t[-1].isdigit():
        return "host", t
    return None


class Scope:
    """Egy AI Recon futás hatóköre: seedek, mélységkorlát."""

    def __init__(self, seeds: list[str], max_depth: int = DEFAULT_MAX_DEPTH):
        self.seeds = [n[1] for n in (normalize_target(s) for s in seeds) if n]
        self.max_depth = max_depth

    @staticmethod
    def depth(host: dict | None) -> int:
        return int((host or {}).get("ai_depth") or 0)

    def child_depth(self, parent: dict | None) -> int:
        return self.depth(parent) + 1

    def may_expand(self, parent: dict | None) -> tuple[bool, str]:
        """Felvehet-e új célt, amit ez a (szülő) host alapján talált?"""
        d = self.child_depth(parent)
        if d > self.max_depth:
            return False, f"expansion depth limit ({self.max_depth}) reached"
        return True, ""
