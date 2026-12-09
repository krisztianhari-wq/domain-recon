"""AI Recon hatókör-szabályai – a kód tartja be, nem a prompt.

- Bővítés: az ügynök szabadon vehet fel új hostot / domaint / IP-t, de a seedtől legfeljebb `max_depth`
  lépésre (a seed mélysége 0; amit egy d mélységű host alapján talál, az d+1).
- Portscan: CDN- és nagy felhőszolgáltatói IP-n NEM fut (megosztott edge-infrastruktúra, más ügyfeleké is).
  Tárhelyszolgáltatók (OVH, Hetzner, DigitalOcean, …) szkennelhetők (döntés, 2026-11-29).
  Felismerés az IP ASN-je (Team Cymru enrich) és szervezetneve alapján. A lista karbantartandó.
- Privát / nem nyilvános cím: a meglévő `engine.scannable()` dönt (alapból tiltva).
- Hatókör-kapu (2026-12-05, Krisz döntése): minden host eredetet (`provenance`) és döntést (`scope`) kap, a kód számolja:
  * `active_allowed` – a seed regisztrált domainje alá esik (Public Suffix-alapon), vagy van tulajdon-bizonyítéka:
    TLS-SAN egy seed-domainnel közös tanúsítványban (`ct_san`), közös saját névszerver (`shared_ns`, a nagy
    DNS-szolgáltatók nem számítanak), korábbi futás / klasszikus szken / import (`previous_run`, `classic_scan`,
    `import`), közös (nem CDN/felhős) IP egy aktív hosttal (`shared_ip`), a szervezet RIPE-prefixe (`org_prefix`).
  * `manual_approval_required` – nincs tulajdon-bizonyíték (az ügynök egy nyomon találta). Krisz döntése szerint az
    aktív vizsgálat ETTŐL MÉG LEFUT, de a leltárban és a riportban jelölve van, hogy ember erősítse meg.
  * `passive_only` – hasonló (lookalike) domain: más tulajdona, aktív kérés NEM mehet rá (port, CVE, eszköz, tartalom).
"""
from __future__ import annotations

import ipaddress
import re

from app.psl import registrable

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

ACTIVE, APPROVAL, PASSIVE = "active_allowed", "manual_approval_required", "passive_only"
# found_by → bizonyíték (a korábbi futás, a klasszikus szken és a felhasználói import / Brandefense tulajdont jelez).
# A `found_by="seed"` NEM bizonyíték: az eszközök így jelölik azt is, amit az ügynök szülő-host nélkül vett fel.
PROOF_SOURCES = {"previous_run": "previous_run", "classic_scan": "classic_scan",
                 "brandefense": "import", "import": "import"}
# Közös DNS-szolgáltatók: rajtuk mindenki osztozik, a közös NS-ük nem tulajdon-bizonyíték.
_SHARED_DNS = re.compile(
    r"cloudflare\.com|awsdns|azure-dns|googledomains|domaincontrol\.com|registrar-servers\.com|ovh\.(net|ca|com)|"
    r"hetzner\.|digitalocean\.com|dnsmadeeasy|ultradns|nsone\.net|dynect\.net|akam\.net|akamaiedge|wixdns|"
    r"squarespacedns|gandi\.net|name\.com|hostinger|one\.com|linode\.com|vercel-dns|netlify|dnsimple|easydns|"
    r"he\.net|cloudns\.net|rackspace|bluehost|namecheap|porkbun|google\.com|microsoft|azure|amazon|godaddy|"
    r"regzone|active24|wedos|forpsi|websupport|rackhost|zoner|ionos|ui-dns|strato|hosteurope|inwx|netcup|"
    r"transip|openprovider|enom|worldnic|networksolutions|dreamhost|hostgator|siteground|hostpoint|"
    r"nameserver\.hu|dotroll|tarhely\.eu", re.I)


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


def _in_nets(ip: str, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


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
        norm = [n for n in (normalize_target(s) for s in seeds) if n]
        self.seeds = [n[1] for n in norm]
        self.max_depth = max_depth
        self.roots = {registrable(v) for k, v in norm if k == "host"}     # a seedek regisztrált domainjei
        self.lookalikes: set[str] = set()      # a lookalike_domains által talált (regisztrált) domainek
        self.org_nets: list = []               # az org_ip_lookup által talált prefixek
        self.ns: dict[str, set[str]] = {}      # regisztrált domain → NS-nevek (gyorsítótár, load_ns tölti)

    # ------------------------------ hatókör-kapu ------------------------------
    def add_org_prefixes(self, prefixes) -> None:
        for p in prefixes:
            try:
                net = ipaddress.ip_network(str(p), strict=False)
            except ValueError:
                continue
            if net not in self.org_nets:
                self.org_nets.append(net)

    async def load_ns(self, domains, limit: int = 200) -> None:
        """A még ismeretlen regisztrált domainek NS-rekordjai (passzív DNS-lekérdezés, gyorsítótárazva)."""
        from app import netchecks as nc
        todo = [d for d in dict.fromkeys(domains) if d and d not in self.ns][:limit]
        for d in todo:
            try:
                _, ns = await nc.dns_query(d, "NS")
            except Exception:  # noqa: BLE001
                ns = []
            self.ns[d] = {x.lower().rstrip(".") for x in ns or []}

    def _own_ns(self) -> set[str]:
        own = set().union(*(self.ns.get(r, set()) for r in self.roots)) if self.roots else set()
        return {n for n in own if not _SHARED_DNS.search(n)}

    def decide_all(self, hosts: list[dict]) -> dict[str, tuple[str, list[str]]]:
        """Minden leltár-hostra (döntés, eredet-lista). Determinisztikus, a kód tartja be – nem az LLM ítélete."""
        seed_set = set(self.seeds)
        own_ns = self._own_ns()
        # TLS-SAN: egy szkennelt tanúsítvány nevei, ha a tanúsítványban seed-domain is szerepel
        sans: set[str] = set()
        wild: set[str] = set()                 # *.x.example → x.example (csak az egy szinttel lejjebb lévő nevek)
        for h in hosts:
            for p in h.get("ports") or []:
                names = [x.lower().rstrip(".") for x in ((p.get("tls") or {}).get("sans") or [])]
                if any(registrable(x.removeprefix("*.")) in self.roots for x in names):
                    sans.update(x for x in names if not x.startswith("*."))
                    wild.update(x[2:] for x in names if x.startswith("*."))
        out: dict[str, tuple[str, list[str]]] = {}
        for h in hosts:
            name = h["host"]
            n = normalize_target(name)
            is_host = bool(n and n[0] == "host")
            ips = h.get("ips") or ([name] if n and n[0] == "ip" else [])
            prov: list[str] = []
            if name in seed_set:
                prov.append("seed")
            elif is_host and registrable(name) in self.roots:
                prov.append("seed_domain")
            src = PROOF_SOURCES.get(h.get("found_by") or "")
            if src:
                prov.append(src)
            if is_host and (name in sans or name.partition(".")[2] in wild):
                prov.append("ct_san")
            if is_host and own_ns and self.ns.get(registrable(name), set()) & own_ns:
                prov.append("shared_ns")
            if self.org_nets and any(_in_nets(ip, self.org_nets) for ip in ips):
                prov.append("org_prefix")
            out[name] = (ACTIVE, prov) if prov else (APPROVAL, [])
        # közös IP egy aktív hosttal (a CDN/felhő IP-k kivételével – azokon mindenki osztozik)
        active_ips = {ip for h in hosts if out[h["host"]][0] == ACTIVE
                      for ip in h.get("ips") or [] if ip_class(ip, h) is None}
        for h in hosts:
            name = h["host"]
            if out[name][0] == ACTIVE:
                continue
            if any(ip in active_ips and ip_class(ip, h) is None for ip in h.get("ips") or []):
                out[name] = (ACTIVE, ["shared_ip"])
                continue
            n = normalize_target(name)
            is_host = bool(n and n[0] == "host")
            # lookalike: más tulajdona → csak passzív (a korábbi futásból `found_by=lookalike`-kal tér vissza)
            if h.get("found_by") == "lookalike" or (is_host and registrable(name) in self.lookalikes):
                out[name] = (PASSIVE, ["lookalike"])
            else:
                out[name] = (APPROVAL, [f"lead:{h.get('found_by') or 'agent'}"])
        # a csak „korábbi futás / import” alapú lookalike sem kap aktív kérést
        for h in hosts:
            name = h["host"]
            d, prov = out[name]
            n = normalize_target(name)
            if d == ACTIVE and n and n[0] == "host" and registrable(name) in self.lookalikes \
                    and set(prov) <= {"previous_run", "classic_scan", "import"}:
                out[name] = (PASSIVE, ["lookalike"] + prov)
        return out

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
