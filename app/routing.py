"""RPKI / BGP útválasztási helyzet a leltár nyilvános IP-ire – kulcs nélküli, csak olvasó RIPEstat-lekérdezésekből.

IP-nként (a már ismert prefixbe eső IP-t nem kérdezzük újra):
  - network-info      → a meghirdetett prefix + a származási AS (origin);
  - rpki-validation   → valid / invalid / not-found (ROA-k alapján);
  - routing-status    → több származási AS (MOAS) és specifikusabb (more-specific) meghirdetések, olcsón.

Hibatűrés: ha egy forrás hibázik, az állapot `unknown` – kitalált adat nincs, és az `unknown` nem találat.
Prefixenkénti gyorsítótár (TTL), egyidejűség-korlát, időkorlát. Nem kihasználás, nincs kulcs, nincs írás.
Egy ROA hiánya (not-found) csak tájékoztató: a prefix gyakran a szolgáltatóé, nem a vizsgált szervezeté.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import time

import httpx

BASE = "https://stat.ripe.net/data"
UA = "domain-recon/1.0 (+sadrobot)"
MAX_IPS = 200            # env RECON_ROUTING_MAX_IPS
CONC = 4                 # egyidejű RIPEstat-kérések
TIMEOUT = 10.0
CACHE_TTL = 3600
_cache: dict[tuple, tuple[float, object]] = {}    # (fajta, kulcs) → (lejárat, érték)

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


async def _get(client, kind: str, **params) -> dict | None:
    """Egy RIPEstat-végpont `data` objektuma, vagy None (hiba / nem 200 / nem JSON)."""
    key = (kind, tuple(sorted(params.items())))
    hit = _cache.get(key)
    if hit and hit[0] > time.time():
        return hit[1]
    try:
        r = await client.get(f"{BASE}/{kind}/data.json", params={**params, "sourceapp": "domain-recon"})
        if getattr(r, "status_code", 200) != 200:
            return None
        data = r.json().get("data")
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(data, dict):
        return None
    _cache[key] = (time.time() + CACHE_TTL, data)
    return data


def rpki_state(data: dict | None) -> tuple[str, str]:
    """rpki-validation válasz → (valid | invalid | not-found | unknown, ok). Ismeretlen/hiányzó = unknown."""
    if not data:
        return "unknown", ""
    st = str(data.get("status") or "").lower()
    if st == "valid":
        return "valid", ""
    if st.startswith("invalid"):
        why = {str(r.get("validity") or "").lower() for r in data.get("validating_roas") or [] if isinstance(r, dict)}
        return "invalid", ("length" if "invalid_length" in why or st == "invalid_length"
                           else "asn" if "invalid_asn" in why or st == "invalid_asn" else "")
    if st in ("unknown", "not_found", "not-found", "notfound"):
        return "not-found", ""
    return "unknown", ""


def _finding(fid: str, sev: str, hu: str, en: str, ev_hu: str, ev_en: str) -> dict:
    return {"id": fid, "kind": "routing", "severity": sev, "title": hu, "title_en": en, "evidence": ev_hu, "evidence_en": ev_en}


def prefix_findings(p: dict) -> list[dict]:
    """Egy prefix-rekord (prefix, origins, rpki, rpki_reason, moas, more_specifics_n) leletei."""
    out: list[dict] = []
    pf, asn = p["prefix"], ",".join(f"AS{a}" for a in p["origins"]) or "?"
    if p["rpki"] == "invalid":
        why = {"asn": ("a származási AS nem szerepel a ROA-ban", "the origin AS is not authorised in the ROA"),
               "length": ("a prefix hosszabb a ROA maxLength-jénél", "the prefix is longer than the ROA maxLength")}.get(
            p.get("rpki_reason"), ("a meghirdetés ütközik a ROA-val", "the announcement conflicts with a ROA"))
        out.append(_finding("rpki-invalid", "high", "RPKI-érvénytelen BGP-meghirdetés", "RPKI-invalid BGP announcement",
                            f"{pf} ({asn}): {why[0]} – az ROV-t alkalmazó hálózatok eldobhatják, elérhetetlenné válhat",
                            f"{pf} ({asn}): {why[1]} - networks doing ROV may drop it, the prefix may become unreachable"))
    elif p["rpki"] == "not-found":
        out.append(_finding("rpki-no-roa", "info", "Nincs ROA a prefixhez", "No ROA for the prefix",
                            f"{pf} ({asn}): nincs RPKI-ROA – ha a prefix a tiéd, hozz létre ROA-t a RIR-portálon (útvonal-eltérítés ellen); "
                            "szolgáltatói prefixnél a szolgáltatónak kell",
                            f"{pf} ({asn}): no RPKI ROA - if the prefix is yours, create ROAs in the RIR portal (against route hijacks); "
                            "for a provider prefix the provider has to"))
    if p.get("moas"):
        out.append(_finding("bgp-moas", "low", "Több származási AS (MOAS)", "Multiple origin ASes (MOAS)",
                            f"{pf}: {asn} – anycast/több szolgáltató esetén szokásos, egyébként eltérítés gyanúja (ellenőrizendő)",
                            f"{pf}: {asn} - normal for anycast / multi-provider, otherwise a possible hijack (review)"))
    if p.get("more_specifics_n"):
        n = p["more_specifics_n"]
        out.append(_finding("bgp-more-specific", "info", "Specifikusabb meghirdetések", "More-specific announcements",
                            f"{pf}: {n} specifikusabb prefix látszik a BGP-ben (ismert traffic engineering vagy váratlan szeletelés – ellenőrizendő)",
                            f"{pf}: {n} more-specific prefix(es) visible in BGP (known traffic engineering or unexpected deaggregation - review)"))
    return out


async def _prefix_info(client, prefix: str, origin: str) -> dict:
    rp, rs = await asyncio.gather(_get(client, "rpki-validation", resource=f"AS{origin}", prefix=prefix) if origin else _none(),
                                  _get(client, "routing-status", resource=prefix))
    state, reason = rpki_state(rp)
    origins = sorted({str(o.get("origin")) for o in (rs or {}).get("origins") or [] if isinstance(o, dict) and o.get("origin")})
    if origin and origin not in origins and rs is None:
        origins = [origin]
    ms = (rs or {}).get("more_specifics") or []
    return {"prefix": prefix, "origins": origins or ([origin] if origin else []), "rpki": state, "rpki_reason": reason,
            "moas": len(origins) > 1, "more_specifics_n": len(ms) if isinstance(ms, list) else 0,
            "roas": [{"origin": str(r.get("origin")), "prefix": r.get("prefix"), "max_length": r.get("max_length")}
                     for r in ((rp or {}).get("validating_roas") or [])[:6] if isinstance(r, dict)],
            "routing_known": rs is not None}


async def _none():
    return None


async def analyze(hosts: list[dict], client=None, max_ips: int | None = None) -> dict:
    """A leltár (host-dictek: host, ips) nyilvános IP-i → prefix- és IP-szintű útválasztási kép + leletek."""
    cap = max_ips or int(os.getenv("RECON_ROUTING_MAX_IPS", str(MAX_IPS)))
    by_ip: dict[str, list[str]] = {}
    for h in hosts:
        for ip in h.get("ips") or []:
            if _public(ip):
                by_ip.setdefault(ip, []).append(h["host"])
    ips = sorted(by_ip, key=lambda i: (ipaddress.ip_address(i).version, ipaddress.ip_address(i)))
    total = len(ips)
    ips = ips[:cap]
    own = client is None
    client = client or httpx.AsyncClient(timeout=TIMEOUT, headers={"User-Agent": UA}, follow_redirects=False)
    sem = asyncio.Semaphore(CONC)
    prefixes: dict[str, dict] = {}                 # prefix → rekord
    ip_pf: dict[str, str | None] = {}
    nets: list[tuple[ipaddress._BaseNetwork, str]] = []
    plock = asyncio.Lock()

    async def one(ip: str):
        a = ipaddress.ip_address(ip)
        for net, pf in nets:                       # már ismert prefixbe esik: nincs új network-info kérés
            if a.version == net.version and a in net:
                ip_pf[ip] = pf
                return
        async with sem:
            ni = await _get(client, "network-info", resource=ip)
            if not ni or not ni.get("prefix"):
                ip_pf[ip] = None                   # nincs / nem elérhető: unknown, nem találat
                return
            pf = str(ni["prefix"])
            asns = [str(x) for x in ni.get("asns") or []]
            async with plock:
                if pf in prefixes:
                    ip_pf[ip] = pf
                    return
                prefixes[pf] = {}                  # foglalás: ne kérdezzük kétszer
                try:
                    nets.append((ipaddress.ip_network(pf, strict=False), pf))
                except ValueError:
                    pass
            info = await _prefix_info(client, pf, asns[0] if asns else "")
            if len(asns) > 1:
                info["origins"] = sorted(set(info["origins"]) | set(asns))
                info["moas"] = True
            prefixes[pf] = info
            ip_pf[ip] = pf

    try:
        await asyncio.gather(*(one(ip) for ip in ips))
    finally:
        if own:
            await client.aclose()
    rows, findings = [], []
    for pf, p in prefixes.items():
        if not p:
            continue
        mine = [ip for ip in ips if ip_pf.get(ip) == pf]
        p["ips"] = mine
        p["hosts"] = sorted({h for ip in mine for h in by_ip[ip]})
        p["findings"] = prefix_findings(p)
        findings += [{**f, "prefix": pf, "hosts": p["hosts"][:10]} for f in p["findings"]]
        rows.append(p)
    rows.sort(key=lambda p: (min((SEV_RANK[f["severity"]] for f in p["findings"]), default=9), p["prefix"]))
    findings.sort(key=lambda f: (SEV_RANK[f["severity"]], f["prefix"]))
    counts = {k: sum(1 for p in rows if p["rpki"] == k) for k in ("valid", "invalid", "not-found", "unknown")}
    unresolved = [ip for ip in ips if not ip_pf.get(ip)]
    return {"ips_total": total, "ips_checked": len(ips), "ips_unknown": len(unresolved), "unknown_ips": unresolved[:20],
            "prefixes_n": len(rows), "counts": counts, "prefixes": rows[:200], "findings": findings[:200],
            "note": "RIPEstat (RPKI validation, network-info, routing-status); unknown = the source did not answer, not a finding. "
                    "No ROA is informational: the prefix often belongs to the hosting provider."
                    + (f" Capped: {len(ips)} of {total} IPs." if total > len(ips) else "")}
