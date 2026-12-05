"""Leletek IP-szintű összevonása.

Sok hostnév gyakran egyetlen IP-re mutat (pl. captive portal, wildcard vhost): ugyanaz a lelet ilyenkor hostnevenként
ismétlődne, és a „kritikus” szám is hostnevenként nőne. Az egység itt a host IP-halmaza: két hostnév akkor esik egybe,
ha ugyanazokra az IP-kre old fel. A lelet kulcsa a CVE-azonosító(k), különben a fajta:id, különben a normalizált cím
(a hostnév kivágva), így a szkenner és az ügynök ugyanarra a CVE-re tett lelete is egynek számít.
"""
from __future__ import annotations

import ipaddress
import re

from app.airecon import harness

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def ip_index(hosts: list[dict]) -> dict[str, tuple[str, ...]]:
    return {str(h.get("host") or "").lower(): tuple(sorted(h.get("ips") or [])) for h in hosts}


def ip_key(host: str, idx: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    """A host IP-halmaza; IP-literálnál önmaga; feloldatlan névnél a név (így az nem olvad össze mással)."""
    h = (host or "").strip().lower()
    if idx.get(h):
        return idx[h]
    try:
        return (str(ipaddress.ip_address(h)),)
    except ValueError:
        return ("host:" + h,)


def finding_key(f: dict, host: str = "") -> str:
    # az ügynök gyakran csak a bizonyítékban (evidence) idézi a CVE-t; a szkenner-leleteknek nincs evidence mezőjük itt
    cves = sorted({c.upper() for c in _CVE.findall(" ".join(str(f.get(k) or "")
                                                             for k in ("cve", "id", "title", "evidence")))})
    if cves:
        return "cve:" + ",".join(cves)
    if f.get("kind") and f.get("id"):
        return f"{f['kind']}:{f['id']}"
    return title_key(f, host)


def title_key(f: dict, host: str = "") -> str:
    """A cím a hostnév nélkül, normalizálva."""
    t = str(f.get("title") or "").lower()
    if host:
        t = t.replace(host.lower(), "*")
    return "t:" + re.sub(r"\s+", " ", t).strip()


def pairs(items: list[dict], hosts: list[dict]) -> set[tuple]:
    """Egyedi (IP-halmaz, lelet) párok; az `items` elemei: {host, …lelet-mezők}."""
    idx = ip_index(hosts)
    return {(ip_key(it.get("host") or "", idx), finding_key(it, it.get("host") or "")) for it in items}


def rollup(items: list[dict], hosts: list[dict], per_ip: bool = False) -> list[dict]:
    """Leletenként egy sor: a legsúlyosabb előfordulás mezői + `ips` (unió), `names` (hostnevek), `units`
    (egyedi IP-halmazok száma). Sorrend: súlyosság, KEV, majd a legtöbb név.
    `per_ip`: az ügynök saját szövegű leleteihez – csak azonos IP-halmazon ÉS azonos (hostnév nélküli) címmel
    vonódnak össze. Két külön megírt lelet ugyanarra a CVE-re (akár ugyanazon az IP-n) eltérő tartalmú, és
    összevonva az egyik szövege elveszne."""
    idx = ip_index(hosts)
    rows: dict = {}
    for it in items:
        host = it.get("host") or ""
        ipk = ip_key(host, idx)
        k = (ipk, title_key(it, host)) if per_ip else finding_key(it, host)
        r = rows.get(k)
        if r is None:
            r = rows[k] = {**it, "ips": set(), "names": [], "_units": set()}
        elif _SEV.get(it.get("severity"), 5) < _SEV.get(r.get("severity"), 5):
            r.update({x: y for x, y in it.items() if x != "host"})
        if it.get("kev"):
            r["kev"] = True
        if it.get("epss") is not None and float(it["epss"]) > float(r.get("epss") or 0):
            r["epss"] = it["epss"]
        r["ips"].update(i for i in ipk if not i.startswith("host:"))
        r["_units"].add(ipk)
        if host and host not in r["names"]:
            r["names"].append(host)
    out = []
    for r in rows.values():
        r["ips"] = sorted(r["ips"], key=lambda x: (":" in x, x))
        r["names"] = sorted(r["names"])
        r["units"] = len(r.pop("_units"))
        r["host"] = r["names"][0] if r["names"] else ""
        out.append(r)
    # sorrend: pontszám (kitettség × hatás × bizonyosság × tulajdon × frissesség, KEV/EPSS – airecon/harness.py),
    # egyenlőségnél súlyosság, KEV, a legtöbb név
    by_host = {h["host"]: h for h in hosts}
    out.sort(key=lambda r: (-harness.finding_score(r, by_host.get(r["host"])), _SEV.get(r.get("severity"), 5),
                            not r.get("kev"), -len(r["names"]), r["host"]))
    return out


def label(r: dict, lang: str = "hu") -> str:
    """„1 IP · 150 név” több név esetén; egy névnél maga a név."""
    if len(r["names"]) <= 1:            # egy név (akár több IP-vel, pl. CDN): maga a név
        return r["host"]
    n = len(r["ips"])
    names = len(r["names"])
    return (f"{n} IP · {names} " + ("names" if names != 1 else "name")) if lang == "en" else f"{n} IP · {names} név"


def sample(r: dict, k: int = 3) -> str:
    """Néhány név mintának: „a, b, c +147”."""
    names = r["names"]
    return ", ".join(names[:k]) + (f" +{len(names) - k}" if len(names) > k else "")


def scanner_items(hosts: list[dict], findings, severities=None) -> list[dict]:
    """A hostok szkenner-leletei {host, …} alakban (`findings` = pl. airecon.tools._findings)."""
    return [{"host": h["host"], **f} for h in hosts for f in findings(h)
            if severities is None or f.get("severity") in severities]


def critical_count(hosts: list[dict], agent_findings: list[dict], findings) -> int:
    """A futás „kritikus” száma: egyedi (IP-halmaz, lelet) párok a szkenner és az ügynök kritikus leleteiből."""
    items = scanner_items(hosts, findings, ("critical",)) + [f for f in agent_findings if f.get("severity") == "critical"]
    return len(pairs(items, hosts))


def severity_counts(hosts: list[dict], agent_findings: list[dict], findings) -> dict[str, int]:
    """A Találatok mérő: súlyosságonként az egyedi (IP-halmaz, lelet) párok a szkenner és az ügynök leleteiből;
    egy pár a legsúlyosabb előfordulásával számít (a kritikus szám így egyezik a `critical_count`-tal)."""
    idx = ip_index(hosts)
    best: dict[tuple, int] = {}
    for it in scanner_items(hosts, findings) + list(agent_findings):
        host = it.get("host") or ""
        sev = _SEV.get(it.get("severity"), 5)
        k = (ip_key(host, idx), finding_key(it, host))
        if sev < best.get(k, 5):
            best[k] = sev
    out = dict.fromkeys(_SEV, 0)
    names = {v: k for k, v in _SEV.items()}
    for sev in best.values():
        out[names[sev]] += 1
    return out
