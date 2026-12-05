"""CVE-találatok gazdagítása: CISA KEV (ténylegesen kihasznált) és FIRST EPSS (kihasználás valószínűsége).

- KEV: a CISA publikus katalógusa (JSON), naponta egyszer frissítve, memóriában.
- EPSS: a FIRST.org API-ja, CVE-nként 24 órára gyorsítótárazva. A FIRST forrásmegjelölést kér: a riport
  „EPSS: FIRST.org” megjegyzést tesz.
- Csak a CVE-azonosítót küldjük ki (a célpontról semmit). Hálózati hiba esetén a találat gazdagítás nélkül marad.
A finding mezői: `kev` (bool), `kev_added` (dátum), `epss` (0–1), `epss_pct` (percentilis 0–1).
"""
from __future__ import annotations

import re
import time

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
TTL = 24 * 3600
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

_kev: dict = {"ts": 0.0, "ids": {}}
_epss: dict[str, tuple[float, dict | None]] = {}


def cve_ids(text) -> list[str]:
    return sorted({m.upper() for m in _CVE.findall(str(text or ""))})


async def _load_kev(client: httpx.AsyncClient) -> dict:
    if time.time() - _kev["ts"] < TTL and _kev["ids"]:
        return _kev["ids"]
    try:
        r = await client.get(KEV_URL, timeout=20)
        r.raise_for_status()
        _kev["ids"] = {v["cveID"].upper(): v.get("dateAdded") for v in r.json().get("vulnerabilities", [])}
        _kev["ts"] = time.time()
    except Exception:  # noqa: BLE001 – a régi (vagy üres) katalógus marad
        pass
    return _kev["ids"]


async def _load_epss(client: httpx.AsyncClient, ids: list[str]) -> None:
    now = time.time()
    need = [c for c in ids if c not in _epss or now - _epss[c][0] > TTL]
    for i in range(0, len(need), 80):
        chunk = need[i:i + 80]
        try:
            r = await client.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=20)
            r.raise_for_status()
            got = {d["cve"].upper(): {"epss": float(d["epss"]), "pct": float(d["percentile"])}
                   for d in r.json().get("data", [])}
        except Exception:  # noqa: BLE001
            continue
        for c in chunk:
            _epss[c] = (now, got.get(c))


async def enrich(findings: list[dict]) -> int:
    """A findingök helyben kapják a KEV/EPSS mezőket. -> a KEV-es találatok száma."""
    ids = sorted({c for f in findings for c in cve_ids(f.get("cve"))})
    if not ids:
        return 0
    async with httpx.AsyncClient(headers={"User-Agent": "domain-recon-cveintel"}) as client:
        kev = await _load_kev(client)
        await _load_epss(client, ids)
    n = 0
    for f in findings:
        cs = cve_ids(f.get("cve"))
        if not cs:
            continue
        hits = [c for c in cs if c in kev]
        # a vulndb-ből jövő KEV-jelzést az élő katalógus nem veszi el (pl. ha a CISA-letöltés nem sikerült)
        f["kev"] = bool(hits) or bool(f.get("kev"))
        if hits:
            f["kev_added"] = min(kev[c] or "" for c in hits) or None
        if f["kev"]:
            n += 1
        scores = [_epss[c][1] for c in cs if c in _epss and _epss[c][1]]
        if scores:
            best = max(scores, key=lambda s: s["epss"])
            f["epss"], f["epss_pct"] = round(best["epss"], 4), round(best["pct"], 4)
    return n
