"""Brandefense (DRPS/EASM) – opcionális, csak olvasó csatoló.

- Token: a RECON_BRANDEFENSE_TOKEN_FILE fájlból (Bearer). Ha nincs beállítva, a csatoló ki van kapcsolva.
- Csak GET a https://api.brandefense.io/api/v1 alatt, lapozás `page` / `page_size` / `next`.
- Eszközök (`/assets`, DOMAIN / LOGIN_PAGES / ADMIN_PAGES): a hostnév a leltárba kerülhet, ha a vizsgált domain alatt
  van, vagy a domainje a vizsgált domain SAJÁT (nem szolgáltatói) névszerverét használja. A többi (pl. beszállítói
  domain) kimarad, csak a darabszáma látszik. A feloldást és a felvételt a motor végzi (`Engine.add_hosts`).
- Incidensek (`/incidents`): személyes adatot tartalmaznak (kiszivárgott fiókok, eszközök). Lapozva olvassuk, de
  rekordonként CSAK a modul / súlyosság / típus / állapot mezőt számoljuk; semmi más nem marad meg, nem kerül naplóba,
  riportba vagy az AI Reconhoz. (A modul-szűrős darabszám-lekérdezés nem elég: a modulok listája nem ismert teljesen.)
"""
from __future__ import annotations

import asyncio
import os
import re
from collections import Counter

import httpx

from app import netchecks as nc
from app.extdisc import _PROVIDER_NS, _base

API = "https://api.brandefense.io/api/v1"
UA = "domain-recon-brandefense"
HOST_TYPES = ("DOMAIN", "LOGIN_PAGES", "ADMIN_PAGES")
PAGE_SIZE = 100                       # az API ennél többet nem ad egy oldalon
MAX_ASSET_PAGES = 50
MAX_INCIDENT_PAGES = int(os.environ.get("RECON_BRANDEFENSE_MAX_PAGES", "300"))
PAUSE = 0.3                           # kíméletes lapozás
NS_PAR = 8                            # párhuzamos NS-lekérdezések (idegen domainek)
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def token() -> str | None:
    fn = os.environ.get("RECON_BRANDEFENSE_TOKEN_FILE", "").strip()
    if not fn:
        return None
    try:
        with open(os.path.expanduser(fn)) as f:
            return f.read().strip() or None
    except OSError:
        return None


def enabled() -> bool:
    return token() is not None


def hostname(asset: str) -> str | None:
    """Eszközérték (domain vagy URL) → hostnév, vagy None, ha nem érvényes."""
    v = (asset or "").strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v).split("/")[0].split("?")[0].split("#")[0]
    v = v.rsplit("@", 1)[-1].split(":")[0].rstrip(".")
    return v if _HOST_RE.match(v) else None


async def _pages(client, path: str, max_pages: int):
    """Az összes oldal `results` listája sorban. HTTP-hibánál RuntimeError (a token sosem kerül az üzenetbe)."""
    page = 1
    while page <= max_pages:
        r = await client.get(f"{API}{path}", params={"page": page, "page_size": PAGE_SIZE})
        if r.status_code != 200:
            raise RuntimeError(f"Brandefense {path}: HTTP {r.status_code}")
        d = r.json()
        res = d.get("results") or []
        yield res, d.get("count")
        if not d.get("next") or not res:
            return
        page += 1
        await asyncio.sleep(PAUSE)
    raise RuntimeError(f"Brandefense {path}: more than {max_pages} pages")


async def assets(client) -> list[dict]:
    """Host-jellegű eszközök: [{host, type, status}] (más mező nem marad meg)."""
    out = []
    async for res, _ in _pages(client, "/assets", MAX_ASSET_PAGES):
        for a in res:
            if a.get("type") in HOST_TYPES:
                h = hostname(str(a.get("asset") or ""))
                if h:
                    out.append({"host": h, "type": a["type"], "status": str(a.get("status") or "")})
    return out


async def incident_counts(client) -> dict:
    """Csak darabszámok modul / súlyosság / típus / állapot szerint."""
    c = {k: Counter() for k in ("module", "severity", "type", "status")}
    total = seen = 0
    partial = False
    try:
        async for res, cnt in _pages(client, "/incidents", MAX_INCIDENT_PAGES):
            total = cnt or total
            for i in res:
                seen += 1
                for k in c:
                    c[k][str(i.get(k) or "UNKNOWN")] += 1
            del res                      # a rekordok azonnal eldobva
    except RuntimeError as e:
        if not seen:
            raise
        partial = True
    return {"total": total or seen, "counted": seen, "partial": partial or (bool(total) and seen < total),
            **{f"by_{k}": dict(v.most_common()) for k, v in c.items()}}


async def _ns(domain: str) -> set[str]:
    try:
        _, ns = await nc.dns_query(domain, "NS")
    except Exception:  # noqa: BLE001
        return set()
    return {n.rstrip(".").lower() for n in ns}


async def select_hosts(found: list[dict], domain: str, ns_cache: dict | None = None) -> dict:
    """A leltárba vehető hostok (vizsgált domain alatt / saját névszerveren) és a kihagyott idegen domainek.
    `ns_cache` (domain → NS-halmaz) több vizsgált domain között megosztható."""
    cache = {} if ns_cache is None else ns_cache
    base = _base(domain)
    if base not in cache:
        cache[base] = await _ns(base)
    own_ns = {n for n in cache[base] if not _PROVIDER_NS.search(n)}
    by_host: dict[str, dict] = {}
    for a in found:
        by_host.setdefault(a["host"], a)
    under = lambda h: h == base or h.endswith("." + base)  # noqa: E731
    others = sorted({_base(h) for h in by_host if not under(h)} - set(cache)) if own_ns else []
    sem = asyncio.Semaphore(NS_PAR)

    async def one(b):
        async with sem:
            cache[b] = await _ns(b)
    await asyncio.gather(*(one(b) for b in others))
    keep, foreign = [], set()
    for h, a in sorted(by_host.items()):
        if under(h):
            keep.append({**a, "scope": "domain"})
        elif own_ns and cache.get(_base(h), set()) & own_ns:
            keep.append({**a, "scope": "own-ns"})
        else:
            foreign.add(_base(h))
    return {"domain": base, "own_name_servers": sorted(own_ns), "hosts": keep, "foreign_domains": len(foreign)}


def _client(tok: str):
    return httpx.AsyncClient(timeout=60, headers={"Authorization": f"Bearer {tok}", "Accept": "application/json",
                                                  "User-Agent": UA})


async def asset_hosts(domains: list[str], client=None) -> dict:
    """Csak az eszközlista (incidens nélkül) több vizsgált domainre: {hosts: [...], foreign_domains} vagy {error}.
    Az AI Recon ezt használja; incidens-adat soha nem megy az ügynöknek."""
    tok = token()
    if not tok:
        return {"error": "Brandefense is not configured"}
    own = client is None
    client = _client(tok) if own else client
    try:
        found = await assets(client)
        hosts: dict[str, dict] = {}
        foreign = None
        cache: dict = {}
        for d in dict.fromkeys(_base(x) for x in domains):
            sel = await select_hosts(found, d, cache)
            for h in sel["hosts"]:
                hosts.setdefault(h["host"], h)
            # idegen = egyik vizsgált domainhez sem tartozik
            foreign = sel["foreign_domains"] if foreign is None else min(foreign, sel["foreign_domains"])
    except (RuntimeError, httpx.HTTPError, ValueError) as e:
        return {"error": (str(e) if isinstance(e, RuntimeError) else e.__class__.__name__)[:200]}
    finally:
        if own:
            await client.aclose()
    return {"hosts": sorted(hosts.values(), key=lambda h: h["host"]), "assets_total": len(found),
            "foreign_domains": foreign or 0}


async def collect(domain: str, client=None) -> dict:
    """Eszközök (szűrve) + incidens-darabszámok. Hibánál {"error": …}."""
    tok = token()
    if not tok:
        return {"error": "Brandefense is not configured (RECON_BRANDEFENSE_TOKEN_FILE)"}
    own = client is None
    if own:
        client = _client(tok)
    try:
        found = await assets(client)
        sel = await select_hosts(found, domain)
        try:
            inc = await incident_counts(client)
        except (RuntimeError, httpx.HTTPError, ValueError) as e:
            inc = {"error": (str(e) if isinstance(e, RuntimeError) else e.__class__.__name__)[:200]}
    except (RuntimeError, httpx.HTTPError, ValueError) as e:
        msg = str(e) if isinstance(e, RuntimeError) else e.__class__.__name__
        return {"error": msg[:200]}
    finally:
        if own:
            await client.aclose()
    return {**sel, "assets_total": len(found), "incidents": inc}
