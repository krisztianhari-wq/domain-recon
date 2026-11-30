"""Tartalom-/útvonal-felderítés (content discovery) – kíméletes, GET-only, engedélyezett célponton.

Nem szótáras brute force: egy magas-jelzésű ÁLTALÁNOS készletet (health, API-leírás, .well-known OIDC/OAuth,
gyakori admin/konzol) + a már felismert termékhez illő CÉLZOTT extrát (Tyk control API, Spring Actuator,
WordPress REST, …) próbál. Minden hoston először megállapít egy alap-választ (két véletlen útra), és csak az
ettől eltérő válaszokat jelzi – így a „mindenre 200/404-et adó” hostokon nincs álpozitív.

A VCS-/titok-kitettséget (.git, .env, server-status, actuator-részletek, OpenAPI-elemzés) a `vulncheck.exposed_checks`
fázis vizsgálja részletesen; ez a modul az ELÉRHETŐSÉGET térképezi (mi válaszol a 404-től eltérően), és a termék
admin-felületét sorolja fel. Finding-formátum a kitettség-findingökével közös (`id, severity, title/_en, evidence/_en`).
"""
from __future__ import annotations

import asyncio
import os
import re
import secrets

_EV = 240


def _trunc(s: str, n: int = _EV) -> str:
    s = (s or "").strip().replace("\n", " ")
    return s if len(s) <= n else s[:n] + "…"


def _f(id_, sev, title_hu, title_en, ev_hu, ev_en):
    return {"id": id_, "severity": sev, "title": title_hu, "title_en": title_en,
            "evidence": _trunc(ev_hu), "evidence_en": _trunc(ev_en)}


# --- magas-jelzésű általános utak (minden élő web-hoston) -------------------------------------------
# (status-érdekesség mellett a tartalomtípust is nézzük, hogy a catch-all HTML-t kiszűrjük)
GENERIC = [
    # health / állapot
    "health", "healthz", "readyz", "livez", "status", "ping", "metrics", "ready", "alive",
    # API-leírás / dokumentáció
    "openapi.json", "swagger.json", "v3/api-docs", "v2/api-docs", "api-docs", "swagger-ui/",
    "swagger-ui.html", "redoc", "graphql", "graphiql",
    # OIDC / OAuth metaadat
    ".well-known/openid-configuration", ".well-known/oauth-authorization-server",
    ".well-known/jwks.json", ".well-known/security.txt",
    # gyakori admin / konzol / fejlesztői felület
    "admin", "admin/", "administrator", "manager", "console", "dashboard", "portal",
    "phpmyadmin", "pma", "adminer", "wp-admin/", "login", "actuator", "debug",
    # gyakori meta / egyéb
    "robots.txt", "sitemap.xml", "crossdomain.xml", ".well-known/assetlinks.json",
    "api", "api/", "v1", "v2", "info",
]

# --- termékspecifikus csomagok (az ujjlenyomatból aktiválva) ---------------------------------------
# kulcs: a találatot kiváltó jel (termék/tech/Server-fejléc darabja, kisbetűsen); érték: extra utak + „admin-e”.
TYK = ["hello", "ready", "tyk/apis", "tyk/keys", "tyk/org/keys", "tyk/policies", "tyk/certs",
       "tyk/oauth/clients", "tyk/reload", "tyk/reload/group", "tyk/schema", "tyk/cache",
       "tyk/debug/pprof", "tyk/health", "portal/apis", "portal/catalogue"]
ACTUATOR = ["actuator", "actuator/health", "actuator/env", "actuator/beans", "actuator/mappings",
            "actuator/configprops", "actuator/loggers", "actuator/httptrace", "actuator/threaddump",
            "actuator/heapdump", "actuator/metrics", "actuator/gateway/routes"]
WORDPRESS = ["wp-json/", "wp-json/wp/v2/users", "wp-login.php", "xmlrpc.php", "wp-admin/"]
KONG = ["status", "metrics", "/", "services", "routes", "consumers", "plugins"]
# (termék-jel -> (extra utak, admin-surface?)) – az „admin” jelű extrák találata medium.
PRODUCT_PACKS = {
    "tyk": (TYK, True),
    "spring": (ACTUATOR, True),
    "actuator": (ACTUATOR, True),
    "wordpress": (WORDPRESS, False),
    "kong": (KONG, True),
}
# a termék-jelet ezeken a hoston-ismert mezőkön keressük:
#   svc findingök product-je, a tech-lista, a HTTP Server-fejléc.

ADMIN_SURFACE_PATHS = {p.lstrip("/") for p in
                       ["tyk/apis", "tyk/keys", "tyk/org/keys", "tyk/policies", "tyk/certs", "tyk/oauth/clients",
                        "tyk/reload", "tyk/reload/group", "tyk/schema", "tyk/cache", "tyk/debug/pprof",
                        "actuator/env", "actuator/beans", "actuator/heapdump", "actuator/threaddump",
                        "actuator/configprops", "actuator/gateway/routes",
                        "admin", "administrator", "manager", "console", "phpmyadmin", "pma", "adminer"]}
DOC_PATHS = {"openapi.json", "swagger.json", "v3/api-docs", "v2/api-docs", "api-docs", "swagger-ui/",
             "swagger-ui.html", "redoc", "graphql", "graphiql"}
WK_PATHS = {".well-known/openid-configuration", ".well-known/oauth-authorization-server"}

MAX_PATHS = int(os.environ.get("RECON_DISCO_MAX_PATHS", "90"))   # host-onkénti felső korlát
PAR = int(os.environ.get("RECON_DISCO_PAR", "6"))                # host-onkénti párhuzamos kérés
_HEX = re.compile(r"^[0-9a-f]{20}$")


async def _get(client, url: str, host: str, timeout: float):
    try:
        r = await client.get(url, headers={"Host": host} if host else None, timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    body = r.content[:400] if r.content else b""
    return (r.status_code, len(r.content or b""), r.headers.get("content-type", ""),
            r.headers.get("location", ""), body.decode("utf-8", "replace"))


def _product_hints(d: dict) -> set[str]:
    """A hostról már ismert termék-/tech-jelek (kisbetűs darabok), amikre termékcsomagot aktiválunk."""
    blob = []
    for v in d.get("svc") or []:
        blob.append(str(v.get("product") or ""))
    blob += [str(t) for t in d.get("tech") or []]
    for p in d.get("ports") or []:
        h = p.get("http") or {}
        blob.append(str(h.get("server") or ""))
        blob += [str(t) for t in p.get("tech") or []]
    low = " ".join(blob).lower()
    return {key for key in PRODUCT_PACKS if key in low}


def _paths_for(d: dict) -> list[str]:
    """A hoston próbálandó útlista: általános + a felismert termék(ek) csomagja. Az admin-minősítés külön,
    az ADMIN_SURFACE_PATHS alapján történik (nem minden csomag-út admin: a health-végpontok pl. nem azok)."""
    paths: list[str] = []
    seen = set()
    for p in GENERIC:
        if p not in seen:
            seen.add(p); paths.append(p)
    for hint in sorted(_product_hints(d)):
        extra, _is_admin = PRODUCT_PACKS[hint]
        for p in extra:
            p = p.lstrip("/")
            if p and p not in seen:
                seen.add(p); paths.append(p)
    return paths[:MAX_PATHS]


def _web_base(d: dict) -> tuple[str, str] | None:
    """(base-URL, host) a hoston futó webhez, vagy None. 443 > 80 > gyakori alt-portok."""
    ports = {p.get("port") for p in (d.get("ports") or []) if p.get("port")}
    host = d.get("host") or ""
    if not host:
        return None
    if 443 in ports or not ports:
        return f"https://{host}", host
    if 80 in ports:
        return f"http://{host}", host
    for p in (8443, 8080, 8000, 3000):
        if p in ports:
            return (f"https://{host}:{p}" if p == 8443 else f"http://{host}:{p}"), host
    return None


async def discover_host(client, d: dict, timeout: float = 8.0) -> list[dict]:
    """Egy host content discovery-je. A `d` host-dict (host, ports, tech, svc). GET-only, alap-404-tudatos."""
    wb = _web_base(d)
    if not wb:
        return []
    base, host = wb
    # alapvonal: két véletlen út (és egy véletlen .html) – a tipikus „nem létező” válasz
    rnd = [f"{base}/{secrets.token_hex(10)}", f"{base}/{secrets.token_hex(10)}.html"]
    base_resp = [await _get(client, u, host, timeout) for u in rnd]
    base_resp = [b for b in base_resp if b]
    if not base_resp:
        return []
    base_status = base_resp[0][0]
    base_len = base_resp[0][1]
    # ha a véletlen út 200-at ad (catch-all / SPA), a felderítés megbízhatatlan → csak jelzés
    if base_status == 200:
        return [_f("disco-catchall", "info",
                   "Content discovery kihagyva (mindenre 200)", "Content discovery skipped (catch-all 200)",
                   "a véletlen útvonal is 200-at ad, az útfelderítés megbízhatatlan",
                   "a random path also returns 200, path discovery is unreliable")]

    paths = _paths_for(d)
    sem = asyncio.Semaphore(PAR)
    hits: list[tuple] = []

    async def one(p: str):
        async with sem:
            r = await _get(client, f"{base}/{p}", host, timeout)
        if not r:
            return
        st, ln, ct, loc, body = r
        # eltér-e az alapvonaltól? (más status, vagy ugyanaz a status de számottevően más méret)
        if st == base_status and abs(ln - base_len) <= 24:
            return
        if st in (400, 404, 502, 503, 504):     # a 404/5xx a felderítésben nem érdekes
            return
        hits.append((p, st, ln, ct, loc, body))

    await asyncio.gather(*(one(p) for p in paths))
    if not hits:
        return []

    out: list[dict] = []
    # 1) termék-admin felület a peremen (medium): a csomag admin-útjaiból, ami 401/403/200/405
    admin = sorted(p for p, st, *_ in hits if p in ADMIN_SURFACE_PATHS and st in (200, 401, 403, 405))
    if admin:
        ev = ", ".join(f"/{p} ({st})" for p, st, *_ in sorted(hits) if p in admin)
        out.append(_f("disco-admin", "medium",
                      "Admin/control felület a nyilvános peremen", "Admin/control surface on the public edge",
                      f"elérhető (hitelesítés mögött): {ev}", f"reachable (behind auth): {ev}"))
    # 2) API-leírás elérhető (info) – a részletes elemzést az exposed_checks végzi
    docs = sorted(p for p, st, *_ in hits if p in DOC_PATHS and st in (200, 401))
    if docs:
        out.append(_f("disco-docs", "info",
                      "API-leírás / dokumentáció elérhető", "API description / docs reachable",
                      ", ".join(f"/{p}" for p in docs), ", ".join(f"/{p}" for p in docs)))
    # 3) OIDC/OAuth metaadat (info)
    wk = sorted(p for p, st, *_ in hits if p in WK_PATHS and st == 200)
    if wk:
        out.append(_f("disco-wellknown", "info",
                      "OIDC/OAuth metaadat elérhető", "OIDC/OAuth metadata reachable",
                      ", ".join(f"/{p}" for p in wk), ", ".join(f"/{p}" for p in wk)))
    # 4) összegző lelet: minden alapvonaltól eltérő út (low) – a fentiek is benne, áttekintésnek
    lines = []
    for p, st, ln, ct, loc, body in sorted(hits):
        extra = f" → {loc}" if loc and st in (301, 302, 307, 308) else ""
        lines.append(f"/{p} [{st}{extra}]")
    out.append(_f("disco-paths", "low" if admin else "info",
                  "Elérhető, 404-től eltérő útvonalak", "Reachable paths differing from 404",
                  f"{len(hits)} út: " + ", ".join(lines), f"{len(hits)} paths: " + ", ".join(lines)))
    return out
