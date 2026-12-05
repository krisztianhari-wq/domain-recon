"""API-leltár: egy helyen, hostonként a nyilvános API-felületek (OpenAPI/Swagger, GraphQL, OIDC/OAuth-metaadat, JWKS,
source map) – végpontszám, hitelesítés jelzése, írási műveletek száma.

A meglévő detektorokra épül, nem írja újra őket: `vulncheck` (OpenAPI-leírás, source map, `_get`), `oidccheck`
(`_fetch_oidc`, `_oidc_findings`), `discovery` (`_web_base`, a host `disco` találatai). Csak GET: a leírást
olvassa, végpontot NEM hív (az egyetlen kivétel a GraphQL: egy csak olvasó `{__typename}` introspekciós lekérdezés
GET-tel, hogy kiderüljön, van-e ilyen végpont és hirdet-e sémát). Kulcsot, tokent nem használ.
"""
from __future__ import annotations

import asyncio
import json
from urllib.parse import quote, urlparse

from app import discovery, oidccheck, vulncheck

GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/")
JWKS_PATHS = ("/.well-known/jwks.json",)
MAX_HOSTS = 80
_GQL_Q = quote("{__typename}")
_GQL_INTRO = quote("{__schema{queryType{name}}}")


def summarize_openapi(doc: dict, path: str) -> dict:
    """Számok a leírásból (ugyanazok a szabályok, mint `vulncheck.analyze_openapi`: security nélküli írás = nyitott)."""
    glob = doc.get("security")
    ops = writes = unauth = 0
    for item in doc["paths"].values():
        if not isinstance(item, dict):
            continue
        for meth, op in item.items():
            if meth.lower() not in ("get", "put", "post", "delete", "patch", "head", "options") or not isinstance(op, dict):
                continue
            ops += 1
            if meth.lower() in vulncheck._WRITE:
                writes += 1
                sec = op.get("security", glob)
                if not sec or sec == [{}] or {} in (sec if isinstance(sec, list) else []):
                    unauth += 1
    comps = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    schemes = comps.get("securitySchemes") or doc.get("securityDefinitions") or {}
    kinds = sorted({str(s.get("type")) + (f":{s['scheme']}" if s.get("scheme") else "")
                    for s in (schemes.values() if isinstance(schemes, dict) else []) if isinstance(s, dict)})
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    return {"path": path, "version": str(doc.get("openapi") or doc.get("swagger"))[:10],
            "title": str(info.get("title") or "")[:60], "paths": len(doc["paths"]), "operations": ops,
            "write_ops": writes, "unauth_write_ops": unauth, "auth_schemes": kinds,
            "auth": "none-declared" if not kinds and not glob else ("mixed" if unauth else "declared")}


def _known(d: dict) -> list[dict]:
    """Amit a korábbi fázisok már megtaláltak (új kérés nélkül): OpenAPI/Swagger/source map/OIDC/disco-docs találatok."""
    out = []
    for kind in ("vuln", "disco"):
        for f in d.get(kind) or []:
            i = str(f.get("id") or "")
            if i.startswith(("exposed-openapi", "exposed-swagger", "openapi-", "exposed-sourcemap", "sourcemap-", "oidc-",
                             "disco-docs", "disco-wellknown")):
                out.append({"id": i, "severity": f.get("severity"), "title": f.get("title_en") or f.get("title")})
    return out


async def _graphql(client, base: str, host: str, timeout: float) -> dict | None:
    for p in GRAPHQL_PATHS:
        res = await vulncheck._get(client, f"{base}{p}?query={_GQL_Q}", host=host, timeout=timeout)
        if not res:
            continue
        status, text = res
        low = text[:2000].lower()
        try:
            j = json.loads(text)
        except Exception:  # noqa: BLE001
            j = None
        is_gql = isinstance(j, dict) and (isinstance(j.get("data"), dict) or "errors" in j) and (
            "__typename" in json.dumps(j.get("data") or {}) or "graphql" in low or "query" in low)
        if status in (401, 403) and ("graphql" in low or p.startswith("/graphql")) and not is_gql:
            return {"path": p, "status": status, "auth": "required", "introspection": None}
        if not is_gql:
            continue
        intro = None
        r2 = await vulncheck._get(client, f"{base}{p}?query={_GQL_INTRO}", host=host, timeout=timeout)
        if r2:
            try:
                jd = json.loads(r2[1])
                intro = bool(isinstance(jd, dict) and isinstance(jd.get("data"), dict) and jd["data"].get("__schema"))
            except Exception:  # noqa: BLE001
                pass
        return {"path": p, "status": status, "auth": "open-get" if status == 200 else "required", "introspection": intro}
    return None


async def host_inventory(client, d: dict, timeout: float = 8.0) -> dict | None:
    """Egy host API-felülete (None, ha nincs API-jel). Meglévő detektorok + célzott GET-ek."""
    wb = discovery._web_base(d)
    host = d["host"]
    entry: dict = {"host": host}
    known = _known(d)
    if known:
        entry["known"] = known[:12]
    if wb:
        base, h = wb
        for p in vulncheck._OPENAPI_PATHS:
            res = await vulncheck._get(client, f"{base}{p}", host=h, timeout=timeout, limit=vulncheck._BIG)
            if res and res[0] == 200:
                doc = vulncheck._openapi_doc(res[1])
                if doc:
                    entry["openapi"] = summarize_openapi(doc, p)
                    servers = []
                    for srv in doc.get("servers") or []:
                        sh = urlparse(str(srv.get("url") or "")).hostname if isinstance(srv, dict) else None
                        if sh and sh.lower() != host.lower() and sh not in servers:
                            servers.append(sh)
                    if servers:
                        entry["openapi"]["other_servers"] = servers[:10]
                    break
        gq = await _graphql(client, base, h, timeout)
        if gq:
            entry["graphql"] = gq
        j, _auth_ep = await oidccheck._fetch_oidc(client, base, h, timeout)
        if j:
            entry["oidc"] = {"issuer": str(j.get("issuer") or "")[:200], "flows": [str(x) for x in (j.get("response_types_supported") or [])][:8],
                             "pkce_s256": "S256" in [str(x) for x in (j.get("code_challenge_methods_supported") or [])],
                             "dynamic_registration": bool(j.get("registration_endpoint")),
                             "findings": [f["id"] for f in oidccheck._oidc_findings(j)]}
        for p in JWKS_PATHS:
            res = await vulncheck._get(client, f"{base}{p}", host=h, timeout=timeout)
            if res and res[0] == 200 and '"keys"' in res[1][:4000]:
                entry["jwks"] = p
                break
    if len(entry) == 1:
        return None
    sm = [k for k in (entry.get("known") or []) if k["id"].startswith(("exposed-sourcemap", "sourcemap-"))]
    if sm:
        entry["sourcemap"] = True
    entry["endpoints"] = (entry.get("openapi") or {}).get("paths", 0)
    entry["write_ops"] = (entry.get("openapi") or {}).get("write_ops", 0)
    entry["unauth_write_ops"] = (entry.get("openapi") or {}).get("unauth_write_ops", 0)
    entry["auth_signals"] = _auth_signals(entry)
    return entry


def _auth_signals(e: dict) -> list[str]:
    s = []
    o = e.get("openapi")
    if o:
        s.append(f"openapi:{o['auth']}" + (f" ({o['unauth_write_ops']} unauthenticated write ops)" if o["unauth_write_ops"] else ""))
    g = e.get("graphql")
    if g:
        s.append(f"graphql:{g['auth']}" + (", introspection on" if g.get("introspection") else ""))
    if e.get("oidc"):
        s.append("oidc:" + ("pkce" if e["oidc"]["pkce_s256"] else "no-pkce"))
    return s


async def collect(client, hosts: list[dict], timeout: float = 8.0, sem: asyncio.Semaphore | None = None) -> dict:
    """A megadott (élő) hostok API-leltára. A hívó adja a (SSRF-védett) klienst és a párhuzamosság-korlátot."""
    sem = sem or asyncio.Semaphore(6)
    targets = [h for h in hosts if h.get("alive")][:MAX_HOSTS]

    async def one(d):
        async with sem:
            try:
                return await host_inventory(client, d, timeout)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                return None
    rows = [r for r in await asyncio.gather(*(one(d) for d in targets)) if r]
    rows.sort(key=lambda r: (-r["unauth_write_ops"], -r["write_ops"], r["host"]))
    return {"checked": len(targets), "hosts_with_api": len(rows), "endpoints_total": sum(r["endpoints"] for r in rows),
            "write_ops_total": sum(r["write_ops"] for r in rows), "unauth_write_ops_total": sum(r["unauth_write_ops"] for r in rows),
            "hosts": rows,
            "note": "From public specs and metadata via GET only; endpoints were not called. The spec's security "
                    "declaration is what the owner published, not proof of how the API behaves."}
