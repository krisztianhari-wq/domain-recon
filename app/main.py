"""domain-recon – FastAPI. Írj be egy domaint → aldomének, hostok, élő/nem élő, portok, szolgáltatások.

Hitelesítést a fordított proxy (oauth2-proxy/passkey) ad; ez az app egy megbízható felhasználót szolgál ki.
Védelem: TrustedHost, szigorú CSP, kéréstörzs-limit, egyidejű vizsgálatok korlátja, domain-validáció.
"""
from __future__ import annotations

import asyncio
import csv
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import time
from itertools import islice

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__, brandefense, cvedb, engine, kemtrail, orgip, pin, report, seocheck
from .db import DB
from .ports import resolve_profile

HERE = os.path.dirname(__file__)
STATIC = os.path.join(HERE, "static")


def _build_stamp() -> str:
    """Build-bélyeg a telepített verzió követéséhez: RECON_BUILD env vagy app/BUILD fájl."""
    b = os.getenv("RECON_BUILD", "").strip()
    if b:
        return b
    try:
        with open(os.path.join(HERE, "BUILD"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


BUILD = _build_stamp()
DATA = os.getenv("RECON_DATA", os.path.join(os.path.dirname(HERE), "data"))
ALLOWED = [h.strip() for h in os.getenv("RECON_ALLOWED_HOSTS", "").split(",") if h.strip()]
MAX_SCANS = int(os.getenv("RECON_MAX_CONCURRENCY", "2"))
KEEP = int(os.getenv("RECON_KEEP", "60"))
MAX_BODY = 4096
IMPORT_MAX = int(os.getenv("RECON_IMPORT_MAX", str(8 * 1024 * 1024)))   # XLS/CSV-import feltöltési korlát
PROXY_SECRET = os.getenv("RECON_PROXY_SECRET", "")   # ha be van állítva, csak a Caddy X-Recon-Proxy fejlécét fogadjuk el
# Szerver/proxy-mód: RECON_ALLOWED_HOSTS vagy RECON_PROXY_SECRET be van állítva (a helyi futtatásnál egyik sincs),
# vagy RECON_SERVER_MODE=1 – ezt a Docker-kép alapból beállítja, mert 0.0.0.0-ra köt (a Caddy a Docker-hálózaton éri el).
# Ilyenkor a hiányzó/rövid titok végzetes (nincs fail-open): a kiadott porttal, env nélkül indított kép nem lesz nyitott.
FORCE_SERVER = os.getenv("RECON_SERVER_MODE", "").strip().lower() in ("1", "true", "yes")
SERVER_MODE = bool(ALLOWED or PROXY_SECRET or FORCE_SERVER)
if SERVER_MODE and len(PROXY_SECRET) < 32:
    raise SystemExit("RECON_PROXY_SECRET must be set to at least 32 characters in server mode "
                     "(RECON_ALLOWED_HOSTS / RECON_PROXY_SECRET / RECON_SERVER_MODE is set; the Docker image sets "
                     "RECON_SERVER_MODE=1); refusing to start without the proxy gate. For a local, loopback-only "
                     "container use RECON_SERVER_MODE=0 and publish the port on 127.0.0.1 only.")
# Privát/belső IP szkennelése: helyben alapból engedett, szerver-módban alapból tiltott; RECON_ALLOW_PRIVATE=1/0 felülírja.
ALLOW_PRIVATE = os.getenv("RECON_ALLOW_PRIVATE", "0" if SERVER_MODE else "1").strip().lower() in ("1", "true", "yes")


def _want_private(v) -> bool:
    return ALLOW_PRIVATE and bool(v)

HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")

db = DB(os.path.join(DATA, "recon.db"))
app = FastAPI(title="domain-recon", docs_url=None, redoc_url=None, openapi_url=None)

CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SEC_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


def norm_email(v) -> str | None:
    """A proxy által ellenőrzött e-mail normalizálása (strip, lower, max 254, kell benne '@'); különben None."""
    v = (v or "").strip().lower()
    return v[:254] if "@" in v else None


_LIVE_ST = ("queued", "running")


def audit(request: Request, action: str, target: str, domain: str | None = None, fmt: str | None = None) -> None:
    """Hozzáférési napló (ki mit nyitott meg); hibája sosem töri el a kérést."""
    try:
        db.log_access(getattr(request.state, "started_by", None), action, target, domain, fmt)
    except Exception:  # noqa: BLE001
        pass


def _fmt(kind: str, focus: str = "full", cve: str = "") -> str:
    return kind + (f":{focus}" if focus and focus != "full" else "") + (f":{cve}" if cve else "")


@app.middleware("http")
async def guard(request: Request, call_next):
    request.state.started_by = None
    # a /healthz mindig átmegy (belső konténer-healthcheck, tetszőleges Host, proxy-titok nélkül)
    if request.url.path == "/healthz":
        return await call_next(request)
    # mélységi védelem: csak a fordított proxy (Caddy) közös titkát hordozó kérés megy át
    if PROXY_SECRET:   # szerver-módban a titok kötelező (indításkor ellenőrizve), így ez nem lehet üres
        if not hmac.compare_digest(request.headers.get("x-recon-proxy", ""), PROXY_SECRET):
            return PlainTextResponse("forbidden", status_code=403)
        # a kezdeményező e-mailt csak ellenőrzött proxy-titok mellett fogadjuk el (különben a fejléc hamisítható)
        request.state.started_by = norm_email(request.headers.get("x-auth-request-email"))
    # Host-fejléc ellenőrzés (ha konfigurálva)
    if ALLOWED:
        host = (request.headers.get("host") or "").split(":")[0]
        if host and host not in ALLOWED:
            return PlainTextResponse("bad host", status_code=400)
    # kéréstörzs-limit
    cl = request.headers.get("content-length")
    limit = IMPORT_MAX if request.url.path == "/api/import" else MAX_BODY   # az XLS/CSV-import nagyobb törzset kaphat
    if cl and cl.isdigit() and int(cl) > limit:
        return PlainTextResponse("payload too large", status_code=413)
    resp = await call_next(request)
    for k, v in SEC_HEADERS.items():
        resp.headers.setdefault(k, v)
    if request.url.path.startswith("/static/"):   # a statikus JS/CSS mindig revalidáljon (ne ragadjon be régi app.js)
        resp.headers["Cache-Control"] = "no-cache"
    return resp


class _TooLarge(Exception):
    pass


class BodyLimitMiddleware:
    """A kéréstörzs tényleges méretét számolja (chunked átvitelnél nincs Content-Length, így a fejléc nem elég).
    Túllépésnél a törzs olvasása megszakad és 413 a válasz. Tiszta ASGI, hogy a streamet is lássa."""

    def __init__(self, app, limit_for):
        self.app = app
        self.limit_for = limit_for

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self.limit_for(scope.get("path", ""))
        cl = dict(scope.get("headers") or []).get(b"content-length")
        if cl and cl.isdigit() and int(cl) > limit:
            return await PlainTextResponse("payload too large", status_code=413)(scope, receive, send)
        total = 0
        started = False

        async def limited_receive():
            nonlocal total
            msg = await receive()
            if msg["type"] == "http.request":
                total += len(msg.get("body", b""))
                if total > limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _TooLarge:
            if not started:
                await PlainTextResponse("payload too large", status_code=413)(scope, receive, send)


app.add_middleware(BodyLimitMiddleware,
                   limit_for=lambda path: IMPORT_MAX if path == "/api/import" else MAX_BODY)

app.mount("/static", StaticFiles(directory=STATIC), name="static")


_NOCACHE = {"Cache-Control": "no-cache"}


def _page(name: str) -> Response:
    """HTML kiszolgálása a verzió behelyettesítésével (asset-URL cache-busting: ?v=<verzió>)."""
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        html = fh.read().replace("__VER__", __version__)
    return Response(html, media_type="text/html; charset=utf-8", headers=_NOCACHE)


@app.get("/")
async def index():
    return _page("index.html")


@app.get("/graph")
async def graph():
    return _page("graph.html")


@app.get("/ai")
async def ai_page():
    return _page("ai.html")


from app.airecon.web import make_router as _ai_router  # noqa: E402
app.include_router(_ai_router(db))


def _attach_ai(s: dict) -> dict:
    """AI Recon futásnál az AI-összefoglaló és az ügynök következtetései a klasszikus riportba (HTML/PDF/MD/JSON)."""
    if not str(s.get("id", "")).startswith("ai-"):
        return s
    from app.airecon import coverage as rcov
    from app.airecon.store import Store
    st = Store(db)
    run = st.get_run(s["id"])
    if run:
        ev = st.events(s["id"])
        s["ai"] = {"summary": run.get("summary"), "model": run.get("model"), "spent_usd": run.get("spent_usd"),
                   "status": run.get("status"),
                   "conclusions": [{k: e["payload"].get(k) for k in ("severity", "host", "title", "evidence", "evidence_ids")}
                                   for e in ev if e["kind"] == "finding"],
                   # az AI-PDF (aipdf) címlapjához és futás-adataihoz
                   **{k: run.get(k) for k in ("id", "seeds", "started", "finished", "budget_usd", "opts", "tokens",
                                              "diff", "prev_run")},
                   "coverage": rcov.for_run(run, db.hosts(s["id"])),
                   "agents": len({e["payload"].get("agent") or "main" for e in ev}),
                   "tool_calls": sum(1 for e in ev if e["kind"] == "tool_call")}
    return s


@app.get("/report")
async def report_page(request: Request):
    q = request.query_params
    sid = q.get("id", "")
    s = db.get_scan(sid)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    s["version"], s["build"] = __version__, BUILD
    _attach_ai(s)
    lang = q.get("lang", "hu")
    focus = q.get("focus", "full")
    cve = q.get("cve", "")[:40]
    audit(request, "report", sid, s.get("domain"), _fmt("html", focus[:12], cve))
    return Response(report.build_html(s, db.hosts(sid), lang=lang, focus=focus, cve=cve),
                    media_type="text/html; charset=utf-8", headers=_NOCACHE)


@app.get("/healthz")
async def healthz():
    return PlainTextResponse("ok")


@app.get("/api/version")
async def api_version():
    return {"version": __version__, "build": BUILD, "brandefense": brandefense.enabled(), "kemtrail": kemtrail.available()}


@app.get("/api/vulndb-status")
async def vulndb_status():
    return await asyncio.to_thread(cvedb.status)


@app.post("/api/vulndb-update")
async def vulndb_update():
    """A CVE-illesztés helyi adatbázisának frissítése (csak a sadrobot vuln-feed exportja töltődik le)."""
    try:
        return await asyncio.to_thread(cvedb.update)
    except OSError as e:
        raise HTTPException(409 if "már fut" in str(e) else 502, str(e)[:200]) from e


# háttérszál: ha a vulndb hiányzik vagy 2 napnál régebbi, frissít; óránként újra ellenőriz (RECON_VULNDB_AUTO=0 kikapcsolja)
app.router.add_event_handler("startup", cvedb.auto_update_in_background)
# induláskor: a DNS-pinelés (SSRF-határ) önellenőrzése; hibánál a pinelt kérések tiltva maradnak, hangos naplóval
app.router.add_event_handler("startup", pin.selftest)


@app.get("/robots.txt")
async def robots():
    return PlainTextResponse("User-agent: *\nDisallow: /\n")


def _norm_domain(raw: str) -> str:
    d = (raw or "").strip().lower().rstrip(".")[:253]   # hosszkorlát a regex előtt (ReDoS-védelem)
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    try:
        d = d.encode("idna").decode("ascii")
    except Exception:  # noqa: BLE001
        pass
    if not HOST_RE.match(d):
        raise HTTPException(400, "Érvénytelen domain.")
    return d


_MAX_TARGET_IPS = int(os.getenv("RECON_MAX_HOSTS", "750"))


def _expand_ips(s: str):
    """(ips, total). CIDR / tartomány (a-b vagy a.b.c.d-N) / egyetlen IP → IP-lista (capelve) + teljes darabszám."""
    if "/" in s:                                   # CIDR
        net = ipaddress.ip_network(s, strict=False)
        total = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
        total = max(total, 1)
        ips = [str(x) for x in islice(net.hosts(), _MAX_TARGET_IPS)] or [str(net.network_address)]
        return ips, total
    if "-" in s:                                   # tartomány
        a, _, b = s.partition("-")
        start = ipaddress.ip_address(a.strip())
        if "." in b or ":" in b:
            end = ipaddress.ip_address(b.strip())
        elif start.version == 4 and b.strip().isdigit():
            end = ipaddress.ip_address((int(start) & ~0xFF) | (int(b) & 0xFF))
        else:
            raise ValueError("bad range")
        lo, hi = sorted((int(start), int(end)))
        total = hi - lo + 1
        ips = [str(ipaddress.ip_address(i)) for i in range(lo, min(hi, lo + _MAX_TARGET_IPS - 1) + 1)]
        return ips, total
    ipaddress.ip_address(s)                        # egyetlen IP (ValueError ha nem az)
    return [s], 1


def _parse_targets(cells, allow_private: bool = False) -> tuple[list[str], int]:
    """Cellaszövegekből IP / CIDR / tartomány tokenek → egyedi, szkennelhető IP-lista (capelve) + nyers darabszám.
    A szűrés az engine SSRF-politikájával egyezik (loopback/link-local/reserved/multicast SOHA; privát csak
    allow_private-tal). Nem-IP cellák (fejléc, domain, üres) csendben kimaradnak."""
    seen: set[str] = set()
    out: list[str] = []
    raw_count = 0
    for cell in cells:
        for tok in re.split(r"[\s,;|]+", str(cell if cell is not None else "").strip()):
            if not tok:
                continue
            try:
                ips, _ = _expand_ips(tok)
            except (ValueError, Exception):   # noqa: BLE001  – nem cél: csendben kihagyjuk
                continue
            for ip in ips:
                raw_count += 1
                if engine.scannable(ip, allow_private) and ip not in seen:
                    seen.add(ip)
                    out.append(ip)
                    if len(out) >= _MAX_TARGET_IPS:
                        return out, raw_count
    return out, raw_count


class ImportLimit(ValueError):
    """Az XLSX-import valamelyik korlátját (lap, sor, cella, kibontott méret, idő) túllépte."""


XLSX_MAX_SHEETS = 20
XLSX_MAX_ROWS = 100_000          # soronként számolva, lapokon összesen
XLSX_MAX_COLS = 60
XLSX_MAX_CELLS = 400_000
XLSX_MAX_CELL_LEN = 1024
XLSX_MAX_ENTRIES = 300
XLSX_MAX_UNPACKED = 64 * 1024 * 1024   # a ZIP-fejlécek szerinti kibontott méret
XLSX_MAX_SECONDS = 15.0


def _xlsx_precheck(raw: bytes) -> None:
    """ZIP-bomba elleni előszűrés a fejlécekből (a tényleges olvasást a sor/cella/idő-korlát is védi)."""
    import zipfile
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as e:
        raise ImportLimit("Nem érvényes XLSX.") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > XLSX_MAX_ENTRIES:
            raise ImportLimit("Túl sok elem az XLSX-ben.")
        if sum(i.file_size for i in infos) > XLSX_MAX_UNPACKED:
            raise ImportLimit("Az XLSX kibontva túl nagy.")


def _xlsx_cells(raw: bytes):
    from openpyxl import load_workbook
    _xlsx_precheck(raw)
    t0 = time.monotonic()
    rows = cells = 0
    wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
    try:
        if len(wb.worksheets) > XLSX_MAX_SHEETS:
            raise ImportLimit("Túl sok munkalap.")
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True, max_col=XLSX_MAX_COLS):
                rows += 1
                if rows > XLSX_MAX_ROWS:
                    raise ImportLimit("Túl sok sor.")
                if time.monotonic() - t0 > XLSX_MAX_SECONDS:
                    raise ImportLimit("Az XLSX feldolgozása túl sokáig tartott.")
                for v in row:
                    if v is not None:
                        cells += 1
                        if cells > XLSX_MAX_CELLS:
                            raise ImportLimit("Túl sok cella.")
                        yield v if not isinstance(v, str) else v[:XLSX_MAX_CELL_LEN]
    finally:
        wb.close()


def _csv_cells(raw: bytes):
    text = raw.decode("utf-8", "replace")
    for row in csv.reader(io.StringIO(text)):
        for v in row:
            yield v


def _domain_or_none(raw: str):
    """Egy token normalizált domainje, vagy None (nem dob – a _norm_domain hibatűrő párja)."""
    d = (raw or "").strip().lower().rstrip(".")[:253]
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
    try:
        d = d.encode("idna").decode("ascii")
    except Exception:  # noqa: BLE001
        pass
    return d if HOST_RE.match(d) else None


def _parse_domains(cells) -> tuple[list[str], int]:
    """Cellaszövegekből domainek (ami NEM IP/CIDR/tartomány) → egyedi, érvényes domain-lista (capelve)."""
    seen: set[str] = set()
    out: list[str] = []
    raw_count = 0
    for cell in cells:
        for tok in re.split(r"[\s,;|]+", str(cell if cell is not None else "").strip()):
            if not tok:
                continue
            try:
                _expand_ips(tok)        # IP/CIDR/tartomány → nem domain (azt a _parse_targets kezeli)
                continue
            except (ValueError, Exception):  # noqa: BLE001
                pass
            d = _domain_or_none(tok)
            if d:
                raw_count += 1
                if d not in seen:
                    seen.add(d)
                    out.append(d)
                    if len(out) >= _MAX_TARGET_IPS:
                        return out, raw_count
    return out, raw_count


@app.get("/api/orgip")
async def api_orgip(request: Request):
    """Cég / ASN / domain → a céghez tartozó IP-tartományok nyilvános RIR/BGP forrásokból (review-hoz)."""
    q = (request.query_params.get("q") or "").strip()[:120]
    if not q:
        raise HTTPException(400, "Adj meg céget, ASN-t vagy domaint.")
    rirs = [x.strip() for x in (request.query_params.get("rirs") or "ripe,arin,peeringdb").split(",") if x.strip()]
    try:
        res = await asyncio.wait_for(orgip.discover(q, rirs), timeout=50)
        res["scan_cap"] = _MAX_TARGET_IPS      # a kliens ebből számol „kiválasztva / szkennelhető" arányt
        return res
    except asyncio.TimeoutError:
        raise HTTPException(504, "A forráslekérdezés időtúllépés. Próbáld újra, vagy adj meg ASN-t közvetlenül.")


@app.post("/api/import")
async def api_import(request: Request):
    """XLS(X)/CSV feltöltés nyers törzsként (?name=fájlnév) → a benne talált, szkennelhető IP-k ÉS domainek listája.
    Nem indít vizsgálatot; a kliens megerősítés után a /api/scan-t hívja (ips és/vagy hosts)."""
    name = (request.query_params.get("name") or "").lower()
    raw = await request.body()
    if len(raw) > IMPORT_MAX:
        raise HTTPException(413, "Túl nagy fájl.")
    if not raw:
        raise HTTPException(400, "Üres fájl.")
    try:
        if name.endswith((".xlsx", ".xlsm")):
            cells = await asyncio.to_thread(lambda: list(_xlsx_cells(raw)))
        elif name.endswith((".csv", ".txt", ".tsv")) or raw[:4] != b"PK\x03\x04":
            cells = list(_csv_cells(raw))
        else:                                   # ismeretlen kiterjesztés, de ZIP-fejléc → xlsx
            cells = await asyncio.to_thread(lambda: list(_xlsx_cells(raw)))
    except HTTPException:
        raise
    except ImportLimit as e:
        raise HTTPException(413, str(e))
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "Nem olvasható fájl (XLSX vagy CSV kell).")
    allow_private = _want_private(request.query_params.get("private") in ("1", "true", "yes"))
    ips, raw_count = _parse_targets(cells, allow_private)
    domains, dom_raw = _parse_domains(cells)
    return {"ips": ips, "domains": domains,
            "count": len(ips), "domain_count": len(domains), "raw": raw_count,
            "truncated": len(ips) >= _MAX_TARGET_IPS or len(domains) >= _MAX_TARGET_IPS,
            "source": request.query_params.get("name") or ""}


def _norm_target(raw: str):
    """(kind, label, ips, total). kind: 'domain' → ips None; 'ip' → cím/CIDR/tartomány."""
    s = (raw or "").strip()
    s = re.sub(r"^https?://", "", s).strip().rstrip(".")
    looks_ip = bool(re.fullmatch(r"[0-9a-fA-F:.\-/]+", s)) and (":" in s or "/" in s or bool(re.search(r"\d+\.\d+", s)))
    if looks_ip:
        try:
            ips, total = _expand_ips(s)
            if ips:
                return "ip", s, ips[:_MAX_TARGET_IPS], total
        except ValueError:
            pass
    return "domain", _norm_domain(raw), None, 0


def _active_opts(payload: dict) -> dict:
    ports = str(payload.get("ports", "service"))
    custom = str(payload.get("custom_ports", ""))[:2000]
    _, pname = resolve_profile(ports, custom)
    return {
        "ports": ports, "custom_ports": custom, "profile": pname,
        "intensity": payload.get("intensity", "polite") if payload.get("intensity") in engine.INTENSITY else "polite",
        "scan_ports": bool(payload.get("scan_ports", True)),
        "brute": bool(payload.get("brute", False)),
        "allow_private": _want_private(payload.get("allow_private", False)),
        "dns_udp_probes": payload.get("dns_udp_probes") is True,     # opt-in: aktív DNS + UDP próbák (alapból KI)
    }


@app.post("/api/scan")
async def api_scan(request: Request, payload: dict = Body(...)):
    busy = {s["id"] for s in db.recent_scans(MAX_SCANS * 3)
            if s["status"] in ("queued", "running") or s.get("active_status") in ("queued", "running")}
    running = len(busy | set(engine._ENGINES))      # a futó fázisok (CVE, kitett eszközök, aldomén…) is számítanak
    if running >= MAX_SCANS:
        raise HTTPException(429, f"Már {running} vizsgálat fut. Várd meg, amíg befejeződik.")
    hosts_in = payload.get("hosts")
    ips_in = payload.get("ips")
    opts = _active_opts(payload)
    src = str(payload.get("source") or "").strip()[:60]
    if isinstance(hosts_in, list) and hosts_in:          # XLS/CSV-import: domain-lista (leltár; IP-k is mehetnek)
        doms, _ = _parse_domains(hosts_in)
        ips2, _ = _parse_targets(ips_in or [], _want_private(payload.get("allow_private")))
        if not doms and not ips2:
            raise HTTPException(400, "Nincs érvényes domain/IP a listában.")
        total = len(doms) + len(ips2)
        label = (f"{total} célpont" + (f" · {src}" if src else ""))[:120]
        opts["target_kind"] = "hostlist"
        opts["target_hosts"] = doms
        opts["target_ips"] = ips2
        opts["target_total"] = total
    elif isinstance(ips_in, list) and ips_in:            # XLS/CSV-import: kész IP-lista
        ips, _raw = _parse_targets(ips_in, _want_private(payload.get("allow_private")))
        if not ips:
            raise HTTPException(400, "Nincs érvényes (publikus) IP a listában.")
        total = len(ips)
        label = (f"{total} IP" + (f" · {src}" if src else ""))[:120]
        opts["target_kind"] = "ip"
        opts["target_ips"] = ips
        opts["target_total"] = total
    else:
        kind, label, ips, total = _norm_target(payload.get("domain", ""))
        opts["target_kind"] = kind
        if kind == "ip":
            opts["target_ips"] = ips
            opts["target_total"] = total
    scan_id = secrets.token_hex(8)
    db.create_scan(scan_id, label, opts, started_by=request.state.started_by)
    db.prune(KEEP)
    engine.start_passive(db, scan_id, label, opts)
    return {"id": scan_id, "domain": label, "opts": opts, "started_by": request.state.started_by}


@app.post("/api/scan/{scan_id}/active")
async def api_scan_active(scan_id: str, payload: dict = Body(default={})):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if s["status"] in ("queued", "running"):
        raise HTTPException(409, "A passzív fázis még fut.")
    if s.get("active_status") in ("queued", "running"):
        raise HTTPException(409, "Az aktív fázis már fut.")
    opts = _active_opts({**(s.get("opts") or {}), **(payload or {})})
    engine.start_active(db, scan_id, opts)
    return {"id": scan_id, "active": "running", "opts": opts}


@app.post("/api/scan/{scan_id}/cve")
async def api_scan_cve(scan_id: str):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if s["status"] in ("queued", "running"):
        raise HTTPException(409, "A passzív fázis még fut.")
    if s.get("cve_status") in ("queued", "running"):
        raise HTTPException(409, "A CVE-vizsgálat már fut.")
    engine.start_cve(db, scan_id)
    return {"id": scan_id, "cve": "running"}


@app.post("/api/scan/{scan_id}/disco")
async def api_scan_disco(scan_id: str):
    """Önálló fázis: content discovery (célzott, szolgáltatás-tudatos útfelderítés) az élő hostokon."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if s["status"] in ("queued", "running"):
        raise HTTPException(409, "A passzív fázis még fut.")
    if s.get("disco_status") in ("queued", "running"):
        raise HTTPException(409, "A content discovery már fut.")
    engine.start_disco(db, scan_id)
    return {"id": scan_id, "disco": "running"}


@app.post("/api/scan/{scan_id}/svc")
async def api_scan_svc(scan_id: str):
    """Önálló fázis: kitett AI / low-code és monitoring eszközök felismerése az élő hostokon."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if s["status"] in ("queued", "running"):
        raise HTTPException(409, "A passzív fázis még fut.")
    if s.get("svc_status") in ("queued", "running"):
        raise HTTPException(409, "A kitett-eszköz-felderítés már fut.")
    engine.start_svc(db, scan_id)
    return {"id": scan_id, "svc": "running"}


@app.get("/api/scan/{scan_id}/seo/candidates")
async def api_seo_candidates(scan_id: str):
    """SEO-jelöltlista a leltárból (új kérés nélkül): rangsor, indoklás, kizártak oka."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    out = seocheck.candidates(db.hosts(scan_id), s.get("domain") if (s.get("opts") or {}).get("target_kind", "domain") == "domain" else "")
    out.update({"max_full": seocheck.MAX_FULL, "max_quick": seocheck.MAX_QUICK})
    return out


def _seo_url(raw: str, allowed: set[str], domain: str) -> str | None:
    """Csak a leltárban szereplő vagy a vizsgált domain alá tartozó host, http(s), útvonal nélkül vagy azzal."""
    u = (raw or "").strip()[:500]
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    from urllib.parse import urlsplit
    sp = urlsplit(u)
    host = (sp.hostname or "").lower().rstrip(".")
    if not host or not HOST_RE.match(host):
        return None
    if host not in allowed and not (domain and (host == domain or host.endswith("." + domain))):
        return None
    path = sp.path or "/"
    return f"{sp.scheme.lower()}://{host}{(':' + str(sp.port)) if sp.port else ''}{path}"


@app.post("/api/scan/{scan_id}/seo")
async def api_scan_seo(scan_id: str, payload: dict = Body(default={})):
    """Önálló fázis: SEO / AI-láthatóság. payload: {full: [url…], quick: [url…]} – a jelöltlistából választva
    vagy kézzel (csak a leltár / a vizsgált domain hostjai). Teljes audit legfeljebb MAX_FULL, gyors MAX_QUICK."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if s["status"] in ("queued", "running"):
        raise HTTPException(409, "A passzív fázis még fut.")
    if s.get("seo_status") in ("queued", "running"):
        raise HTTPException(409, "A SEO-vizsgálat már fut.")
    allowed = {h["host"].lower() for h in db.hosts(scan_id)}
    domain = s.get("domain") if (s.get("opts") or {}).get("target_kind", "domain") == "domain" else ""
    full, quick, bad = [], [], []
    for key, dst in (("full", full), ("quick", quick)):
        for raw in (payload or {}).get(key) or []:
            u = _seo_url(str(raw), allowed, domain)
            if u is None:
                bad.append(str(raw)[:80])
            elif u not in full and u not in quick:
                dst.append(u)
    if bad:
        raise HTTPException(400, "Csak a leltár vagy a vizsgált domain hostjai auditálhatók: " + ", ".join(bad[:5]))
    if not full and not quick:
        raise HTTPException(400, "Nincs kiválasztott webhely.")
    if len(full) > seocheck.MAX_FULL or len(quick) > seocheck.MAX_QUICK:
        raise HTTPException(400, f"Legfeljebb {seocheck.MAX_FULL} teljes és {seocheck.MAX_QUICK} gyors audit.")
    engine.start_seo(db, scan_id, full, quick)
    return {"id": scan_id, "seo": "running", "full": full, "quick": quick}


@app.post("/api/scan/{scan_id}/subdomains")
async def api_scan_subdomains(scan_id: str):
    """Domain-leltár külön fázisa: a betöltött domainekre CT-alapú aldomén-felderítés."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if (s.get("opts") or {}).get("target_kind") != "hostlist":
        raise HTTPException(400, "Aldomén-felderítés csak domain-leltárra indítható.")
    if s["status"] in ("queued", "running"):
        raise HTTPException(409, "A leltár még fut.")
    if s.get("sub_status") in ("queued", "running"):
        raise HTTPException(409, "Az aldomén-felderítés már fut.")
    engine.start_subdomains(db, scan_id)
    return {"id": scan_id, "subdomains": "running"}


@app.post("/api/scan/{scan_id}/ext/{kind}")
async def api_scan_ext(scan_id: str, kind: str, payload: dict = Body(default={})):
    """Bővített felderítés: cloud / code / related. A cloud opcionálisan további kulcsszavakat kap (pl. cégnév)."""
    if kind not in engine.Engine.EXT_KINDS:
        raise HTTPException(404, "Ismeretlen fajta.")
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if (s.get("ext") or {}).get(kind, {}).get("status") == "running":
        raise HTTPException(409, "Már fut.")
    if kind == "brandefense" and not brandefense.enabled():
        raise HTTPException(400, "A Brandefense-csatoló nincs beállítva.")
    if kind == "kemtrail" and not kemtrail.available():
        raise HTTPException(400, "A kemtrail nincs telepítve (PATH / RECON_KEMTRAIL).")
    kws = [str(k)[:40] for k in (payload.get("keywords") or [])][:4] if isinstance(payload, dict) else []
    optin = False
    if kind in ("dnsactive", "udp"):          # jogilag érzékeny: kifejezett opt-in kell (a vizsgálat opciója VAGY a kérésben)
        optin = bool((s.get("opts") or {}).get("dns_udp_probes")) or (isinstance(payload, dict) and payload.get("dns_udp_probes") is True)
        if not optin:
            raise HTTPException(400, "Az aktív DNS- és UDP-próbákhoz kifejezett bekapcsolás kell (írásos engedély a célpontra): dns_udp_probes.")
    engine.start_ext(db, scan_id, kind, kws, optin)
    return {"ok": True}


@app.post("/api/scan/{scan_id}/lookalike")
async def api_scan_lookalike(scan_id: str):
    """Megtévesztő domainek (csak DNS) a scan domainjére."""
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    if s.get("lk_status") in ("queued", "running"):
        raise HTTPException(409, "Már fut.")
    engine.start_lookalike(db, scan_id)
    return {"ok": True}


@app.get("/api/scans")
async def api_scans():
    return {"scans": db.recent_scans(40)}


@app.get("/api/scan/{scan_id}")
async def api_scan_get(scan_id: str, request: Request):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    # a futó vizsgálat pollozása nem „megnyitás”: csak lezárt állapotnál naplózunk (a 10 perces összevonás a többit viszi)
    if not any(v in _LIVE_ST for k, v in s.items() if k == "status" or k.endswith("_status")):
        audit(request, "view", scan_id, s.get("domain"))
    s["hosts"] = db.hosts(scan_id)
    s["now"] = int(time.time())
    return JSONResponse(s)


@app.post("/api/scan/{scan_id}/cancel")
async def api_scan_cancel(scan_id: str):
    if not db.get_scan(scan_id):
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    ok = engine.cancel_scan(scan_id)
    return {"canceled": ok}


@app.delete("/api/scan/{scan_id}")
async def api_scan_delete(scan_id: str, request: Request):
    s0 = db.get_scan(scan_id)
    if not s0:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    audit(request, "delete", scan_id, s0.get("domain"))
    engine.cancel_scan(scan_id)
    db.delete_scan(scan_id)
    return {"deleted": True}


def _scan_for_export(scan_id: str, request: Request, fmt: str):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Nincs ilyen vizsgálat.")
    audit(request, "download", scan_id, s.get("domain"), fmt)
    s["version"], s["build"] = __version__, BUILD
    return _attach_ai(s), db.hosts(scan_id)


@app.get("/api/export/{scan_id}.json")
async def api_export_json(scan_id: str, request: Request):
    s, hosts = _scan_for_export(scan_id, request, "json")
    data = json.dumps(report.build_json(s, hosts), ensure_ascii=False, indent=2)
    return Response(data, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="recon_{s["domain"]}_{scan_id}.json"'})


@app.get("/api/export/{scan_id}.md")
async def api_export_md(scan_id: str, request: Request):
    s, hosts = _scan_for_export(scan_id, request, "md")
    data = report.build_markdown(s, hosts)
    return Response(data, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="recon_{s["domain"]}_{scan_id}.md"'})


@app.get("/api/export/{scan_id}.pdf")
async def api_export_pdf(scan_id: str, request: Request):
    q = request.query_params
    lang = q.get("lang", "hu")
    focus = q.get("focus", "full")
    cve = q.get("cve", "")[:40]
    s, hosts = _scan_for_export(scan_id, request, _fmt("pdf", focus[:12], cve))
    data = report.build_pdf(s, hosts, lang=lang, focus=focus, cve=cve)
    suffix = (f"_{focus}" if focus != "full" else "") + (f"_{cve}" if cve else "")
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="recon_{s["domain"]}_{scan_id}{suffix}.pdf"'})


@app.get("/api/export/{scan_id}.xlsx")
async def api_export_xlsx(scan_id: str, request: Request):
    s, hosts = _scan_for_export(scan_id, request, "xlsx")
    data = report.build_xlsx(s, hosts)
    return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="recon_{s["domain"]}_{scan_id}.xlsx"'})


def _csv_safe(v) -> str:
    """CSV-képletinjekció ellen: a =,+,-,@ (és vezető tab/CR) kezdetű cellát aposztróffal semlegesítjük."""
    s = "" if v is None else str(v)
    if s and s[0] in "=+-@\t\r":
        return "'" + s
    return s


@app.get("/api/export/{scan_id}.csv")
async def api_export_csv(scan_id: str, request: Request):
    s, hosts = _scan_for_export(scan_id, request, "csv")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["# domain-recon", s["domain"], scan_id, time.strftime("%Y-%m-%d %H:%M", time.localtime(s["created"]))])
    cols = ["host", "status", "ips", "ptr", "asn", "org", "cc", "cname",
            "port", "service", "http_status", "server", "title", "tech", "tls_cn", "banner", "findings"]
    w.writerow(cols)
    first = True
    for h in sorted(hosts, key=lambda x: (report._status(x) != "takeover", report._status(x) != "exposed", not x.get("alive"), x["host"])):
        if not first:
            w.writerow([])                      # üres sor választja el a hostokat
        first = False
        info0 = (h.get("ips_info") or [{}])[0]
        findings = "; ".join([f"{v.get('severity')}:{v.get('title')}" for v in (h.get("vuln") or []) + (h.get("cve") or [])]
                             + [f"{v.get('severity')}:{v.get('product')} {v.get('version','')}".strip() + (f" ({v['cve']})" if v.get("cve") else "") for v in (h.get("svc") or [])]
                             + (h.get("exposed_flags") or [])
                             + ([f"takeover:{h['takeover']['service']}"] if h.get("takeover", {}).get("service") else []))
        hostcells = [h["host"], report._status(h), " ".join(h.get("ips", [])), info0.get("ptr") or "",
                     (f"AS{info0['asn']}" if info0.get("asn") else ""), info0.get("org") or "", info0.get("cc") or "",
                     h.get("cname") or ""]
        ports = h.get("ports") or []
        if not ports:
            w.writerow([_csv_safe(x) for x in hostcells + ["", "", "", "", "", "", "", "", findings]])
            continue
        for idx, p in enumerate(ports):
            http = p.get("http") or {}
            tls = p.get("tls") or {}
            lead = hostcells if idx == 0 else ["", "", "", "", "", "", "", ""]   # host-mezők csak az első sorban
            w.writerow([_csv_safe(x) for x in lead + [
                p["port"], p.get("name", ""), http.get("status", ""), http.get("server", ""),
                http.get("title", ""), ", ".join(p.get("tech", [])), tls.get("cn", ""),
                (p.get("banner") or "")[:120], findings if idx == 0 else ""]])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="recon_{s["domain"]}_{scan_id}.csv"'})
