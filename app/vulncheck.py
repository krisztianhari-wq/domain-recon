"""Kitett szolgáltatások / nyilvánvaló félrekonfigurációk kíméletes jelzése.

Védelmi (defenzív) felderítés, engedélyezett célponton. MINDEN ellenőrzés:
  - csak olvasás, kizárólag GET, átirányítást nem követ,
  - egy kérés / ellenőrzés, rövid időtúllépés, méretkorlát,
  - nem kihasználás: csak a nyilvánvaló kitettséget ismeri fel, nem támad.

A kérések a hostnévvel mennek (Host-fejléc + TLS SNI), kivéve a közvetlen
IP:port szolgáltatásokat (Elasticsearch/Prometheus/Grafana/Kibana), ahol az IP a cél.

Minden egyes ellenőrzés try/except-ben fut, a függvény soha nem dob kifelé.
"""
from __future__ import annotations

import asyncio  # noqa: F401  (a motor async kontextusban hívja)

# Web-portok → séma. Ha egyik sincs nyitva, a web-ellenőrzéseket kihagyjuk.
_HTTP_PORTS = (80, 8080, 8000, 8008, 8081, 8088)
_HTTPS_PORTS = (443, 8443)
_MAX = 65536          # legfeljebb ennyi bájtot olvasunk
_EV = 160             # evidence-hossz korlát


def _trunc(s: str, n: int = _EV) -> str:
    """Evidence rövidítése egy sorba, n karakterre."""
    s = " ".join((s or "").split())
    return s[:n]


def _xf(id_, sev, title_hu, title_en, ev_hu, ev_en):
    """Kétnyelvű kitettség-finding (a riport a nyelvhez illő mezőt mutatja)."""
    return {"id": id_, "severity": sev, "title": title_hu, "title_en": title_en,
            "evidence": _trunc(ev_hu), "evidence_en": _trunc(ev_en)}


async def _get(client, url: str, host: str | None = None, timeout: float = 6.0, limit: int = _MAX):
    """Biztonságos GET: (status, text) vagy None. Átirányítást nem követ, max `limit` bájtot olvas
    (alap ~64 KB; az OpenAPI-leírás és a source map elemzéséhez nagyobb).

    A `host` megadásakor a Host-fejlécet felülírjuk (vhost / SNI a séma+host URL-nél úgyis adott).
    """
    try:
        headers = {"Host": host} if host else None
        r = await client.get(url, headers=headers, timeout=timeout)
        raw = r.content[:limit] if r.content else b""
        text = raw.decode("utf-8", "replace")
        return r.status_code, text
    except Exception:  # noqa: BLE001  – hálózati/TLS/egyéb hiba: némán kihagyjuk
        return None


def _web_scheme_for(open_ports: list[int]) -> tuple[str, int] | None:
    """A legelső elérhető web-port+séma (https-t előnyben). -> (scheme, port) vagy None."""
    for p in _HTTPS_PORTS:
        if p in open_ports:
            return "https", p
    for p in _HTTP_PORTS:
        if p in open_ports:
            return "http", p
    return None


async def exposed_checks(client, host: str, ip: str, open_ports: list[int],
                         timeout: float = 6.0) -> list[dict]:
    """Kitett szolgáltatások / félrekonfigurációk kíméletes felismerése.

    client     : httpx.AsyncClient (follow_redirects=False, verify=False)
    host       : hostnév (Host-fejléc + TLS SNI)
    ip         : feloldott IP (közvetlen IP:port szolgáltatásokhoz)
    open_ports : a már megtalált nyitott TCP-portok
    -> findingök listája: {id, severity, title, evidence}. Üres lista, ha nincs semmi.
    """
    findings: list[dict] = []
    ports = set(open_ports or [])

    # ------------------------------ web-ellenőrzések ------------------------------
    web = _web_scheme_for(open_ports or [])
    if web:
        scheme, port = web
        base = f"{scheme}://{host}" if port in (80, 443) else f"{scheme}://{host}:{port}"

        # 1) Kitett .git könyvtár
        try:
            res = await _get(client, f"{base}/.git/HEAD", timeout=timeout)
            if res and res[0] == 200 and res[1].lstrip().startswith("ref:"):
                findings.append(_xf("exposed-git", "high",
                    "Kitett .git könyvtár", "Exposed .git directory",
                    f"GET /.git/HEAD → {res[1]}", f"GET /.git/HEAD → {res[1]}"))
        except Exception:  # noqa: BLE001
            pass

        # 2) Kitett .env fájl
        try:
            res = await _get(client, f"{base}/.env", timeout=timeout)
            if res and res[0] == 200:
                body = res[1]
                for needle in ("APP_KEY=", "DB_PASSWORD", "SECRET"):
                    if needle in body:
                        findings.append(_xf("exposed-dotenv", "critical",
                            "Kitett .env fájl", "Exposed .env file",
                            f"GET /.env tartalmaz: {needle}", f"GET /.env contains: {needle}"))
                        break
        except Exception:  # noqa: BLE001
            pass

        # 3) Directory listing (gyökér, majd /uploads/)
        try:
            for path in ("/", "/uploads/"):
                res = await _get(client, f"{base}{path}", timeout=timeout)
                if res and res[0] == 200 and "Index of /" in res[1]:
                    findings.append(_xf("dir-listing", "medium",
                        "Nyitott könyvtárlistázás", "Open directory listing",
                        f"GET {path} → 'Index of /'", f"GET {path} → 'Index of /'"))
                    break
        except Exception:  # noqa: BLE001
            pass

        # 4) Apache server-status
        try:
            res = await _get(client, f"{base}/server-status", timeout=timeout)
            if res and res[0] == 200 and "Apache Server Status" in res[1]:
                findings.append(_xf("apache-server-status", "low",
                    "Kitett Apache server-status", "Exposed Apache server-status",
                    "GET /server-status → 'Apache Server Status'",
                    "GET /server-status → 'Apache Server Status'"))
        except Exception:  # noqa: BLE001
            pass

        # 5) Spring Boot actuator
        try:
            for path in ("/actuator", "/actuator/health"):
                res = await _get(client, f"{base}{path}", timeout=timeout)
                if res and res[0] == 200:
                    body = res[1]
                    low = body.lower()
                    if ('"status"' in low) or ('"_links"' in low) or ("actuator" in low):
                        findings.append(_xf("spring-actuator", "medium",
                            "Kitett Spring actuator", "Exposed Spring actuator",
                            f"GET {path} → {body}", f"GET {path} → {body}"))
                        break
        except Exception:  # noqa: BLE001
            pass

        # 6) phpinfo információszivárgás
        try:
            res = await _get(client, f"{base}/phpinfo.php", timeout=timeout)
            if res and res[0] == 200 and "PHP Version" in res[1]:
                findings.append(_xf("phpinfo", "low",
                    "Kitett phpinfo (információszivárgás)", "Exposed phpinfo (information disclosure)",
                    "GET /phpinfo.php → 'PHP Version'", "GET /phpinfo.php → 'PHP Version'"))
        except Exception:  # noqa: BLE001
            pass

        # 7) Nyilvános OpenAPI/Swagger-leírás – az AI-támadóügynökök ebből választanak célpontot
        try:
            findings.extend(await _openapi_check(client, base, timeout))
        except Exception:  # noqa: BLE001
            pass

        # 8) Source map a gyökéroldal saját scriptjei mellett + ARTEX-konzol a fő web-porton
        try:
            res = await _get(client, f"{base}/", timeout=timeout)
            if res and res[0] == 200:
                findings.extend(await _sourcemap_check(client, base, res[1], timeout))
                if _is_artex(res[1]):
                    findings.append(_artex_finding(f"{port}"))
        except Exception:  # noqa: BLE001
            pass

    # --------------------- közvetlen IP:port szolgáltatások ----------------------
    # Elasticsearch (9200)
    if 9200 in ports:
        try:
            res = await _get(client, f"http://{ip}:9200/", timeout=timeout)
            if res and res[0] == 200 and "cluster_name" in res[1]:
                ev_hu = "GET :9200/ cluster_name jelen van"
                ev_en = "GET :9200/ cluster_name present"
                try:
                    idx = await _get(client, f"http://{ip}:9200/_cat/indices", timeout=timeout)
                    if idx and idx[0] == 200 and idx[1].strip():
                        ev_hu = ev_en = f"_cat/indices: {idx[1]}"
                except Exception:  # noqa: BLE001
                    pass
                findings.append(_xf("open-elasticsearch", "high",
                    "Nyílt Elasticsearch (auth nélkül)", "Open Elasticsearch (no auth)", ev_hu, ev_en))
        except Exception:  # noqa: BLE001
            pass

    # Prometheus (9090)
    if 9090 in ports:
        try:
            for path in ("/-/healthy", "/"):
                res = await _get(client, f"http://{ip}:9090{path}", timeout=timeout)
                if res and res[0] == 200 and "Prometheus" in res[1]:
                    findings.append(_xf("open-prometheus", "low",
                        "Kitett Prometheus", "Exposed Prometheus",
                        f"GET :9090{path} → 'Prometheus'", f"GET :9090{path} → 'Prometheus'"))
                    break
        except Exception:  # noqa: BLE001
            pass

    # Grafana (3000)
    if 3000 in ports:
        try:
            res = await _get(client, f"http://{ip}:3000/login", timeout=timeout)
            if res and res[0] == 200 and "Grafana" in res[1]:
                findings.append(_xf("exposed-grafana", "info",
                    "Elérhető Grafana bejelentkezés", "Reachable Grafana login",
                    "GET :3000/login → 'Grafana'", "GET :3000/login → 'Grafana'"))
        except Exception:  # noqa: BLE001
            pass

    # Kibana (5601)
    if 5601 in ports:
        try:
            res = await _get(client, f"http://{ip}:5601/", timeout=timeout)
            if res and res[0] == 200 and "kibana" in res[1].lower():
                findings.append(_xf("exposed-kibana", "low",
                    "Elérhető Kibana", "Reachable Kibana",
                    "GET :5601/ → 'kibana'", "GET :5601/ → 'kibana'"))
        except Exception:  # noqa: BLE001
            pass

    # Konténer/orkesztráció hitelesítés nélkül + ARTEX-konzol (v0.12.1)
    try:
        findings.extend(await _infra_checks(client, ip, ports, timeout))
    except Exception:  # noqa: BLE001
        pass

    return findings


# ------------- AI-ügynökös támadások által keresett kitettségek (v0.12.1) -------------
# Forrás: Unit 42 / Google-Mandiant / CrowdStrike ARTEX-elemzések (2026): az ügynökök a nyilvános
# OpenAPI-leírásból és a source mapből választanak célpontot, és a hitelesítés nélküli
# konténer-orkesztrációt (Docker API, kubelet, etcd, k8s API) használják ki. Mind GET-only.
import json as _json  # noqa: E402
import re as _re2  # noqa: E402
from urllib.parse import urljoin as _urljoin, urlparse as _urlparse  # noqa: E402

_OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
                  "/api-docs", "/swagger/v1/swagger.json")
_SWAGGER_UI_PATHS = ("/swagger-ui/index.html", "/swagger-ui.html", "/docs")
_SCRIPT_RE = _re2.compile(r"""<script[^>]+src\s*=\s*["']([^"'#?]+\.js)(?:\?[^"']*)?["']""", _re2.I)
_TITLE_RE = _re2.compile(r"<title[^>]*>([^<]{0,200})</title>", _re2.I)
_ARTEX_PORTS = (8787,)


_BIG = 5 * 1024 * 1024   # OpenAPI-leírás / source map elemzéséhez legfeljebb ennyit olvasunk
_WRITE = ("post", "put", "patch", "delete")
_SENSITIVE_RE = _re2.compile(
    r"admin|internal|debug|reset[-_]?pass|forgot|token|secret|upload|export|backup|"
    r"config|actuator|graphql|impersonat", _re2.I)
# Titok-minták a source map forrásában (csak jól azonosítható formátumok, hogy kevés legyen az álpozitív).
_SECRET_RES = (
    ("AWS access key", _re2.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", _re2.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", _re2.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", _re2.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", _re2.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("Private key", _re2.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
)
_URL_RE = _re2.compile(r"""https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?""")
_API_PATH_RE = _re2.compile(r"""["'`](/api/[A-Za-z0-9_\-./{}$:]{1,120})["'`]""")


def _mask(s: str) -> str:
    """Titok maszkolása: csak az eleje és a vége látszik, a teljes érték sehol nem tárolódik."""
    return s[:4] + "…" + s[-4:] if len(s) > 12 else s[:3] + "…"


def _base_domain(host: str) -> str:
    """„Saját domain”: a host regisztrált domainje Public Suffix-alapon (example.co.uk, nem `co.uk`)."""
    from app.psl import registrable
    return registrable(host.split(":")[0])


def _openapi_doc(body: str):
    """A JSON-dokumentum, ha OpenAPI/Swagger-leírás (van `paths` és verzió), különben None."""
    try:
        doc = _json.loads(body)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return None
    if not (doc.get("openapi") or doc.get("swagger")):
        return None
    return doc


def analyze_openapi(doc: dict, host: str) -> list[dict]:
    """Mit tud meg egy támadó a leírásból? Csak a dokumentumot olvassa, végpontot NEM hív.

    - hitelesítés nélküli írási műveletek (a leírás szerint nincs security)
    - érzékeny nevű végpontok
    - a `servers` / `host` mezőben szereplő MÁS hostok (dev/staging/belső)
    - API-kulcs URL-paraméterben
    """
    out: list[dict] = []
    glob_sec = doc.get("security")
    unauth_w, sensitive = [], []
    for path, item in doc["paths"].items():
        if not isinstance(item, dict):
            continue
        if _SENSITIVE_RE.search(str(path)) and path not in sensitive:
            sensitive.append(str(path))
        for meth, op in item.items():
            if meth.lower() not in _WRITE or not isinstance(op, dict):
                continue
            sec = op.get("security", glob_sec)
            if not sec or sec == [{}] or {} in (sec if isinstance(sec, list) else []):
                unauth_w.append(f"{meth.upper()} {path}")
    if unauth_w:
        ex = ", ".join(unauth_w[:3])
        out.append(_xf("openapi-unauth-write", "high",
                       "OpenAPI: írási művelet hitelesítés nélkül (a leírás szerint)",
                       "OpenAPI: write operation without auth (per the spec)",
                       f"{len(unauth_w)} db, pl. {ex} – a leírásból, nem hívtuk meg",
                       f"{len(unauth_w)} ops, e.g. {ex} – from the spec, not called"))
    if sensitive:
        ex = ", ".join(sensitive[:5])
        out.append(_xf("openapi-sensitive", "low",
                       "OpenAPI: érzékeny nevű végpontok", "OpenAPI: sensitive-looking endpoints",
                       f"{len(sensitive)} db: {ex}", f"{len(sensitive)}: {ex}"))
    hosts = []
    for srv in doc.get("servers") or []:
        if isinstance(srv, dict):
            h = _urlparse(str(srv.get("url") or "")).hostname
            if h and h.lower() != host.split(":")[0].lower() and h not in hosts:
                hosts.append(h)
    if doc.get("host") and str(doc["host"]).split(":")[0].lower() != host.split(":")[0].lower():
        hosts.append(str(doc["host"]).split(":")[0])
    if hosts:
        f = _xf("openapi-servers", "info",
                "OpenAPI: további szerverek a leírásban", "OpenAPI: other servers in the spec",
                "további hostok: " + ", ".join(hosts[:5]), "other hosts: " + ", ".join(hosts[:5]))
        f["hosts"] = hosts[:20]
        out.append(f)
    comps = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    schemes = comps.get("securitySchemes") or doc.get("securityDefinitions") or {}
    in_query = [n for n, sc in (schemes.items() if isinstance(schemes, dict) else [])
                if isinstance(sc, dict) and sc.get("type") == "apiKey" and sc.get("in") == "query"]
    if in_query:
        out.append(_xf("openapi-apikey-query", "low",
                       "OpenAPI: API-kulcs URL-paraméterben", "OpenAPI: API key in URL query",
                       "séma: " + ", ".join(in_query[:3]) + " (naplókba, Refererbe szivárog)",
                       "scheme: " + ", ".join(in_query[:3]) + " (leaks to logs, Referer)"))
    return out


async def _openapi_check(client, base: str, timeout: float) -> list[dict]:
    for path in _OPENAPI_PATHS:
        res = await _get(client, f"{base}{path}", timeout=timeout, limit=_BIG)
        if res and res[0] == 200:
            doc = _openapi_doc(res[1])
            if doc:
                info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                title = str(info.get("title") or "")[:60]
                ver = str(doc.get("openapi") or doc.get("swagger"))[:10]
                n = len(doc["paths"])
                return [_xf("exposed-openapi", "medium",
                            "Nyilvános OpenAPI/Swagger-leírás", "Public OpenAPI/Swagger spec",
                            f"GET {path} → OpenAPI {ver}, {n} végpont {title}".strip(),
                            f"GET {path} → OpenAPI {ver}, {n} paths {title}".strip())] \
                    + analyze_openapi(doc, _urlparse(base).netloc)
    for path in _SWAGGER_UI_PATHS:
        res = await _get(client, f"{base}{path}", timeout=timeout)
        if res and res[0] == 200 and "swagger-ui" in res[1].lower():
            return [_xf("exposed-swagger-ui", "low",
                        "Nyilvános Swagger UI", "Public Swagger UI",
                        f"GET {path} → 'swagger-ui'", f"GET {path} → 'swagger-ui'")]
    return []


def _own_scripts(base: str, html: str, limit: int = 3) -> list[str]:
    """A gyökéroldal SAJÁT (azonos hosztú) script-URL-jei, legfeljebb `limit` darab."""
    host = _urlparse(base).netloc
    out: list[str] = []
    for src in _SCRIPT_RE.findall(html or ""):
        url = _urljoin(base + "/", src)
        if _urlparse(url).netloc == host and url not in out:
            out.append(url)
        if len(out) >= limit:
            break
    return out


def analyze_sourcemap(sm: dict, host: str) -> tuple[list[dict], str]:
    """Mit árul el a source map? -> (további findingök, összefoglaló az alap-finding evidence-éhez).

    - titkok a `sourcesContent`-ben (csak maszkolva kerülnek a találatba)
    - a saját domain alá tartozó MÁS hostok (dev/staging/belső API)
    - érzékeny nevű forrásfájlok
    """
    out: list[dict] = []
    sources = [str(x) for x in (sm.get("sources") or []) if x]
    content = "\n".join(str(x) for x in (sm.get("sourcesContent") or []) if x)
    secrets = []
    for name, rx in _SECRET_RES:
        for m in rx.finditer(content):
            secrets.append(f"{name}: {_mask(m.group(0))}")
            break
    if secrets:
        out.append(_xf("sourcemap-secret", "high",
                       "Source map: titok a forráskódban", "Source map: secret in source code",
                       "; ".join(secrets[:3]) + " (maszkolva)", "; ".join(secrets[:3]) + " (masked)"))
    me, own = host.split(":")[0].lower(), _base_domain(host)
    hosts = sorted({h.lower() for h in _URL_RE.findall(content)
                    if h.lower() != me and (h.lower() == own or h.lower().endswith("." + own))})
    if hosts:
        f = _xf("sourcemap-hosts", "info",
                "Source map: további saját hostok a kódban", "Source map: other own hosts in the code",
                ", ".join(hosts[:5]), ", ".join(hosts[:5]))
        f["hosts"] = hosts[:20]
        out.append(f)
    sens = [s for s in sources if "node_modules" not in s and _SENSITIVE_RE.search(s)]
    if sens:
        ex = ", ".join(x.rsplit("/", 2)[-1] if len(x) > 50 else x for x in sens[:4])
        out.append(_xf("sourcemap-paths", "info",
                       "Source map: érzékeny nevű forrásfájlok", "Source map: sensitive-looking source files",
                       f"{len(sens)} db: {ex}", f"{len(sens)}: {ex}"))
    api = sorted(set(_API_PATH_RE.findall(content)))
    own_src = len([s for s in sources if "node_modules" not in s])
    summary = f"{own_src} saját forrásfájl, {len(api)} /api/ útvonal" if (own_src or api) else ""
    return out, summary


async def _sourcemap_check(client, base: str, html: str, timeout: float) -> list[dict]:
    for url in _own_scripts(base, html):
        res = await _get(client, url + ".map", timeout=timeout, limit=_BIG)
        if res and res[0] == 200 and '"mappings"' in res[1] and '"sources"' in res[1]:
            path = _urlparse(url).path
            extra, summary = [], ""
            try:
                sm = _json.loads(res[1])
                if isinstance(sm, dict):
                    extra, summary = analyze_sourcemap(sm, _urlparse(base).netloc)
            except Exception:  # noqa: BLE001  – csonka/hibás JSON: csak a létezést jelezzük
                pass
            en = summary.replace("saját forrásfájl", "own source files").replace("útvonal", "paths")
            return [_xf("exposed-sourcemap", "low",
                        "Nyilvános source map (forráskód-szerkezet)", "Public source map (source structure)",
                        f"GET {path}.map → {summary or 'sources+mappings'}",
                        f"GET {path}.map → {en or 'sources+mappings'}")] + extra
    return []


def _is_artex(html: str) -> bool:
    m = _TITLE_RE.search(html or "")
    return bool(m and "artex" in m.group(1).lower())


def _artex_finding(where: str) -> dict:
    return _xf("artex-console", "high",
               "ARTEX AI-támadókeret konzolja elérhető", "ARTEX AI attack-framework console reachable",
               f":{where} <title> ARTEX – saját hoston jogosulatlan futtatás vagy kompromittálás jele",
               f":{where} <title> ARTEX – on own host: unauthorised use or compromise indicator")


async def _infra_checks(client, ip: str, ports: set, timeout: float) -> list[dict]:
    out: list[dict] = []

    # Docker Engine API (2375 http / 2376 https): /version 200 = hitelesítés nélkül vezérelhető
    for port, scheme in ((2375, "http"), (2376, "https")):
        if port in ports:
            res = await _get(client, f"{scheme}://{ip}:{port}/version", timeout=timeout)
            if res and res[0] == 200 and '"ApiVersion"' in res[1]:
                out.append(_xf("open-docker-api", "critical",
                               "Docker API hitelesítés nélkül", "Docker API without authentication",
                               f"GET :{port}/version → ApiVersion", f"GET :{port}/version → ApiVersion"))

    # Kubelet: 10250 (https, anonim hozzáférés) / 10255 (http, read-only)
    for port, scheme, sev in ((10250, "https", "critical"), (10255, "http", "high")):
        if port in ports:
            res = await _get(client, f"{scheme}://{ip}:{port}/pods", timeout=timeout)
            if res and res[0] == 200 and '"PodList"' in res[1]:
                out.append(_xf("open-kubelet", sev,
                               "Kubelet API hitelesítés nélkül", "Kubelet API without authentication",
                               f"GET :{port}/pods → PodList", f"GET :{port}/pods → PodList"))

    # etcd (2379): /version válaszol kliens-tanúsítvány nélkül
    if 2379 in ports:
        for scheme in ("http", "https"):
            res = await _get(client, f"{scheme}://{ip}:2379/version", timeout=timeout)
            if res and res[0] == 200 and "etcdserver" in res[1]:
                out.append(_xf("open-etcd", "high",
                               "etcd kliens-tanúsítvány nélkül elérhető", "etcd reachable without client certificate",
                               f"GET {scheme}://:2379/version → {res[1]}", f"GET {scheme}://:2379/version → {res[1]}"))
                break

    # Kubernetes API (6443): anonim namespace-lista = kritikus; csak /version = info
    if 6443 in ports:
        res = await _get(client, f"https://{ip}:6443/api/v1/namespaces", timeout=timeout)
        if res and res[0] == 200 and '"NamespaceList"' in res[1]:
            out.append(_xf("open-k8s-api", "critical",
                           "Kubernetes API anonim hozzáféréssel", "Kubernetes API with anonymous access",
                           "GET :6443/api/v1/namespaces → NamespaceList",
                           "GET :6443/api/v1/namespaces → NamespaceList"))
        else:
            res = await _get(client, f"https://{ip}:6443/version", timeout=timeout)
            if res and res[0] == 200 and '"gitVersion"' in res[1]:
                m = _re2.search(r'"gitVersion"\s*:\s*"([^"]{1,40})"', res[1])
                v = m.group(1) if m else "?"
                out.append(_xf("k8s-api-version", "info",
                               "Kubernetes API elérhető, verzió nyilvános", "Kubernetes API reachable, version public",
                               f"GET :6443/version → {v}", f"GET :6443/version → {v}"))

    # ARTEX-konzol az alapportján (8787), http majd https
    for port in _ARTEX_PORTS:
        if port in ports:
            for scheme in ("http", "https"):
                res = await _get(client, f"{scheme}://{ip}:{port}/", timeout=timeout)
                if res and res[0] == 200:
                    if _is_artex(res[1]):
                        out.append(_artex_finding(str(port)))
                    break
    return out


# ---------------- Verzió-alapú ismert-CVE jelzés (nem kihasználás) ----------------
import re as _re  # noqa: E402

# PHP „php2shell" – kritikus, hitelesítés nélküli RCE a PHP-motorban (alap konfig érintett).
# Javított kiadások ághoz kötve; az ág alatt minden korábbi patch sebezhető.
_PHP2SHELL_FIXED = {(8, 5): (8, 5, 12), (8, 4): (8, 4, 27), (8, 3): (8, 3, 36), (8, 2): (8, 2, 35)}
_PHP2SHELL = {"id": "php2shell", "cve": "CVE-2026-109618 / CVE-2026-109619",
              "severity": "critical", "fixed": "8.5.12 / 8.4.27 / 8.3.36 / 8.2.35"}


def _parse_ver(s):
    m = _re.search(r"PHP/(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _php2shell_vulnerable(ver):
    """ver=(maj,min,patch). True ha a php2shell (CVE-2026-109618/109619) érinti."""
    branch = ver[:2]
    if branch in _PHP2SHELL_FIXED:
        return ver < _PHP2SHELL_FIXED[branch]       # ágon belül a javított patch alatt
    return ver < (8, 2)                              # 8.1 és régebbi (EOL) – backport nélkül sebezhető


def php_cve_findings(powered_by: str = "", server: str = "") -> list[dict]:
    """Detektált PHP-verzió (X-Powered-By / Server fejléc) → ismert kritikus CVE jelzés.
    Verzió-alapú, NEM kihasználás: a verzióegyezés nem bizonyít kihasználhatóságot."""
    ver = _parse_ver(powered_by) or _parse_ver(server)
    if not ver or not _php2shell_vulnerable(ver):
        return []
    vs = ".".join(map(str, ver))
    return [{"id": _PHP2SHELL["id"], "severity": _PHP2SHELL["severity"],
             "title": f"PHP php2shell RCE ({_PHP2SHELL['cve']})",
             "evidence": f"PHP {vs} — javítva: {_PHP2SHELL['fixed']} (verzió alapján, alap konfig érintett)"}]
