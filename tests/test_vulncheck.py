"""A vulncheck.py v0.12.1-es kitettség-ellenőrzéseinek egységtesztjei (álkliens, nincs hálózat).
OpenAPI/Swagger, source map, ARTEX-konzol, Docker API, kubelet, etcd, Kubernetes API."""
import asyncio
import json
import unittest

from app import vulncheck as v


class _Resp:
    def __init__(self, code, body):
        self.status_code = code
        self.content = body.encode()


class _Client:
    """URL → (status, body). Ami nincs a táblában, 404."""

    def __init__(self, routes):
        self.routes = routes
        self.seen = []

    async def get(self, url, headers=None, timeout=6):
        self.seen.append(url)
        if url in self.routes:
            return _Resp(*self.routes[url])
        return _Resp(404, "")


def _run(routes, ports, host="app.example.com", ip="192.0.2.10"):
    c = _Client(routes)
    out = asyncio.run(v.exposed_checks(c, host, ip, ports))
    return {f["id"]: f for f in out}, c


SPEC = json.dumps({"openapi": "3.1.0", "info": {"title": "Demo API"}, "paths": {"/a": {}, "/b": {}}})


class OpenApiTest(unittest.TestCase):
    def test_spec_found(self):
        got, _ = _run({"https://app.example.com/v3/api-docs": (200, SPEC)}, [443])
        self.assertEqual(got["exposed-openapi"]["severity"], "medium")
        self.assertIn("2 paths", got["exposed-openapi"]["evidence_en"])

    def test_html_200_is_not_spec(self):
        # SPA-k minden útvonalra 200-at és HTML-t adnak – ez nem találat
        got, _ = _run({"https://app.example.com/openapi.json": (200, "<html>app</html>")}, [443])
        self.assertNotIn("exposed-openapi", got)

    def test_swagger_ui(self):
        got, _ = _run({"https://app.example.com/docs": (200, '<div id="swagger-ui"></div>')}, [443])
        self.assertIn("exposed-swagger-ui", got)


class SourceMapTest(unittest.TestCase):
    ROOT = ('<script src="/static/app.js?v=3"></script>'
            '<script src="https://cdn.other.net/lib.js"></script>')

    def test_own_map_found(self):
        got, _ = _run({"https://app.example.com/": (200, self.ROOT),
                       "https://app.example.com/static/app.js.map":
                           (200, '{"version":3,"sources":["a.ts"],"mappings":"AAAA"}')}, [443])
        self.assertIn("exposed-sourcemap", got)

    def test_cdn_script_not_probed(self):
        _, c = _run({"https://app.example.com/": (200, self.ROOT)}, [443])
        self.assertNotIn("https://cdn.other.net/lib.js.map", c.seen)


class InfraTest(unittest.TestCase):
    def test_docker_api(self):
        got, _ = _run({"http://192.0.2.10:2375/version": (200, '{"ApiVersion":"1.45"}')}, [2375])
        self.assertEqual(got["open-docker-api"]["severity"], "critical")

    def test_kubelet_readonly(self):
        got, _ = _run({"http://192.0.2.10:10255/pods": (200, '{"kind":"PodList","items":[]}')}, [10255])
        self.assertEqual(got["open-kubelet"]["severity"], "high")

    def test_kubelet_auth_required(self):
        got, _ = _run({"https://192.0.2.10:10250/pods": (401, "Unauthorized")}, [10250])
        self.assertNotIn("open-kubelet", got)

    def test_etcd(self):
        got, _ = _run({"http://192.0.2.10:2379/version": (200, '{"etcdserver":"3.5.9"}')}, [2379])
        self.assertIn("open-etcd", got)

    def test_k8s_anonymous_vs_version(self):
        got, _ = _run({"https://192.0.2.10:6443/api/v1/namespaces": (200, '{"kind":"NamespaceList"}')}, [6443])
        self.assertEqual(got["open-k8s-api"]["severity"], "critical")
        got, _ = _run({"https://192.0.2.10:6443/api/v1/namespaces": (403, "{}"),
                       "https://192.0.2.10:6443/version": (200, '{"gitVersion":"v1.31.2"}')}, [6443])
        self.assertNotIn("open-k8s-api", got)
        self.assertIn("v1.31.2", got["k8s-api-version"]["evidence"])

    def test_artex_console(self):
        got, _ = _run({"http://192.0.2.10:8787/": (200, "<title>ARTEX</title>")}, [8787])
        self.assertEqual(got["artex-console"]["severity"], "high")
        got, _ = _run({"http://192.0.2.10:8787/": (200, "<title>Something else</title>")}, [8787])
        self.assertNotIn("artex-console", got)

    def test_closed_ports_no_requests(self):
        _, c = _run({}, [22])
        self.assertEqual(c.seen, [])


class OpenApiAnalysisTest(unittest.TestCase):
    DOC = {
        "openapi": "3.0.1",
        "servers": [{"url": "https://app.example.com/api"}, {"url": "https://staging-api.example.com"}],
        "security": [{"bearer": []}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"},
                                           "key": {"type": "apiKey", "in": "query", "name": "k"}}},
        "paths": {
            "/items": {"get": {}, "post": {}},                       # globális security → védett
            "/admin/users": {"delete": {"security": []}},           # kifejezetten nyitott
            "/upload": {"put": {"security": [{}]}},                # opcionális auth
            "/health": {"get": {"security": []}},                    # GET → nem írási
        },
    }

    def test_findings(self):
        got = {f["id"]: f for f in v.analyze_openapi(self.DOC, "app.example.com")}
        self.assertIn("2 ops", got["openapi-unauth-write"]["evidence_en"])
        self.assertNotIn("POST /items", got["openapi-unauth-write"]["evidence_en"])
        self.assertIn("/admin/users", got["openapi-sensitive"]["evidence_en"])
        self.assertEqual(got["openapi-servers"]["hosts"], ["staging-api.example.com"])
        self.assertIn("openapi-apikey-query", got)

    def test_no_global_security_means_open(self):
        doc = {"openapi": "3.0.0", "paths": {"/x": {"post": {}}}}
        got = {f["id"] for f in v.analyze_openapi(doc, "a.example.com")}
        self.assertIn("openapi-unauth-write", got)

    def test_full_flow_from_check(self):
        got, _ = _run({"https://app.example.com/openapi.json": (200, json.dumps(self.DOC))}, [443])
        self.assertIn("exposed-openapi", got)
        self.assertIn("openapi-unauth-write", got)


class SourceMapAnalysisTest(unittest.TestCase):
    FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"   # kitalált, formátumra illő érték

    def _sm(self):
        return {"version": 3, "mappings": "AAAA",
                "sources": ["webpack:///src/admin/Panel.tsx", "webpack:///src/App.tsx",
                            "webpack:///node_modules/react/index.js"],
                "sourcesContent": [
                    f'const k = "{self.FAKE_AWS}"; fetch("/api/v1/users");',
                    'const u = "https://dev-api.example.com/x"; const c = "https://cdn.other.net/a.js";',
                    "// lib"]}

    def test_findings_and_masking(self):
        extra, summary = v.analyze_sourcemap(self._sm(), "app.example.com")
        got = {f["id"]: f for f in extra}
        ev = got["sourcemap-secret"]["evidence"]
        self.assertIn("AWS access key", ev)
        self.assertNotIn(self.FAKE_AWS, ev)           # a teljes érték sehol
        self.assertEqual(got["sourcemap-hosts"]["hosts"], ["dev-api.example.com"])
        self.assertIn("admin/Panel.tsx", got["sourcemap-paths"]["evidence"])
        self.assertEqual(summary, "2 saját forrásfájl, 1 /api/ útvonal")

    def test_full_flow(self):
        got, _ = _run({"https://app.example.com/": (200, '<script src="/main.js"></script>'),
                       "https://app.example.com/main.js.map": (200, json.dumps(self._sm()))}, [443])
        self.assertIn("1 /api/ paths", got["exposed-sourcemap"]["evidence_en"])
        self.assertIn("sourcemap-secret", got)


if __name__ == "__main__":
    unittest.main()
