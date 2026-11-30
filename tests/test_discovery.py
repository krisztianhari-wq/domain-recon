"""discovery: alap-404-tudatos, szolgáltatás-tudatos útfelderítés (álkliens, nincs hálózat)."""
import asyncio
import unittest
from types import SimpleNamespace as NS

from app import discovery as dc


class _Client:
    """Útvonal → (status, body). Ami nincs a map-ben: 404 'Not Found' (az alapvonal). A véletlen utak is 404-et kapnak."""

    def __init__(self, routes, random_status=404, random_body="Not Found"):
        self.routes = routes
        self.random_status, self.random_body = random_status, random_body
        self.calls = []

    async def get(self, url, headers=None, timeout=8.0):
        path = url.split("://", 1)[1].split("/", 1)[1] if "://" in url else url
        self.calls.append(path)
        if len(path) == 20 and all(c in "0123456789abcdef" for c in path) or path.endswith(".html") and len(path) == 25:
            st, body = self.random_status, self.random_body
        elif path in self.routes:
            st, body = self.routes[path]
        else:
            st, body = 404, "Not Found"
        return NS(status_code=st, content=body.encode(), headers={"content-type": "application/json", "location": ""})


def run(d, routes, **kw):
    c = _Client(routes, **kw)
    return asyncio.run(dc.discover_host(c, d, timeout=1)), c


class BaselineTest(unittest.TestCase):
    def test_no_web_no_findings(self):
        self.assertEqual(asyncio.run(dc.discover_host(_Client({}), {"host": "x.example.com", "ports": []})), [])

    def test_catchall_200_skips(self):
        out, _ = run({"host": "x.example.com", "ports": [{"port": 443}]}, {}, random_status=200, random_body="<html>")
        self.assertEqual([f["id"] for f in out], ["disco-catchall"])

    def test_plain_host_no_hits(self):
        # minden ismert út is 404 → nincs lelet
        out, _ = run({"host": "x.example.com", "ports": [{"port": 443}]}, {})
        self.assertEqual(out, [])


class ProductTest(unittest.TestCase):
    def test_tyk_admin_surface(self):
        d = {"host": "gw.example.com", "ports": [{"port": 443}],
             "svc": [{"product": "Tyk Gateway", "severity": "medium"}]}
        routes = {"hello": (200, '{"description":"Tyk GW"}'), "ready": (200, "{}"),
                  "tyk/apis": (403, "denied"), "tyk/keys": (403, "denied"), "tyk/certs": (403, "denied")}
        out, c = run(d, routes)
        ids = {f["id"]: f for f in out}
        self.assertIn("disco-admin", ids)
        self.assertEqual(ids["disco-admin"]["severity"], "medium")
        self.assertIn("/tyk/apis", ids["disco-admin"]["evidence"])
        self.assertIn("disco-paths", ids)
        # a Tyk-csomag útjait is lekérte
        self.assertIn("tyk/debug/pprof", c.calls)

    def test_actuator_pack_from_tech(self):
        d = {"host": "s.example.com", "ports": [{"port": 443}], "tech": ["Spring Boot"]}
        out, c = run(d, {"actuator/env": (200, "{}"), "actuator/health": (200, '{"status":"UP"}')})
        self.assertIn("actuator/beans", c.calls)       # a csomag aktiválódott
        self.assertTrue(any(f["id"] == "disco-admin" for f in out))

    def test_docs_and_wellknown(self):
        d = {"host": "api.example.com", "ports": [{"port": 443}]}
        routes = {"openapi.json": (200, '{"openapi":"3.0"}'),
                  ".well-known/openid-configuration": (200, '{"issuer":"x"}')}
        out = {f["id"]: f for f in run(d, routes)[0]}
        self.assertIn("disco-docs", out)
        self.assertIn("disco-wellknown", out)
        self.assertEqual(out["disco-docs"]["severity"], "info")

    def test_no_personal_or_exploit(self):
        # a modul csak GET-et küld; ellenőrizzük, hogy nincs admin-találat, ha az út 404
        d = {"host": "x.example.com", "ports": [{"port": 443}], "svc": [{"product": "Tyk Gateway"}]}
        out, _ = run(d, {"hello": (200, '{"description":"Tyk GW"}')})
        # csak /hello tér el → nincs admin-lelet (a control API 404), de van disco-paths
        self.assertFalse(any(f["id"] == "disco-admin" for f in out))
        self.assertTrue(any(f["id"] == "disco-paths" for f in out))


if __name__ == "__main__":
    unittest.main()
