"""API-leltár: OpenAPI-összegzés, GraphQL-jelenlét, OIDC, meglévő találatok egyesítése (álkliens, example.* nevek)."""
import asyncio
import contextlib
import json
import unittest
from unittest import mock

from app import apiinv

SPEC = {"openapi": "3.0.1", "info": {"title": "Shop API"},
        "servers": [{"url": "https://staging.example.net/v1"}],
        "paths": {"/items": {"get": {}, "post": {}},
                  "/items/{id}": {"delete": {"security": [{"bearer": []}]}, "put": {}},
                  "/health": {"get": {"security": []}}},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}}
OIDC = {"issuer": "https://auth.example.com", "authorization_endpoint": "https://auth.example.com/a",
        "response_types_supported": ["code", "token"], "code_challenge_methods_supported": ["S256"]}


class Resp:
    def __init__(self, status, body):
        self.status_code, self.content = status, body.encode()
        self.headers = {}


class Client:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    async def get(self, url, headers=None, timeout=8):
        self.calls.append(url)
        for key, (st, body) in self.routes.items():
            if url.endswith(key):
                return Resp(st, body)
        return Resp(404, "not found")


def H(name, **kw):
    return {"host": name, "alive": True, "ports": [{"port": 443}], **kw}


def run(c):
    return asyncio.run(c)


class SummaryTest(unittest.TestCase):
    def test_counts(self):
        s = apiinv.summarize_openapi(SPEC, "/openapi.json")
        self.assertEqual((s["paths"], s["operations"], s["write_ops"]), (3, 5, 3))
        self.assertEqual(s["unauth_write_ops"], 2)       # POST /items, PUT /items/{id}; a DELETE védett
        self.assertEqual(s["auth_schemes"], ["http:bearer"])
        self.assertEqual(s["auth"], "mixed")


class HostTest(unittest.TestCase):
    def test_full_host(self):
        c = Client({"/openapi.json": (200, json.dumps(SPEC)),
                    "/graphql?query=%7B__typename%7D": (200, '{"data":{"__typename":"Query"}}'),
                    "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D": (200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'),
                    "/.well-known/openid-configuration": (200, json.dumps(OIDC)),
                    "/.well-known/jwks.json": (200, '{"keys":[]}')})
        d = H("api.example.com", vuln=[{"id": "exposed-sourcemap", "severity": "medium", "title_en": "Source map"}])
        e = run(apiinv.host_inventory(c, d))
        self.assertEqual(e["endpoints"], 3)
        self.assertEqual(e["unauth_write_ops"], 2)
        self.assertEqual(e["openapi"]["other_servers"], ["staging.example.net"])
        self.assertEqual(e["graphql"]["introspection"], True)
        self.assertEqual(e["graphql"]["auth"], "open-get")
        self.assertIn("oidc-implicit", e["oidc"]["findings"])
        self.assertEqual(e["jwks"], "/.well-known/jwks.json")
        self.assertTrue(e["sourcemap"])
        self.assertTrue(any(s.startswith("graphql:open-get") for s in e["auth_signals"]))
        self.assertTrue(all(u.startswith("https://api.example.com") for u in c.calls))   # csak GET, csak ez a host

    def test_no_api(self):
        self.assertIsNone(run(apiinv.host_inventory(Client({}), H("www.example.com"))))
        # a 404-es JSON nem GraphQL; a HTML-200 nem OpenAPI
        c = Client({"/graphql?query=%7B__typename%7D": (200, "<html>app</html>"), "/openapi.json": (200, "<html>spa</html>")})
        self.assertIsNone(run(apiinv.host_inventory(c, H("www.example.com"))))

    def test_graphql_requires_auth(self):
        c = Client({"/graphql?query=%7B__typename%7D": (401, '{"errors":[{"message":"graphql unauthorized"}]}')})
        e = run(apiinv.host_inventory(c, H("g.example.com")))
        self.assertEqual(e["graphql"]["auth"], "required")

    def test_known_findings_only(self):
        d = H("old.example.com", disco=[{"id": "disco-docs", "severity": "info", "title": "docs"}], ports=[])
        e = run(apiinv.host_inventory(Client({}), d))
        self.assertEqual(e["known"][0]["id"], "disco-docs")


class ToolTest(unittest.TestCase):
    def test_tool_and_ext(self):
        from app import engine as eng
        from app.airecon import tools as tl
        from tests.test_airecon import _Env

        @contextlib.asynccontextmanager
        async def pinned(*a, **k):
            yield Client({"/openapi.json": (200, json.dumps(SPEC))})
        env = _Env()
        try:
            with mock.patch.object(eng.pin, "pinned_client", pinned):
                r = run(tl.run_tool(env.ctx, "api_inventory", {"intent": "t", "goal_id": 0, "hosts": ["shop.example.com", "nope.example.com"]}))
                self.assertEqual(r["hosts_with_api"], 1)
                self.assertEqual(r["unauth_write_ops_total"], 2)
                self.assertEqual(r["skipped"][0]["target"], "nope.example.com")
                res = run(env.ctx.engine().run_ext("api"))
            self.assertEqual(env.db.get_scan("s1")["ext"]["api"]["status"], "done")
            from app import report
            self.assertTrue(any(l.startswith("API-leltár") for l in report._ext_lines(env.db.get_scan("s1"))))
            self.assertGreaterEqual(res["hosts_with_api"], 1)
        finally:
            env.close()


if __name__ == "__main__":
    unittest.main()
