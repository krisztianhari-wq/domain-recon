"""Bővített felderítés: felhő-tárhely osztályozás, kódkeresés-feldolgozás, kapcsolódó domainek (nincs hálózat)."""
import asyncio
import os
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from app import extdisc as x


class _Client:
    def __init__(self, routes):
        self.routes = routes

    async def get(self, url, timeout=10, params=None):
        for k, (code, text) in self.routes.items():
            if k in url:
                return NS(status_code=code, text=text, json=lambda t=text: __import__("json").loads(t))
        return NS(status_code=404, text="<Error><Code>NoSuchBucket</Code></Error>")


class CloudTest(unittest.TestCase):
    def test_names(self):
        n = x.bucket_names(["Example Corp!", "ab"])
        self.assertIn("examplecorp", n)
        self.assertIn("examplecorp-backup", n)
        self.assertFalse(any(k.startswith("ab") for k in n))           # túl rövid kulcsszó kimarad

    def test_s3_states(self):
        c = _Client({"pub.s3": (200, "<ListBucketResult><Key>a</Key><Key>b</Key></ListBucketResult>"),
                     "priv.s3": (403, "<Error><Code>AccessDenied</Code></Error>")})
        self.assertEqual(asyncio.run(x._s3(c, "pub"))["objects_listed"], 2)
        self.assertEqual(asyncio.run(x._s3(c, "priv"))["state"], "exists-private")
        self.assertIsNone(asyncio.run(x._s3(c, "none")))

    def test_dotted_name_uses_path_style(self):
        c = _Client({"s3.amazonaws.com/a.b/": (301, "")})
        self.assertEqual(asyncio.run(x._s3(c, "a.b"))["state"], "exists-private")


class CodeTest(unittest.TestCase):
    def test_fragment_hosts_and_masked_secrets(self):
        hosts, secrets = x._scan_fragment('url = "https://api.dev.example.com/x"\npassword: "SuperSecret123"', "example.com")
        self.assertEqual(hosts, {"api.dev.example.com"})
        self.assertTrue(secrets and "SuperSecret123" not in secrets[0])

    def test_no_token(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "", "RECON_GITHUB_TOKEN_FILE": "", "RECON_GITHUB_USE_GH": "0"}):
            async def none(domain, brand):
                return [], 0, {"provider": "mock", "status": "skipped", "error": "x"}
            with mock.patch.object(x, "_gitlab", none), mock.patch.object(x, "_codeberg", none):
                r = asyncio.run(x.code_search("example.com"))
            self.assertIn("error", r)
            self.assertEqual(r["sources"][0], {"provider": "github", "status": "skipped",
                                               "error": "no token (GITHUB_TOKEN / RECON_GITHUB_TOKEN_FILE)"})


class RelatedTest(unittest.TestCase):
    def test_shared_ns_and_tls(self):
        async def dq(name, qtype="A", timeout=5.0):
            return 0, ["ns1.examplegroup.net.", "ns2.examplegroup.net."] if qtype == "NS" else []

        class C:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def get(self, url, params=None):
                if "hackertarget" in url:
                    return NS(status_code=200, text="example.com\nexample-brand.hu\ncampaign.example.org")
                return NS(status_code=200, text="[]", json=lambda: [{"name_value": "example.com\nshop.example-brand.hu"}])
        inv = [{"ports": [{"tls": {"sans": ["*.other-brand.com", "www.example.com"]}}]}]
        with mock.patch.object(x.nc, "dns_query", dq), mock.patch.object(x.httpx, "AsyncClient", C):
            r = asyncio.run(x.related_domains("www.example.com", inv))
        doms = {c["domain"]: c["sources"] for c in r["candidates"]}
        self.assertIn("example-brand.hu", doms)
        self.assertEqual(sorted(doms["example-brand.hu"]), ["certificate", "shared-ns:ns1.examplegroup.net"])
        self.assertIn("other-brand.com", doms)
        self.assertNotIn("example.com", doms)

    def test_provider_ns_skipped(self):
        async def dq(name, qtype="A", timeout=5.0):
            return 0, ["kim.ns.cloudflare.com."] if qtype == "NS" else []

        class C:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def get(self, url, params=None):
                assert "hackertarget" not in url
                return NS(status_code=200, text="[]", json=lambda: [])
        with mock.patch.object(x.nc, "dns_query", dq), mock.patch.object(x.httpx, "AsyncClient", C):
            r = asyncio.run(x.related_domains("example.com"))
        self.assertEqual(r["own_name_servers"], [])
        self.assertTrue(any("provider name servers" in n for n in r["notes"]))

    def test_busy_ns_treated_as_provider(self):
        async def dq(name, qtype="A", timeout=5.0):
            return 0, ["ns.registrar-x.eu."] if qtype == "NS" else []

        class C:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def get(self, url, params=None):
                if "hackertarget" in url:
                    return NS(status_code=200, text="\n".join(f"cust{i}.hu" for i in range(400)))
                return NS(status_code=200, text="[]", json=lambda: [])
        with mock.patch.object(x.nc, "dns_query", dq), mock.patch.object(x.httpx, "AsyncClient", C):
            r = asyncio.run(x.related_domains("example.com"))
        self.assertEqual(r["candidates"], [])
        self.assertTrue(any("provider name server" in n for n in r["notes"]))


if __name__ == "__main__":
    unittest.main()


class MultiProviderCodeTest(unittest.TestCase):
    """GitLab / Codeberg / összefésülés – álkliensekkel, kulcs és hálózat nélkül."""

    def _client(self, routes):
        class C:
            def __init__(self, *a, **k):
                self.headers = k.get("headers") or {}
                C.last_headers = self.headers

            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False

            async def get(self, url, params=None, **k):
                for key, (code, body) in routes.items():
                    if key in url:
                        return NS(status_code=code, json=lambda b=body: b, text="")
                return NS(status_code=404, json=lambda: {}, text="")
        return C

    def test_gitlab_keyless_name_search_and_skip_note(self):
        routes = {"/api/v4/projects": (200, [
            {"path_with_namespace": "example-corp/web", "web_url": "https://gitlab.example/example-corp/web", "description": ""},
            {"path_with_namespace": "someone/fork", "web_url": "https://gitlab.example/someone/fork", "description": "fork of example tools"},
            {"path_with_namespace": "other/unrelated", "web_url": "https://gitlab.example/other/unrelated", "description": "x"}])}
        with mock.patch.dict(os.environ, {"GITLAB_TOKEN": "", "RECON_GITLAB_TOKEN_FILE": "", "RECON_GITLAB_URL": "https://gitlab.example"}), \
                mock.patch.object(x.httpx, "AsyncClient", self._client(routes)):
            items, total, st = asyncio.run(x._gitlab("example.com", "example"))
        self.assertEqual({i["repo"] for i in items}, {"example-corp/web", "someone/fork"})
        own = {i["repo"]: i for i in items}
        self.assertEqual(own["example-corp/web"]["ownership"], "namespace-match")
        self.assertEqual(own["someone/fork"]["ownership"], "unverified")
        self.assertFalse(st["code_search"])
        self.assertIn("skipped", st["error"])                 # a hiányzó kulcs látszik, de nem hiba
        self.assertEqual(st["status"], "ok")

    def test_gitlab_token_code_search_masks_secrets(self):
        routes = {"/api/v4/search": (200, [{"project_id": 7, "path": "cfg/app.env", "ref": "main",
                                             "data": 'HOST=https://api.example.com\npassword: "SuperSecret123"'}]),
                  "/api/v4/projects/7": (200, {"path_with_namespace": "example-corp/infra", "web_url": "https://gitlab.example/example-corp/infra"}),
                  "/api/v4/projects": (200, [])}
        C = self._client(routes)
        with mock.patch.dict(os.environ, {"GITLAB_TOKEN": "glpat-test", "RECON_GITLAB_URL": "https://gitlab.example"}), \
                mock.patch.object(x.httpx, "AsyncClient", C):
            items, total, st = asyncio.run(x._gitlab("example.com", "example"))
        self.assertEqual(total, 1)
        self.assertTrue(st["code_search"])
        i = items[0]
        self.assertEqual(i["hosts"], {"api.example.com"})
        self.assertTrue(i["secrets"] and "SuperSecret123" not in " ".join(i["secrets"]))
        self.assertTrue(i["own_org"])
        self.assertNotIn("glpat-test", repr(st))

    def test_orchestrator_skips_keyed_sources_and_reports(self):
        async def gh(domain, brand):
            return [], 0, {"provider": "github", "status": "skipped", "error": "no token"}

        async def gl(domain, brand):
            it = x._item("gitlab", "example-corp/web", "", "https://gitlab.example/example-corp/web", brand, match="repo-name")
            return [it], 0, {"provider": "gitlab", "status": "ok", "n": 1}

        async def cb(domain, brand):
            return [], 0, {"provider": "codeberg", "status": "error", "error": "HTTP 503"}
        with mock.patch.object(x, "_github_code", gh), mock.patch.object(x, "_gitlab", gl), mock.patch.object(x, "_codeberg", cb):
            r = asyncio.run(x.code_search("example.com", "example"))
        self.assertNotIn("error", r)
        self.assertEqual([s["status"] for s in r["sources"]], ["skipped", "ok", "error"])   # a hiba látszik
        self.assertEqual(r["items"][0]["provider"], "gitlab")
        self.assertEqual(r["total_count"], 0)

    def test_codeberg_name_match(self):
        routes = {"codeberg.org": (200, {"data": [{"full_name": "example-org/site", "html_url": "https://codeberg.org/example-org/site", "description": ""},
                                                    {"full_name": "zed/zzz", "html_url": "https://codeberg.org/zed/zzz", "description": "nothing"}]})}
        with mock.patch.object(x.httpx, "AsyncClient", self._client(routes)):
            items, _, st = asyncio.run(x._codeberg("example.com", "example"))
        self.assertEqual([i["repo"] for i in items], ["example-org/site"])
        self.assertEqual(st["status"], "ok")
