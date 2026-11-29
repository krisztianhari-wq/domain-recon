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
            self.assertIn("error", asyncio.run(x.code_search("example.com")))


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
