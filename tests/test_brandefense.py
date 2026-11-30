"""Brandefense-csatoló: token, hostnév-kinyerés, lapozás, szűrés, incidens-számok (álkliens, nincs hálózat)."""
import asyncio
import os
import tempfile
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from app import brandefense as bd
from app import report


class _Client:
    """Álkliens: útvonalanként oldalak listája; minden kérést naplóz (metódus is: csak GET lehet)."""

    def __init__(self, pages, status=200):
        self.pages, self.status, self.calls = pages, status, []

    async def get(self, url, params=None):
        self.calls.append(("GET", url, dict(params or {})))
        path = url.rsplit("/api/v1", 1)[1]
        lst = self.pages.get(path, [])
        i = params["page"] - 1
        res = lst[i] if i < len(lst) else []
        d = {"count": sum(len(p) for p in lst), "next": "x" if i + 1 < len(lst) else None, "results": res}
        return NS(status_code=self.status, json=lambda: d)


ASSETS = [[
    {"type": "DOMAIN", "asset": "example.com", "status": "ACTIVE", "created_by": {"email": "someone@example.com"}},
    {"type": "LOGIN_PAGES", "asset": "https://login.example.com/path?x=1", "status": "ACTIVE"},
    {"type": "ADMIN_PAGES", "asset": "https://Admin.Example.com:8443", "status": "SUGGESTED"},
], [
    {"type": "DOMAIN", "asset": "example-brand.net", "status": "SUGGESTED"},
    {"type": "DOMAIN", "asset": "supplier.org", "status": "ACTIVE"},
    {"type": "KEYWORD", "asset": "example", "status": "ACTIVE"},
    {"type": "EXECUTIVE_EMAIL", "asset": "ceo@example.com", "status": "ACTIVE"},
    {"type": "ADMIN_PAGES", "asset": "https://not a host", "status": "SUGGESTED"},
]]
INCIDENTS = [[
    {"module": "BREACH_MONITORING", "severity": "HIGH", "type": "COMPROMISED_EMPLOYEE_ACCOUNT", "status": "OPEN",
     "title": "leaked: jane.doe@example.com", "asset": {"asset": "secret"}},
    {"module": "BREACH_MONITORING", "severity": "CRITICAL", "type": "COMPROMISED_CLIENT_ACCOUNT", "status": "CLOSED",
     "title": "leaked: john@example.com"},
], [
    {"module": "PHISHING_MONITORING", "severity": "MEDIUM", "type": "POTENTIAL_PHISHING_ADDRESS", "status": "OPEN",
     "title": "examp1e-login.com"},
]]
NS_MAP = {"example.com": ["ns1.example-dns.net."], "example-brand.net": ["ns1.example-dns.net."],
          "supplier.org": ["ns1.otherdns.net."]}


async def _fake_dns(name, qtype="A", timeout=5.0):
    return 0, NS_MAP.get(name, [])


class TokenTest(unittest.TestCase):
    def test_disabled_without_env(self):
        with mock.patch.dict(os.environ, {"RECON_BRANDEFENSE_TOKEN_FILE": ""}):
            self.assertFalse(bd.enabled())
            self.assertIn("error", asyncio.run(bd.collect("example.com")))

    def test_token_from_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("  tok123\n")
        try:
            with mock.patch.dict(os.environ, {"RECON_BRANDEFENSE_TOKEN_FILE": f.name}):
                self.assertEqual(bd.token(), "tok123")
                self.assertTrue(bd.enabled())
        finally:
            os.unlink(f.name)


class HostnameTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(bd.hostname("https://Admin.Example.com:8443/x"), "admin.example.com")
        self.assertEqual(bd.hostname("example.com."), "example.com")
        self.assertIsNone(bd.hostname("https://not a host"))
        self.assertIsNone(bd.hostname("10.0.0.1"))


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"RECON_BRANDEFENSE_TOKEN_FILE": __file__})
        self.env.start()
        self.dns = mock.patch.object(bd.nc, "dns_query", _fake_dns)
        self.dns.start()
        self.sleep = mock.patch.object(bd, "PAUSE", 0)
        self.sleep.start()

    def tearDown(self):
        self.env.stop(); self.dns.stop(); self.sleep.stop()

    def test_assets_scope_and_counts(self):
        c = _Client({"/assets": ASSETS, "/incidents": INCIDENTS})
        r = asyncio.run(bd.collect("www.example.com", client=c))
        hosts = {h["host"]: h["scope"] for h in r["hosts"]}
        self.assertEqual(hosts, {"example.com": "domain", "login.example.com": "domain",
                                 "admin.example.com": "domain", "example-brand.net": "own-ns"})
        self.assertEqual(r["foreign_domains"], 1)           # supplier.org kimarad
        self.assertEqual(r["assets_total"], 5)
        inc = r["incidents"]
        self.assertEqual(inc["total"], 3)
        self.assertEqual(inc["by_module"], {"BREACH_MONITORING": 2, "PHISHING_MONITORING": 1})
        self.assertEqual(inc["by_severity"]["CRITICAL"], 1)
        self.assertFalse(inc["partial"])
        self.assertTrue(all(m == "GET" for m, *_ in c.calls))
        self.assertEqual([p["page"] for _, u, p in c.calls if u.endswith("/incidents")], [1, 2])

    def test_no_personal_data_in_result(self):
        c = _Client({"/assets": ASSETS, "/incidents": INCIDENTS})
        r = asyncio.run(bd.collect("example.com", client=c))
        blob = repr(r)
        for s in ("@", "jane", "john", "examp1e-login", "secret", "ceo"):
            self.assertNotIn(s, blob)

    def test_provider_ns_not_own(self):
        with mock.patch.dict(NS_MAP, {"example.com": ["ns1.cloudflare.com."], "example-brand.net": ["ns1.cloudflare.com."]}):
            r = asyncio.run(bd.collect("example.com", client=_Client({"/assets": ASSETS, "/incidents": []})))
        self.assertNotIn("example-brand.net", {h["host"] for h in r["hosts"]})

    def test_http_error(self):
        r = asyncio.run(bd.collect("example.com", client=_Client({"/assets": ASSETS}, status=401)))
        self.assertEqual(r["error"], "Brandefense /assets: HTTP 401")

    def test_incident_error_keeps_assets(self):
        class C(_Client):
            async def get(self, url, params=None):
                if url.endswith("/incidents"):
                    return NS(status_code=403, json=lambda: {})
                return await super().get(url, params)
        r = asyncio.run(bd.collect("example.com", client=C({"/assets": ASSETS})))
        self.assertEqual(len(r["hosts"]), 4)
        self.assertIn("403", r["incidents"]["error"])

    def test_partial_when_page_cap(self):
        with mock.patch.object(bd, "MAX_INCIDENT_PAGES", 1):
            r = asyncio.run(bd.collect("example.com", client=_Client({"/assets": ASSETS, "/incidents": INCIDENTS})))
        self.assertTrue(r["incidents"]["partial"])
        self.assertEqual(r["incidents"]["counted"], 2)


class ReportTest(unittest.TestCase):
    def test_lines(self):
        scan = {"ext": {"brandefense": {"status": "done", "result": {
            "hosts": [{"host": "login.example.com", "state": "added"}, {"host": "typo.example.com", "state": "no-dns"}],
            "added": 1, "foreign_domains": 0, "assets_total": 1,
            "incidents": {"total": 3, "partial": False, "by_module": {"BREACH_MONITORING": 3},
                          "by_severity": {"HIGH": 3}, "by_type": {"COMPROMISED_CLIENT_ACCOUNT": 3}}}}}}
        hu = " ".join(report._ext_lines(scan, "hu"))
        en = " ".join(report._ext_lines(scan, "en"))
        self.assertIn("login.example.com", hu)
        self.assertNotIn("typo.example.com", hu)
        self.assertIn("1 nem old fel", hu)
        self.assertIn("csak darabszám", hu)
        self.assertIn("BREACH_MONITORING 3", en)
        self.assertIn("counts only", en)


class AiReconTest(unittest.TestCase):
    """Az AI Recon csak az eszközlistát kapja: hostnevek a leltárba, incidens-végpontot le sem kér."""

    def test_asset_hosts_only_assets(self):
        c = _Client({"/assets": ASSETS, "/incidents": INCIDENTS})
        with mock.patch.dict(os.environ, {"RECON_BRANDEFENSE_TOKEN_FILE": __file__}), \
                mock.patch.object(bd.nc, "dns_query", _fake_dns), mock.patch.object(bd, "PAUSE", 0):
            r = asyncio.run(bd.asset_hosts(["example.com"], client=c))
        self.assertEqual(len(r["hosts"]), 4)
        self.assertFalse(any(u.endswith("/incidents") for _, u, _ in c.calls))

    def test_run_kickoff(self):
        from app.airecon import run as rn
        events, calls = [], []

        class St:
            def event(self, run_id, kind, payload):
                events.append((kind, payload))

        class Eng:
            async def add_hosts(self, hosts, ips=(), extra=None):
                calls.append((sorted(hosts), extra))
                return {"added": [h for h in hosts if h != "example.com"]}

        async def fake(domains):
            return {"hosts": [{"host": "example.com"}, {"host": "login.example.com"}], "foreign_domains": 2}

        with mock.patch.object(rn.brandefense, "enabled", lambda: True), \
                mock.patch.object(rn.brandefense, "asset_hosts", fake):
            txt = asyncio.run(rn._brandefense(St(), "ai-x", Eng(), ["example.com"]))
        self.assertEqual(calls, [(["example.com", "login.example.com"], {"ai_depth": 1, "found_by": "brandefense"})])
        self.assertIn("login.example.com", txt)
        self.assertNotIn("incident", txt.lower())
        self.assertEqual(events[0][0], "note")
        # kikapcsolva: semmi
        self.assertEqual(asyncio.run(rn._brandefense(St(), "ai-x", Eng(), ["example.com"])), "")


if __name__ == "__main__":
    unittest.main()
