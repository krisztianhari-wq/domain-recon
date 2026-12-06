"""Mobilalkalmazás-leltár (passzív): assetlinks/AASA elemzés, iTunes-illesztés, leletek (álkliens, nincs hálózat; example.*)."""
import asyncio
import contextlib
import json
import unittest
from types import SimpleNamespace as NS

from app import mobileapps as m

FP = ":".join(["AB"] * 32)
ASSETLINKS = json.dumps([
    {"relation": ["delegate_permission/common.handle_all_urls"],
     "target": {"namespace": "android_app", "package_name": "com.example.app", "sha256_cert_fingerprints": [FP.lower(), "12:34"]}},
    {"target": {"namespace": "android_app", "package_name": "not a package"}},
    {"target": {"namespace": "web", "site": "https://example.com"}}])
AASA = json.dumps({"applinks": {"details": [{"appIDs": ["ABCDE12345.com.example.app"], "components": [{"/": "/*"}]}]},
                   "webcredentials": {"apps": ["ABCDE12345.com.example.app"]}})
AASA_OLD = json.dumps({"applinks": {"apps": [], "details": [{"appID": "ABCDE12345.com.example.old", "paths": ["/shop/*"]}]}})
NOW = 1_800_000_000.0                                       # ~2027-01


class FakeResp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body.encode()
        self.headers, self.url = {}, ""

    async def aiter_bytes(self):
        for i in range(0, len(self._b), 1000):
            yield self._b[i:i + 1000]


class FakeClient:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    @contextlib.asynccontextmanager
    async def stream(self, method, url, timeout=None):
        self.calls.append(url)
        r = self.routes.get(url)
        if r is None:
            raise OSError("no route")
        yield FakeResp(*r)


class FakeItunes:
    def __init__(self, data):
        self.data, self.calls = data, []

    async def get(self, url, timeout=None):
        self.calls.append(url)
        for k, v in self.data.items():
            if k in url:
                return NS(status_code=200, text=json.dumps({"results": v}))
        return NS(status_code=200, text='{"results": []}')


def run(c):
    return asyncio.run(c)


class ParseTest(unittest.TestCase):
    def test_assetlinks(self):
        apps, f = m.parse_assetlinks(ASSETLINKS, "example.com/.well-known/assetlinks.json")
        self.assertEqual([a["package"] for a in apps], ["com.example.app"])
        self.assertEqual(apps[0]["fingerprints"], [FP])
        self.assertTrue(apps[0]["play_url"].endswith("id=com.example.app"))
        self.assertEqual({x["id"] for x in f}, {"mobile-assetlinks-bad-package", "mobile-assetlinks-bad-fingerprint"})

    def test_invalid_json_and_shape(self):
        self.assertEqual(m.parse_assetlinks("<html>", "x")[1][0]["id"], "mobile-assetlinks-invalid")
        self.assertEqual(m.parse_assetlinks("{}", "x")[1][0]["id"], "mobile-assetlinks-invalid")
        self.assertEqual(m.parse_aasa("not json", "x")[1][0]["id"], "mobile-aasa-invalid")
        self.assertEqual(m.parse_aasa("[]", "x")[1][0]["id"], "mobile-aasa-invalid")

    def test_aasa_new_old_and_wildcard(self):
        apps, f = m.parse_aasa(AASA, "x")
        self.assertEqual(apps[0]["bundle_id"], "com.example.app")
        self.assertEqual(apps[0]["team_id"], "ABCDE12345")
        self.assertIn("mobile-aasa-wildcard-paths", [x["id"] for x in f])
        apps, f = m.parse_aasa(AASA_OLD, "x")
        self.assertEqual(apps[0]["paths"], ["/shop/*"])
        self.assertEqual(f, [])                                          # nem wildcard-útvonal
        self.assertEqual(m.parse_aasa('{"applinks":{"details":[{"appIDs":["bad"]}]}}', "x")[1][0]["id"], "mobile-aasa-bad-appid")

    def test_size_cap_and_deep_json(self):
        self.assertEqual(m.parse_assetlinks("[" * 100000, "x")[0], [])   # RecursionError sem dobódik ki

    def test_same_org(self):
        self.assertTrue(m.same_org("Example Corp B.V.", ["example"]))
        self.assertFalse(m.same_org("Other Vendor Ltd", ["example"]))
        self.assertFalse(m.same_org("Example", ["ex"]))                   # túl rövid név nem egyeztet


class CollectTest(unittest.TestCase):
    def _go(self, routes, itunes, keywords=None, doms=("example.com",)):
        return run(m.collect(FakeClient(routes), FakeItunes(itunes), list(doms), ["example"], keywords, now=NOW))

    def test_full(self):
        routes = {"https://example.com/.well-known/assetlinks.json": (200, ASSETLINKS),
                  "https://example.com/.well-known/apple-app-site-association": (200, AASA)}
        store = {"bundleId=com.example.app": [{"trackName": "Example App", "sellerName": "Agency Studio B.V.", "version": "2.1",
                                               "currentVersionReleaseDate": "2021-01-02T10:00:00Z", "bundleId": "com.example.app",
                                               "trackViewUrl": "https://apps.apple.com/app/id1"}],
                 "term=Example": [{"trackName": "Example Lookalike", "sellerName": "X", "bundleId": "com.other.one"},
                                  {"trackName": "Example App", "sellerName": "Agency", "bundleId": "com.example.app"}]}
        r = self._go(routes, store, ["Example"])
        self.assertEqual(r["android"][0]["domains"], ["example.com"])
        ios = r["ios"][0]
        self.assertEqual(ios["store"]["name"], "Example App")
        ids = {f["id"] for f in r["findings"]}
        self.assertTrue({"mobile-app-seller-differs", "mobile-app-stale", "mobile-aasa-wildcard-paths"} <= ids)
        self.assertEqual([x["bundle_id"] for x in r["name_matches"]], ["com.other.one"])      # a már ismert nem ismétlődik
        self.assertFalse(r["name_matches"][0]["confirmed"])
        self.assertEqual(r["findings"][0]["severity"], "low")                                    # súlyosság szerint rendezve
        self.assertNotIn("impersonat", json.dumps(r).lower().replace("never an assertion", ""))  # nem állít megszemélyesítést

    def test_same_seller_not_flagged_and_fresh(self):
        routes = {"https://example.com/apple-app-site-association": (200, AASA_OLD)}
        store = {"bundleId=com.example.old": [{"trackName": "Old", "sellerName": "Example Holding", "bundleId": "com.example.old",
                                               "currentVersionReleaseDate": "2026-12-01T00:00:00Z"}]}
        r = self._go(routes, store)
        self.assertEqual(r["findings"], [])

    def test_misconfig_and_failures(self):
        routes = {"https://example.com/.well-known/assetlinks.json": (200, "<!doctype html>"),
                  "https://example.com/.well-known/apple-app-site-association": (301, ""),
                  "https://example.com/apple-app-site-association": (200, "{nope")}
        r = self._go(routes, {})
        self.assertEqual({f["id"] for f in r["findings"]}, {"mobile-assetlinks-invalid", "mobile-aasa-redirect", "mobile-aasa-invalid"})
        self.assertEqual(r["android"] + r["ios"], [])

    def test_no_routes_is_clean(self):
        r = self._go({}, {})
        self.assertEqual((r["android"], r["ios"], r["findings"]), ([], [], []))

    def test_only_https_well_known_urls_no_play_scraping(self):
        c = FakeClient({})
        it = FakeItunes({})
        run(m.collect(c, it, ["example.com"], ["example"]))
        self.assertTrue(all(u.startswith("https://example.com/") for u in c.calls))
        self.assertEqual(it.calls, [])


class IntegrationTest(unittest.TestCase):
    def _result(self):
        routes = {"https://example.com/.well-known/assetlinks.json": (200, ASSETLINKS),
                  "https://example.com/.well-known/apple-app-site-association": (200, AASA)}
        return run(m.collect(FakeClient(routes), FakeItunes({}), ["example.com"], ["example"]))

    def test_report_lines_hu_en(self):
        from app import report
        scan = {"ext": {"mobile": {"status": "done", "result": self._result()}, "kemtrail": {"status": "done", "result": {"scanned": 2, "hosts_with_result": 1}}}}
        en = " | ".join(report._ext_lines(scan, "en"))
        hu = " | ".join(report._ext_lines(scan, "hu"))
        self.assertIn("com.example.app", en)
        self.assertIn("review leads", en)
        self.assertIn("review-jelzések", hu)
        self.assertIn("KEMtrail", en)

    def test_ai_tool_scope_and_result(self):
        import os, tempfile
        from unittest import mock
        from app import db as dbm
        from app.airecon import scope as sc, tools as tl
        with tempfile.TemporaryDirectory() as d:
            db = dbm.DB(os.path.join(d, "t.db"))
            db.create_scan("s1", "example.com", {})
            ctx = tl.ToolContext(db, "s1", sc.Scope(["example.com"]), {})
            self.assertTrue(any(t["name"] == "mobile_app_inventory" for t in tl.TOOLS))
            bad = run(tl.run_tool(ctx, "mobile_app_inventory", {"intent": "t", "goal_id": 0, "keywords": [], "domain": "other.example.org"}))
            self.assertIn("scope", bad["error"])
            res = self._result()
            with mock.patch("app.engine.Engine.mobile_apps", mock.AsyncMock(return_value=res)):
                ok = run(tl.run_tool(ctx, "mobile_app_inventory", {"intent": "t", "goal_id": 0, "keywords": ["Example"], "domain": "example.com"}))
            self.assertEqual(ok["android"][0]["package"], "com.example.app")
            db.close()


if __name__ == "__main__":
    unittest.main()
