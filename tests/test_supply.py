"""Ellátási lánc térkép: HTML/CSP-elemzés, SRI, könyvtár-verzió, gazdátlan erőforrás (álkliens, álDNS, álRDAP; example.*)."""
import asyncio
import contextlib
import unittest
from unittest import mock

from app import cvescan, supply

PAGE = """<!doctype html><html><head>
<meta http-equiv="Content-Security-Policy" content="script-src 'self' https://gone.example.org *.partner.example.net 'unsafe-inline'; connect-src https://api.stripe.com">
<base href="/app/">
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-X"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>
<script src="https://code.jquery.com/jquery-1.12.4.min.js" integrity="sha256-abc" crossorigin="anonymous"></script>
<script src="//cdn.polyfill.io/v3/polyfill.min.js"></script>
<script src="http://static.old.example.org/x.js"></script>
<script src="js/local.js"></script>
<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Inter">
<link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">
<link rel="preconnect" href="https://www.google-analytics.com">
<iframe src="https://widget.gone.example.org/embed"></iframe>
<script src="data:text/javascript,alert(1)"></script>
</head><body></body></html>"""


class FakeResp:
    def __init__(self, status, headers, body, url):
        self.status_code, self.headers, self._b, self.url = status, headers, body.encode(), url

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
        yield FakeResp(r[0], r[1], r[2], url)


def run(c):
    return asyncio.run(c)


def H(host="www.example.com", **kw):
    return {"host": host, "alive": True, "ports": [{"port": 443}], **kw}


class DNS:
    """álDNS: név → rcode (nincs a listában: létezik)."""
    def __init__(self, nx=(), cname=None, ns_nx=()):
        self.nx, self.cname, self.ns_nx, self.calls = set(nx), cname or {}, set(ns_nx), []

    async def __call__(self, name, qt="A", timeout=5.0):
        self.calls.append((name, qt))
        if qt == "NS":
            return (3, []) if name in self.ns_nx else (0, ["ns1.example.net"])
        if qt == "CNAME":
            return 0, self.cname.get(name, [])
        return (3, []) if name in self.nx else (0, ["192.0.2.1"])


def rdap_of(table):
    async def f(reg):
        return table.get(reg, {"available": False, "domain": reg})
    return f


class HtmlTest(unittest.TestCase):
    def test_parse_refs(self):
        p = supply.parse_html(PAGE, "https://www.example.com/")
        urls = {(r["kind"], r["host"]) for r in p["refs"]}
        self.assertIn(("script", "www.googletagmanager.com"), urls)
        self.assertIn(("script", "cdn.polyfill.io"), urls)                      # protokoll-relatív
        self.assertIn(("script", "www.example.com"), urls)                      # relatív → első fél (base: /app/)
        self.assertIn(("hint", "www.google-analytics.com"), urls)
        self.assertIn(("iframe", "widget.gone.example.org"), urls)
        self.assertFalse(any(r["url"].startswith("data:") for r in p["refs"]))
        sri = {r["host"]: r["sri"] for r in p["refs"] if r["kind"] == "script"}
        self.assertTrue(sri["code.jquery.com"])
        self.assertFalse(sri["cdn.jsdelivr.net"])
        self.assertIn("gone.example.org", p["meta_csp"])
        local = next(r for r in p["refs"] if r["host"] == "www.example.com")
        self.assertEqual(local["url"], "https://www.example.com/app/js/local.js")

    def test_broken_html_survives(self):
        p = supply.parse_html('<script src="https://a.example.org/x.js"><div <<< ', "https://www.example.com/")
        self.assertEqual(p["refs"][0]["host"], "a.example.org")


class LibTest(unittest.TestCase):
    def test_versions(self):
        cases = {
            "https://code.jquery.com/jquery-1.12.4.min.js": ("jquery", "jquery", "1.12.4"),
            "https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js": ("lodash", "lodash", "4.17.15"),
            "https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.18.1/moment.min.js": ("momentjs", "moment", "2.18.1"),
            "https://ajax.googleapis.com/ajax/libs/angularjs/1.6.9/angular.min.js": ("angularjs", "angular.js", "1.6.9"),
            "https://stackpath.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js": ("getbootstrap", "bootstrap", "3.3.7"),
            "https://code.jquery.com/ui/1.12.1/jquery-ui.min.js": ("jqueryui", "jquery_ui", "1.12.1"),
            "https://unpkg.com/vue@2.6.10/dist/vue.js": ("vuejs", "vue", "2.6.10"),
            "https://example.com/js/jquery-ui-1.11.4.min.js": ("jqueryui", "jquery_ui", "1.11.4"),
        }
        for url, (vendor, product, ver) in cases.items():
            lib = supply.detect_lib(url)
            self.assertIsNotNone(lib, url)
            self.assertEqual((lib["vendor"], lib["product"], lib["version"]), (vendor, product, ver), url)

    def test_no_version_or_unknown(self):
        for url in ("https://code.jquery.com/jquery.min.js", "https://cdn.example.org/npm/left-pad@1.3.0/index.js",
                    "https://example.com/wp-content/plugins/foo/1.2.3/foo.js", "https://x.example.org/bootstrap.bundle.min.js"):
            self.assertIsNone(supply.detect_lib(url), url)

    def test_cve_pass_through_to_combine(self):
        libs = [{"vendor": "jquery", "product": "jquery", "version": "1.12.4", "url": "https://code.jquery.com/jquery-1.12.4.min.js"}]
        seen = {}

        def fake(manual, prods):
            seen["prods"] = prods
            return [{"id": "vulndb-cve-2020-11022", "cve": "CVE-2020-11022", "severity": "critical", "source": "vulndb",
                     "method": "fingerprint", "evidence": "x", "evidence_en": "x"}]
        with mock.patch.object(cvescan, "combine", fake):
            out = supply.lib_cves(libs)
        self.assertEqual(seen["prods"][0].vendor, "jquery")
        self.assertEqual(out[0]["severity"], "high")                               # kliensoldali: legfeljebb high
        self.assertIn("client-side", out[0]["evidence_en"])


class CspTest(unittest.TestCase):
    def test_targets_and_weak(self):
        v = supply.csp_view("default-src 'self'; script-src 'self' https://cdn.example.org *.partner.example.net https: 'unsafe-eval'; "
                            "connect-src https://api.example.org:443/v1 wss://ws.example.org; frame-src https://pay.example.org")
        self.assertEqual(v["script"], ["cdn.example.org", "partner.example.net"])
        self.assertEqual(v["connect"], ["api.example.org", "ws.example.org"])
        self.assertEqual(v["frame"], ["pay.example.org"])
        self.assertEqual(v["wildcards"], ["partner.example.net"])
        self.assertEqual(v["weak"], ["scheme-wide https:", "unsafe-eval"])

    def test_default_src_fallback_and_nonce(self):
        v = supply.csp_view("default-src * 'unsafe-inline'")
        self.assertEqual(v["weak"], ["unsafe-inline", "wildcard (*)"])
        v = supply.csp_view("script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'")
        self.assertEqual(v["weak"], [])                                             # nonce mellett az unsafe-inline hatástalan

    def test_two_policies_intersection(self):
        v = supply.csp_view("script-src *, script-src 'self'")
        self.assertEqual(v["weak"], [])                                             # a szigorúbb szabály is érvényes
        self.assertFalse(supply.csp_view(None)["present"])
        self.assertTrue(supply.csp_view(None, None, "script-src *")["report_only"])


class AssessTest(unittest.TestCase):
    def a(self, host, dns, rdap=None):
        return run(supply.assess_host(host, dns=dns, rdap=rdap_of(rdap or {})))

    def test_resolving_is_fine(self):
        self.assertIsNone(self.a("cdn.example.org", DNS()))

    def test_resolver_failure_is_inconclusive(self):
        async def dns(name, qt="A", timeout=5.0):
            return None, []
        self.assertIsNone(run(supply.assess_host("x.example.org", dns=dns, rdap=rdap_of({}))))

    def test_unregistered_domain(self):
        r = self.a("cdn.gone.example.org", DNS(nx=["cdn.gone.example.org"], ns_nx=["example.org"]))
        self.assertEqual(r["state"], "unregistered")
        self.assertIn("registrable", r["evidence"])

    def test_expired_registration(self):
        r = self.a("cdn.gone.example.org", DNS(nx=["cdn.gone.example.org"], ns_nx=["example.org"]),
                   {"example.org": {"available": True, "expires": "2020-01-01T00:00:00Z", "status": ["active"]}})
        self.assertEqual(r["state"], "expiring")
        r = self.a("cdn.gone.example.org", DNS(nx=["cdn.gone.example.org"], ns_nx=["example.org"]),
                   {"example.org": {"available": True, "expires": "2999-01-01T00:00:00Z", "status": ["pending delete"]}})
        self.assertEqual(r["state"], "expiring")

    def test_registered_not_delegated_and_rdap_error(self):
        r = self.a("x.gone.example.org", DNS(nx=["x.gone.example.org"], ns_nx=["example.org"]),
                   {"example.org": {"available": True, "expires": "2999-01-01T00:00:00Z", "status": ["active"], "registrar": "R"}})
        self.assertEqual(r["state"], "registered_nx")
        r = self.a("x.gone.example.org", DNS(nx=["x.gone.example.org"], ns_nx=["example.org"]),
                   {"example.org": {"available": False, "error": "TimeoutException"}})
        self.assertEqual(r["state"], "unverified")

    def test_removed_name_under_live_domain(self):
        r = self.a("old.example.org", DNS(nx=["old.example.org"]))
        self.assertEqual(r["state"], "registered_nx")
        self.assertIn("delegated", r["evidence"])

    def test_provider_dangling(self):
        r = self.a("assets.azurewebsites.net", DNS(nx=["assets.azurewebsites.net"]))
        self.assertEqual(r["state"], "dangling_claimable")
        self.assertEqual(r["service"], "Azure App Service")
        r = self.a("foo.github.io", DNS(nx=["foo.github.io"]))
        self.assertEqual(r["state"], "dangling")                                    # github.io: NXDOMAIN önmagában nem foglalható
        r = self.a("static.example.org", DNS(nx=["static.example.org"], cname={"static.example.org": ["gone.azurewebsites.net."]}))
        self.assertEqual(r["state"], "dangling_claimable")                          # lógó CNAME ismert szolgáltatóra

    def test_severity_by_use(self):
        a = {"state": "unregistered", "reg": "example.org", "evidence": "e"}
        self.assertEqual(supply.unowned_finding("x.example.org", a, {"script"})["severity"], "high")
        self.assertEqual(supply.unowned_finding("x.example.org", a, {"csp-script"})["severity"], "high")
        self.assertEqual(supply.unowned_finding("x.example.org", a, {"csp-connect"})["severity"], "medium")
        self.assertEqual(supply.unowned_finding("x.example.org", {**a, "state": "registered_nx"}, {"script"})["severity"], "medium")


ROUTES = {"https://www.example.com/": (200, {"content-type": "text/html; charset=utf-8"}, PAGE)}


class CollectTest(unittest.TestCase):
    def go(self, hosts, routes=None, **kw):
        c = FakeClient(routes or ROUTES)
        dns = DNS(nx=["gone.example.org", "widget.gone.example.org", "cdn.polyfill.io"], ns_nx=["example.org"])
        with mock.patch.object(cvescan, "combine", lambda m, p: []):
            res = run(supply.collect(c, hosts, dns=dns, rdap=rdap_of({}), **kw))
        return c, dns, res

    def test_end_to_end(self):
        c, dns, (summ, per) = self.go([H(), H("dead.example.com", alive=False)])
        self.assertEqual(c.calls, ["https://www.example.com/"])                    # 1 kérés, a nem élő host kimarad
        r = per["www.example.com"]
        ids = {f["id"] for f in r["findings"]}
        self.assertTrue({"supply-no-sri", "supply-mixed-script", "supply-known-bad-host", "supply-csp-weak",
                         "supply-unregistered-domain"} <= ids, ids)
        # a gazdátlan lelet az iframe-re és a script-forrásra is él
        un = {u["host"] for u in r["unowned"]}
        self.assertIn("gone.example.org", un)
        self.assertIn("widget.gone.example.org", un)
        # SRI: csak a jquery-é van; a GTM/analitika "n/a"; a jsdelivr, polyfill, old.example.org, bootstrapcdn(css) nélküli
        self.assertEqual(r["sri"]["with"], 1)
        self.assertEqual(r["sri"]["na"], 1)
        self.assertEqual(summ["sri"]["with"], 1)
        # külső szolgáltatók és SaaS-tények
        names = {t["name"] for t in summ["third_parties"] if t["name"]}
        self.assertTrue({"Google Tag Manager", "jsDelivr", "Google Fonts"} <= names)
        self.assertIn(("analytics", "Google Analytics"), summ["saas"])
        self.assertIn(("payment", "Stripe"), [(x["category"], x["name"]) for x in r["saas"]])    # CSP connect-src
        self.assertEqual({x["product"] for x in summ["libs"]}, {"jquery", "lodash", "bootstrap"})
        self.assertEqual({u["host"]: u["state"] for u in summ["unowned"]}["gone.example.org"], "unregistered")
        # a DNS-t minden külső név csak egyszer kapja (A-lekérdezés)
        a_q = [n for n, qt in dns.calls if qt == "A"]
        self.assertEqual(len(a_q), len(set(a_q)))
        # harmadik félhez HTTP nem ment
        self.assertTrue(all("example.com" in u for u in c.calls))

    def test_non_html_and_failure(self):
        routes = {"https://www.example.com/": (200, {"content-type": "application/json"}, "{}")}
        _, _, (summ, per) = self.go([H(), H("down.example.com")], routes)
        self.assertEqual(per["www.example.com"]["status"], "not_html")
        self.assertNotIn("down.example.com", per)
        self.assertEqual(summ["analyzed"], 0)

    def test_redirect_followed_once_same_site(self):
        routes = {"http://www.example.com/": (301, {"location": "https://www.example.com/home"}, ""),
                  "https://www.example.com/home": (200, {"content-type": "text/html"}, "<script src='https://a.example.org/x.js'></script>")}
        d = {"host": "www.example.com", "alive": True, "ports": [{"port": 80}]}
        c, _, (_, per) = self.go([d], routes)
        self.assertEqual(c.calls, ["http://www.example.com/", "https://www.example.com/home"])
        self.assertIn("a.example.org", per["www.example.com"]["ext_hosts"])
        # átirányítás idegen webhelyre: nem követjük
        routes = {"http://www.example.com/": (302, {"location": "https://evil.example.org/"}, "")}
        c, _, (_, per) = self.go([d], routes)
        self.assertEqual(c.calls, ["http://www.example.com/"])

    def test_html_size_cap(self):
        big = "<p>x</p>" * 200000 + "<script src='https://late.example.org/x.js'></script>"
        routes = {"https://www.example.com/": (200, {"content-type": "text/html"}, big)}
        _, _, (_, per) = self.go([H()], routes)
        self.assertNotIn("late.example.org", per["www.example.com"]["ext_hosts"])


class IntegrationTest(unittest.TestCase):
    """Motor (ext + host-rekord), AI-eszköz, kapu, pontozás, lefedettség, riport, XLSX – hálózat nélkül."""

    def env(self):
        from tests.test_airecon import _Env
        env = _Env()
        env.db.upsert_host("s1", "www.example.com", {"alive": True, "ips": ["192.0.2.10"], "ports": [{"port": 443}], "resolve": "ok"})
        return env

    def patched(self):
        from app import engine as eng

        @contextlib.asynccontextmanager
        async def pinned(*a, **k):
            yield FakeClient(ROUTES)
        dns = DNS(nx=["gone.example.org", "widget.gone.example.org", "cdn.polyfill.io"], ns_nx=["example.org"])
        return [mock.patch.object(eng.pin, "pinned_client", pinned), mock.patch.object(supply.nc, "dns_query", dns),
                mock.patch("app.domainmeta.rdap", rdap_of({})), mock.patch.object(cvescan, "combine", lambda m, p: [])]

    def test_tool_ext_scoring_gate_report(self):
        from app import report, xlsx
        from app.airecon import coverage as cov, harness, tools as tl
        env = self.env()
        ps = self.patched()
        try:
            for p in ps:
                p.start()
            r = run(tl.run_tool(env.ctx, "supply_chain_map", {"intent": "t", "goal_id": 0, "hosts": ["www.example.com", "nope.example.com"]}))
            self.assertEqual(r["analyzed"], 1)
            self.assertEqual(r["skipped"][0]["target"], "nope.example.com")
            self.assertIn("gone.example.org", {u["host"] for u in r["unowned"]})
            h = env.ctx.host("www.example.com")
            self.assertEqual(h["supply"]["status"], "ok")
            # a lefedettségi mátrix saját oszlopa
            self.assertEqual(cov.cell(h, "supply_chain", {}, {})[0], "done")
            self.assertEqual(cov.cell({"host": "x.example.com", "alive": True, "ips": ["192.0.2.2"]}, "supply_chain", {}, {})[0], "pending")
            # a leletek az ügynök felé, a gazdátlan script-domain pontszáma magas
            fs = tl._findings(h)
            un = next(f for f in fs if f["id"] == "supply-unregistered-domain")
            other = next(f for f in fs if f["id"] == "supply-no-sri")
            self.assertGreater(harness.finding_score(un, h), harness.finding_score({**un, "id": "x-high"}, h))
            self.assertGreater(harness.finding_score(un, h), harness.finding_score(other, h))
            # a harmadik fél domain innentől csak passzív
            ok, sk = run(tl._gate(env.ctx, ["cdn.polyfill.io", "www.example.com"], "cve_check", {}))
            self.assertEqual(ok, ["www.example.com"])
            self.assertIn("third-party supply-chain", sk[0]["reason"])
            # ext + riport + XLSX
            run(env.ctx.engine().run_ext("supply"))
            scan = env.db.get_scan("s1")
            self.assertEqual(scan["ext"]["supply"]["status"], "done")
            lines = report._ext_lines(scan)
            self.assertTrue(any(l.startswith("Ellátási lánc") for l in lines))
            self.assertTrue(any("gone.example.org" in l and l.startswith("⚑") for l in lines))
            self.assertTrue(any(l.startswith("Supply chain") for l in report._ext_lines(scan, "en")))
            hosts = env.db.hosts("s1")
            js = report.build_json(scan, hosts)
            self.assertIn("supply_chain", js)
            wh = next(x for x in js["hosts"] if x["host"] == "www.example.com")
            self.assertIn("gone.example.org", {u["host"] for u in wh["supply_chain"]["unowned_references"]})
            self.assertNotIn("ext_hosts", wh["supply_chain"])
            self.assertEqual(report._status(next(x for x in hosts if x["host"] == "www.example.com")), "exposed")
            md = report.build_markdown(scan, hosts)
            self.assertIn("**Ellátási lánc:**", md)
            self.assertIn("gone.example.org", md)
            for lang in ("hu", "en"):
                html = report.build_html(scan, hosts, lang)
                self.assertIn("gone.example.org", html)
                self.assertTrue(report.build_pdf(scan, hosts, lang).startswith(b"%PDF"))
            import io
            from openpyxl import load_workbook
            wb = load_workbook(io.BytesIO(xlsx.build_bytes(scan, hosts)))
            self.assertIn("Supply chain", wb.sheetnames)
        finally:
            for p in ps:
                p.stop()
            env.close()


if __name__ == "__main__":
    unittest.main()
