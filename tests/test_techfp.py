"""Bővített technológia-ujjlenyomat (saját szabályok) és a verziók CVE-illesztésbe jutása (example.* nevekkel, hálózat nélkül)."""
import asyncio
import unittest
from unittest import mock

from app import cvescan, fingerprint

PAGE = """<html><head><meta name="generator" content="WordPress 6.2.1">
<meta content="WooCommerce 7.4.1" name="generator">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.4"></script>
<script src="https://cdn.example.com/bootstrap@4.6.0/dist/js/bootstrap.min.js"></script>
<script src="/assets/jquery-migrate-3.4.1.min.js"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=G-X"></script></head>
<body><app-root ng-version="15.2.9"></app-root></body></html>"""


def by(found):
    return {x["name"]: x for x in found}


class DetectTest(unittest.TestCase):
    def test_html_generator_and_libs(self):
        d = by(fingerprint.tech_detect({}, [], PAGE))
        self.assertEqual(d["WordPress"]["version"], "6.2.1")
        self.assertEqual(d["WooCommerce"]["version"], "7.4.1")        # fordított attribútum-sorrend is megvan
        self.assertEqual((d["jQuery"]["version"], d["jQuery"]["vendor"]), ("3.6.4", "jquery"))
        self.assertEqual(d["Bootstrap"]["version"], "4.6.0")
        self.assertEqual(d["Angular"]["version"], "15.2.9")
        self.assertEqual(d["Angular"]["vendor"], "")                  # nincs vulndb-név → nincs CVE-illesztés
        self.assertEqual(d["WordPress"]["vendor"], "")                # a WordPress-t a cvescan saját szabálya kezeli
        self.assertIn("Google Analytics", d)

    def test_jquery_migrate_is_not_a_version(self):
        d = by(fingerprint.tech_detect({}, [], '<script src="/js/jquery-migrate-3.4.1.min.js"></script>'))
        self.assertEqual(d.get("jQuery", {}).get("version", ""), "")

    def test_headers_and_cookies(self):
        d = by(fingerprint.tech_detect({"Server": "Apache Tomcat/9.0.62", "cf-ray": "abc", "X-Powered-By": "Express"},
                                       ["laravel_session", "AWSALB", "BIGipServerpool1"], ""))
        self.assertEqual((d["Apache Tomcat"]["version"], d["Apache Tomcat"]["product"]), ("9.0.62", "tomcat"))
        for n in ("Cloudflare", "Express", "Laravel", "AWS load balancer", "F5 BIG-IP"):
            self.assertIn(n, d)

    def test_no_false_positive_or_bad_version(self):
        self.assertEqual(fingerprint.tech_detect({"server": "nginx"}, [], "<html><p>hello</p></html>"), [])
        # major-only Drupal: verzió látszik, de nincs CVE-termék
        d = by(fingerprint.tech_detect({"x-generator": "Drupal 9 (https://www.drupal.org)"}, [], ""))
        self.assertEqual(d["Drupal"]["version"], "9")
        self.assertEqual(d["Drupal"]["vendor"], "")

    def test_all_rules_compile_and_unique(self):
        names = [r[0] for r in fingerprint._RULES]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(fingerprint._compiled())


class Hdr(dict):
    def get_list(self, k):
        return ["laravel_session=abc; path=/"] if k == "set-cookie" else []


class Resp:
    status_code = 200

    def __init__(self, body, headers):
        self.text, self.headers, self.url = body, headers, "https://app.example.com/"


class Client:
    async def get(self, url, timeout=None, **kw):
        if url.endswith("/"):
            return Resp(PAGE, Hdr({"server": "Apache Tomcat/9.0.62"}))
        raise RuntimeError("no")


class CveFlowTest(unittest.TestCase):
    def test_versions_reach_product_list(self):
        prods: list = []
        asyncio.run(cvescan.fingerprint_cves(Client(), "app.example.com", prods=prods))
        got = {(p.vendor, p.product, p.version) for p in prods}
        self.assertIn(("jquery", "jquery", "3.6.4"), got)
        self.assertIn(("getbootstrap", "bootstrap", "4.6.0"), got)
        self.assertIn(("woocommerce", "woocommerce", "7.4.1"), got)
        self.assertIn(("apache", "tomcat", "9.0.62"), got)
        self.assertTrue(all(p.method == "fingerprint" for p in prods if p.product in ("jquery", "bootstrap")))

    def test_matched_via_combine(self):
        prods = [cvescan.Product("jquery", "jquery", "1.12.4", "", "fingerprint", "x")]
        with mock.patch.object(cvescan.cvedb, "available", lambda: True), \
             mock.patch.object(cvescan.cvedb, "match", lambda *a, **k: [{"cve": "CVE-0000-0001", "id": "x", "severity": "medium"}]), \
             mock.patch.object(cvescan.cvedb, "known", lambda *a, **k: set()):
            out = cvescan.combine([], prods)
        self.assertEqual([f["cve"] for f in out], ["CVE-0000-0001"])


if __name__ == "__main__":
    unittest.main()
