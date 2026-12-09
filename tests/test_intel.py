"""KEV/EPSS gazdagítás, e-mail-posture bővítés, megtévesztő domainek, favicon-hash, riport-jelölés (nincs hálózat)."""
import asyncio
import base64
import unittest
from unittest import mock

from app import cveintel, enrich, favicon, lookalike, report


class CveIntelTest(unittest.TestCase):
    def test_enrich_sets_kev_and_epss(self):
        async def kev(client):
            return {"CVE-2021-41773": "2021-11-03"}

        async def epss(client, ids):
            for c in ids:
                cveintel._epss[c] = (9e18, {"epss": 0.97, "pct": 0.999} if c == "CVE-2021-41773" else None)
        f1 = {"cve": "CVE-2021-41773 / CVE-2021-42013"}
        f2 = {"cve": "CVE-2099-0001"}
        f3 = {"cve": "—"}
        with mock.patch.object(cveintel, "_load_kev", kev), mock.patch.object(cveintel, "_load_epss", epss):
            n = asyncio.run(cveintel.enrich([f1, f2, f3]))
        self.assertEqual(n, 1)
        self.assertTrue(f1["kev"])
        self.assertEqual(f1["kev_added"], "2021-11-03")
        self.assertEqual(f1["epss"], 0.97)
        self.assertFalse(f2["kev"])
        self.assertNotIn("epss", f2)
        self.assertNotIn("kev", f3)

    def test_report_text(self):
        self.assertEqual(report._cvetxt({"cve": "CVE-1", "kev": True, "epss": 0.5}), " (CVE-1) · KEV · EPSS 50%")
        self.assertEqual(report._cvetxt({"cve": "—"}), "")


class PostureTest(unittest.TestCase):
    def test_new_records(self):
        recs = {("_mta-sts.example.org", "TXT"): ["v=STSv1; id=1"], ("_smtp._tls.example.org", "TXT"): ["v=TLSRPTv1; rua=x"],
                ("example.org", "DS"): ["12345 13 2"], ("example.org", "TXT"): ["v=spf1 -all"]}

        async def q(name, qtype="A", timeout=5.0):
            return 0, recs.get((name, qtype), [])
        with mock.patch.object(enrich.nc, "dns_query", q):
            p = asyncio.run(enrich.domain_posture("example.org"))
        self.assertEqual(p["mta_sts"], "v=STSv1; id=1")
        self.assertTrue(p["tls_rpt"])
        self.assertIsNone(p["bimi"])
        self.assertTrue(p["dnssec"])


class LookalikeTest(unittest.TestCase):
    def test_permutations(self):
        c = dict(lookalike.permutations("example.com"))
        self.assertIn("exmple.com", c)                     # kihagyás
        self.assertIn("exapmle.com", c)                    # csere
        self.assertIn("examp1e.com", c)                    # hasonló karakter
        self.assertIn("example.net", c)                    # TLD-csere
        self.assertNotIn("example.com", c)
        self.assertLessEqual(len(c), lookalike.MAX_CANDIDATES)
        self.assertTrue(all(not d.split(".")[0].startswith("-") for d in c))

    def test_keyword_and_idn_candidates(self):
        """2026-12-09: márkanév + adathalász-kulcsszó és cirill hasonmás (punycode) jelöltek."""
        c = dict(lookalike.permutations("yettel.hu"))
        self.assertEqual(c.get("yettel-login.hu"), "keyword")
        self.assertEqual(c.get("yettel-login.com"), "keyword")       # a kombók .com alatt is
        self.assertEqual(c.get("secure-yettel.hu"), "keyword")
        idn = [d for d, k in c.items() if k == "idn-homoglyph"]
        self.assertTrue(idn and all(d.startswith("xn--") for d in idn))
        self.assertIn("уettel.hu", [lookalike.unicode_of(d) for d in idn])   # cirill у
        self.assertIsNone(lookalike.unicode_of("yettel.hu"))
        kinds = [k for _, k in lookalike.permutations("yettel.hu")]
        self.assertEqual(kinds[0], "tld-swap")                        # a vágás előtt a fontos fajták előre
        self.assertLess(kinds.index("keyword"), kinds.index("omission"))

    def test_scan_marks_idn_unicode(self):
        async def q(name, qtype="A", timeout=5.0):
            return (0, ["1.2.3.4"]) if name.startswith("xn--") and qtype == "A" else (0, [])
        with mock.patch.object(lookalike.nc, "dns_query", q):
            r = asyncio.run(lookalike.scan("yettel.hu"))
        self.assertTrue(r["registered"] and all(x.get("unicode") for x in r["registered"]))

    def test_scan_keeps_registered_only(self):
        async def q(name, qtype="A", timeout=5.0):
            if name == "exmple.com" and qtype == "MX":
                return 0, ["10 mail.exmple.com"]
            return 0, []
        with mock.patch.object(lookalike.nc, "dns_query", q):
            r = asyncio.run(lookalike.scan("example.com"))
        self.assertEqual([x["domain"] for x in r["registered"]], ["exmple.com"])
        self.assertTrue(r["registered"][0]["mx"])


class FaviconTest(unittest.TestCase):
    def test_mmh3_reference_values(self):
        self.assertEqual(favicon.mmh3_32(b"foo"), -156908512)
        self.assertEqual(favicon.mmh3_32(b"hello world"), 1586663183)
        self.assertEqual(favicon.shodan_hash(b"abc"), favicon.mmh3_32(base64.encodebytes(b"abc")))


if __name__ == "__main__":
    unittest.main()
