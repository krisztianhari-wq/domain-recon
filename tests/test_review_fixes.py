"""A 2026-12-05-i átnézés javításai: takeover utótag-illesztés, Public Suffix az anonimizálásban, több IP-s szkennelés."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app import enrich
from app.airecon.anon import Anonymizer, base_domain
from app.psl import registrable


class TakeoverMatchTest(unittest.TestCase):
    def test_suffix_only(self):
        self.assertEqual(enrich.takeover_candidate("foo.github.io")[0], "GitHub Pages")
        self.assertEqual(enrich.takeover_candidate("github.io.")[0], "GitHub Pages")
        self.assertIsNone(enrich.takeover_candidate("github.io.attacker.example"))
        self.assertIsNone(enrich.takeover_candidate("notgithub.io"))
        self.assertIsNone(enrich.takeover_candidate("myapp.herokuapp.com.evil.net"))

    def test_s3_website_label(self):
        self.assertEqual(enrich.takeover_candidate("b.s3-website-eu-west-1.amazonaws.com")[0], "AWS S3")
        self.assertEqual(enrich.takeover_candidate("b.s3-website.eu-central-1.amazonaws.com")[0], "AWS S3")
        self.assertIsNone(enrich.takeover_candidate("s3-website.attacker.example"))


class PublicSuffixTest(unittest.TestCase):
    def test_registrable(self):
        self.assertEqual(registrable("api.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable("example.co.uk"), "example.co.uk")
        self.assertEqual(registrable("www.example.com"), "example.com")
        self.assertEqual(registrable("a.b.example.com.au."), "example.com.au")
        self.assertEqual(registrable("shop.cegnev.co.hu"), "cegnev.co.hu")
        self.assertEqual(base_domain("x.example.co.uk"), "example.co.uk")

    def test_anon_masks_brand_not_suffix(self):
        a = Anonymizer(["shop.examplecorp.co.uk"])
        out = a.out("api.examplecorp.co.uk and other.co.uk, Examplecorp Ltd")
        self.assertIn("api.org1.anon", out)
        self.assertIn("other.co.uk", out)          # más szervezet co.uk-ja nem maszkolódik
        self.assertNotIn("examplecorp", out.lower())
        self.assertEqual(a.back(out), "api.examplecorp.co.uk and other.co.uk, examplecorp Ltd")


class MultiIpScanTest(unittest.TestCase):
    def test_scan_ips_mixes_families_and_caps(self):
        ips = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1", "2001:db8::2"]
        self.assertEqual(eng.scan_ips(ips), ["192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2"])
        self.assertEqual(eng.scan_ips(["192.0.2.1", "192.0.2.1"]), ["192.0.2.1"])

    def test_every_ip_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            db = dbm.DB(os.path.join(d, "t.db"))
            self.addCleanup(db.close)
            e = eng.Engine(db, "s", "example.com", {"active": True})
            open_by_ip = {"192.0.2.1": [443], "2001:db8::1": [22, 443]}
            scanned = []

            async def scan_ip(ip):
                scanned.append(ip)
                return open_by_ip.get(ip, [])

            async def fingerprint(host, ip, port, timeout=6.0):
                return {"port": port, "fp_ip": ip}

            with mock.patch.object(e, "_scan_ip", scan_ip), mock.patch.object(eng.fp, "fingerprint", fingerprint):
                out = asyncio.run(e._scan_host("h.example.com", ["192.0.2.1", "2001:db8::1"]))
        self.assertEqual(scanned, ["192.0.2.1", "2001:db8::1"])
        by = {p["port"]: p for p in out}
        self.assertEqual(by[22]["ip"], "2001:db8::1")              # csak IPv6-on nyitott port sem vész el
        self.assertEqual(by[443]["ips"], ["192.0.2.1", "2001:db8::1"])


class FollowUpTest(unittest.TestCase):
    def test_vulncheck_own_domain_uses_psl(self):
        from app import vulncheck
        self.assertEqual(vulncheck._base_domain("api.example.co.uk:8443"), "example.co.uk")
        self.assertEqual(vulncheck._base_domain("www.example.com"), "example.com")

    def test_brand_replaced_only_as_word(self):
        a = Anonymizer(["bank.example"])
        out = a.out("Bank Zrt, bank-prod bucket, bank_backup, databank, bankruptcy, bank2")
        self.assertEqual(out, "ORG1 Zrt, ORG1-prod bucket, ORG1_backup, databank, bankruptcy, bank2")

    def test_svc_probe_uses_ip_with_open_port(self):
        with tempfile.TemporaryDirectory() as d:
            db = dbm.DB(os.path.join(d, "t.db"))
            self.addCleanup(db.close)
            e = eng.Engine(db, "s", "example.com", {})
            got = []

            async def probe(client, host, ip, ports, timeout=6.0):
                got.append(ip)
                return []
            h = {"ips": ["192.0.2.1", "2001:db8::1"], "ports": [{"port": 4000, "ip": "2001:db8::1"}]}
            with mock.patch.object(eng.probe_services, "probe_host", probe):
                asyncio.run(e._svc_host(None, "h.example.com", h))
                asyncio.run(e._svc_host(None, "h.example.com", {"ips": ["192.0.2.1"]}))
        self.assertEqual(got, ["2001:db8::1", "192.0.2.1"])


if __name__ == "__main__":
    unittest.main()
