"""Domain-metaadatok (security.txt, RDAP, CAA/DANE, SaaS) – hálózat nélkül, example.* nevekkel és kézzel épített válaszokkal."""
import asyncio
import unittest
from datetime import datetime, timezone

from app import domainmeta as dm, report

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
GOOD = ("Contact: mailto:security@example.org\nExpires: 2027-06-01T00:00:00Z\nPolicy: https://example.org/policy\n"
        "Encryption: https://example.org/key.asc\n")


def fetcher(table):
    async def f(url):
        if url in table:
            st, text = table[url]
            return st, text, url
        raise OSError("nincs")
    return f


def levels(items, area=None):
    return [i["level"] for i in items if area is None or i["id"] == area]


class SecurityTxtTest(unittest.TestCase):
    def run_one(self, table, host="example.org"):
        return asyncio.run(dm.fetch_security_txt(host, fetcher(table)))

    def test_good(self):
        r = self.run_one({"https://example.org/.well-known/security.txt": (200, GOOD)})
        self.assertTrue(r["found"] and r["https"])
        it = dm.sectxt_items("example.org", r, NOW)
        self.assertNotIn("bad", levels(it))
        self.assertNotIn("warn", levels(it))

    def test_expired_and_missing_contact(self):
        txt = "Expires: 2025-01-01T00:00:00Z\n"
        r = dm.sectxt_items("h", {"found": True, "https": True, "location": "well-known", "parsed": dm.parse_security_txt(txt + "Contact: x\n")}, NOW)
        self.assertTrue(any("lejárt" in i["hu"] for i in r))
        r = dm.sectxt_items("h", {"found": True, "https": True, "location": "well-known",
                                  "parsed": dm.parse_security_txt("Expires: 2027-01-01T00:00:00Z\n")}, NOW)
        self.assertTrue(any("Contact" in i["en"] and i["level"] == "bad" for i in r))

    def test_no_expires_and_far_expires(self):
        p = lambda t: {"found": True, "https": True, "location": "well-known", "parsed": dm.parse_security_txt(t)}
        r = dm.sectxt_items("h", p("Contact: mailto:a@example.org\n"), NOW)
        self.assertTrue(any("Expires" in i["en"] and i["level"] == "bad" for i in r))
        r = dm.sectxt_items("h", p("Contact: mailto:a@example.org\nExpires: 2030-01-01T00:00:00Z\n"), NOW)
        self.assertTrue(any("year" in i["en"] and i["level"] == "warn" for i in r))

    def test_http_only_and_root_fallback_and_html(self):
        r = self.run_one({"http://example.org/.well-known/security.txt": (200, GOOD)})
        self.assertTrue(r["found"] and not r["https"])
        self.assertIn("bad", levels(dm.sectxt_items("example.org", r, NOW)))
        r = self.run_one({"https://example.org/security.txt": (200, GOOD)})
        self.assertEqual(r["location"], "root")
        r = self.run_one({"https://example.org/.well-known/security.txt": (200, "<!doctype html><html>Contact: x</html>")})
        self.assertFalse(r["found"])

    def test_pgp(self):
        signed = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + GOOD + "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n"
        r = {"found": True, "https": True, "location": "well-known", "parsed": dm.parse_security_txt(signed)}
        self.assertTrue(r["parsed"]["signed"] and r["parsed"]["fields"]["contact"] == ["mailto:security@example.org"])
        self.assertTrue(any("PGP" in i["en"] for i in dm.sectxt_items("h", r, NOW)))

    def test_analyze_and_report(self):
        f = fetcher({"https://example.org/.well-known/security.txt": (200, GOOD)})
        m = asyncio.run(dm.analyze("example.org", None, fetch=f))
        self.assertIn("example.org", m["security_txt"])
        self.assertIsNone(m["security_txt"]["www.example.org"])
        lines = report._meta_lines({"meta": m}, "en")
        self.assertTrue(lines and lines[0][0] == "security.txt")
        self.assertEqual(report._meta_lines({}, "en"), [])


RDAP_JSON = ('{"events":[{"eventAction":"registration","eventDate":"2015-03-01T00:00:00Z"},'
             '{"eventAction":"expiration","eventDate":"%s"}],"status":["client transfer prohibited","active"],'
             '"nameservers":[{"ldhName":"NS1.EXAMPLE.NET"},{"ldhName":"ns2.example.net"}],'
             '"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar Inc."]]]}]}')


class RdapTest(unittest.TestCase):
    def lookup(self, status, text):
        async def f(url):
            return status, text, url
        return asyncio.run(dm.rdap("www.example.org", f))

    def test_parse_and_ok(self):
        r = self.lookup(200, RDAP_JSON % "2028-01-01T00:00:00Z")
        self.assertTrue(r["available"])
        self.assertEqual(r["registrar"], "Example Registrar Inc.")
        self.assertEqual(r["ns"], ["ns1.example.net", "ns2.example.net"])
        it = dm.registration_items(r, NOW)
        self.assertEqual(levels(it), ["ok", "info", "info", "info"])

    def test_expiry_warning_and_expired(self):
        r = self.lookup(200, RDAP_JSON % "2027-01-20T00:00:00Z")
        self.assertIn("warn", levels(dm.registration_items(r, NOW)))
        r = self.lookup(200, RDAP_JSON % "2026-01-01T00:00:00Z")
        self.assertIn("bad", levels(dm.registration_items(r, NOW)))

    def test_no_transfer_lock(self):
        r = self.lookup(200, '{"status":["active"],"events":[]}')
        it = dm.registration_items(r, NOW)
        self.assertTrue(any("transfer lock" in i["en"] for i in it))

    def test_unavailable_is_not_error(self):
        r = self.lookup(404, "")
        self.assertFalse(r["available"])
        self.assertNotIn("error", r)
        it = dm.registration_items(r, NOW)
        self.assertEqual(levels(it), ["info"])
        self.assertIn("not an error", it[0]["en"])
        self.assertEqual(self.lookup(200, "<html>")["error"], "invalid JSON")


if __name__ == "__main__":
    unittest.main()
