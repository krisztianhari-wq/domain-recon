"""Domain-metaadatok (security.txt, RDAP, CAA/DANE, SaaS) – hálózat nélkül, example.* nevekkel és kézzel épített válaszokkal."""
import asyncio
import unittest
from datetime import datetime, timezone

from app import domainmeta as dm, report
from tests.test_mailposture import _tlv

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


def fake_cert(org):
    def atv(oid, val):
        return _tlv(0x31, _tlv(0x30, _tlv(0x06, oid) + _tlv(0x0C, val.encode())))
    issuer = _tlv(0x30, atv(bytes.fromhex("550406"), "US") + atv(bytes.fromhex("55040a"), org) + atv(bytes.fromhex("550403"), "R3"))
    tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01") + _tlv(0x30, _tlv(0x06, b"\x2a")) + issuer + _tlv(0x30, b""))
    return _tlv(0x30, tbs + _tlv(0x30, _tlv(0x06, b"\x2a")) + _tlv(0x03, b"\x00"))


class CaaDaneTest(unittest.TestCase):
    def test_parse_caa(self):
        c = dm.parse_caa(["issue letsencrypt.org; validationmethods=dns-01", "issuewild ;", "iodef mailto:sec@example.org", "issue digicert.com"])
        self.assertEqual(c["issue"], ["letsencrypt.org", "digicert.com"])
        self.assertEqual(c["issuewild"], [""])
        it = dm.caa_items(c, None)
        self.assertTrue(any("forbids" in i["en"] for i in it))
        self.assertTrue(any(i["id"] == "caa" and i["level"] == "ok" and "iodef" in i["en"] for i in it))

    def test_no_caa(self):
        self.assertEqual(levels(dm.caa_items(None, None)), ["warn"])

    def test_issuer_match(self):
        c = dm.parse_caa(["issue letsencrypt.org"])
        self.assertTrue(any(i["level"] == "ok" and "allowed by CAA" in i["en"] for i in dm.caa_items(c, "Let's Encrypt")))
        self.assertTrue(any(i["level"] == "warn" and "NOT" in i["en"] for i in dm.caa_items(c, "DigiCert Inc")))
        c2 = dm.parse_caa(["issue ca.example.net"])
        self.assertTrue(any("undecidable" in i["en"] for i in dm.caa_items(c2, "Whoever")))

    def test_cert_issuer_der(self):
        self.assertEqual(dm.cert_issuer_from_der(fake_cert("Let's Encrypt")), "Let's Encrypt")
        self.assertIsNone(dm.cert_issuer_from_der(b"\x30\x03\x01"))

    def test_dane(self):
        h = "a" * 64
        it = dm.dane_items({"mx.example.org": [f"3 1 1 {h}"], "mx2.example.org": []}, True, True, "example.org")
        self.assertEqual(levels(it), ["ok"])
        it = dm.dane_items({"mx.example.org": [f"1 1 1 {h}", "3 1 1 abcd"]}, True, False, "example.org")
        self.assertEqual(levels(it).count("warn"), 3)
        self.assertEqual(levels(dm.dane_items({"mx.example.org": []}, True, None, "example.org")), ["info"])
        self.assertEqual(dm.dane_items({}, False, None, "example.org"), [])

    def test_analyze_dns(self):
        h = "b" * 64
        recs = {("_25._tcp.mx.example.org", "TLSA"): [f"3 1 1 {h}"]}

        async def q(name, qt):
            return recs.get((name, qt), [])
        m = asyncio.run(dm.analyze("example.org", q, mx=["10 mx.example.org."], caa=["issue letsencrypt.org"],
                                   dnssec=True, issuer="Let's Encrypt", fetch=fetcher({}), rdap_fetch=fetcher({})))
        self.assertEqual(m["dane"]["mx.example.org"], [f"3 1 1 {h}"])
        self.assertEqual(m["caa"]["site_issuer"], "Let's Encrypt")
        self.assertIn("caa", {i["id"] for i in m["items"]})


class SaasTest(unittest.TestCase):
    def go(self, recs, mx, fetch):
        async def q(name, qt):
            return recs.get((name, qt), [])
        return asyncio.run(dm.saas_signals("example.org", q, mx, fetch=fetch))

    def test_m365_google_okta(self):
        tid = "11111111-2222-3333-4444-555555555555"
        table = {"https://login.microsoftonline.com/getuserrealm.srf?login=user@example.org&json=1":
                 (200, '{"NameSpaceType":"Federated","AuthURL":"https://sts.example.org/adfs/ls/"}'),
                 "https://login.microsoftonline.com/example.org/v2.0/.well-known/openid-configuration":
                 (200, '{"issuer":"https://login.microsoftonline.com/%s/v2.0"}' % tid)}
        recs = {("example.org", "TXT"): ["MS=ms12345678", "google-site-verification=abc"],
                ("autodiscover.example.org", "CNAME"): ["autodiscover.outlook.com"],
                ("login.example.org", "CNAME"): ["acme.okta.com."],
                ("sso.example.org", "CNAME"): ["acme.eu.auth0.com."]}
        s = self.go(recs, ["0 example-org.mail.protection.outlook.com."], fetcher(table))
        self.assertEqual(s["m365"]["tenant_id"], tid)
        self.assertEqual(s["m365"]["federation_host"], "sts.example.org")
        self.assertEqual(len(s["m365"]["signals"]), 5)
        self.assertFalse(s["google"]["mx"])
        self.assertIn("okta", s)
        self.assertIn("auth0", s)
        it = dm.saas_items(s)
        self.assertEqual(set(levels(it)), {"info"})
        self.assertTrue(any("not necessarily Workspace" in i["en"] for i in it))

    def test_google_mx_and_none(self):
        s = self.go({}, ["1 aspmx.l.google.com."], fetcher({}))
        self.assertTrue(s["google"]["mx"])
        self.assertNotIn("m365", s)
        s = self.go({}, [], fetcher({}))
        self.assertEqual(s, {})
        self.assertIn("No Microsoft 365", dm.saas_items(s)[0]["en"])

    def test_unmanaged_realm_is_not_m365(self):
        table = {"https://login.microsoftonline.com/getuserrealm.srf?login=user@example.org&json=1": (200, '{"NameSpaceType":"Unknown"}')}
        self.assertNotIn("m365", self.go({}, [], fetcher(table)))


if __name__ == "__main__":
    unittest.main()
