"""E-mail/DNS posture tartalmi elemzése – hálózat nélkül (hamis DNS-válaszok, example.* nevek)."""
import asyncio
import base64
import unittest
from unittest import mock

from app import enrich, mailposture as mp, report


def _der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def rsa_spki(bits):
    n = (1 << (bits - 1)) | 1
    nb = n.to_bytes((bits + 7) // 8, "big")
    if nb[0] & 0x80:
        nb = b"\x00" + nb
    rsa = _tlv(0x30, _tlv(0x02, nb) + _tlv(0x02, b"\x01\x00\x01"))
    alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    return _tlv(0x30, alg + _tlv(0x03, b"\x00" + rsa))


def dkim_txt(bits, extra=""):
    return "v=DKIM1; k=rsa; " + extra + "p=" + base64.b64encode(rsa_spki(bits)).decode()


def fake_q(recs):
    async def q(name, qtype="A", timeout=5.0):
        return 0, recs.get((name.lower(), qtype), [])

    async def q2(name, qtype):
        return recs.get((name.lower(), qtype), [])
    return q, q2


def run_walk(recs, domain="example.org"):
    _, q2 = fake_q(recs)
    return asyncio.run(mp.spf_walk(domain, q2))


def lv(items, area=None):
    return [i["level"] for i in items if area is None or i["id"] == area]


class SpfTest(unittest.TestCase):
    def test_missing_and_multiple(self):
        self.assertEqual(lv(mp.spf_items(run_walk({}), None)), ["bad"])
        w = run_walk({("example.org", "TXT"): ["v=spf1 -all", "v=spf1 +all"]})
        it = mp.spf_items(w, w["records"][0])
        self.assertEqual(lv(it), ["bad"])
        self.assertIn("2 SPF", it[0]["en"])

    def test_all_qualifiers(self):
        for q, want in (("+all", "bad"), ("?all", "warn"), ("~all", "ok"), ("-all", "ok")):
            w = run_walk({("example.org", "TXT"): [f"v=spf1 ip4:192.0.2.1 {q}"]})
            self.assertEqual(lv(mp.spf_items(w, w["records"][0]))[0], want, q)
        w = run_walk({("example.org", "TXT"): ["v=spf1 ip4:192.0.2.1"]})
        self.assertEqual(lv(mp.spf_items(w, w["records"][0]))[0], "warn")      # nincs all

    def test_ptr_warns(self):
        w = run_walk({("example.org", "TXT"): ["v=spf1 ptr -all"]})
        it = mp.spf_items(w, w["records"][0])
        self.assertIn("warn", lv(it))
        self.assertTrue(w["ptr"])

    def test_include_chain_counts_lookups(self):
        recs = {("example.org", "TXT"): ["v=spf1 include:a.example.net mx -all"],
                ("a.example.net", "TXT"): ["v=spf1 include:b.example.net a ~all"],
                ("b.example.net", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"]}
        w = run_walk(recs)
        self.assertEqual(w["lookups"], 4)                 # include, mx, include, a
        self.assertEqual(w["all"], "-")                   # csak a legfelső all számít
        self.assertEqual(w["chain"], ["a.example.net", "b.example.net"])
        self.assertIn("ok", lv(mp.spf_items(w, w["records"][0])))

    def test_over_limit_is_bad(self):
        recs = {("example.org", "TXT"): ["v=spf1 " + " ".join(f"include:i{i}.example.net" for i in range(11)) + " -all"]}
        for i in range(11):
            recs[(f"i{i}.example.net", "TXT")] = ["v=spf1 ip4:192.0.2.1 -all"]
        w = run_walk(recs)
        self.assertEqual(w["lookups"], 11)
        it = mp.spf_items(w, w["records"][0])
        self.assertIn("bad", lv(it))
        self.assertTrue(any("permerror" in i["en"] for i in it))

    def test_loop_terminates(self):
        recs = {("example.org", "TXT"): ["v=spf1 include:a.example.net -all"],
                ("a.example.net", "TXT"): ["v=spf1 include:example.org -all"]}
        w = run_walk(recs)
        self.assertTrue(w["loop"])
        self.assertIn("bad", lv(mp.spf_items(w, w["records"][0])))

    def test_redirect_takes_all_from_target(self):
        recs = {("example.org", "TXT"): ["v=spf1 redirect=spf.example.net"],
                ("spf.example.net", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"]}
        w = run_walk(recs)
        self.assertEqual(w["all"], "-")
        self.assertEqual(w["lookups"], 1)

    def test_include_without_spf_is_bad(self):
        w = run_walk({("example.org", "TXT"): ["v=spf1 include:none.example.net -all"]})
        self.assertTrue(any("permerror" in i["en"] for i in mp.spf_items(w, w["records"][0])))

    def test_depth_and_query_cap(self):
        recs = {("example.org", "TXT"): ["v=spf1 include:n1.example.net -all"]}
        for i in range(1, 60):
            recs[(f"n{i}.example.net", "TXT")] = [f"v=spf1 include:n{i + 1}.example.net -all"]
        w = run_walk(recs)
        self.assertTrue(w["errors"] or w["truncated"])


class DmarcTest(unittest.TestCase):
    def test_states(self):
        cases = {"v=DMARC1; p=none; rua=mailto:r@example.org": "warn",
                 "v=DMARC1; p=quarantine; pct=25; rua=mailto:r@example.org": "warn",
                 "v=DMARC1; p=reject; rua=mailto:r@example.org": "ok",
                 "v=DMARC1; rua=mailto:r@example.org": "bad"}
        for rec, want in cases.items():
            it, pol = mp.dmarc_items([rec], None, "example.org")
            self.assertEqual(lv(it)[0], want, rec)
        self.assertEqual(mp.dmarc_policy("v=DMARC1; p=reject; pct=50")["state"], "partial")
        self.assertEqual(mp.dmarc_policy("v=DMARC1; p=reject")["state"], "enforced")

    def test_missing_and_multiple(self):
        self.assertEqual(lv(mp.dmarc_items([], None)[0]), ["bad"])
        self.assertEqual(lv(mp.dmarc_items(["v=DMARC1; p=none", "v=DMARC1; p=reject"], None)[0]), ["bad"])

    def test_sp_none_and_no_rua(self):
        it, _ = mp.dmarc_items(["v=DMARC1; p=reject; sp=none"], None, "example.org")
        self.assertTrue(any("sp=none" in i["en"] for i in it))
        self.assertTrue(any("No rua" in i["en"] for i in it))

    def test_alignment_shown(self):
        it, pol = mp.dmarc_items(["v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:r@example.org"], None, "example.org")
        self.assertEqual((pol["adkim"], pol["aspf"]), ("s", "r"))
        self.assertTrue(any("strict" in i["en"] for i in it))

    def test_external_rua_authorization(self):
        rec = "v=DMARC1; p=reject; rua=mailto:r@reports.example.net!10m"
        it, _ = mp.dmarc_items([rec], {"reports.example.net": False}, "example.org")
        self.assertTrue(any("_report._dmarc" in i["en"] for i in it))
        it, _ = mp.dmarc_items([rec], {"reports.example.net": True}, "example.org")
        self.assertFalse(any("_report._dmarc" in i["en"] for i in it))
        # azonos regisztrált domain → nem külső
        it, _ = mp.dmarc_items(["v=DMARC1; p=reject; rua=mailto:r@mail.example.org"], {}, "example.org")
        self.assertFalse(any("_report._dmarc" in i["en"] for i in it))

    def test_bad_rua(self):
        it, _ = mp.dmarc_items(["v=DMARC1; p=reject; rua=mailto:not-an-address"], None, "example.org")
        self.assertTrue(any("Malformed rua" in i["en"] for i in it))


class DkimTest(unittest.TestCase):
    def test_rsa_sizes(self):
        self.assertEqual(mp.rsa_bits(rsa_spki(1024)), 1024)
        self.assertEqual(mp.rsa_bits(rsa_spki(2048)), 2048)
        self.assertEqual(mp.rsa_bits(b"\x30\x03garbage"), None)
        self.assertEqual(mp.rsa_bits(b""), None)

    def test_levels(self):
        it, det = mp.dkim_items({"a": dkim_txt(2048), "b": dkim_txt(1024), "c": dkim_txt(512)}, 21)
        by = {i["en"].split("`")[1]: i["level"] for i in it if "`" in i["en"]}
        self.assertEqual(by, {"a": "ok", "b": "warn", "c": "bad"})
        self.assertEqual([d["bits"] for d in det], [2048, 1024, 512])
        self.assertTrue(any("21 guessable" in i["en"] for i in it))        # a korlát kimondva

    def test_revoked_ed25519_testmode(self):
        ed = "v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(32)).decode()
        it, det = mp.dkim_items({"r": "v=DKIM1; p=", "e": ed, "t": dkim_txt(2048, "t=y; ")}, 5)
        by = {i["en"].split("`")[1]: i["level"] for i in it if "`" in i["en"]}
        self.assertEqual(by["r"], "warn")
        self.assertEqual(by["e"], "ok")
        self.assertTrue(any("test mode" in i["en"] for i in it))
        self.assertTrue(next(d for d in det if d["selector"] == "r")["revoked"])

    def test_none_found_is_info(self):
        it, det = mp.dkim_items({}, 21)
        self.assertEqual(lv(it), ["info"])
        self.assertIn("NOT prove", it[0]["en"])


class StsTest(unittest.TestCase):
    POLICY = "version: STSv1\nmode: enforce\nmx: mail.example.org\nmx: *.mx.example.net\nmax_age: 604800\n"

    def test_parse_and_cover(self):
        p = mp.parse_sts_policy(self.POLICY)
        self.assertEqual((p["mode"], p["max_age"]), ("enforce", 604800))
        self.assertTrue(mp.mx_covered("mail.example.org.", p["mx"]))
        self.assertTrue(mp.mx_covered("a.mx.example.net", p["mx"]))
        self.assertFalse(mp.mx_covered("a.b.mx.example.net", p["mx"]))      # a * egy címke
        self.assertFalse(mp.mx_covered("mx.example.net", p["mx"]))
        self.assertFalse(mp.mx_covered("other.example.org", p["mx"]))

    def test_enforce_ok_and_uncovered_mx(self):
        p = mp.parse_sts_policy(self.POLICY)
        it = mp.sts_items("v=STSv1; id=1", p, None, ["10 mail.example.org."])
        self.assertEqual(set(lv(it)), {"ok"})
        it = mp.sts_items("v=STSv1; id=1", p, None, ["10 mail.example.org.", "20 backup.example.com."])
        self.assertIn("bad", lv(it))
        p2 = dict(p, mode="testing")
        it = mp.sts_items("v=STSv1; id=1", p2, None, ["10 backup.example.com."])
        self.assertNotIn("bad", lv(it))
        self.assertIn("warn", lv(it))

    def test_modes_and_max_age(self):
        for mode, want in (("testing", "warn"), ("none", "warn"), ("bogus", "bad")):
            p = mp.parse_sts_policy(f"version: STSv1\nmode: {mode}\nmx: m.example.org\nmax_age: 604800")
            self.assertEqual(mp.sts_items("v=STSv1; id=1", p, None, ["10 m.example.org"])[0 if mode != "x" else 0]["level"], want)
        p = mp.parse_sts_policy("version: STSv1\nmode: enforce\nmx: m.example.org\nmax_age: 60")
        self.assertTrue(any("max_age=60" in i["en"] for i in mp.sts_items("v=STSv1; id=1", p, None, ["10 m.example.org"])))

    def test_unreachable_policy_and_missing(self):
        it = mp.sts_items("v=STSv1; id=1", None, "HTTP 404", ["10 m.example.org"])
        self.assertEqual(lv(it), ["bad"])
        self.assertEqual(lv(mp.sts_items(None, None, None, ["10 m.example.org"])), ["warn"])
        self.assertEqual(lv(mp.sts_items(None, None, None, [])), ["info"])

    def test_fetch_policy(self):
        async def ok(url):
            self.assertEqual(url, "https://mta-sts.example.org/.well-known/mta-sts.txt")
            return 200, self.POLICY

        async def nf(url):
            return 404, ""

        async def boom(url):
            raise OSError("x")
        self.assertEqual(asyncio.run(mp.fetch_policy("example.org", ok))[0]["mode"], "enforce")
        self.assertEqual(asyncio.run(mp.fetch_policy("example.org", nf)), (None, "HTTP 404"))
        self.assertEqual(asyncio.run(mp.fetch_policy("example.org", boom)), (None, "OSError"))


class TlsRptTest(unittest.TestCase):
    def test_valid_invalid(self):
        it, d = mp.tlsrpt_items(["v=TLSRPTv1; rua=mailto:tls@example.org,https://rpt.example.org/x"], True)
        self.assertEqual(lv(it), ["ok"])
        self.assertEqual(len(d["rua"]), 2)
        for rec in ("v=TLSRPTv1; rua=tls@example.org", "v=TLSRPTv1; rua=mailto:nope", "v=TLSRPTv1; rua=http://x.example.org",
                    "v=TLSRPTv1;"):
            self.assertEqual(lv(mp.tlsrpt_items([rec], True)[0]), ["bad"], rec)
        self.assertEqual(lv(mp.tlsrpt_items([], True)[0]), ["warn"])
        self.assertEqual(lv(mp.tlsrpt_items([], False)[0]), ["info"])


class DnssecTest(unittest.TestCase):
    def test_chain_states(self):
        self.assertEqual(lv(mp.dnssec_items(None, False, True, {13}, set(), [])), ["bad"])      # DS DNSKEY nélkül
        self.assertEqual(lv(mp.dnssec_items(None, True, False, set(), {13}, [])), ["warn"])     # DNSKEY DS nélkül
        self.assertEqual(lv(mp.dnssec_items(None, False, False, set(), set(), [])), ["info"])
        self.assertEqual(lv(mp.dnssec_items(None, True, True, {13}, {13}, ["classical"])), ["ok"])
        self.assertEqual(lv(mp.dnssec_items(None, True, True, {13}, {8}, [])), ["bad"])         # alg-eltérés
        self.assertEqual(lv(mp.dnssec_items(None, True, True, {5}, {5}, ["deprecated"])), ["ok", "warn"])
        self.assertEqual(lv(mp.dnssec_items(None, None, True, set(), set(), [])), ["info"])     # régi scan


class IntegrationTest(unittest.TestCase):
    RECS = {("example.org", "MX"): ["10 mail.example.org."],
            ("example.org", "TXT"): ["v=spf1 include:spf.example.net -all"],
            ("spf.example.net", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; rua=mailto:r@rep.example.net"],
            ("example.org._report._dmarc.rep.example.net", "TXT"): ["v=DMARC1"],
            ("selector1._domainkey.example.org", "TXT"): [dkim_txt(1024)],
            ("_mta-sts.example.org", "TXT"): ["v=STSv1; id=1"],
            ("_smtp._tls.example.org", "TXT"): ["v=TLSRPTv1; rua=mailto:t@example.org"],
            ("example.org", "DS"): ["12345 13 2"]}

    def test_domain_posture_has_mail_block(self):
        q, _ = fake_q(self.RECS)

        async def fetch(url):
            return 200, StsTest.POLICY
        with mock.patch.object(enrich.nc, "dns_query", q), mock.patch.object(mp, "_default_fetch", fetch):
            p = asyncio.run(enrich.domain_posture("example.org"))
        m = p["mail"]
        self.assertEqual(m["spf"]["lookups"], 1)
        self.assertEqual(m["dmarc"]["state"], "enforced")
        self.assertEqual(m["dkim"][0]["bits"], 1024)
        self.assertEqual(m["mta_sts"]["mode"], "enforce")
        self.assertFalse(p["dnskey_present"])
        areas = {i["id"]: [] for i in m["items"]}
        for i in m["items"]:
            areas[i["id"]].append(i["level"])
        self.assertIn("warn", areas["dkim"])           # RSA-1024
        self.assertIn("bad", areas["dnssec"])          # DS DNSKEY nélkül
        self.assertIn("ok", areas["dmarc"])
        # a régi mezők megmaradtak
        self.assertTrue(p["spf_ok"] and p["dmarc_ok"] and p["dkim"] == ["selector1"])

    def test_old_scan_renders_and_report(self):
        old = {"spf": "v=spf1 +all", "spf_ok": True, "dmarc": "v=DMARC1; p=none", "dmarc_ok": True, "dkim": [],
               "mta_sts": None, "tls_rpt": None, "dnssec": False, "mx": ["10 m.example.org"]}
        v = mp.view(old)
        self.assertEqual(v["spf"]["level"], "bad")
        self.assertEqual(v["dmarc"]["level"], "warn")
        self.assertEqual(set(v), set(mp.AREAS))
        lines = report._mail_lines(old, "en")
        self.assertTrue(any(a == "SPF" and l == "bad" for a, l, _ in lines))
        md = report.build_markdown({"domain": "example.org", "posture": old}, [])
        self.assertIn("tartalmi értékelés", md)
        html = report.build_html({"domain": "example.org", "id": "x", "posture": old}, [], "en")
        self.assertIn("lv-bad", html)

    def test_tool_returns_interpreted_policy(self):
        from app.airecon import tools as tl
        q, _ = fake_q(self.RECS)

        async def fetch(url):
            return 200, StsTest.POLICY

        class Scope:
            roots = {"example.org"}

        class Cov:
            domains: dict = {}

            def set_domain(self, d, **kw):
                self.domains.setdefault(d, {}).update(kw)

        class DB:
            def hosts(self, _id):
                return []

        class Ctx:
            scope = Scope()
            cov = Cov()
            db = DB()
            scan_id = "x"
        with mock.patch.object(enrich.nc, "dns_query", q), mock.patch.object(mp, "_default_fetch", fetch):
            r = asyncio.run(tl._email_posture(Ctx(), {"domain": "example.org"}))
            bad = asyncio.run(tl._email_posture(Ctx(), {"domain": "example.net"}))
        self.assertEqual(r["dmarc"]["state"], "enforced")
        self.assertTrue(all(set(f) == {"area", "level", "finding"} for f in r["findings"]))
        self.assertIn("error", bad)
        self.assertIn("dns_email_posture", tl.TOOL_NAMES)


if __name__ == "__main__":
    unittest.main()
