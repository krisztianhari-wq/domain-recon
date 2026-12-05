"""AI Recon hatókör-kapu (2026-12-05, Krisz döntése): eredet + döntés hostonként, a kód kényszeríti ki.
active_allowed: seed regisztrált domainje vagy tulajdon-bizonyíték; manual_approval_required: fut, de jelölve;
passive_only: lookalike – aktív ellenőrzés nem mehet rá."""
import asyncio
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from app.airecon import tools as rtools
from app.airecon.scope import ACTIVE, APPROVAL, PASSIVE, Scope


def H(host, **kw):
    return {"host": host, "alive": True, **kw}


class DecideTest(unittest.TestCase):
    def setUp(self):
        self.s = Scope(["shop.example.co.uk", "192.0.2.10"])

    def d(self, hosts):
        return self.s.decide_all(hosts)

    def test_seed_and_registrable_domain(self):
        r = self.d([H("shop.example.co.uk"), H("www.example.co.uk"), H("192.0.2.10", ips=["192.0.2.10"]),
                    H("other.co.uk", found_by="www.example.co.uk")])
        self.assertEqual(r["shop.example.co.uk"], (ACTIVE, ["seed"]))
        self.assertEqual(r["www.example.co.uk"], (ACTIVE, ["seed_domain"]))
        self.assertEqual(r["192.0.2.10"], (ACTIVE, ["seed"]))
        self.assertEqual(r["other.co.uk"], (APPROVAL, ["lead:www.example.co.uk"]))   # fut, de jelölve

    def test_injected_or_hallucinated_name_is_marked(self):
        r = self.d([H("attacker.example", found_by="www.example.co.uk")])
        self.assertEqual(r["attacker.example"][0], APPROVAL)

    def test_ownership_evidence(self):
        self.s.ns = {"example.co.uk": {"ns1.example-dns.net", "ns1.cloudflare.com"},
                     "brand-ns.com": {"ns1.example-dns.net"}, "cf-only.com": {"ns1.cloudflare.com"}}
        self.s.add_org_prefixes(["203.0.113.0/24"])
        cert = {"port": 443, "tls": {"sans": ["www.example.co.uk", "example-brand.com", "*.cdn-brand.net"]}}
        hosts = [H("www.example.co.uk", ips=["198.51.100.7"], ports=[cert]),
                 H("example-brand.com", found_by="www.example.co.uk"),
                 H("img.cdn-brand.net", found_by="x"),
                 H("deep.img.cdn-brand.net", found_by="x"),
                 H("brand-ns.com", found_by="x"),
                 H("cf-only.com", found_by="x"),
                 H("old.example.org", found_by="previous_run"),
                 H("bd.example.net", found_by="brandefense"),
                 H("203.0.113.5", ips=["203.0.113.5"], found_by="x"),
                 H("sameip.example.net", ips=["198.51.100.7"], found_by="x")]
        r = self.d(hosts)
        self.assertEqual(r["example-brand.com"], (ACTIVE, ["ct_san"]))
        self.assertEqual(r["img.cdn-brand.net"], (ACTIVE, ["ct_san"]))
        self.assertEqual(r["deep.img.cdn-brand.net"][0], APPROVAL)   # a wildcard csak egy szintet fed
        self.assertEqual(r["brand-ns.com"], (ACTIVE, ["shared_ns"]))
        self.assertEqual(r["cf-only.com"][0], APPROVAL)               # közös Cloudflare-NS nem bizonyíték
        self.assertEqual(r["old.example.org"], (ACTIVE, ["previous_run"]))
        self.assertEqual(r["bd.example.net"], (ACTIVE, ["import"]))
        self.assertEqual(r["203.0.113.5"], (ACTIVE, ["org_prefix"]))
        self.assertEqual(r["sameip.example.net"], (ACTIVE, ["shared_ip"]))

    def test_shared_cdn_ip_is_not_evidence(self):
        cdn = [{"ip": "104.16.0.1", "asn": "13335", "org": "Cloudflare"}]
        r = self.d([H("www.example.co.uk", ips=["104.16.0.1"], ips_info=cdn),
                    H("stranger.com", ips=["104.16.0.1"], ips_info=cdn, found_by="x")])
        self.assertEqual(r["stranger.com"][0], APPROVAL)

    def test_lookalike_is_passive(self):
        self.s.lookalikes.add("examp1e.co.uk")
        r = self.d([H("www.examp1e.co.uk", found_by="seed"), H("examp1e.co.uk", found_by="previous_run"),
                    H("x.example.net", found_by="lookalike")])
        self.assertEqual(r["www.examp1e.co.uk"], (PASSIVE, ["lookalike"]))
        self.assertEqual(r["examp1e.co.uk"][0], PASSIVE)            # a korábbi futás sem teszi aktívvá
        self.assertEqual(r["x.example.net"], (PASSIVE, ["lookalike"]))


class GateTest(unittest.TestCase):
    def test_active_tools_skip_passive_only_and_store_provenance(self):
        inv = [H("www.example.com", found_by="seed"), H("examp1e.com", found_by="www.example.com"),
               H("lead.example.org", found_by="www.example.com")]
        saved, ran = {}, []

        class Eng:
            async def run_cve(self, hosts=None):
                ran.extend(hosts)

        def upd(scan_id, host, fields):
            saved[host] = fields
            next(h for h in inv if h["host"] == host).update(fields)

        scope = Scope(["example.com"])
        scope.lookalikes.add("examp1e.com")
        ctx = NS(db=NS(hosts=lambda sid: inv, update_host_fields=upd, get_scan=lambda sid: {}), scan_id="s",
                 scope=scope, engine=lambda **k: Eng(), opts={})

        async def no_ns(self, domains, limit=200):
            return None
        with mock.patch.object(Scope, "load_ns", no_ns):
            res = asyncio.run(rtools.run_tool(ctx, "cve_check", {"intent": "x", "goal_id": 0,
                                                                 "hosts": [h["host"] for h in inv]}))
        self.assertEqual(ran, ["www.example.com", "lead.example.org"])
        self.assertIn("passive_only", next(s["reason"] for s in res["skipped"] if s["target"] == "examp1e.com"))
        self.assertEqual(saved["lead.example.org"], {"scope": APPROVAL, "provenance": ["lead:www.example.com"]})
        self.assertEqual(rtools._row(inv[1])["scope"], PASSIVE)


class ReportTest(unittest.TestCase):
    def test_pdf_shows_provenance(self):
        from app import aipdf
        from app.airecon import tools as rt
        hosts = [H("www.example.com", scope=ACTIVE, provenance=["seed_domain"]),
                 H("lead.example.org", scope=APPROVAL, provenance=["lead:www.example.com"]),
                 H("examp1e.com", scope=PASSIVE, provenance=["lookalike"])]
        L = aipdf.L10N["en"]
        self.assertEqual(aipdf.scope_note(rt._row(hosts[0]), L), ("", "provenance: seed_domain"))
        self.assertEqual(aipdf.scope_note(rt._row(hosts[1]), L)[1],
                         "review: no ownership evidence · provenance: lead:www.example.com")
        self.assertEqual(aipdf.scope_note(rt._row(hosts[2]), L)[0], "passive only (lookalike)")
        pdf = aipdf.build({"id": "ai-1", "domain": "example.com", "ai": {"status": "done", "summary": "x"}},
                          hosts, lang="en")
        self.assertTrue(pdf.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
