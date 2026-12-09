"""Hatókör-szennyeződés javítása (2026-12-09, cetinbg.bg): Regzone-szerű közös DNS, átvétel-szűrés,
Brandefense-import szűrés és a „tiszta futás” kapcsoló. Hálózat nélkül."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app.airecon import run as rn
from app.airecon.scope import ACTIVE, APPROVAL, Scope
from app.airecon.store import Store


class SharedDnsTest(unittest.TestCase):
    def test_registrar_dns_is_not_proof(self):
        s = Scope(["cetinbg.bg"])
        s.ns = {"cetinbg.bg": {"ns1.regzone.cz", "ns1.regzone.de"}, "cetin.hu": {"ns1.regzone.cz"},
                "own-brand.com": {"ns1.own-brand.com"}, "x-own.com": {"ns1.own-brand.com"}}
        self.assertEqual(s._own_ns(), set())                  # a Regzone nem tulajdon-bizonyíték
        for ns in ("ns1.regzone.cz", "ns.active24.com", "ns.wedos.cz", "ns.forpsi.com", "ns1.websupport.sk",
                   "ns.rackhost.hu"):
            s.ns = {"cetinbg.bg": {ns}}
            self.assertEqual(s._own_ns(), set(), ns)
        out = s.decide_all([{"host": "www.cetin.hu", "found_by": "x", "ips": []}])
        self.assertEqual(out["www.cetin.hu"][0], APPROVAL)
        self.assertNotIn("shared_ns", out["www.cetin.hu"][1])

    def test_own_ns_still_counts(self):
        s = Scope(["a-brand.com"])
        s.ns = {"a-brand.com": {"ns1.a-brand.com"}, "b-brand.com": {"ns1.a-brand.com"}}
        out = s.decide_all([{"host": "b-brand.com", "found_by": "x", "ips": []}])
        self.assertEqual(out["b-brand.com"], (ACTIVE, ["shared_ns"]))


class CarryOverTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.db = dbm.DB(os.path.join(self.d.name, "t.db"))
        self.addCleanup(self.db.close)
        self.st = Store(self.db)

    def _prev(self):
        self.db.create_scan("ai-0000000p01", "cetinbg.bg", {})
        self.db.set_status("ai-0000000p01", "done")
        self.st.create_run("ai-0000000p01", "ai-0000000p01", ["cetinbg.bg"], "m", 1, {}, "x")
        self.st.update_run("ai-0000000p01", status="done", snapshot={})
        for h, prov in (("www.cetinbg.bg", ["seed_domain"]), ("www.cetin.hu", ["import"]),
                        ("a.cetin.rs", ["shared_ns"]), ("x.cetin.hu", ["previous_run"]),
                        ("san.other.com", ["ct_san"]), ("net.other.com", ["org_prefix"]),
                        ("cl.other.com", ["classic_scan"]),
                        ("ns2.cetin.rs", ["shared_ns", "org_prefix"])):   # 2026-12-09, cetin.hu-futás
            self.db.upsert_host("ai-0000000p01", h, {"alive": True, "provenance": prov, "scope": ACTIVE})
        self.db.create_scan("ai-0000000p02", "cetinbg.bg", {})
        self.st.create_run("ai-0000000p02", "ai-0000000p02", ["cetinbg.bg"], "m", 1, {}, "x")

    def test_only_in_scope_carried(self):
        self._prev()
        calls = []

        class Eng:
            async def add_hosts(self, hosts, ips=(), extra=None):
                calls.append(sorted(hosts))
                return {"added": hosts}

        txt = asyncio.run(rn._carry_over(self.db, self.st, "ai-0000000p02", Eng()))
        got = [h for c in calls for h in c]
        self.assertEqual(sorted(got), ["cl.other.com", "san.other.com", "www.cetinbg.bg"])
        self.assertNotIn("cetin.hu", txt)
        self.assertNotIn("cetin.rs", txt)   # az org_prefix futásonkénti mérés, nem öröklődik

    def test_clean_run_skips_carry_over_and_diff(self):
        from app import engine as eng
        from tests.test_airecon_agent import FakeClient, _none, resp, use
        for x in (mock.patch.object(eng.enrich, "reverse_dns", _none), mock.patch.object(eng.enrich, "asn_lookup", _none),
                  mock.patch.object(rn, "_carry_over", side_effect=AssertionError("must not run"))):
            x.start()
            self.addCleanup(x.stop)
        self.db.create_scan("ai-0000000p00", "8.8.8.8", {})
        self.st.create_run("ai-0000000p00", "ai-0000000p00", ["8.8.8.8"], "m", 1, {}, "x")
        self.st.update_run("ai-0000000p00", status="done", snapshot={"8.8.8.8": {"alive": True}})
        client = FakeClient([resp([use(1, "finish", reason="done")]), resp([], stop="end_turn")])
        run_id, _ = asyncio.run(rn.start(self.db, ["8.8.8.8"], client=client, baseline=False, anon=False, clean=True))
        r = self.st.get_run(run_id)
        self.assertTrue(r["opts"]["clean"])
        self.assertIsNone(r.get("prev_run"))
        self.assertIsNone(r.get("diff"))


class BrandefenseScopeTest(unittest.TestCase):
    def test_only_seed_domain_names_added(self):
        events, calls = [], []

        class St:
            def event(self, run_id, kind, payload):
                events.append(payload)

        class Eng:
            async def add_hosts(self, hosts, ips=(), extra=None):
                calls.append(sorted(hosts))
                return {"added": hosts}

        async def fake(domains):
            return {"hosts": [{"host": "www.cetinbg.bg"}, {"host": "www.cetin.hu"}, {"host": "x.cetin.rs"}],
                    "foreign_domains": 1}

        with mock.patch.object(rn.brandefense, "enabled", lambda: True), \
                mock.patch.object(rn.brandefense, "asset_hosts", fake):
            txt = asyncio.run(rn._brandefense(St(), "ai-x", Eng(), ["cetinbg.bg"]))
        self.assertEqual(calls, [["www.cetinbg.bg"]])
        self.assertNotIn("cetin.hu", txt)
        self.assertIn("out-of-scope", events[0]["text"])


if __name__ == "__main__":
    unittest.main()
