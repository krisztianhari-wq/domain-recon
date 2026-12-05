"""AI Recon 7. fázis: pontozás, eszkalációs létra, feladatnapló, keret-tartalék / lefedettségi söprés, leállás
(álkliens, csonkolt eszközök, nincs hálózat; csak example.com / 192.0.2.x)."""
import asyncio
import unittest
from unittest import mock

from app.airecon import coverage as cov
from app.airecon import harness as hz
from app.airecon import scope as sc
from app.airecon import tools as tl
from tests.test_airecon import OVH, _Env, _host


def run(coro):
    return asyncio.run(coro)


async def _noop(*a, **k):
    return None


class LadderTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()
        self.ctx = self.env.ctx
        p = mock.patch.object(sc.Scope, "load_ns", _noop)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.env.close)
        # közös IP-n osztozó idegen név: csak együttes előfordulás (shared_ip)
        self.env.db.upsert_host("s1", "tenant.example.net", _host("tenant", OVH, found_by="x"))
        # bizonyíték nélküli nyom
        self.env.db.upsert_host("s1", "lead.example.org", _host("lead", {"ip": "192.0.2.55", "asn": "64500", "org": "X"},
                                                                 found_by="shop.example.com"))

    def gate(self, hosts, tool, **a):
        return run(tl._gate(self.ctx, hosts, tool, {"profile": "service", **a}))

    def test_levels(self):
        self.assertEqual(hz.tool_level("cve_check"), hz.L_READ)
        self.assertEqual(hz.tool_level("port_scan", {"profile": "service"}), hz.L_SERVICE)
        self.assertEqual(hz.tool_level("port_scan", {"profile": "full"}), hz.L_DEEP)
        self.assertIsNone(hz.tool_level("dns_probe"))

    def test_owned_host_may_scan(self):
        ok, sk = self.gate(["shop.example.com"], "port_scan")
        self.assertEqual((ok, sk), (["shop.example.com"], []))

    def test_third_party_cooccurrence_is_passive_only(self):
        for tool in ("port_scan", "cve_check", "exposed_tools", "content_discovery"):
            ok, sk = self.gate(["tenant.example.net"], tool)
            self.assertEqual(ok, [], tool)
            self.assertIn("escalation ladder", sk[0]["reason"])
            self.assertTrue(sk[0]["reason"].startswith("scope"))     # → skipped_rule a lefedettségi mátrixban

    def test_unconfirmed_lead_reaches_service_but_not_deep(self):
        ok, _ = self.gate(["lead.example.org"], "port_scan")
        self.assertEqual(ok, ["lead.example.org"])                    # Krisz döntése: fut, jelölve
        ok, sk = self.gate(["lead.example.org", "shop.example.com"], "port_scan", profile="full")
        self.assertEqual(ok, [])                                      # allow_full nélkül még a bizonyított sem
        self.ctx.opts["allow_full"] = True
        ok, sk = self.gate(["lead.example.org", "shop.example.com"], "port_scan", profile="full")
        self.assertEqual(ok, ["shop.example.com"])
        self.assertIn("deep level", sk[0]["reason"])

    def test_tool_marks_skip_rule(self):
        async def fake_active(self_, hosts=None, ip_allowed=None):
            return None
        with mock.patch("app.engine.Engine.run_active", fake_active), mock.patch("app.engine.Engine.run_cve", fake_active):
            r = run(tl.run_tool(self.ctx, "port_scan", {"intent": "t", "goal_id": 0, "hosts": ["tenant.example.net"],
                                                         "profile": "service"}))
        self.assertIn("escalation ladder", r["skipped"][0]["reason"])
        m = self.ctx.cov.live(self.env.db.hosts("s1"))
        row = {r["host"]: r for r in m["rows"]}["tenant.example.net"]
        self.assertEqual(row["cells"]["portscan"], cov.SKIP_RULE)


if __name__ == "__main__":
    unittest.main()
