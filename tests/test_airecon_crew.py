"""AI Recon: ügynök-lista (ki dolgozik, min) a naplóból."""
import os
import tempfile
import unittest

from app import db as dbm
from app.airecon import graph as rgraph
from app.airecon.store import Store


class CrewTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        self.s = Store(self.db)
        self.s.create_run("ai-0000000002", "ai-0000000002", ["example.com"], "claude-opus-5-5", 10, {}, "x")

    def tearDown(self):
        self.db.close()
        self.dir.cleanup()

    def ev(self, kind, **p):
        self.s.event("ai-0000000002", kind, {"agent": "main", **p})

    def crew(self):
        return {a["name"]: a for a in rgraph.build(self.s, "ai-0000000002")["agents"]}

    def test_running_tools_workers_and_spend(self):
        self.ev("goal", goal_id=0, text="map")
        self.ev("tool_start", tool="port_scan", intent="scan web", targets=["a.example.com"], n_targets=1)
        self.ev("delegate", to="w1", task="check mail hosts", hosts=2, host_list=["m1", "m2"], budget_usd=1.0,
                model="claude-sonnet-5-5")
        self.ev("cost", agent="w1", usd=0.2)
        self.ev("tool_start", agent="w1", tool="cve_check", intent="cves", targets=["m1"], n_targets=1)
        self.ev("cost", usd=0.5)
        c = self.crew()
        self.assertEqual([r["tool"] for r in c["main"]["running"]], ["port_scan"])
        self.assertEqual(c["w1"]["running"][0]["targets"], ["m1"])
        self.assertEqual((c["main"]["spent_usd"], c["w1"]["spent_usd"]), (0.5, 0.2))
        self.assertEqual(c["w1"]["hosts"], ["m1", "m2"])
        self.ev("tool_call", agent="w1", tool="cve_check", intent="cves", result={})
        self.ev("finding", agent="w1", host="m1", severity="high", title="old")
        self.ev("delegate_done", to="w1", status="done", spent_usd=0.31, report="m1 is old")
        c = self.crew()
        self.assertEqual((c["w1"]["state"], c["w1"]["tools"], c["w1"]["findings"], c["w1"]["spent_usd"]),
                         ("done", 1, 1, 0.31))
        self.assertEqual(c["main"]["state"], "working")
        self.s.update_run("ai-0000000002", status="canceled", finished=5)
        c = self.crew()
        self.assertEqual((c["main"]["state"], c["main"]["running"]), ("done", []))


if __name__ == "__main__":
    unittest.main()
