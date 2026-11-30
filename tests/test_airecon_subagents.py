"""AI Recon alagensek: küszöb, párhuzamos delegálás, host-foglalás, közös keret, gráf (álkliens, nincs hálózat)."""
import asyncio
import copy
import os
import tempfile
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from app import db as dbm
from app.airecon import agent as ag
from app.airecon import graph
from app.airecon import scope as sc
from app.airecon import tools as tl
from app.airecon.store import Store
from tests.test_airecon_agent import resp, text, use


class RoutedClient:
    """Modell szerint külön forgatókönyv a tervezőnek és az alagenseknek (az alagensek párhuzamosan hívnak)."""

    def __init__(self, main_script, worker_script):
        self.scripts = {ag.DEFAULT_MODEL: list(main_script), ag.SUBAGENT_MODEL: list(worker_script)}
        self.calls = []
        self.beta = NS(messages=NS(create=self._create))

    async def _create(self, **kw):
        self.calls.append({"model": kw["model"], "tools": [t["name"] for t in kw["tools"]],
                           "messages": copy.deepcopy(kw["messages"])})
        await asyncio.sleep(0.05)                 # hogy a párhuzamos alagensek valóban átfedjenek
        return self.scripts[kw["model"]].pop(0)


class SubAgentTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        self.db.create_scan("r", "example.com", {})
        self.store = Store(self.db)
        self.store.create_run("r", "r", ["example.com"], ag.DEFAULT_MODEL, 10, {}, "x")
        self.ctx = tl.ToolContext(self.db, "r", sc.Scope(["example.com"]))
        p = mock.patch.object(ag, "FINISH_PUSHBACKS", 0)    # itt nem a korai zárás tiltását mérjük
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        self.db.close()
        self.dir.cleanup()

    def hosts(self, n):
        for i in range(n):
            self.db.upsert_host("r", f"h{i}.example.com", {"ips": [f"192.0.2.{i + 1}"], "alive": True, "ports": []})

    def run_agent(self, client):
        a = ag.Agent(self.ctx, self.store, "r", client, budget_usd=10, minutes=30)
        return a, asyncio.run(a.run("Seeds: example.com"))

    def test_small_scope_refuses_delegation(self):
        self.hosts(5)
        client = RoutedClient([
            resp([use(1, "delegate", goal_id=0, task="t", hosts=[], budget_fraction=0.2)]),
            resp([use(2, "finish", reason="done")]),
            resp([text("S")], stop="end_turn"),
        ], [])
        self.run_agent(client)
        tr = client.calls[1]["messages"][-1]["content"][0]
        self.assertTrue(tr["is_error"])
        self.assertIn("large scopes", tr["content"])

    def test_parallel_delegation(self):
        self.hosts(45)
        g1 = [f"h{i}.example.com" for i in range(0, 20)]
        g2 = [f"h{i}.example.com" for i in range(20, 40)]
        client = RoutedClient([
            resp([use(1, "delegate", goal_id=0, task="scan group A", hosts=g1, budget_fraction=0.2),
                  use(2, "delegate", goal_id=0, task="scan group B", hosts=g2, budget_fraction=0.2),
                  use(3, "delegate", goal_id=0, task="overlap", hosts=g1[:2], budget_fraction=0.1)]),
            resp([use(4, "finish", reason="merged")]),
            resp([text("# Report")], stop="end_turn"),
        ], [
            resp([use(10, "finish", reason="report from a worker")]),
            resp([use(11, "finish", reason="report from a worker")]),
        ])
        a, res = self.run_agent(client)
        self.assertEqual(res["status"], "done")
        results = [c for c in client.calls if c["model"] == ag.DEFAULT_MODEL][1]["messages"][-1]["content"]
        trs = [c for c in results if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertIn("report from a worker", trs[0]["content"])
        self.assertIn("report from a worker", trs[1]["content"])
        self.assertIn("already assigned", trs[2]["content"])          # a 3. ugyanazokat a hostokat kérte
        # az alagensek az olcsóbb modellel, delegate nélkül futnak
        worker_calls = [c for c in client.calls if c["model"] == ag.SUBAGENT_MODEL]
        self.assertEqual(len(worker_calls), 2)
        self.assertTrue(all("delegate" not in c["tools"] for c in worker_calls))
        # a költés a futás keretébe számít, a foglalások felszabadultak
        self.assertGreater(a.budget.spent, 0)
        self.assertAlmostEqual(self.store.get_run("r")["spent_usd"], round(a.budget.spent, 4), places=4)
        self.assertEqual(a.claims, {})
        # a fel nem használt alagens-keret visszajárt: csak a ténylegesen elköltött marad lefoglalva
        self.assertLess(a.delegated_usd, 0.2)
        # gráf: delegálás-csomópontok, alattuk az alagens célja
        g = graph.build(self.store, "r")
        dl = [n for n in g["nodes"] if n["kind"] == "delegate"]
        self.assertEqual({n["agent"] for n in dl}, {"w1", "w2"})
        sub_goals = [n for n in g["nodes"] if n["kind"] == "goal" and n.get("agent") in ("w1", "w2")]
        self.assertEqual(len(sub_goals), 2)
        self.assertTrue(all(any(e["to"] == sgl["id"] and e["from"] in {d["id"] for d in dl} for e in g["edges"])
                            for sgl in sub_goals))

    def test_budget_cap_for_subagents(self):
        self.hosts(45)
        a = ag.Agent(self.ctx, self.store, "r", None, budget_usd=10, minutes=30)
        a.delegated_usd = 5.9                                             # 60% = 6 USD
        out = asyncio.run(a._delegate({"task": "x", "hosts": [], "budget_fraction": 0.2}, None))
        self.assertIn("budget exhausted", out["error"])

    def test_worker_budget_charges_parent(self):
        parent = ag.Budget(10, 30)
        child = ag.Budget(1, 30, parent=parent)
        child.add(NS(input_tokens=1_000_000, output_tokens=0, cache_read_input_tokens=0,
                     cache_creation_input_tokens=0), "claude-sonnet-5-5")
        self.assertAlmostEqual(child.spent, 2.0)
        self.assertAlmostEqual(parent.spent, 2.0)


if __name__ == "__main__":
    unittest.main()
