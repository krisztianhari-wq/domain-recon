"""AI Recon M2: ügynök-ciklus álkliensel (nincs API-hívás, nincs hálózat)."""
import asyncio
import copy
import os
import tempfile
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from app import db as dbm
from app import engine as eng
from app.airecon import agent as ag
from app.airecon import run as rn
from app.airecon.store import Store


def text(t):
    return NS(type="text", text=t)


def use(i, name, **inp):
    return NS(type="tool_use", id=f"tu{i}", name=name, input=inp)


def resp(content, stop="tool_use", tokens=(1000, 200), model="claude-opus-5-5"):
    return NS(content=content, stop_reason=stop, model=model, stop_details=None,
              usage=NS(input_tokens=tokens[0], output_tokens=tokens[1], cache_read_input_tokens=0,
                       cache_creation_input_tokens=0))


class FakeClient:
    """A beta.messages.create hívásokra sorban a megadott válaszokat adja, és elmenti a kéréseket."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []
        self.beta = NS(messages=NS(create=self._create))

    async def _create(self, **kw):
        self.calls.append(copy.deepcopy({k: v for k, v in kw.items() if k != "tools"}) | {"tools": kw["tools"]})
        return self.script.pop(0)


async def _none(*a, **k):
    return None


_real_wait_for = asyncio.wait_for


async def _short_wait_for(aw, timeout):
    return await _real_wait_for(aw, timeout=min(timeout, 0.2))


class AgentTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        p = [mock.patch.object(eng.enrich, "reverse_dns", _none), mock.patch.object(eng.enrich, "asn_lookup", _none)]
        for x in p:
            x.start()
            self.addCleanup(x.stop)

    def tearDown(self):
        self.db.close()
        self.dir.cleanup()

    def go(self, script, **kw):
        client = FakeClient(script)
        run_id, res = asyncio.run(rn.start(self.db, ["8.8.8.8"], client=client, **kw))
        return client, run_id, res

    def test_happy_path(self):
        client, run_id, res = self.go([
            resp([text("Starting."), use(1, "add_goal", text="Check the seed host", parent_goal_id=0),
                  use(2, "inventory", intent="see inventory", goal_id=0, filter="all", page=0)]),
            resp([use(3, "record_finding", goal_id=1, host="8.8.8.8", severity="critical",
                      title="Open admin", evidence="from test", evidence_ids=["E1"]),
                  use(4, "host_details", intent="x", goal_id=1, host="nope.example.com"),
                  use(5, "finish", reason="done")]),
            resp([text("# Report\nAll good.")], stop="end_turn"),
        ])
        self.assertEqual(res["status"], "done")
        self.assertEqual(res["critical"], 1)
        self.assertIn("# Report", res["summary"])
        # kérés-paraméterek: fallback, betas, effort; az összefoglaló tool_choice none
        first, last = client.calls[0], client.calls[-1]
        self.assertEqual(first["fallbacks"], "default")
        self.assertIn("server-side-fallback-2026-07-01", first["betas"])
        self.assertEqual(first["output_config"], {"effort": "medium"})
        self.assertEqual(last["tool_choice"], {"type": "none"})
        # append-only: minden kérés üzenetlistája az előző bővítése
        for a, b in zip(client.calls, client.calls[1:]):
            self.assertEqual(b["messages"][:len(a["messages"])], a["messages"])
            self.assertGreater(len(b["messages"]), len(a["messages"]))
        # a hibás eszköz-eredmény is_error-ral megy vissza
        tr = [c for c in client.calls[2]["messages"][-2]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertTrue(any(c.get("is_error") for c in tr))
        kinds = [e["kind"] for e in Store(self.db).events(run_id)]
        for k in ("goal", "tool_call", "finding", "stop", "summary", "cost"):
            self.assertIn(k, kinds)
        run = Store(self.db).get_run(run_id)
        self.assertEqual(run["status"], "done")
        self.assertGreater(run["spent_usd"], 0)
        self.assertEqual(self.db.hosts(run_id)[0]["ai_depth"], 0)

    def test_budget_stop_still_summarizes(self):
        big = (2_000_000, 0)                       # 2M input token Opus 5.5-ön = 8 USD > 92% of 5 USD
        client, run_id, res = self.go([
            resp([use(1, "inventory", intent="x", goal_id=0, filter="all", page=0)], tokens=big),
            resp([text("Summary.")], stop="end_turn"),
        ], budget_usd=5)
        self.assertEqual((res["status"], res["reason"]), ("partial", "budget limit"))
        self.assertEqual(res["summary"], "Summary.")
        self.assertEqual(len(client.calls), 2)

    def test_finding_requires_matching_evidence(self):
        # 7-es tétel (Krisz, 2026-12-05): host a leltárban + létező azonosító + a hivatkozott hívás érintse a hostot;
        # ami nem felel meg, hibával megy vissza az ügynöknek, és nem lesz lelet.
        f = dict(goal_id=0, severity="high", title="t", evidence="e")
        client = FakeClient([
            resp([use(1, "host_details", intent="x", goal_id=0, host="8.8.8.8")]),
            resp([use(2, "record_finding", host="8.8.8.8", evidence_ids=[], **f),
                  use(3, "record_finding", host="8.8.8.8", evidence_ids=["E9"], **f),
                  use(4, "record_finding", host="nope.example.com", evidence_ids=["E1"], **f),
                  use(5, "record_finding", host="1.1.1.1", evidence_ids=["E1"], **f),
                  use(6, "record_finding", host="8.8.8.8", evidence_ids=["e1"], **f),
                  use(7, "finish", reason="done")]),
            resp([text("S")], stop="end_turn"),
        ])
        run_id, res = asyncio.run(rn.start(self.db, ["8.8.8.8", "1.1.1.1"], client=client))
        tr = [c for c in client.calls[2]["messages"][-2]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertIn('"evidence_id": "E1"', client.calls[1]["messages"][-1]["content"][0]["content"])
        self.assertEqual([bool(c.get("is_error")) for c in tr], [True, True, True, True, False, False])
        self.assertIn("empty", tr[0]["content"])
        self.assertIn("unknown evidence_ids E9", tr[1]["content"])
        self.assertIn("not in the inventory", tr[2]["content"])
        self.assertIn("none of E1 covers host", tr[3]["content"])        # (anonimizálva megy vissza)
        ev = Store(self.db).events(run_id)
        finds = [e["payload"] for e in ev if e["kind"] == "finding"]
        self.assertEqual([(x["host"], x["evidence_ids"]) for x in finds], [("8.8.8.8", ["E1"])])
        self.assertEqual(sum(1 for e in ev if e["kind"] == "finding_rejected"), 4)

    def test_finding_rejects_unknown_severity(self):
        f = dict(goal_id=0, title="t", evidence="e", host="8.8.8.8", evidence_ids=["E1"])
        client = FakeClient([
            resp([use(1, "host_details", intent="x", goal_id=0, host="8.8.8.8")]),
            resp([use(2, "record_finding", severity="catastrophic", **f),
                  use(3, "record_finding", severity="HIGH", **f),
                  use(4, "finish", reason="done")]),
            resp([text("S")], stop="end_turn"),
        ])
        run_id, _ = asyncio.run(rn.start(self.db, ["8.8.8.8"], client=client))
        tr = [c for c in client.calls[2]["messages"][-2]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertEqual([bool(c.get("is_error")) for c in tr], [True, False, False])
        self.assertIn("unknown severity", tr[0]["content"])
        finds = [e["payload"] for e in Store(self.db).events(run_id) if e["kind"] == "finding"]
        self.assertEqual([x["severity"] for x in finds], ["high"])

    def test_hard_budget_max_tokens_reserve_timeout(self):
        # 0,50 USD: az első kör becsült bemenete 20k×1,25 tok × 5 $/M = 0,125; az összegzés foglalása 0,125 + 8000×25/M
        # = 0,325 → a körre 0,05 USD marad = 2000 kimeneti token (nem a régi fix 16 000).
        client, run_id, res = self.go([
            resp([use(1, "inventory", intent="x", goal_id=0, filter="all", page=0)], tokens=(100_000, 0)),
            resp([text("Summary.")], stop="end_turn"),
        ], budget_usd=0.5)
        self.assertAlmostEqual(client.calls[0]["max_tokens"], 2000, delta=1)
        self.assertGreater(client.calls[0]["timeout"], 0)
        # a második kör már nem fér bele a foglalás mellett → leáll, az összegzés a minimális kimenettel fut
        self.assertEqual((res["status"], res["reason"]), ("partial", "budget limit"))
        self.assertEqual(len(client.calls), 2)
        self.assertEqual(client.calls[1]["max_tokens"], ag.MIN_OUT)
        self.assertEqual(client.calls[1]["timeout"], ag.SUMMARY_TIMEOUT)
        self.assertEqual(res["summary"], "Summary.")

    def test_budget_left_respects_parent(self):
        root = ag.Budget(10, 30)
        child = ag.Budget(5, 30, parent=root)
        root.spent = 9.0
        self.assertAlmostEqual(child.left(), 1.0)
        self.assertLessEqual(child.max_out("claude-opus-5-5"), ag.MAX_OUT)

    def test_refusals_end_run(self):
        ref = resp([], stop="refusal")
        client, run_id, res = self.go([ref, ref, ref, resp([text("S")], stop="end_turn")])
        self.assertEqual(res["status"], "partial")
        self.assertIn("refusals", res["reason"])
        self.assertEqual(sum(1 for e in Store(self.db).events(run_id) if e["kind"] == "refusal"), 3)

    def test_tool_timeout_returns_error(self):
        async def slow(ctx, name, args):
            await asyncio.sleep(5)
            return {"ok": True}
        with mock.patch.object(ag, "TOOL_TIMEOUT", 0.2), mock.patch.object(ag.rtools, "run_tool", slow), \
                mock.patch.object(ag.asyncio, "wait_for", _short_wait_for):
            client, run_id, res = self.go([
                resp([use(1, "port_scan", intent="x", goal_id=0, hosts=["8.8.8.8"], profile="service")]),
                resp([use(2, "finish", reason="done")]),
                resp([text("S")], stop="end_turn"),
            ])
        tr = client.calls[1]["messages"][-1]["content"][0]
        self.assertTrue(tr["is_error"])
        self.assertIn("time limit", tr["content"])
        self.assertEqual(self.db.get_scan(run_id)["active_status"], "canceled")

    def test_full_profile_disabled_by_default(self):
        client, run_id, res = self.go([
            resp([use(1, "port_scan", intent="x", goal_id=0, hosts=["8.8.8.8"], profile="full")]),
            resp([use(2, "finish", reason="done")]),
            resp([text("S")], stop="end_turn"),
        ])
        tr = client.calls[1]["messages"][-1]["content"][0]
        self.assertIn("'full' is disabled", tr["content"])

    def test_tool_calls_in_one_turn_run_in_parallel(self):
        import time as _t

        async def slow(ctx, name, args):
            await asyncio.sleep(0.3)
            return {"ok": name}
        with mock.patch.object(ag.rtools, "run_tool", slow):
            t0 = _t.time()
            client, run_id, res = self.go([
                resp([use(1, "cve_check", intent="a", goal_id=0, hosts=["8.8.8.8"]),
                      use(2, "exposed_tools", intent="b", goal_id=0, hosts=["8.8.8.8"]),
                      use(3, "inventory", intent="c", goal_id=0, filter="all", page=0)]),
                resp([use(4, "finish", reason="done")]),
                resp([text("S")], stop="end_turn"),
            ])
            took = _t.time() - t0
        self.assertLess(took, 0.8)                                    # 3 × 0,3 s egymás után 0,9 s lenne
        trs = [c for c in client.calls[1]["messages"][-1]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertEqual([c["tool_use_id"] for c in trs], ["tu1", "tu2", "tu3"])   # sorrend megmarad

    def test_thinking_summary_becomes_decision(self):
        client, run_id, res = self.go([
            resp([NS(type="thinking", thinking="The seed is an IP, so I start with host details.", signature="x"),
                  use(1, "host_details", intent="x", goal_id=0, host="8.8.8.8")]),
            resp([use(2, "finish", reason="done")]),
            resp([text("S")], stop="end_turn"),
        ])
        self.assertEqual(client.calls[0]["thinking"], {"type": "adaptive", "display": "summarized"})
        dec = [e for e in Store(self.db).events(run_id) if e["kind"] == "decision"]
        self.assertEqual(len(dec), 1)
        self.assertIn("start with host details", dec[0]["payload"]["text"])
        self.assertEqual(dec[0]["payload"]["next"], ["host_details"])

    def test_few_strict_tools(self):
        # 2026-11-29: 21 strict eszköznél az API 400-at adott („compiled grammar is too large”)
        self.assertLessEqual(sum(1 for t in ag.ALL_TOOLS if t.get("strict")), 6)

    def test_budget_guard_uses_cache_price(self):
        # 2026-12-09: a cetinbg.bg-futás 0,77 / 2 USD-nél „budget limit”-tel állt le, mert a következő kör és az
        # összegzés bemenetét a teljes kontextusra, gyorsítótár nélkül foglalta le. 150k tokenes, nagyrészt
        # gyorsítótárazott kontextussal a keret 60%-ánál még bőven kell legyen kör.
        from types import SimpleNamespace as NS
        b = ag.Budget(2, 30)
        b.add(NS(input_tokens=2000, output_tokens=1500, cache_read_input_tokens=140000,
                 cache_creation_input_tokens=8000), "claude-opus-5-5")
        b.spent = 1.2
        self.assertLess(b.input_cost("claude-opus-5-5"), 0.35)
        out = b.max_out("claude-opus-5-5", b.summary_reserve("claude-opus-5-5"))
        self.assertGreaterEqual(out, ag.MIN_OUT)
        # a kemény plafon megmarad: a keret végén már nincs új kör
        b.spent = 1.9
        self.assertLess(b.max_out("claude-opus-5-5", b.summary_reserve("claude-opus-5-5")), ag.MIN_OUT)

    def test_wrap_up_hint(self):
        b = ag.Budget(10, 120)
        b.spent = 8.5
        self.assertGreaterEqual(b.frac(), ag.WRAP_AT)


if __name__ == "__main__":
    unittest.main()
