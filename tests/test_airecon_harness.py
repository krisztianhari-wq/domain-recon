"""AI Recon 7. fázis: pontozás, eszkalációs létra, feladatnapló, keret-tartalék / lefedettségi söprés, leállás
(álkliens, csonkolt eszközök, nincs hálózat; csak example.com / 192.0.2.x)."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app import ipgroup
from app.airecon import agent as ag
from app.airecon import coverage as cov
from app.airecon import run as rn
from app.airecon.store import Store
from app.airecon import harness as hz
from app.airecon import scope as sc
from app.airecon import tools as tl
from tests.test_airecon import OVH, _Env, _host
from tests.test_airecon_agent import FakeClient, resp, text, use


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


class ScoreTest(unittest.TestCase):
    OWNED = {"host": "a.example.com", "alive": True, "scope": "active_allowed", "provenance": ["seed_domain"],
             "ports": [{"port": 443}], "ips": ["192.0.2.20"], "ips_info": [OVH]}

    def with_(self, **kw):
        return {**self.OWNED, **kw}

    def test_factors(self):
        high = {"severity": "high", "kind": "cve", "method": "version"}
        base = hz.finding_score(high, self.OWNED)
        self.assertGreater(hz.finding_score({**high, "kev": True}, self.OWNED), base)          # KEV
        self.assertGreater(hz.finding_score({**high, "epss": 0.9}, self.OWNED), base)          # EPSS
        self.assertLess(hz.finding_score({**high, "method": "version-distro"}, self.OWNED), base)   # bizonyosság
        self.assertGreater(hz.finding_score({**high, "kind": "svc"}, self.OWNED), base)        # megfigyelt tény
        self.assertLess(hz.finding_score(high, self.with_(scope="manual_approval_required", provenance=[])), base)   # tulajdon
        self.assertLess(hz.finding_score(high, self.with_(provenance=["shared_ip"])), base)
        self.assertLess(hz.finding_score(high, self.with_(alive=False)), base)                 # kitettség
        self.assertLess(hz.finding_score(high, self.with_(found_by="previous_run")), base)     # frissesség
        self.assertGreater(hz.finding_score(high, self.with_(ports=[{"port": 22}, {"port": 443}])), base)

    def test_order_not_only_by_severity(self):
        crit_unowned = {"severity": "critical", "kind": "cve", "method": "version-distro"}
        high_kev = {"severity": "high", "kind": "cve", "method": "version", "kev": True, "epss": 0.8}
        own = self.OWNED
        weak = self.with_(scope="manual_approval_required", provenance=[])
        self.assertGreater(hz.finding_score(high_kev, own), hz.finding_score(crit_unowned, weak))

    def test_rank_hosts_and_report_order(self):
        a = self.with_(host="a.example.com")
        b = self.with_(host="b.example.com", scope="manual_approval_required", provenance=[])
        c = self.with_(host="c.example.com")
        fs = {"a.example.com": [{"severity": "medium", "kind": "svc"}],
              "b.example.com": [{"severity": "critical", "kind": "cve", "method": "version-distro"}],
              "c.example.com": [{"severity": "high", "kind": "cve", "method": "version", "kev": True, "epss": 0.9}]}
        top = hz.rank_hosts([a, b, c], lambda h: fs[h["host"]], limit=3)
        self.assertEqual([t["host"] for t in top], ["c.example.com", "a.example.com", "b.example.com"])
        self.assertIn("KEV", top[0]["why"])
        self.assertIn("ownership unconfirmed", top[2]["why"])
        # a riport sorrendje ugyanezt követi (ipgroup.rollup)
        items = [{"host": h, "title": f"{f['severity']} finding {f['kind']}", "id": f"id-{h}", **f} for h, l in fs.items() for f in l]
        out = ipgroup.rollup(items, [a, b, c])
        self.assertEqual([r["host"] for r in out], ["c.example.com", "a.example.com", "b.example.com"])

    def test_passive_host_is_not_a_lead(self):
        p = self.with_(host="look.example.net", scope="passive_only", provenance=["lookalike"])
        self.assertEqual(hz.rank_hosts([p], lambda h: [{"severity": "high"}]), [])


class BoardTest(unittest.TestCase):
    def test_duplicate_filter_across_agents(self):
        b = hz.TaskBoard()
        todo, dup = b.claim("main", "port_scan", {"profile": "service"}, ["A.example.com.", "b.example.com"])
        self.assertEqual((todo, dup), (["a.example.com", "b.example.com"], []))
        # a másik ügynök ugyanazt a hostot ugyanarra nem veheti fel (folyamatban), az újat igen
        todo, dup = b.claim("w1", "port_scan", {"profile": "service"}, ["a.example.com", "c.example.com"])
        self.assertEqual(todo, ["c.example.com"])
        self.assertEqual(dup, [{"host": "a.example.com", "by": "main", "state": "claimed"}])
        b.finish("main", "port_scan", {"profile": "service"}, ["a.example.com", "b.example.com"], ok=True)
        # kész → a CVE-ellenőrzés is kész (a port_scan lefuttatja), az ismétlés duplikáció
        _, dup = b.claim("w1", "cve_check", {}, ["a.example.com"])
        self.assertEqual(dup[0]["state"], "done")
        # mélyebb profil nem duplikáció, ugyanaz vagy laposabb az
        todo, _ = b.claim("w1", "port_scan", {"profile": "common"}, ["a.example.com"])
        self.assertEqual(todo, ["a.example.com"])
        _, dup = b.claim("w1", "port_scan", {"profile": "service"}, ["a.example.com"])
        self.assertTrue(dup)

    def test_failed_can_be_retried(self):
        b = hz.TaskBoard()
        b.claim("main", "exposed_tools", {}, ["a.example.com"])
        b.finish("main", "exposed_tools", {}, ["a.example.com"], ok=False)
        todo, dup = b.claim("w1", "exposed_tools", {}, ["a.example.com"])
        self.assertEqual((todo, dup), (["a.example.com"], []))
        self.assertEqual(b.summary()["exposed_tools"], {"claimed": 1})


SEEDS = ("example.com", "www.example.com", "api.example.com", "cdn.example.com", "shop.example.com")


class AutoTimeTest(unittest.TestCase):
    def test_formula(self):
        self.assertEqual(ag.auto_minutes(0), ag.AUTO_MIN)
        self.assertEqual(ag.auto_minutes(100), 35)
        self.assertEqual(ag.auto_minutes(255), 60)
        self.assertEqual(ag.auto_minutes(10000), ag.AUTO_MAX)

    def test_budget_set_minutes_counts_from_start(self):
        b = ag.Budget(1, 30)
        b.t0 -= 600                                  # 10 perce indult
        b.set_minutes(60)
        self.assertAlmostEqual(b.minutes_left(), 50, delta=0.1)
        self.assertEqual(b.minutes, 60)


class SweepTest(unittest.TestCase):
    """Keret-tartalék, söprés, duplikáció-szűrés és haszon-alapú leállás az Agent-en át (álkliens, álkezelők)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        self.addCleanup(self.dir.cleanup)
        self.addCleanup(self.db.close)
        for target, name in ((eng.enrich, "reverse_dns"), (eng.enrich, "asn_lookup"), (sc.Scope, "load_ns")):
            p = mock.patch.object(target, name, _noop)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []                      # (eszköz, hostok, a modellhívások száma addig)
        self.client = None
        db = self.db

        def fake(name, fields):
            async def h(ctx, a):
                self.calls.append((name, list(a["hosts"]), len(self.client.calls)))
                for host in a["hosts"]:
                    db.update_host_fields(ctx.scan_id, host, fields)
                return {"hosts": [], "skipped": []}
            return h
        for name, fields in (("port_scan", {"scanned": True, "ports": [{"port": 443}], "cve": []}),
                             ("cve_check", {"cve": []}), ("exposed_tools", {"svc": []}),
                             ("content_discovery", {"disco": []}), ("supply_chain_map", {"supply": {}})):
            p = mock.patch.dict(tl._HANDLERS, {name: fake(name, fields)})
            p.start()
            self.addCleanup(p.stop)
        for t in ("SWEEP",):
            p = mock.patch.object(ag, t, True)
            p.start()
            self.addCleanup(p.stop)

    def go(self, script, reserve=0.0, **kw):
        self.client = FakeClient(script)

        async def fake_add(self_, hosts, ips=(), extra=None):
            for h in hosts:
                self.db.upsert_host(self_.id, h, _host(h, OVH if "cdn" not in h else {"ip": "192.0.2.10", "asn": "13335", "org": "CLOUDFLARENET"},
                                                       resolve="ok", **(extra or {})))
            return {"added": list(hosts), "skipped": []}
        with mock.patch.object(eng.Engine, "add_hosts", fake_add), mock.patch.object(ag, "RESERVE_FRAC", reserve):
            run_id, res = run(rn.start(self.db, list(SEEDS), client=self.client, baseline=False, anon=False, **kw))
        return run_id, res

    def tools(self, name):
        return [c for c in self.calls if c[0] == name]

    def test_reserve_runs_not_run_cells_before_the_model(self):
        # reserve=1.0: a tartalék az első körnél már „elérve” – a söprés a modellhívások előtt fut, kis kötegekben
        with mock.patch.object(ag, "SWEEP_BATCH", 2), mock.patch.object(ag, "SWEEP_MAX_BATCH", 2):
            run_id, res = self.go([resp([use(1, "finish", reason="done")]), resp([text("S")], stop="end_turn")], reserve=1.0)
        ps = self.tools("port_scan")
        self.assertTrue(ps)
        self.assertTrue(all(len(c[1]) <= 2 for c in self.calls), self.calls)        # kis kötegek
        self.assertEqual(sorted(h for c in ps for h in c[1]), sorted(h for h in SEEDS if "cdn" not in h))   # CDN: szabály szerint kihagyva
        self.assertEqual(sorted(h for c in self.tools("cve_check") for h in c[1]), ["cdn.example.com"])
        self.assertEqual(sorted(h for c in self.tools("exposed_tools") for h in c[1]), sorted(SEEDS))
        self.assertEqual(sorted(h for c in self.tools("content_discovery") for h in c[1]), sorted(SEEDS))
        self.assertTrue(all(c[2] == 0 for c in self.calls))                         # mind a modell első hívása előtt
        m = Store(self.db).get_run(run_id)["coverage"]["matrix"]
        for r in m["rows"]:
            for chk in ("exposed_tools", "content_discovery", "cve"):
                self.assertEqual(r["cells"][chk], "done", (r["host"], chk))
        # az ügynök értesül
        self.assertIn("coverage reserve", self.client.calls[0]["messages"][-1]["content"])
        notes = [e["payload"]["text"] for e in Store(self.db).events(run_id) if e["kind"] == "note"]
        self.assertTrue(any("coverage sweep (coverage reserve)" in t for t in notes))

    def test_no_sweep_while_reserve_untouched(self):
        # a tartalék nem érintett, a modell nem kér semmit → nincs söprés az első körig; a finish viszont söpréssel halasztódik
        run_id, res = self.go([
            resp([use(1, "finish", reason="done")]),
            resp([use(2, "finish", reason="really done")]),
            resp([text("S")], stop="end_turn")], reserve=0.0)
        self.assertTrue(self.tools("port_scan"))
        self.assertTrue(all(c[2] == 1 for c in self.calls))                 # az első modellhívás után, a finish miatt
        tr = [c for c in self.client.calls[1]["messages"][-1]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertIn("finish deferred", tr[0]["content"])
        self.assertTrue(tr[0].get("is_error"))
        self.assertEqual(res["status"], "done")
        self.assertEqual(res["reason"], "agent finished")                   # a második finish elfogadott

    def test_auto_time_follows_inventory(self):
        # automatikus időkeret: a leltár élő hostjaiból számolt határidő a futás opcióiba is bekerül
        run_id, res = self.go([resp([use(1, "finish", reason="done")]), resp([use(2, "finish", reason="done")]),
                               resp([text("S")], stop="end_turn")], minutes=ag.AUTO_MIN, auto_time=True)
        o = Store(self.db).get_run(run_id)["opts"]
        self.assertTrue(o["auto_minutes"])
        self.assertEqual(o["auto_alive"], len(SEEDS))
        self.assertEqual(o["minutes"], ag.auto_minutes(len(SEEDS)))

    def test_manual_time_is_kept(self):
        run_id, _ = self.go([resp([use(1, "finish", reason="done")]), resp([use(2, "finish", reason="done")]),
                             resp([text("S")], stop="end_turn")], minutes=45)
        o = Store(self.db).get_run(run_id)["opts"]
        self.assertEqual((o["minutes"], o["auto_minutes"]), (45, False))

    def test_sweep_respects_ladder_and_scope(self):
        # a passzív (lookalike) és a csak közös IP-s host nem kerül a söprésbe
        self.db.upsert_host  # (a fake add_hosts után adjuk hozzá: a seedek mellé)
        orig = eng.Engine.add_hosts

        async def add_more(self_, hosts, ips=(), extra=None):
            r = await orig(self_, hosts, ips, extra)
            self.db.upsert_host(self_.id, "look.example.net", _host("look", OVH, found_by="lookalike", resolve="ok"))
            return r

        async def base_add(self_, hosts, ips=(), extra=None):
            for h in hosts:
                self.db.upsert_host(self_.id, h, _host(h, OVH, resolve="ok", **(extra or {})))
            self.db.upsert_host(self_.id, "look.example.net", _host("look", OVH, found_by="lookalike", resolve="ok"))
            return {"added": list(hosts), "skipped": []}
        self.client = FakeClient([resp([use(1, "finish", reason="done")]), resp([text("S")], stop="end_turn")])
        with mock.patch.object(eng.Engine, "add_hosts", base_add), mock.patch.object(ag, "RESERVE_FRAC", 1.0):
            run(rn.start(self.db, ["example.com"], client=self.client, baseline=False, anon=False))
        swept = {h for c in self.calls for h in c[1]}
        self.assertEqual(swept, {"example.com"})

    def test_duplicate_calls_are_filtered(self):
        a = dict(intent="x", goal_id=0, hosts=["www.example.com", "api.example.com"], profile="service")
        run_id, res = self.go([
            resp([use(1, "port_scan", **a), use(2, "port_scan", **a)]),          # ugyanaz egy körben kétszer
            resp([use(3, "port_scan", **a), use(4, "exposed_tools", intent="x", goal_id=0, hosts=["www.example.com"]),
                  use(5, "finish", reason="done")]),
            resp([use(6, "finish", reason="done")]),              # az első finish söpréssel halasztódott
            resp([text("S")], stop="end_turn")], reserve=0.0)
        self.assertEqual(len([c for c in self.tools("port_scan") if c[1] == ["www.example.com", "api.example.com"]]), 1)      # a söprés (finish) később, más hostokra
        tr1 = [c for c in self.client.calls[1]["messages"][-1]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertEqual(sum('"deduplicated"' in c["content"] for c in tr1), 1)
        tr2 = [c for c in self.client.calls[2]["messages"][-1]["content"] if isinstance(c, dict) and c.get("type") == "tool_result"]
        self.assertIn("deduplicated", tr2[0]["content"])
        self.assertIn("nothing was run", tr2[0]["content"])
        self.assertEqual(len(self.tools("exposed_tools")) >= 1, True)

    def test_stall_stops_only_when_coverage_is_complete(self):
        inv = lambda i: use(i, "inventory", intent="x", goal_id=0, filter="all", page=0)   # noqa: E731
        script = [resp([inv(i)]) for i in range(1, 9)] + [resp([text("S")], stop="end_turn")]
        with mock.patch.object(ag, "STALL_TURNS", 2):
            run_id, res = self.go(script, reserve=0.0)
        # előbb a rések söprése (nem áll le), utána a kész lefedettségnél a leállás
        self.assertEqual(res["reason"], "no new findings or hosts in the last steps and the coverage is complete")
        self.assertEqual(res["status"], "done")
        self.assertTrue(self.tools("port_scan"))
        first_sweep_turn = min(c[2] for c in self.calls)
        n_model = len(self.client.calls)
        self.assertGreater(n_model, first_sweep_turn + 1)                   # a söprés után még lett kör, és csak utána állt le
        self.assertLess(n_model, 9)                                         # nem fogyott el a teljes forgatókönyv
        stops = [e["payload"] for e in Store(self.db).events(run_id) if e["kind"] == "stop"]
        self.assertTrue(any("coverage complete" in (s.get("reason") or "") for s in stops))

    def test_stall_does_not_stop_with_open_gaps_and_sweep_off(self):
        # söprés nélkül nem lehet kész a lefedettség, ezért a leállás-szabály nem húzza le a futást
        inv = lambda i: use(i, "inventory", intent="x", goal_id=0, filter="all", page=0)   # noqa: E731
        script = [resp([inv(i)]) for i in range(1, 6)] + [resp([use(9 + i, "finish", reason="done")]) for i in range(3)] + [resp([text("S")], stop="end_turn")]
        with mock.patch.object(ag, "STALL_TURNS", 2), mock.patch.object(ag, "SWEEP", False):
            run_id, res = self.go(script, reserve=0.0)
        self.assertEqual(res["reason"], "agent finished")

    def test_suggested_next_is_in_the_status_line(self):
        run_id, res = self.go([resp([use(1, "inventory", intent="x", goal_id=0, filter="all", page=0)]),
                               resp([use(2, "finish", reason="done")]), resp([use(3, "finish", reason="done")]),
                               resp([text("S")], stop="end_turn")], reserve=0.0)
        status = self.client.calls[1]["messages"][-1]["content"][-1]["text"]
        self.assertIn("Suggested next (scored)", status)


if __name__ == "__main__":
    unittest.main()
