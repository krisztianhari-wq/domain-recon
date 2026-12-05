"""AI Recon: utólagos riport megszakadt futáshoz (v0.17.4) – álkliensel, hálózat nélkül."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app.airecon import run as rn
from app.airecon.store import Store
from tests.test_airecon_agent import FakeClient, _none, resp, text


class LateReportTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        for x in (mock.patch.object(eng.enrich, "reverse_dns", _none), mock.patch.object(eng.enrich, "asn_lookup", _none)):
            x.start()
            self.addCleanup(x.stop)

    def tearDown(self):
        self.db.close()
        self.dir.cleanup()

    def _interrupted(self):
        store = Store(self.db)
        self.db.create_scan("ai-0000000001", "8.8.8.8", {"ai": True})
        store.create_run("ai-0000000001", "ai-0000000001", ["8.8.8.8"], "claude-opus-5-5", 10,
                         {"anon": False, "max_depth": 3}, "x")
        self.db.upsert_host("ai-0000000001", "8.8.8.8", {"alive": True, "scanned": True, "ports": [{"port": 53}],
                                                         "vuln": [{"id": "open-resolver", "severity": "critical"}]})
        store.event("ai-0000000001", "finding", {"host": "8.8.8.8", "severity": "high", "title": "T"})
        store.update_run("ai-0000000001", status="canceled", spent_usd=0.5, finished=1)
        return store

    def test_writes_report_keeps_spend_and_status(self):
        store = self._interrupted()
        client = FakeClient([resp([text("# Report\nInterrupted run.")], stop="end_turn")])
        out = asyncio.run(rn.late_report(self.db, "ai-0000000001", client=client))
        self.assertIn("Interrupted run", out)
        prompt = client.calls[0]["messages"][-1]["content"]
        self.assertIn("INTERRUPTED", prompt)
        self.assertIn("open-resolver", prompt)
        run = store.get_run("ai-0000000001")
        self.assertEqual(run["status"], "canceled")
        self.assertEqual(run["summary"], out)
        self.assertGreater(run["spent_usd"], 0.5)          # az eddigi költés + a riport ára
        self.assertEqual(run["critical"], 1)
        self.assertIsNotNone(run["snapshot"])
        with self.assertRaises(ValueError):                 # másodszor már nem
            asyncio.run(rn.late_report(self.db, "ai-0000000001", client=client))

    def test_not_for_finished_run(self):
        store = self._interrupted()
        store.update_run("ai-0000000001", status="done", summary="x")
        self.assertFalse(rn.late_report_possible(store.get_run("ai-0000000001")))


if __name__ == "__main__":
    unittest.main()


class FinishAndAnonTest(unittest.TestCase):
    def test_finish_pushback(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        from app.airecon import agent as ag
        from app.airecon import scope as sc
        from app.airecon import tools as tl
        db.create_scan("r", "example.com", {})
        st = Store(db)
        st.create_run("r", "r", ["example.com"], ag.DEFAULT_MODEL, 10, {}, "x")
        for i in range(5):
            db.upsert_host("r", f"h{i}.example.com", {"alive": True, "scanned": False, "ips": [f"8.8.4.{i}"]})
        a = ag.Agent(tl.ToolContext(db, "r", sc.Scope(["example.com"])), st, "r", None)
        a._goal("x", None)
        with mock.patch.object(tl, "_cdn", lambda h: None):
            r1 = asyncio.run(a._exec("finish", {"reason": "done"}))
            r2 = asyncio.run(a._exec("finish", {"reason": "done"}))
            r3 = asyncio.run(a._exec("finish", {"reason": "done"}))
        self.assertIn("finish rejected", r1["error"])
        self.assertEqual(len(r1["unscanned"]), 5)
        self.assertIn("error", r2)
        self.assertEqual(r3, {"ok": True})               # legfeljebb kétszer küldi vissza
        self.assertTrue(a.finished)

    def test_unmapped_placeholders_are_marked(self):
        from app.airecon.anon import Anonymizer
        an = Anonymizer(["example.com"])
        fake = an.out("host at 9.9.9.9")
        self.assertEqual(an.back(fake), "host at 9.9.9.9")
        self.assertEqual(an.back("on 198.18.0.77 and x.org5.anon, real 1.1.1.1"),
                         "on [unmapped IP] and [unmapped domain], real 1.1.1.1")


class CarryOverTest(unittest.TestCase):
    def test_previous_run_hosts_and_leads(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        st = Store(db)
        db.create_scan("ai-00000000a1", "example.com", {})
        st.create_run("ai-00000000a1", "ai-00000000a1", ["example.com"], "claude-opus-5-5", 10, {}, "x")
        db.upsert_host("ai-00000000a1", "ssh.example.com", {"alive": True, "ai_depth": 2})
        db.upsert_host("ai-00000000a1", "dead.example.com", {"alive": False})
        st.update_run("ai-00000000a1", status="done", snapshot={"ssh.example.com": {"alive": True, "ports": [22], "findings": []},
                                                              "www.example.com": {"alive": True, "ports": [443], "findings": []}})
        st.event("ai-00000000a1", "finding", {"severity": "high", "host": "ssh.example.com", "title": "Old SSH"})
        db.create_scan("ai-00000000a2", "example.com", {})
        st.create_run("ai-00000000a2", "ai-00000000a2", ["example.com"], "claude-sonnet-5-5", 10, {}, "x")
        calls = []

        class Eng:
            async def add_hosts(self, hosts, ips=(), extra=None):
                calls.append((hosts, list(ips), extra))
                return {"added": hosts}

        txt = asyncio.run(rn._carry_over(db, st, "ai-00000000a2", Eng()))
        self.assertEqual(calls, [(["ssh.example.com"], [], {"ai_depth": 2, "found_by": "previous_run"})])
        self.assertIn("ssh.example.com", txt)                # nem-webes port → újraellenőrzendő
        self.assertNotIn("www.example.com", txt)
        self.assertIn("Old SSH", txt)
        self.assertIn("discover_subdomains", txt)            # a felderítés ilyenkor is kötelező
        self.assertEqual(asyncio.run(rn._carry_over(db, st, "ai-00000000a1", Eng())), "")   # nincs előző

    def test_union_of_previous_runs(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        st = Store(db)
        for i, hosts in enumerate((["a.example.com", "b.example.com"], ["a.example.com"]), 1):   # a 2. futás hiányos
            rid = f"ai-00000000b{i}"
            db.create_scan(rid, "example.com", {})
            st.create_run(rid, rid, ["example.com"], "claude-opus-5-5", 10, {}, "x")
            for h in hosts:
                db.upsert_host(rid, h, {"alive": True, "ai_depth": 1})
            st.update_run(rid, status="done", snapshot={h: {"alive": True, "ports": [], "findings": []} for h in hosts})
            st.cx.execute("UPDATE ai_runs SET started=? WHERE id=?", (1000 + i, rid))
        db.create_scan("ai-00000000b3", "example.com", {})
        st.create_run("ai-00000000b3", "ai-00000000b3", ["example.com"], "claude-sonnet-5-5", 10, {}, "x")
        got = []

        class Eng:
            async def add_hosts(self, hosts, ips=(), extra=None):
                got.extend(hosts)
                return {"added": hosts}

        asyncio.run(rn._carry_over(db, st, "ai-00000000b3", Eng()))
        self.assertEqual(sorted(got), ["a.example.com", "b.example.com"])


class ClassicCarryOverTest(unittest.TestCase):
    """A klasszikus (nem AI) vizsgálat élő hostjai is visszakerülnek (2026-11-30: két kritikus host csak ott volt)."""

    def test_classic_scan_hosts_and_leads(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        st = Store(db)
        db.create_scan("c1assic0000001", "example.com", {})
        db.set_status("c1assic0000001", "done")
        db.upsert_host("c1assic0000001", "pf.example.com", {"alive": True, "cve": [
            {"id": "php2shell", "severity": "critical", "title": "PHP RCE", "cve": "CVE-2026-109618"}]})
        db.upsert_host("c1assic0000001", "www.example.com", {"alive": True})
        db.upsert_host("c1assic0000001", "gone.example.com", {"alive": False})
        db.create_scan("0ld0000000002", "example.com", {})                 # túl régi: kimarad
        db.set_status("0ld0000000002", "done")
        db.upsert_host("0ld0000000002", "ancient.example.com", {"alive": True})
        db._cx.execute("UPDATE scans SET created=? WHERE id=?", (1000, "0ld0000000002"))
        db._cx.commit()
        db.create_scan("ai-00000000c1", "example.com", {})
        st.create_run("ai-00000000c1", "ai-00000000c1", ["example.com"], "claude-opus-5-5", 10, {}, "x")
        calls = []

        class Eng:
            async def add_hosts(self, hosts, ips=(), extra=None):
                calls.append((sorted(hosts), extra))
                return {"added": hosts}

        txt = asyncio.run(rn._carry_over(db, st, "ai-00000000c1", Eng()))
        self.assertEqual(calls, [(["pf.example.com", "www.example.com"], {"ai_depth": 1, "found_by": "classic_scan"})])
        self.assertIn("classic scan", txt)
        self.assertIn("pf.example.com", txt.split("Re-check")[1])           # kritikus leletes → újraellenőrzendő
        self.assertNotIn("www.example.com", txt.split("Re-check")[1])
        self.assertNotIn("ancient", txt)


class CveSweepTest(unittest.TestCase):
    """Záró CVE-söprés: minden élő hoston lefut, ahol még nem volt CVE-ellenőrzés (CDN/felhő, nem szkennelt)."""

    def test_sweeps_only_unchecked_alive_hosts(self):
        from types import SimpleNamespace
        from app.airecon.agent import Agent
        got, evs = [], []

        class Eng:
            async def run_cve(self, hosts=None):
                got.extend(hosts)

        from app.airecon.scope import Scope
        inv = [{"host": "cdn.example.com", "alive": True}, {"host": "done.example.com", "alive": True, "cve": []},
               {"host": "dead.example.com", "alive": False},
               {"host": "examp1e.com", "alive": True}]                  # lookalike → passive_only, kimarad
        scope = Scope(["example.com"])
        scope.lookalikes.add("examp1e.com")
        stub = SimpleNamespace(ctx=SimpleNamespace(db=SimpleNamespace(hosts=lambda sid: inv,
                                                                      update_host_fields=lambda *a: None),
                                                   scan_id="s", engine=lambda: Eng(), scope=scope),
                               _ev=lambda kind, payload: evs.append((kind, payload["text"])))
        from app.airecon import agent as ag

        async def no_ns(self, domains, limit=200):
            return None
        for p in (mock.patch.object(ag, "CVE_SWEEP", True), mock.patch.object(Scope, "load_ns", no_ns)):
            p.start()
            self.addCleanup(p.stop)
        asyncio.run(Agent._cve_sweep(stub))
        self.assertEqual(got, ["cdn.example.com"])
        self.assertIn("1 alive hosts", evs[0][1])
        got.clear(); evs.clear()
        inv[0]["cve"] = []
        asyncio.run(Agent._cve_sweep(stub))                 # nincs mit ellenőrizni → nincs hívás, nincs esemény
        self.assertEqual((got, evs), ([], []))
