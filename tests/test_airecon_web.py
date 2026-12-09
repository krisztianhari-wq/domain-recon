"""AI Recon webes API (/api/ai/*): validálás, kulcs-hiány, listázás, 404-ek (ideiglenes adatkönyvtár, nincs LLM-hívás)."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ["RECON_DATA"] = _TMP.name             # a main.py importkor nyitja meg a DB-t

from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402
from app.airecon import run as rrun  # noqa: E402
from app.airecon.store import Store  # noqa: E402

OK_BODY = {"seeds": "example.com", "budget": 1, "minutes": 10, "max_depth": 2, "anon": True, "authorized": True}


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = TestClient(main.app)

    def test_page_and_status(self):
        r = self.c.get("/ai")
        self.assertEqual(r.status_code, 200)
        self.assertIn("ai.js?v=", r.text)
        st = self.c.get("/api/ai/status").json()
        self.assertIn("available", st)
        self.assertEqual(st["running"], [])

    def test_authorization_required(self):
        r = self.c.post("/api/ai/run", json={**OK_BODY, "authorized": False})
        self.assertEqual(r.status_code, 400)

    def test_no_key_503(self):
        with mock.patch.object(rrun, "key_available", lambda: False):
            self.assertEqual(self.c.post("/api/ai/run", json=OK_BODY).status_code, 503)

    def test_bad_seeds_400(self):
        with mock.patch.object(rrun, "key_available", lambda: True):
            self.assertEqual(self.c.post("/api/ai/run", json={**OK_BODY, "seeds": "not a host !!"}).status_code, 400)

    def test_start_runs_in_background_and_lists(self):
        started = {}

        async def fake_start(db, seeds, **kw):
            started.update(kw, seeds=seeds)
            Store(db).create_run(kw["run_id"], kw["run_id"], seeds, "m", kw["budget_usd"], {}, "x")
            await asyncio.sleep(0)
            return kw["run_id"], {}
        with mock.patch.object(rrun, "key_available", lambda: True), mock.patch.object(rrun, "start", fake_start):
            r = self.c.post("/api/ai/run", json={**OK_BODY, "budget": 999, "seeds": "example.com, 8.8.8.8"})
            self.assertEqual(r.status_code, 200)
            rid = r.json()["id"]
        self.assertRegex(rid, r"^ai-[0-9a-f]{10}$")
        self.assertEqual(started["budget_usd"], 20.0)            # a felső korlátra vágva
        self.assertEqual(started["seeds"], ["example.com", "8.8.8.8"])
        self.assertTrue(started["anon"])
        self.assertEqual(started["model"], "claude-opus-5-5")             # alapértelmezés
        ids = [x["id"] for x in self.c.get("/api/ai/runs").json()]
        self.assertIn(rid, ids)
        g = self.c.get(f"/api/ai/run/{rid}/graph").json()
        self.assertEqual((g["nodes"], g["edges"], [a["name"] for a in g["agents"]]), ([], [], ["main"]))
        self.assertEqual(self.c.post(f"/api/ai/run/{rid}/stop").status_code, 409)

    def test_model_choice(self):
        got = {}

        async def fake_start(db, seeds, **kw):
            got.update(kw)
            return kw["run_id"], {}
        with mock.patch.object(rrun, "key_available", lambda: True), mock.patch.object(rrun, "start", fake_start):
            self.assertEqual(self.c.post("/api/ai/run", json={**OK_BODY, "model": "claude-haiku-5-5"}).status_code, 400)
            self.assertEqual(self.c.post("/api/ai/run", json={**OK_BODY, "model": "claude-sonnet-5-5"}).status_code, 200)
        self.assertEqual(got["model"], "claude-sonnet-5-5")
        self.assertEqual([m["id"] for m in self.c.get("/api/ai/status").json()["models"]],
                         ["claude-opus-5-5", "claude-sonnet-5-5"])

    def test_time_limit_auto_by_default(self):
        got = []

        async def fake_start(db, seeds, **kw):
            got.append(kw)
            return kw["run_id"], {}
        body = {k: v for k, v in OK_BODY.items() if k != "minutes"}
        with mock.patch.object(rrun, "key_available", lambda: True), mock.patch.object(rrun, "start", fake_start):
            for extra in ({}, {"minutes": "auto"}, {"minutes": 0}, {"minutes": 45}):
                self.assertEqual(self.c.post("/api/ai/run", json={**body, **extra}).status_code, 200)
                asyncio.run(asyncio.sleep(0.05))
        self.assertEqual([(g["auto_time"], g["minutes"]) for g in got],
                         [(True, 30.0), (True, 30.0), (True, 30.0), (False, 45.0)])

    def test_unknown_run_404(self):
        for path in ("/api/ai/run/ai-0000000000", "/api/ai/run/x/events", "/api/ai/run/../graph"):
            self.assertIn(self.c.get(path).status_code, (404, 405))


if __name__ == "__main__":
    unittest.main()


class InterruptOnlyAtStartupTest(unittest.TestCase):
    """Egy `make_router` (pl. `from app import main` a futó konténerben) ne zárja le a futó AI Recont; csak az indulás."""

    def test_router_creation_does_not_mark(self):
        from app.airecon import web
        with mock.patch.object(Store, "mark_interrupted", autospec=True) as m:
            web.make_router(main.db)
            self.assertEqual(m.call_count, 0)
            from fastapi import FastAPI
            a = FastAPI()
            a.include_router(web.make_router(main.db))
            with TestClient(a):
                pass
            self.assertGreaterEqual(m.call_count, 1)


class HideDeleteTest(unittest.TestCase):
    """Küldetésnapló: csempe elrejtése / visszahozása és végleges törlése."""

    @classmethod
    def setUpClass(cls):
        cls.c = TestClient(main.app)

    def _mk(self, rid):
        Store(main.db).create_run(rid, rid, ["example.com"], "claude-opus-5-5", 1.0, {}, "test")
        Store(main.db).update_run(rid, status="done")

    def test_hide_unhide(self):
        self._mk("ai-00000000a1")
        self.assertTrue(self.c.post("/api/ai/run/ai-00000000a1/hide").json()["hidden"])
        row = [r for r in self.c.get("/api/ai/runs").json() if r["id"] == "ai-00000000a1"][0]
        self.assertTrue(row["hidden"])
        self.c.post("/api/ai/run/ai-00000000a1/hide?hidden=false")
        row = [r for r in self.c.get("/api/ai/runs").json() if r["id"] == "ai-00000000a1"][0]
        self.assertFalse(row["hidden"])

    def test_run_detail_has_severity_counts(self):
        self._mk("ai-00000000c3")
        main.db.create_scan("ai-00000000c3", "example.com", {})
        # a „queued” vizsgálat a közös teszt-DB-ben a /api/scan 2-es korlátjába számítana más tesztekben
        self.addCleanup(main.db.delete_scan, "ai-00000000c3")
        main.db.upsert_host("ai-00000000c3", "gpu.example.com", {"ips": ["192.0.2.40"], "svc": [
            {"id": "ollama-open", "severity": "critical", "cve": "CVE-2024-37032", "title_en": "Ollama API open"}]})
        Store(main.db).event("ai-00000000c3", "finding", {"host": "gpu.example.com", "severity": "critical",
                                                          "title": "Open Ollama", "evidence": "CVE-2024-37032"})
        c = self.c.get("/api/ai/run/ai-00000000c3").json()["sev_counts"]
        self.assertEqual(c["critical"], 1)

    def test_delete(self):
        self._mk("ai-00000000b2")
        Store(main.db).event("ai-00000000b2", "note", {"text": "x"})
        self.assertEqual(self.c.delete("/api/ai/run/ai-00000000b2").status_code, 200)
        self.assertEqual(self.c.get("/api/ai/run/ai-00000000b2").status_code, 404)
        self.assertEqual(Store(main.db).events("ai-00000000b2"), [])
        self.assertEqual(self.c.delete("/api/ai/run/ai-00000000b2").status_code, 404)
        self.assertEqual(self.c.post("/api/ai/run/ai-00000000ff/hide").status_code, 404)
