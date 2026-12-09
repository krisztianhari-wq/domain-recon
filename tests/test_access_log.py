"""Hozzáférési napló: ki mit nyitott meg / töltött le (append-only, 10 perces összevonás, 365 napos megőrzés)."""
import os
import tempfile
import time
import unittest
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ["RECON_DATA"] = _TMP.name

from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402
from app.airecon.store import Store  # noqa: E402
from app.db import ACCESS_DEDUP, ACCESS_KEEP, DB  # noqa: E402

SECRET = "s3cret"
HDR = {"X-Recon-Proxy": SECRET, "X-Auth-Request-Email": "Viewer@Example.com"}


def _rows(db=None):
    return [dict(r) for r in (db or main.db)._cx.execute("SELECT * FROM access_log ORDER BY id")]


class AccessLogTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = TestClient(main.app)
        cls.p = mock.patch.object(main, "PROXY_SECRET", SECRET)
        cls.p.start()

    @classmethod
    def tearDownClass(cls):
        cls.p.stop()

    def setUp(self):
        main.db._cx.execute("DELETE FROM access_log")
        main.db._cx.commit()

    def _scan(self, sid="acc1", status="done"):
        main.db.create_scan(sid, "example.com", {})
        main.db.set_status(sid, status)
        return sid

    def test_view_logged_once_in_window(self):
        sid = self._scan()
        for _ in range(3):
            self.assertEqual(self.c.get(f"/api/scan/{sid}", headers=HDR).status_code, 200)
        rows = _rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["email"], rows[0]["action"], rows[0]["target"], rows[0]["domain"]),
                         ("viewer@example.com", "view", sid, "example.com"))

    def test_new_row_after_window(self):
        sid = self._scan("acc2")
        self.c.get(f"/api/scan/{sid}", headers=HDR)
        main.db._cx.execute("UPDATE access_log SET ts=ts-?", (ACCESS_DEDUP + 5,))
        main.db._cx.commit()
        self.c.get(f"/api/scan/{sid}", headers=HDR)
        self.assertEqual(len(_rows()), 2)

    def test_running_scan_poll_not_logged(self):
        sid = self._scan("acc3", status="running")
        # a „running” sor a közös teszt-DB-ben maradna, és a /api/scan 2-es korlátját más tesztekben kimerítené
        self.addCleanup(main.db.delete_scan, sid)
        self.c.get(f"/api/scan/{sid}", headers=HDR)
        self.assertEqual(_rows(), [])

    def test_lists_and_version_not_logged(self):
        self.c.get("/api/scans", headers=HDR)
        self.c.get("/api/version", headers=HDR)
        self.assertEqual(_rows(), [])

    def test_no_email_no_log(self):
        sid = self._scan("acc4")
        self.c.get(f"/api/scan/{sid}", headers={"X-Recon-Proxy": SECRET})
        self.assertEqual(_rows(), [])

    def test_report_and_exports(self):
        sid = self._scan("acc5")
        self.assertEqual(self.c.get(f"/report?id={sid}&focus=ai", headers=HDR).status_code, 200)
        self.assertEqual(self.c.get(f"/report?id={sid}", headers=HDR).status_code, 200)
        for ext in ("json", "md", "csv", "xlsx", "pdf"):
            self.assertEqual(self.c.get(f"/api/export/{sid}.{ext}", headers=HDR).status_code, 200, ext)
        self.assertEqual(self.c.get(f"/api/export/{sid}.pdf?focus=ai", headers=HDR).status_code, 200)
        got = {(r["action"], r["format"]) for r in _rows()}
        self.assertEqual(got, {("report", "html:ai"), ("report", "html"), ("download", "json"), ("download", "md"),
                               ("download", "csv"), ("download", "xlsx"), ("download", "pdf"), ("download", "pdf:ai")})

    def test_scan_delete_logged_with_domain(self):
        sid = self._scan("acc6")
        self.assertEqual(self.c.delete(f"/api/scan/{sid}", headers=HDR).status_code, 200)
        r = _rows()[-1]
        self.assertEqual((r["action"], r["target"], r["domain"]), ("delete", sid, "example.com"))

    def test_ai_run_view_hide_delete(self):
        rid = "ai-0123456789"
        Store(main.db).create_run(rid, rid, ["example.org"], "m", 1, {}, "auth")
        Store(main.db).update_run(rid, status="done")
        main.db.create_scan(rid, "example.org", {})
        main.db.set_status(rid, "done")
        self.assertEqual(self.c.get(f"/api/ai/run/{rid}", headers=HDR).status_code, 200)
        self.c.get(f"/api/ai/run/{rid}/events", headers=HDR)          # pollozás: nem naplózott
        self.assertEqual(self.c.post(f"/api/ai/run/{rid}/hide?hidden=true", headers=HDR).status_code, 200)
        self.assertEqual(self.c.post(f"/api/ai/run/{rid}/hide?hidden=false", headers=HDR).status_code, 200)
        self.assertEqual(self.c.delete(f"/api/ai/run/{rid}", headers=HDR).status_code, 200)
        self.assertEqual([r["action"] for r in _rows()], ["view", "hide", "unhide", "delete"])
        self.assertTrue(all(r["target"] == rid and r["domain"] == "example.org" for r in _rows()))

    def test_retention_prune_only_old(self):
        db = DB(os.path.join(_TMP.name, "ret.db"))
        db.log_access("a@b.c", "view", "x1", "e.com")
        db._cx.execute("INSERT INTO access_log(ts,email,action,target) VALUES(?,?,?,?)",
                       (int(time.time()) - ACCESS_KEEP - 10, "a@b.c", "view", "old"))
        db._cx.commit()
        db.prune_access()
        self.assertEqual([r["target"] for r in _rows(db)], ["x1"])


if __name__ == "__main__":
    unittest.main()
