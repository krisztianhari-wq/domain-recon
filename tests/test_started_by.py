"""started_by: a kezdeményező e-mail csak ellenőrzött proxy-titok mellett kerül rögzítésre; migráció."""
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ["RECON_DATA"] = _TMP.name

from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402
from app.airecon import run as rrun  # noqa: E402
from app.airecon.store import Store  # noqa: E402
from app.db import DB  # noqa: E402

SECRET = "s3cret"
MAIL = "User@Example.com"


class StartedByTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = TestClient(main.app)

    def _scan(self, headers, secret):
        with mock.patch.object(main, "PROXY_SECRET", secret), \
                mock.patch.object(main.engine, "start_passive", lambda *a, **k: None):
            r = self.c.post("/api/scan", json={"domain": "example.com"}, headers=headers)
        self.assertEqual(r.status_code, 200, r.text)
        main.db.set_status(r.json()["id"], "done")      # a (kikapcsolt) motor nem zárja le: ne érje el a párhuzamos-limitet
        return r.json()

    def test_no_secret_configured_is_none(self):
        j = self._scan({"X-Auth-Request-Email": MAIL}, "")
        self.assertIsNone(j["started_by"])
        self.assertIsNone(main.db.get_scan(j["id"])["started_by"])

    def test_wrong_secret_forbidden(self):
        with mock.patch.object(main, "PROXY_SECRET", SECRET):
            r = self.c.post("/api/scan", json={"domain": "example.com"},
                            headers={"X-Recon-Proxy": "bad", "X-Auth-Request-Email": MAIL})
        self.assertEqual(r.status_code, 403)

    def test_good_secret_records_normalized(self):
        j = self._scan({"X-Recon-Proxy": SECRET, "X-Auth-Request-Email": f"  {MAIL} "}, SECRET)
        self.assertEqual(j["started_by"], "user@example.com")
        self.assertEqual(main.db.get_scan(j["id"])["started_by"], "user@example.com")
        self.assertEqual({s["id"]: s["started_by"] for s in main.db.recent_scans()}[j["id"]], "user@example.com")

    def test_invalid_email_ignored(self):
        self.assertIsNone(self._scan({"X-Recon-Proxy": SECRET, "X-Auth-Request-Email": "nincs-kukac"}, SECRET)["started_by"])
        self.assertEqual(main.norm_email("a@" + "b" * 400), ("a@" + "b" * 400)[:254])

    def test_ai_run_records_started_by(self):
        async def fake_start(db, seeds, **kw):
            Store(db).create_run(kw["run_id"], kw["run_id"], seeds, "m", 1, {}, "auth", started_by=kw["started_by"])
            return kw["run_id"], {}
        body = {"seeds": "example.com", "authorized": True}
        with mock.patch.object(main, "PROXY_SECRET", SECRET), mock.patch.object(rrun, "key_available", lambda: True), \
                mock.patch.object(rrun, "start", fake_start):
            rid = self.c.post("/api/ai/run", json=body,
                              headers={"X-Recon-Proxy": SECRET, "X-Auth-Request-Email": MAIL}).json()["id"]
        run = Store(main.db).get_run(rid)
        self.assertEqual(run["started_by"], "user@example.com")


class MigrationTest(unittest.TestCase):
    def test_old_db_gets_column_null(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "old.db")
            cx = sqlite3.connect(p)
            cx.executescript("CREATE TABLE scans(id TEXT PRIMARY KEY, domain TEXT NOT NULL, opts TEXT NOT NULL, "
                             "status TEXT NOT NULL, stage TEXT, created INTEGER NOT NULL);"
                             "INSERT INTO scans VALUES('x','example.com','{}','done','done',1);")
            cx.commit()
            cx.close()
            db = DB(p)
            Store(db)
            self.assertIsNone(db.get_scan("x")["started_by"])
            cols = {r[1] for r in db._cx.execute("PRAGMA table_info(ai_runs)")}
            self.assertIn("started_by", cols)


if __name__ == "__main__":
    unittest.main()
