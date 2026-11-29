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
