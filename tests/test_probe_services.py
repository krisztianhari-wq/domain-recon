"""probe_services: az Ollama-felismerő ne adjon találatot más app saját /api/version végpontjára."""
import asyncio
import unittest
from types import SimpleNamespace as NS

from app import probe_services as ps


class _Client:
    def __init__(self, routes):
        self.routes = routes

    async def get(self, url, timeout=6, headers=None):
        for suffix, (code, text) in self.routes.items():
            if url.endswith(suffix):
                return NS(status_code=code, text=text, headers={})
        return NS(status_code=404, text="", headers={})


class OllamaTest(unittest.TestCase):
    def run_probe(self, routes):
        return asyncio.run(ps._ollama(_Client(routes), "https://app.example.com"))

    def test_other_app_version_endpoint_is_not_ollama(self):
        self.assertIsNone(self.run_probe({"/api/version": (200, '{"version":"0.5.1","name":"some-scanner"}')}))

    def test_real_ollama(self):
        f = self.run_probe({"/api/version": (200, '{"version":"0.5.1"}'), "/api/tags": (200, '{"models":[]}')})
        self.assertEqual(f["id"], "svc-ollama")
        self.assertEqual(f["severity"], "high")

    def test_root_banner(self):
        self.assertIsNotNone(self.run_probe({"/": (200, "Ollama is running")}))


class ParallelTest(unittest.TestCase):
    def test_detectors_run_concurrently(self):
        import time as _t

        class Slow:
            async def get(self, url, timeout=6, headers=None):
                await asyncio.sleep(0.2)
                return NS(status_code=404, text="", headers={})
        t0 = _t.time()
        asyncio.run(ps.probe_host(Slow(), "app.example.com", "192.0.2.1", [443]))
        self.assertLess(_t.time() - t0, 2.0)          # 11 detektor × ~2-3 kérés × 0,2 s egymás után ~5 s lenne


class FieldUpdateTest(unittest.TestCase):
    def test_update_host_fields_keeps_other_fields(self):
        import os
        import tempfile
        from app import db as dbm
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        db.upsert_host("s", "h", {"ports": [{"port": 443}], "alive": True})
        db.update_host_fields("s", "h", {"svc": [{"id": "x"}]})
        h = db.hosts("s")[0]
        self.assertEqual((h["ports"], h["svc"], h["alive"]), ([{"port": 443}], [{"id": "x"}], True))


class TykTest(unittest.TestCase):
    HELLO = '{"status":"pass","version":"5.12.0","description":"Tyk GW","details":{"redis":{"status":"pass"}}}'
    ADMIN = '{"status":"error","message":"Attempted administrative access with invalid or missing key!"}'

    def run_probe(self, routes):
        return asyncio.run(ps._tyk(_Client(routes), "https://gw.example.com"))

    def test_hello_and_control_api(self):
        f = self.run_probe({"/hello": (200, self.HELLO), "/tyk/apis": (403, self.ADMIN)})
        self.assertEqual((f["id"], f["severity"], f["version"]), ("svc-tyk", "medium", "5.12.0"))
        self.assertIn("control API", f["evidence_en"])

    def test_hello_only(self):
        f = self.run_probe({"/hello": (200, self.HELLO), "/tyk/apis": (404, "Not Found")})
        self.assertEqual(f["severity"], "low")

    def test_other_hello_is_not_tyk(self):
        self.assertIsNone(self.run_probe({"/hello": (200, '{"status":"ok"}'), "/tyk/apis": (403, "Forbidden")}))


if __name__ == "__main__":
    unittest.main()
