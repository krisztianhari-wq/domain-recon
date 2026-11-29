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


if __name__ == "__main__":
    unittest.main()
