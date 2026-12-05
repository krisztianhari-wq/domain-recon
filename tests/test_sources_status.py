"""Passzív források állapota: a „nem válaszolt” látszik, és nem azonos a „nincs találat”-tal. Nincs hálózat."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

import httpx

from app import db as dbm
from app import engine as eng
from app import sources


class _Resp:
    def __init__(self, status=200, data=None, text=""):
        self.status_code, self._data, self.text = status, data, text

    def json(self):
        return self._data


class FakeClient:
    def __init__(self, routes):
        self.routes = routes

    async def get(self, url, timeout=None):
        for key, val in self.routes.items():
            if key in url:
                if isinstance(val, Exception):
                    raise val
                return val
        return _Resp(200, [])


class GatherReportTest(unittest.TestCase):
    def test_failures_are_reported_not_silent(self):
        client = FakeClient({
            "crt.sh": httpx.ReadTimeout("t"),
            "certspotter": _Resp(200, [{"id": 1, "dns_names": ["a.example.com"]}]),
            "hackertarget": _Resp(200, text="API count exceeded - Increase Quota"),
            "jldc.me": _Resp(502),
            "web.archive.org": _Resp(200, [["original"]]),
        })
        rep = {}
        async def nosleep(_s):
            return None
        with mock.patch.object(sources.asyncio, "sleep", nosleep):
            hosts, _ = asyncio.run(sources.gather("example.com", client, report=rep))
        self.assertIn("a.example.com", hosts)
        self.assertEqual(rep["certspotter"], {"status": "ok", "n": 1})
        self.assertEqual(rep["wayback"], {"status": "ok", "n": 0})          # válaszolt, de nincs találat
        self.assertEqual(rep["crt.sh"]["status"], "error")
        self.assertEqual(rep["crt.sh"]["error"], "időtúllépés")
        self.assertEqual(rep["anubis"]["error"], "HTTP 502")
        self.assertIn("napi korlát", rep["hackertarget"]["error"])
        msg = sources.summarize(rep)
        self.assertIn("crt.sh", msg)
        self.assertNotIn("wayback", msg)

    def test_all_ok_has_no_message(self):
        self.assertEqual(sources.summarize({"x": {"status": "ok", "n": 0}}), "")


class EngineSourcesTest(unittest.TestCase):
    def test_discover_stores_and_exposes_failures(self):
        with tempfile.TemporaryDirectory() as d:
            db = dbm.DB(os.path.join(d, "t.db"))
            self.addCleanup(db.close)
            db.create_scan("s", "example.com", {})
            e = eng.Engine(db, "s", "example.com", {})

            async def gather(domain, client, use_hackertarget=True, report=None):
                report.update({"crt.sh": {"status": "error", "n": 0, "error": "időtúllépés"},
                               "anubis": {"status": "ok", "n": 0}})
                return {domain}, {}

            async def wc(base):
                return []

            async def resolve(h):
                return {"ips": [], "public_ips": [], "cname": None, "v4": [], "v6": [], "ips_info": [],
                        "resolve": "nxdomain"}

            with mock.patch.object(eng.sources, "gather", gather), mock.patch.object(eng.enrich, "detect_wildcard", wc), \
                    mock.patch.object(e, "_resolve", resolve):
                asyncio.run(e._discover(["example.com"]))
            sc = db.get_scan("s")
            self.assertEqual(sc["sources"]["example.com"]["crt.sh"]["error"], "időtúllépés")
            self.assertIn("crt.sh", sc["note"])
            self.assertIn("example.com", e.last_sources)


if __name__ == "__main__":
    unittest.main()
