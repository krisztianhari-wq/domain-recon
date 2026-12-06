"""KEMtrail (opcionális mély PQ): felderítés, hostnév-ellenőrzés, hamis `kemtrail` szkript, hibatűrés (nincs hálózat)."""
import asyncio
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app import kemtrail as k

REPORT = {"tool": {"name": "kemtrail", "version": "0.3.0"}, "targets": [
    {"target": {"input": "www.example.com:443", "host": "www.example.com", "port": 443, "protocol": "tls"}, "state": "assessed",
     "key_exchange": {"status": "pq_with_classical_fallback", "summary": "ok", "pq_supported": "yes",
                      "modern_client_negotiates_pq": "yes", "classical_accepted": "yes",
                      "negotiated": {"algorithm": "X25519MLKEM768"},
                      "pq_options": [{"name": "X25519MLKEM768", "supported": "yes"}, {"name": "MLKEM1024", "supported": "no"}]},
     "authentication": {"status": "classical_only", "summary": "RSA"},
     "findings": [{"id": "KT-TLS-KX-CLASSICAL-FALLBACK", "priority": "low", "title": "Classical fallback"}], "probes": [{"x": 1}]},
    {"target": {"host": "x", "port": "bad"}}, "junk"]}


def fake_exe(d: str, body: str, name="kemtrail") -> str:
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(p, stat.S_IRWXU)
    return p


class DetectTest(unittest.TestCase):
    def test_not_available(self):
        with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": "/nonexistent/kemtrail"}):
            self.assertFalse(k.available())
            self.assertEqual(asyncio.run(k.run(["www.example.com:443"])), {"available": False, "results": {}})
        with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": ""}), mock.patch("shutil.which", return_value=None):
            self.assertFalse(k.available())

    def test_path_lookup(self):
        with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": ""}), mock.patch("shutil.which", return_value="/usr/bin/kemtrail"):
            self.assertEqual(k.path(), "/usr/bin/kemtrail")

    def test_target_arg_strict(self):
        self.assertEqual(k.target_arg("WWW.Example.com.", 443), "www.example.com:443")
        for bad in ("-evil.example.com", "a b.example.com", "x;rm.example.com", "example", "$(id).example.com", "192.0.2.1", "",
                    "a..example.com", "ex_ample.example.com"):
            self.assertIsNone(k.target_arg(bad, 443), bad)
        self.assertIsNone(k.target_arg("example.com", 0))
        self.assertIsNone(k.target_arg("example.com", "443"))

    def test_parse(self):
        r = k.parse(json.dumps(REPORT))
        self.assertEqual(list(r), ["www.example.com:443"])
        x = r["www.example.com:443"]
        self.assertEqual((x["kx_status"], x["negotiated"], x["pq_options"]), ("pq_with_classical_fallback", "X25519MLKEM768", ["X25519MLKEM768"]))
        self.assertNotIn("probes", x)
        self.assertEqual(k.parse("not json"), {})
        self.assertEqual(k.parse("[]"), {})
        self.assertEqual(k.parse('{"targets": 5}'), {})


class RunTest(unittest.TestCase):
    def test_fake_script(self):
        with tempfile.TemporaryDirectory() as d:
            argv = os.path.join(d, "argv.txt")
            exe = fake_exe(d, f"echo \"$@\" > {argv}\ncat <<'EOF'\n{json.dumps(REPORT)}\nEOF\n")
            with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": exe}):
                r = asyncio.run(k.run(["www.example.com:443"]))
            self.assertTrue(r["available"])
            self.assertIn("www.example.com:443", r["results"])
            with open(argv) as fh:
                got = fh.read().split()
            self.assertEqual(got, ["scan", "-f", "json", "--", "www.example.com:443"])

    def test_garbage_timeout_and_invalid_targets(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": fake_exe(d, "echo garbage\n")}):
                r = asyncio.run(k.run(["www.example.com:443"]))
                self.assertEqual(r["results"], {})
                self.assertIn("no parsable", r["error"])
                self.assertEqual(asyncio.run(k.run(["bad target;ls"]))["results"], {})     # érvénytelen cél → nem fut
            with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": fake_exe(d, "sleep 5\n", "slow")}):
                r = asyncio.run(k.run(["www.example.com:443"], timeout=0.3))
                self.assertEqual(r["error"], "timeout")


class EngineTest(unittest.TestCase):
    def test_attached_next_to_pq_and_na(self):
        with tempfile.TemporaryDirectory() as d:
            db = dbm.DB(os.path.join(d, "t.db"))
            db.create_scan("s1", "example.com", {})
            db.upsert_host("s1", "www.example.com", {"alive": True, "pq": {"port": 443, "verdict": "hybrid"},
                                                    "ports": [{"port": 443}, {"port": 80}, {"port": 22}]})
            db.upsert_host("s1", "plain.example.com", {"alive": True, "ports": [{"port": 80}]})
            e = eng.Engine(db, "s1", "example.com", {})
            with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": "/nonexistent"}):
                self.assertEqual(asyncio.run(e.kemtrail_scan())["available"], False)
                self.assertNotIn("kemtrail", db.hosts("s1")[0])
            exe = fake_exe(d, f"cat <<'EOF'\n{json.dumps(REPORT)}\nEOF\n")
            with mock.patch.dict(os.environ, {"RECON_KEMTRAIL": exe}):
                r = asyncio.run(e.kemtrail_scan())
            self.assertEqual((r["available"], r["scanned"], r["hosts_with_result"]), (True, 1, 1))
            h = {x["host"]: x for x in db.hosts("s1")}
            self.assertEqual(h["www.example.com"]["pq"]["verdict"], "hybrid")             # a saját PQ-eredmény érintetlen
            self.assertEqual(h["www.example.com"]["kemtrail"]["ports"][0]["negotiated"], "X25519MLKEM768")
            self.assertNotIn("kemtrail", h["plain.example.com"])
            db.close()


if __name__ == "__main__":
    unittest.main()
