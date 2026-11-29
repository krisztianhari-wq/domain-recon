"""Válasz nélküli („silent”) portok: a TCP-kapcsolat létrejött, de nincs HTTP/TLS/banner → nem megerősített."""
import asyncio
import unittest
from unittest import mock

from app import engine as eng
from app import fingerprint as fp
from app import report
from app.airecon import tools as tl


async def _empty(*a, **k):
    return ""


async def _banner(*a, **k):
    return "SSH-2.0-OpenSSH_9.9"


class SilentTest(unittest.TestCase):
    def test_fingerprint_marks_silent(self):
        with mock.patch.object(fp, "grab_banner", _empty):
            self.assertTrue(asyncio.run(fp.fingerprint("h.example.com", "192.0.2.1", 9001))["silent"])
        with mock.patch.object(fp, "grab_banner", _banner):
            self.assertNotIn("silent", asyncio.run(fp.fingerprint("h.example.com", "192.0.2.1", 22)))

    def test_exposed_flag_says_verify(self):
        e = eng.Engine.__new__(eng.Engine)
        flags = e._exposed_flags([{"port": 6379, "silent": True}, {"port": 3306, "banner": "x"}])
        self.assertIn("ellenőrizendő", flags[0])
        self.assertNotIn("ellenőrizendő", flags[1])

    def test_ai_row_and_report(self):
        h = {"host": "a.example.com", "ips": ["192.0.2.1"], "alive": True,
             "ports": [{"port": 443, "http": {"status": 200}}, {"port": 9000, "silent": True}]}
        row = tl._row(h)
        self.assertEqual((row["ports"], row["silent_ports"]), ([443], [9000]))
        j = report._host_clean(h)
        self.assertTrue(next(p for p in j["ports"] if p["port"] == 9000)["silent"])


if __name__ == "__main__":
    unittest.main()
