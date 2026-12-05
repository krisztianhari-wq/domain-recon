"""app/pin.py: az aktív próbák klienséhez kötött (DNS-rebinding-álló) kapcsolat – helyi szerverrel, hálózat nélkül."""
import asyncio
import unittest
from unittest import mock

import httpx

from app import engine as eng
from app import pin


def _fake_dns(loop, mapping):
    real = loop.getaddrinfo

    async def gai(host, port, **kw):
        if host in mapping:
            return [(2 if ":" not in ip else 10, 1, 6, "", (ip, port)) for ip in mapping[host]]
        return await real(host, port, **kw)
    loop.getaddrinfo = gai


class PinTest(unittest.TestCase):
    def _run(self, mapping, allow, url_host="victim.test"):
        seen = {"hits": 0, "host": None}

        async def handle(r, w):
            seen["hits"] += 1
            req = (await r.readuntil(b"\r\n\r\n")).decode()
            seen["host"] = [ln for ln in req.split("\r\n") if ln.lower().startswith("host:")][0]
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await w.drain()
            w.close()

        async def main():
            srv = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            _fake_dns(asyncio.get_running_loop(), mapping)
            try:
                async with pin.pinned_client(allow, timeout=3) as c:
                    try:
                        r = await c.get(f"http://{url_host}:{port}/")
                        return r.status_code
                    except httpx.ConnectError as e:
                        return str(e)
            finally:
                srv.close()
        return asyncio.run(main()), seen

    def test_loopback_blocked(self):
        res, seen = self._run({"victim.test": ["127.0.0.1"]}, lambda ip: eng.scannable(ip, False))
        self.assertIn("blocked", res)
        self.assertEqual(seen["hits"], 0)

    def test_ipv4_mapped_blocked(self):
        res, seen = self._run({"victim.test": ["::ffff:127.0.0.1"]}, lambda ip: eng.scannable(ip, False))
        self.assertIn("blocked", res)
        self.assertEqual(seen["hits"], 0)

    def test_ip_literal_blocked(self):
        res, seen = self._run({}, lambda ip: eng.scannable(ip, False), url_host="127.0.0.1")
        self.assertIn("blocked", res)
        self.assertEqual(seen["hits"], 0)

    def test_connects_to_vetted_ip_keeps_host_header(self):
        res, seen = self._run({"victim.test": ["127.0.0.1"]}, lambda ip: True)
        self.assertEqual(res, 200)
        self.assertEqual(seen["hits"], 1)
        self.assertTrue(seen["host"].lower().startswith("host: victim.test:"))

    def test_scannable_unwraps_mapped(self):
        self.assertFalse(eng.scannable("::ffff:127.0.0.1", False))
        self.assertFalse(eng.scannable("::ffff:10.0.0.1", False))
        self.assertTrue(eng.scannable("::ffff:8.8.8.8", False))


if __name__ == "__main__":
    unittest.main()


class PinSelfTest(unittest.TestCase):
    """Codex #18: az indulási önteszt, és a httpx/httpcore belső attribútum hiányának szimulálása."""

    def tearDown(self):
        pin._BROKEN = None

    def test_selftest_passes_on_current_libraries(self):
        self.assertTrue(asyncio.run(pin.selftest()))
        self.assertIsNone(pin._BROKEN)

    def test_missing_internal_attribute_disables_pinned_requests(self):
        class Pool:                      # nincs _network_backend
            pass

        class FakeTransport:
            def __init__(self, **kw):
                self._pool = Pool()

        with mock.patch.object(pin.httpx, "AsyncHTTPTransport", FakeTransport):
            self.assertFalse(asyncio.run(pin.selftest()))
            self.assertIn("self-test failed", pin._BROKEN)
            with self.assertRaises(pin.PinUnavailable):
                pin.pinned_client(lambda ip: True)

    def test_after_failure_no_client_is_built_even_with_good_libraries(self):
        pin._BROKEN = "boom"
        with self.assertRaises(pin.PinUnavailable):
            pin.pinned_client(lambda ip: True)

    def test_backend_that_does_not_stick_is_detected(self):
        class Pool:
            _network_backend = None

            def __setattr__(self, k, v):
                pass                       # a beállítás elnyelődik

        class FakeTransport:
            def __init__(self, **kw):
                self._pool = Pool()

        with mock.patch.object(pin.httpx, "AsyncHTTPTransport", FakeTransport):
            self.assertFalse(asyncio.run(pin.selftest()))
