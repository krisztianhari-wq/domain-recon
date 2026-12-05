"""II. javítási kör (megbízhatóság): fel nem oldott host megmarad, fázisonkénti nyilvántartás, közös socket-korlát,
korlátos portsor, IP-duplikáció zár, tényleges törzsméret-korlát, XLSX-bomba elleni korlátok. Nincs hálózat."""
import asyncio
import io
import os
import socket
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app import main


def _engine(d, scan_id="s", **opts):
    db = dbm.DB(os.path.join(d, "t.db"))
    return db, eng.Engine(db, scan_id, "example.com", opts)


class UnresolvedHostTest(unittest.TestCase):
    def _resolve(self, e, gai, cname=()):
        async def getaddrinfo(self_loop, host, *a, **k):
            if isinstance(gai, Exception):
                raise gai
            return gai

        async def dnsq(host, qtype="A", timeout=5.0):
            return 0, list(cname)

        loop = asyncio.new_event_loop()
        try:
            with mock.patch.object(loop, "getaddrinfo", lambda *a, **k: getaddrinfo(None, *a, **k)), \
                    mock.patch.object(eng.nc, "dns_query", dnsq), \
                    mock.patch.object(asyncio, "get_running_loop", lambda: loop):
                return loop.run_until_complete(e._resolve("x.example.com"))
        finally:
            loop.close()

    def test_states(self):
        with tempfile.TemporaryDirectory() as d:
            db, e = _engine(d)
            self.addCleanup(db.close)
            r = self._resolve(e, socket.gaierror(socket.EAI_NONAME, "nx"))
            self.assertEqual((r["resolve"], r["ips"]), ("nxdomain", []))
            r = self._resolve(e, socket.gaierror(socket.EAI_AGAIN, "timeout"))
            self.assertEqual(r["resolve"], "error")          # a feloldó hibája ≠ „nincs”
            r = self._resolve(e, socket.gaierror(socket.EAI_NONAME, "nx"), cname=["t.github.io."])
            self.assertEqual((r["resolve"], r["cname"]), ("cname_only", "t.github.io"))
            r = self._resolve(e, [(2, 1, 6, "", ("192.0.2.9", 0))])
            self.assertEqual((r["resolve"], r["ips"]), ("ok", ["192.0.2.9"]))

    def test_dead_candidate_is_stored(self):
        with tempfile.TemporaryDirectory() as d:
            db, e = _engine(d)
            self.addCleanup(db.close)
            db.create_scan("s", "example.com", {})

            async def res(host):
                return {"ips": [], "public_ips": [], "cname": None, "v4": [], "v6": [], "ips_info": [],
                        "resolve": "nxdomain"}
            with mock.patch.object(e, "_resolve", res):
                out = asyncio.run(e._resolve_all(["dead.example.com"], set()))
                self.assertIn("dead.example.com", out)
                rec = {h["host"]: h for h in db.hosts("s")}["dead.example.com"]
                self.assertFalse(rec["alive"])
                self.assertEqual(rec["resolve"], "nxdomain")
                # az AI-felvétel (keep_dead=False) továbbra sem tesz be feloldhatatlan nevet
                out2 = asyncio.run(e._resolve_all(["dead2.example.com"], set(), keep_dead=False))
                self.assertEqual(out2, {})


class RegistryTest(unittest.TestCase):
    def test_two_phases_one_scan(self):
        with tempfile.TemporaryDirectory() as d:
            db, a = _engine(d)
            self.addCleanup(db.close)
            b = eng.Engine(db, "s", "example.com", {})
            a._register()
            b._register()
            a._unregister()                            # az egyik fázis vége nem törli a másik kezelőjét
            self.assertIn(b, eng._ENGINES["s"])
            a._register()
            self.assertTrue(eng.cancel_scan("s"))      # mindkét futó fázist megszakítja
            self.assertTrue(a._canceled and b._canceled)
            a._unregister()
            b._unregister()
            self.assertNotIn("s", eng._ENGINES)
            self.assertFalse(eng.cancel_scan("s"))


class SocketBudgetTest(unittest.TestCase):
    def test_one_semaphore_per_process_loop(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                db, a = _engine(d)
                self.addCleanup(db.close)
                b = eng.Engine(db, "s2", "example.org", {})
                self.assertIs(a._gsem, b._gsem)
                self.assertIs(a._gsem, eng.global_sem())
        asyncio.run(go())

    def test_port_queue_is_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            db, e = _engine(d, intensity="polite")
            self.addCleanup(db.close)
            e.profile = list(range(1, 3001))
            e.pc = 5
            live = peak = calls = 0

            async def tcp_check(ip, port, timeout):
                nonlocal live, peak, calls
                live += 1
                calls += 1
                peak = max(peak, live)
                await asyncio.sleep(0)
                live -= 1
                return port in (22, 443), 1.0

            with mock.patch.object(eng.nc, "tcp_check", tcp_check):
                found = asyncio.run(e._scan_ip("192.0.2.1"))
        self.assertEqual(found, [22, 443])
        self.assertEqual(calls, 3000)
        self.assertLessEqual(peak, 5)

    def test_same_ip_scanned_once_when_concurrent(self):
        with tempfile.TemporaryDirectory() as d:
            db, e = _engine(d)
            self.addCleanup(db.close)
            n = 0

            async def scan_ip(ip):
                nonlocal n
                n += 1
                await asyncio.sleep(0.01)
                return [443]

            async def go():
                return await asyncio.gather(*(e._ports_of("192.0.2.1") for _ in range(8)))

            with mock.patch.object(e, "_scan_ip", scan_ip):
                res = asyncio.run(go())
        self.assertEqual(n, 1)
        self.assertTrue(all(r == [443] for r in res))


class BodyLimitTest(unittest.TestCase):
    def _call(self, chunks, headers=(), path="/api/scan", limit=100):
        mw = main.BodyLimitMiddleware(None, lambda p: limit)
        sent = []
        queue = [{"type": "http.request", "body": c, "more_body": True} for c in chunks]

        async def receive():
            return queue.pop(0) if queue else {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)

        async def app(scope, rcv, snd):
            while True:
                m = await rcv()
                if m["type"] != "http.request" or not m.get("more_body"):
                    break
            await snd({"type": "http.response.start", "status": 200, "headers": []})
            await snd({"type": "http.response.body", "body": b"ok"})

        mw.app = app
        asyncio.run(mw({"type": "http", "path": path, "headers": list(headers)}, receive, send))
        return sent[0]["status"]

    def test_chunked_body_over_limit_is_413(self):
        self.assertEqual(self._call([b"x" * 60, b"x" * 60]), 413)         # nincs Content-Length

    def test_small_chunked_ok(self):
        self.assertEqual(self._call([b"x" * 30, b"x" * 30]), 200)

    def test_declared_length_rejected_early(self):
        self.assertEqual(self._call([b"x"], headers=[(b"content-length", b"500")]), 413)


class XlsxLimitTest(unittest.TestCase):
    def _xlsx(self, rows, sheets=1, cols=1):
        from openpyxl import Workbook
        wb = Workbook()
        for i in range(sheets):
            ws = wb.active if i == 0 else wb.create_sheet()
            for r in range(rows):
                ws.append(["a%d" % r] * cols)
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    def test_normal_file_reads(self):
        cells = list(main._xlsx_cells(self._xlsx(5, cols=2)))
        self.assertEqual(len(cells), 10)

    def test_row_limit(self):
        with mock.patch.object(main, "XLSX_MAX_ROWS", 10):
            with self.assertRaises(main.ImportLimit):
                list(main._xlsx_cells(self._xlsx(30)))

    def test_cell_limit(self):
        with mock.patch.object(main, "XLSX_MAX_CELLS", 20):
            with self.assertRaises(main.ImportLimit):
                list(main._xlsx_cells(self._xlsx(30)))

    def test_sheet_limit(self):
        with mock.patch.object(main, "XLSX_MAX_SHEETS", 2):
            with self.assertRaises(main.ImportLimit):
                list(main._xlsx_cells(self._xlsx(1, sheets=3)))

    def test_unpacked_size_limit(self):
        with mock.patch.object(main, "XLSX_MAX_UNPACKED", 1000):
            with self.assertRaises(main.ImportLimit):
                list(main._xlsx_cells(self._xlsx(50)))

    def test_time_limit(self):
        with mock.patch.object(main, "XLSX_MAX_SECONDS", -1):
            with self.assertRaises(main.ImportLimit):
                list(main._xlsx_cells(self._xlsx(5)))

    def test_not_a_zip(self):
        with self.assertRaises(main.ImportLimit):
            list(main._xlsx_cells(b"PK\x03\x04garbage"))


if __name__ == "__main__":
    unittest.main()
