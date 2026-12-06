"""Aktív DNS-ellenőrzések és UDP-próbák (opt-in): loopback álszerverekkel, internet nélkül.
Dokumentációs értékek: example.com, 192.0.2.x / 198.51.100.x."""
import asyncio
import os
import secrets
import socket
import tempfile
import struct
import threading
import unittest
from types import SimpleNamespace as NS
from unittest import mock

_TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("RECON_DATA", _TMP.name)      # a main.py importkor nyitja meg a DB-t

from app import dnsactive as da
from app import engine as eng
from app import udpscan as us
from app.airecon import tools as rtools
from app.airecon.scope import Scope

LO = "127.0.0.1"


# ---------------- DNS-álszerver (UDP + TCP ugyanazon a porton) ----------------
def _name(n: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in n.rstrip(".").split(".") if x) + b"\x00"


def _rr(name, typ, rdata, ttl=60):
    return _name(name) + struct.pack(">HHIH", typ, 1, ttl, len(rdata)) + rdata


def _qname(data):
    off, labels = 12, []
    while data[off]:
        labels.append(data[off + 1:off + 1 + data[off]].decode())
        off += 1 + data[off]
    return ".".join(labels), struct.unpack(">H", data[off + 1:off + 3])[0], off + 5


class FakeDns:
    """mode: axfr = allowed|refused; denial = nsec|nsec3|unsigned; rec = open|refused"""

    def __init__(self, axfr="refused", denial="unsigned", rec="refused"):
        self.axfr, self.denial, self.rec = axfr, denial, rec
        self.tcp = socket.socket()
        self.tcp.bind((LO, 0))
        self.tcp.listen(5)
        self.port = self.tcp.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((LO, self.port))
        self.udp_seen = []
        self.axfr_seen = 0
        self.run = True
        for f in (self._udp, self._tcp):
            threading.Thread(target=f, daemon=True).start()

    def close(self):
        self.run = False
        self.tcp.close()
        self.udp.close()

    def _reply(self, data, rcode=0, flags_extra=0, answers=b"", an=0, auth=b"", ns=0):
        name, qt, qend = _qname(data)
        hdr = data[:2] + struct.pack(">HHHHH", 0x8000 | flags_extra | rcode, 1, an, ns, 0)
        return hdr + data[12:qend] + answers + auth

    def _udp(self):
        while self.run:
            try:
                data, addr = self.udp.recvfrom(4096)
            except OSError:
                return
            name, qt, _ = _qname(data)
            rd = bool(data[2] & 1)
            do = len(data) > 12 + 5 + len(name) and data[-4:-2] == b"\x80\x00"
            self.udp_seen.append((name, qt, rd, do))
            if rd and qt == 1:                                   # rekurzió-próba
                if self.rec == "open":
                    r = self._reply(data, flags_extra=0x0080 | 0x0100, answers=_rr(name, 1, bytes([192, 0, 2, 1])), an=1)
                else:
                    r = self._reply(data, rcode=5)
            elif do and qt == 1:                                 # tagadás-próba
                if self.denial == "nsec":
                    r = self._reply(data, rcode=3, flags_extra=0x0400, auth=_rr("example.com", 47, _name("a.example.com") + b"\x00\x01\x40"), ns=1)
                elif self.denial == "nsec3":
                    r = self._reply(data, rcode=3, flags_extra=0x0400,
                                    auth=_rr("x.example.com", 50, bytes([1, 1]) + struct.pack(">H", 7) + b"\x00\x01\x00"), ns=1)
                else:
                    r = self._reply(data, rcode=3, flags_extra=0x0400)
            else:                                                # gyökér NS (UDP/53 próba) és egyéb
                r = self._reply(data, flags_extra=0x0400)
            self.udp.sendto(r, addr)

    def _tcp(self):
        while self.run:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            try:
                hdr = c.recv(2)
                data = c.recv(struct.unpack(">H", hdr)[0])
                self.axfr_seen += 1
                if self.axfr == "allowed":
                    soa = _rr("example.com", 6, _name("ns1.example.com") + _name("h.example.com") + struct.pack(">IIIII", 1, 2, 3, 4, 5))
                    recs = [soa, _rr("www.example.com", 1, bytes([192, 0, 2, 2])), _rr("db.example.com", 1, bytes([192, 0, 2, 3])), soa]
                    # két üzenetben: az elsőben SOA + A, a másodikban A + SOA
                    for part, n in ((recs[:2], 2), (recs[2:], 2)):
                        m = self._reply(data, answers=b"".join(part), an=n)
                        c.sendall(struct.pack(">H", len(m)) + m)
                else:
                    m = self._reply(data, rcode=5)
                    c.sendall(struct.pack(">H", len(m)) + m)
            except OSError:
                pass
            finally:
                c.close()


class DnsActiveTest(unittest.TestCase):
    def test_axfr_allowed_records_count_and_sample_only(self):
        s = FakeDns(axfr="allowed")
        self.addCleanup(s.close)
        r = da.axfr(LO, s.port, "example.com")
        self.assertEqual(r["status"], "allowed")
        self.assertEqual(r["records"], 4)
        self.assertEqual(r["sample"], ["www.example.com", "db.example.com"])

    def test_axfr_refused(self):
        s = FakeDns(axfr="refused")
        self.addCleanup(s.close)
        r = da.axfr(LO, s.port, "example.com")
        self.assertEqual((r["status"], r["records"], r["sample"]), ("refused", 0, []))

    def test_axfr_closed_port_is_error_not_allowed(self):
        self.assertEqual(da.axfr(LO, 9, "example.com", timeout=1)["status"], "error")

    def test_denial_types(self):
        for mode, want in (("nsec", "nsec"), ("nsec3", "nsec3"), ("unsigned", "unsigned")):
            s = FakeDns(denial=mode)
            self.addCleanup(s.close)
            r = da.denial(LO, s.port, "example.com")
            self.assertEqual(r["type"], want)
            name, _qt, _rd, do = s.udp_seen[0]
            self.assertTrue(name.endswith(".example.com") and name.startswith("rc-"))   # véletlen, nem létező név
            self.assertTrue(do)
        self.assertEqual(r.get("type"), "unsigned")
        s = FakeDns(denial="nsec3")
        self.addCleanup(s.close)
        self.assertEqual(da.denial(LO, s.port, "example.com")["iterations"], 7)

    def test_denial_silence_is_unknown(self):
        self.assertEqual(da.denial(LO, 9, "example.com", timeout=0.5)["type"], "unknown")

    def test_recursion(self):
        s = FakeDns(rec="open")
        t = FakeDns(rec="refused")
        self.addCleanup(s.close)
        self.addCleanup(t.close)
        self.assertTrue(da.recursion(LO, s.port)["open"])
        self.assertEqual(s.udp_seen[0][:3], ("example.com", 1, True))
        r = da.recursion(LO, t.port)
        self.assertEqual((r["answered"], r["open"]), (True, False))

    def test_collect_findings_log_and_third_party_skip(self):
        s = FakeDns(axfr="allowed", denial="nsec", rec="open")
        self.addCleanup(s.close)

        async def fake_q(name, qtype="A", timeout=5.0):
            if qtype == "NS":
                return 0, ["ns1.example.com", "ns.thirdparty-dns.net"]
            return 0, [LO] if qtype == "A" else []
        with mock.patch.object(da.nc, "dns_query", fake_q):
            res = asyncio.run(da.collect(["example.com"], set(), [], port=s.port, timeout=2))
        ids = sorted(f["id"] for f in res["findings"])
        self.assertEqual(ids, ["dns-axfr-open", "dns-nsec-walkable", "dns-open-resolver"])
        self.assertEqual([x["target"] for x in res["skipped"]], ["ns.thirdparty-dns.net"])   # harmadik fél NS nem érintett
        self.assertEqual({r["probe"] for r in res["log"]}, {"dns-axfr", "dns-denial", "dns-recursion"})
        self.assertEqual(res["probes"], 3)
        self.assertEqual(s.axfr_seen, 1)                                                     # egyetlen AXFR-kísérlet


# ---------------- IKE / NTP álszerver ----------------
def _ike_reply(req, dh=None, addke=(), notify=None):
    ispi = req[:8]
    payloads, first = b"", 0
    if notify:
        first = 41
        payloads = struct.pack(">BBHBBH", 0, 0, 8, 0, 0, notify)
    else:
        tr = [(1, 12), (2, 5), (3, 12), (4, dh)] + [(6, a) for a in addke]
        body = b"".join(struct.pack(">BBHBBH", 0 if n == len(tr) - 1 else 3, 0, 8, t, 0, i) for n, (t, i) in enumerate(tr))
        prop = struct.pack(">BBHBBBB", 0, 0, 8 + len(body), 1, 1, 0, len(tr)) + body
        first = 33
        payloads = struct.pack(">BBH", 34, 0, 4 + len(prop)) + prop + struct.pack(">BBHHH", 40, 0, 8 + 32, dh, 0) + b"\x01" * 32 \
            + struct.pack(">BBH", 0, 0, 4 + 32) + b"\x02" * 32
    return ispi + b"\x11" * 8 + struct.pack(">BBBBII", first, 0x20, 34, 0x20, 0, 28 + len(payloads)) + payloads


class FakeUdp:
    def __init__(self, handler):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LO, 0))
        self.port = self.sock.getsockname()[1]
        self.handler, self.n, self.run = handler, 0, True
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while self.run:
            try:
                d, a = self.sock.recvfrom(4096)
            except OSError:
                return
            self.n += 1
            r = self.handler(self.n, d)
            if r:
                self.sock.sendto(r, a)

    def close(self):
        self.run = False
        self.sock.close()


class UdpScanTest(unittest.TestCase):
    def probe(self, handler):
        s = FakeUdp(handler)
        self.addCleanup(s.close)
        log = da.ProbeLog()
        with mock.patch.object(us, "PAUSE", 0):
            r = us.ike_probe(LO, s.port, log, timeout=1)
        return r, s, log

    def test_pq(self):
        r, s, log = self.probe(lambda n, d: _ike_reply(d, dh=31, addke=(36,)) if n == 2 else _ike_reply(d, dh=31))
        self.assertEqual((r["pq"], r["dh"], r["addke"]), ("pq", "curve25519", ["ML-KEM-768"]))
        self.assertEqual(len(log.rows), 2)                                # legfeljebb két csomag

    def test_classical_ignored_and_rejected(self):
        r, *_ = self.probe(lambda n, d: _ike_reply(d, dh=19))
        self.assertEqual((r["pq"], r["dh"]), ("classical", "ecp256"))
        r, *_ = self.probe(lambda n, d: _ike_reply(d, dh=31) if n == 1 else _ike_reply(d, notify=14))
        self.assertEqual(r["pq"], "classical")

    def test_silence_is_unknown_never_classical(self):
        r, s, _ = self.probe(lambda n, d: None)
        self.assertEqual((r["answered"], r["pq"]), (False, "unknown"))
        self.assertEqual(s.n, 1)                                          # a csendes porton nincs második csomag
        r, *_ = self.probe(lambda n, d: _ike_reply(d, dh=31) if n == 1 else None)
        self.assertEqual(r["pq"], "unknown")                              # az A válaszolt, a B csendes
        r, *_ = self.probe(lambda n, d: _ike_reply(d, notify=14))
        self.assertEqual(r["pq"], "unknown")                              # az A-t sem fogadta el: nincs alap az ítélethez

    def test_ike_request_shape(self):
        pkt = us.build_ike_sa_init(b"\x01" * 8, 31, tuple(us.MLKEM))
        self.assertEqual(struct.unpack(">I", pkt[24:28])[0], len(pkt))
        self.assertEqual((pkt[17], pkt[18]), (0x20, 34))
        self.assertIn(struct.pack(">BBHBBH", 3, 0, 8, 6, 0, 36), pkt)      # ADDKE1 ML-KEM-768 átalakító

    def test_ntp_and_dns_and_collect(self):
        ntp = FakeUdp(lambda n, d: bytes([0x24, 2]) + b"\x00" * 46 if d[0] & 7 == 3 else None)
        dns = FakeUdp(lambda n, d: d[:2] + b"\x81\x00" + struct.pack(">HHHH", 1, 0, 0, 0) + d[12:])
        self.addCleanup(ntp.close)
        self.addCleanup(dns.close)
        self.assertEqual(us.ntp_probe(LO, ntp.port, 1)["stratum"], 2)
        with mock.patch.object(us, "PAUSE", 0), mock.patch.object(da, "PAUSE", 0):
            res = asyncio.run(us.collect({LO: ["www.example.com"]}, ike_ports=(9,), dns_port=dns.port, ntp_port=ntp.port, timeout=0.5))
        self.assertEqual(res["answered"], 1)
        self.assertEqual(sorted(f["id"] for f in res["findings"]), ["udp-dns-exposed", "udp-ntp-exposed"])   # a csend nem lelet
        self.assertEqual({r["probe"] for r in res["log"]}, {"udp-ike", "udp-dns", "udp-ntp"})


# ---------------- opt-in és hatókör-kapu ----------------
class OptInTest(unittest.TestCase):
    def mk(self, opts):
        db = NS(hosts=lambda sid: [], set_ext=lambda *a, **k: None)
        return eng.Engine(db, "s", "example.com", opts)

    def test_engine_refuses_without_optin(self):
        e = self.mk({})
        for call in (e.dns_active(), e.udp_probe()):
            with self.assertRaises(PermissionError):
                asyncio.run(call)

    def test_run_ext_reports_error_and_runs_nothing(self):
        saved = {}
        db = NS(hosts=lambda sid: [], set_ext=lambda sid, k, v: saved.update({k: v}))
        e = eng.Engine(db, "s", "example.com", {})
        with mock.patch.object(da, "collect", side_effect=AssertionError("must not run")), \
                mock.patch.object(us, "collect", side_effect=AssertionError("must not run")):
            for kind in ("dnsactive", "udp"):
                res = asyncio.run(e.run_ext(kind))
                self.assertIn("opt-in", res["error"])
                self.assertEqual(saved[kind]["status"], "error")

    def test_api_requires_explicit_switch(self):
        from fastapi.testclient import TestClient
        from app import main
        sid = "optin-" + secrets.token_hex(4)
        main.db.create_scan(sid, "example.com", {"ports": "service"})
        main.db.set_status(sid, "done")                     # a „queued” vizsgálat a párhuzamos-limitbe számítana
        c = TestClient(main.app)
        calls = []
        with mock.patch.object(main.engine, "start_ext", lambda *a, **k: calls.append(a)):
            self.assertEqual(c.post(f"/api/scan/{sid}/ext/dnsactive", json={}).status_code, 400)
            self.assertEqual(c.post(f"/api/scan/{sid}/ext/udp", json={"dns_udp_probes": "yes"}).status_code, 400)
            self.assertEqual(calls, [])
            self.assertEqual(c.post(f"/api/scan/{sid}/ext/udp", json={"dns_udp_probes": True}).status_code, 200)
        self.assertEqual(calls[0][-1], True)
        self.assertFalse(main._active_opts({})["dns_udp_probes"])             # alapból KI
        self.assertTrue(main._active_opts({"dns_udp_probes": True})["dns_udp_probes"])

    def test_classic_scope_skips_cdn_ips(self):
        hosts = [{"host": "www.example.com", "ips": ["192.0.2.10"]},
                 {"host": "cdn.example.com", "ips": ["104.16.0.1"], "ips_info": [{"ip": "104.16.0.1", "asn": "13335", "org": "Cloudflare"}]}]
        db = NS(hosts=lambda sid: hosts)
        e = eng.Engine(db, "s", "example.com", {"dns_udp_probes": True, "allow_private": True})
        self.assertEqual([h["host"] for h in e._probe_hosts(None)], ["www.example.com"])


class AiGateTest(unittest.TestCase):
    INV = [{"host": "example.com", "alive": True, "found_by": "seed", "ips": ["192.0.2.10"]},
           {"host": "www.example.com", "alive": True, "found_by": "seed", "ips": ["192.0.2.11"]},
           {"host": "lead.example.org", "alive": True, "found_by": "www.example.com", "ips": ["198.51.100.7"]}]

    def ctx(self, opts, ran):
        class Eng:
            async def dns_active(self, domains=None, hosts=None):
                ran.append(("dns", domains, sorted(hosts)))
                return {"domains": [], "findings": [], "log": [], "skipped": []}

            async def udp_probe(self, hosts=None):
                ran.append(("udp", sorted(hosts)))
                return {"ips": [], "findings": [], "log": []}
        inv = [dict(h) for h in self.INV]
        saved = {}
        db = NS(hosts=lambda sid: inv, update_host_fields=lambda sid, h, f: next(x for x in inv if x["host"] == h).update(f),
                get_scan=lambda sid: {}, set_ext=lambda sid, k, v: saved.update({k: v}))
        return NS(db=db, scan_id="s", scope=Scope(["example.com"]), engine=lambda **k: Eng(), opts=opts), saved

    def run_tool(self, ctx, name, args):
        async def no_ns(self, domains, limit=200):
            return None
        with mock.patch.object(Scope, "load_ns", no_ns):
            return asyncio.run(rtools.run_tool(ctx, name, {"intent": "x", "goal_id": 0, **args}))

    def test_tools_refuse_without_run_optin(self):
        ran = []
        ctx, _ = self.ctx({}, ran)
        self.assertIn("not enabled", self.run_tool(ctx, "dns_active_checks", {"domains": ["example.com"]})["error"])
        self.assertIn("not enabled", self.run_tool(ctx, "udp_probes", {"hosts": ["www.example.com"]})["error"])
        self.assertEqual(ran, [])

    def test_only_active_allowed_hosts_are_probed(self):
        ran = []
        ctx, saved = self.ctx({"dns_udp_probes": True}, ran)
        r = self.run_tool(ctx, "udp_probes", {"hosts": ["www.example.com", "lead.example.org"]})
        self.assertEqual(ran, [("udp", ["www.example.com"])])             # a manual_approval host kimarad
        self.assertIn("active_allowed", r["skipped"][0]["reason"])
        self.assertIn("udp", saved)
        ran.clear()
        r = self.run_tool(ctx, "dns_active_checks", {"domains": ["example.com", "lead.example.org", "www.example.com"]})
        self.assertEqual(ran[0][1], ["example.com"])                      # csak az ACTIVE apex; az alhost nem apex
        self.assertEqual({x["target"] for x in r["skipped"]}, {"lead.example.org", "www.example.com"})

    def test_nothing_active_nothing_runs(self):
        ran = []
        ctx, _ = self.ctx({"dns_udp_probes": True}, ran)
        r = self.run_tool(ctx, "udp_probes", {"hosts": ["lead.example.org"]})
        self.assertEqual(ran, [])
        self.assertEqual(r["ips"], [])

    def test_tools_hidden_from_agent_without_optin(self):
        from app.airecon import agent as ag
        a = ag.Agent(NS(opts={}), None, "r", object())
        b = ag.Agent(NS(opts={"dns_udp_probes": True}), None, "r", object())
        self.assertFalse({"dns_active_checks", "udp_probes"} & {t["name"] for t in a.tools})
        self.assertTrue({"dns_active_checks", "udp_probes"} <= {t["name"] for t in b.tools})


if __name__ == "__main__":
    unittest.main()
