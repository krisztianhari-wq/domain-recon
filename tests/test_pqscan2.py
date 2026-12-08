"""PQC II.: böngészőszerű próba, „nem eldönthető” fegyelem, STARTTLS, SSH KEXINIT, új cert-OID-ok.
Hamis szerverek a loopbacken (nincs külső hálózat); a szerverválaszok kézzel épített bájtok."""
import asyncio
import os
import socket
import struct
import threading
import unittest
from unittest import mock

from app import pqscan, report, sshscan
from tests.test_pqscan import MLDSA65, _cert, _hosts  # noqa: F401


# ---------------- hamis TLS-szerver ----------------
def server_hello(group, share_len=None, hrr=False, tls13=True) -> bytes:
    rnd = pqscan._HRR if hrr else os.urandom(32)
    exts = b""
    if tls13:
        exts += struct.pack(">HHH", 43, 2, 0x0304)
    if group is not None:
        if hrr or share_len is None:
            exts += struct.pack(">HHH", 51, 2, group)
        else:
            exts += struct.pack(">HHHH", 51, 4 + share_len, group, share_len) + os.urandom(share_len)
    body = struct.pack(">H", 0x0303) + rnd + b"\x20" + os.urandom(32) + b"\x13\x01\x00" \
        + struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def alert(code) -> bytes:
    return b"\x15\x03\x03\x00\x02\x02" + bytes([code])


def parse_hello(rec: bytes):
    """ClientHello → (groups, [(share_group, share_len)])."""
    p = 4 + 2 + 32
    p += 1 + rec[p]
    p += 2 + struct.unpack(">H", rec[p:p + 2])[0]
    p += 1 + rec[p]
    el = struct.unpack(">H", rec[p:p + 2])[0]
    p += 2
    exts, e, groups, shares = rec[p:p + el], 0, [], []
    while e + 4 <= len(exts):
        t, ln = struct.unpack(">HH", exts[e:e + 4])
        v = exts[e + 4:e + 4 + ln]
        if t == 10:
            groups = [struct.unpack(">H", v[2 + i:4 + i])[0] for i in range(0, len(v) - 2, 2)]
        if t == 51:
            q, end = 2, 2 + struct.unpack(">H", v[:2])[0]
            while q < end:
                g, sl = struct.unpack(">HH", v[q:q + 4])
                shares.append((g, sl))
                q += 4 + sl
        e += 4 + ln
    return groups, shares


class FakeTLS:
    """handler(groups, shares) → bytes | None (bontás) | 'hang' (nem válaszol)."""

    def __init__(self, handler, pre=None):
        self.handler, self.pre, self.calls = handler, pre, []
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            c.settimeout(3)
            if self.pre:
                self.pre(c)
            hdr = c.recv(5)
            if len(hdr) < 5:
                return
            n = struct.unpack(">H", hdr[3:5])[0]
            rec = b""
            while len(rec) < n:
                rec += c.recv(n - len(rec))
            groups, shares = parse_hello(rec)
            self.calls.append((groups, shares))
            r = self.handler(groups, shares)
            if r == "hang":
                import time
                time.sleep(3)
            elif r:
                c.sendall(r)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.srv.close()


def run_assess(handler, **kw):
    srv = FakeTLS(handler, kw.pop("pre", None))
    try:
        with mock.patch.dict(pqscan.STARTTLS_PORTS, kw.pop("starttls", {})):
            return asyncio.run(pqscan.assess("a.example", "127.0.0.1", srv.port, timeout=1.0)), srv
    finally:
        srv.close()


def pq_only(groups):
    return not any(g in pqscan.CLASSICAL_GROUPS for g in groups)


class KeyTest(unittest.TestCase):
    def test_mlkem_ek_is_valid_format(self):
        ek = pqscan.mlkem768_ek()
        self.assertEqual(len(ek), 1184)
        t = ek[:1152]
        for i in range(0, 1152, 3):
            a = t[i] | ((t[i + 1] & 0x0F) << 8)
            b = (t[i + 1] >> 4) | (t[i + 2] << 4)
            self.assertLess(a, 3329)
            self.assertLess(b, 3329)

    def test_browser_hello_has_two_real_shares(self):
        groups, shares = parse_hello(pqscan._client_hello("a.example", pqscan._BROWSER_PQ_GROUPS, pqscan._browser_shares())[5:])
        self.assertEqual(groups, [0x11EC, 29, 23, 24])
        self.assertEqual(shares, [(0x11EC, 1184 + 32), (29, 32)])
        _, empty = parse_hello(pqscan._client_hello("a.example", [0x11EC], None)[5:])
        self.assertEqual(empty, [])


class AssessTest(unittest.TestCase):
    def test_hybrid_server(self):
        r, srv = run_assess(lambda g, s: server_hello(0x11EC, 1120))
        self.assertEqual((r["verdict"], r["browser"], r["kex"]["group"]), ("hybrid", "pq", "X25519MLKEM768"))
        self.assertEqual(len(srv.calls), 2)                                # böngészőszerű próba + tanúsítvány-lekérés

    def test_supports_but_browser_gets_classical(self):
        """A csak-PQ próba elfogadva (HRR), a böngészőszerű klasszikust kap → NEM „hybrid”."""
        def h(groups, shares):
            return server_hello(0x11EC, hrr=True) if pq_only(groups) else server_hello(29, 32)
        r, _ = run_assess(h)
        self.assertEqual((r["verdict"], r["browser"], r["kex"]["status"]), ("pq_supported", "classical", "classical"))
        self.assertTrue(r["kex"]["pq_supported"])
        self.assertEqual(r["advice"], ["not_selected"])

    def test_explicit_no_pq(self):
        def h(groups, shares):
            return alert(40) if pq_only(groups) else server_hello(29, 32)
        r, _ = run_assess(h)
        self.assertEqual((r["verdict"], r["browser"]), ("classical", "classical"))
        self.assertEqual(r["advice"], ["no_pq"])

    def test_classical_but_pq_probe_silent_is_not_classical(self):
        def h(groups, shares):
            return None if pq_only(groups) else server_hello(29, 32)
        r, _ = run_assess(h)
        self.assertEqual(r["verdict"], "classical_negotiated")

    def test_drop_and_timeout_are_unknown(self):
        for h in (lambda g, s: None, lambda g, s: "hang", lambda g, s: b"HTTP/1.1 400 Bad\r\n\r\n"):
            r, _ = run_assess(h)
            self.assertEqual(r["verdict"], "unknown")
            self.assertEqual(r["kex"]["status"], "unknown")

    def test_unexpected_alert_is_unknown(self):
        r, _ = run_assess(lambda g, s: alert(50))                     # decode_error: nem kifejezett elutasítás
        self.assertEqual(r["verdict"], "unknown")
        r, _ = run_assess(lambda g, s: alert(40))                     # elutasít, de nincs TLS 1.3 kontroll-válasz
        self.assertEqual(r["verdict"], "unknown")

    def test_decode_error_on_hybrid_share_falls_back_to_hrr(self):
        """A szerver elutasítja a (nem valódi) ML-KEM-kulcsot (decode_error), de x25519-share-re HRR-ral a hibridet kéri."""
        def h(groups, shares):
            if any(g == 0x11EC for g, _ in shares):
                return alert(50)
            return server_hello(0x11EC, hrr=True)
        r, _ = run_assess(h)
        self.assertEqual((r["verdict"], r["browser"]), ("hybrid", "pq"))

    def test_bad_hybrid_share_size_not_hybrid(self):
        r, _ = run_assess(lambda g, s: server_hello(0x11EC, 32))
        self.assertNotEqual(r["verdict"], "hybrid")
        self.assertEqual(r["note"], "bad_share_size")

    def test_pq_probe_rejected_browser_alert_with_control_ok(self):
        """A böngészőszerű próbát eldobja (méret-intolerancia), a klasszikus kontroll átmegy, a PQ-próba elutasítva."""
        def h(groups, shares):
            if any(g == 0x11EC for g, _ in shares):
                return alert(40)
            return alert(40) if pq_only(groups) else server_hello(29, 32)
        r, _ = run_assess(h)
        self.assertEqual((r["verdict"], r["browser"]), ("classical", "unknown"))

    def test_tls12_server(self):
        r, _ = run_assess(lambda g, s: server_hello(None, tls13=False))
        self.assertEqual((r["verdict"], r["kex"]["tls"]), ("classical", "1.2"))

    def test_connections_capped(self):
        r, srv = run_assess(lambda g, s: alert(40))
        self.assertLessEqual(len(srv.calls), 5)                       # portonként legfeljebb 5 kapcsolat


# ---------------- STARTTLS ----------------
def smtp_pre(c):
    c.sendall(b"220 mx.example ESMTP\r\n")
    assert c.recv(100).startswith(b"EHLO")
    c.sendall(b"250-mx.example\r\n250-SIZE 100\r\n250 STARTTLS\r\n")
    assert c.recv(100).startswith(b"STARTTLS")
    c.sendall(b"220 Ready\r\n")


class StarttlsTest(unittest.TestCase):
    def test_smtp_flow_on_mapped_port(self):
        srv = FakeTLS(lambda g, s: server_hello(0x11EC, 1120), smtp_pre)
        try:
            with mock.patch.dict(pqscan.STARTTLS_PORTS, {srv.port: "smtp"}):
                r = asyncio.run(pqscan.assess("a.example", "127.0.0.1", srv.port, timeout=1.0))
        finally:
            srv.close()
        self.assertEqual((r["verdict"], r["starttls"]), ("hybrid", "smtp"))

    def test_smtp_without_starttls_is_skipped(self):
        def pre(c):
            c.sendall(b"220 x\r\n")
            c.recv(100)
            c.sendall(b"250 only\r\n")
        srv = FakeTLS(lambda g, s: None, pre)
        try:
            with mock.patch.dict(pqscan.STARTTLS_PORTS, {srv.port: "smtp"}):
                r = asyncio.run(pqscan.assess("a.example", "127.0.0.1", srv.port, timeout=1.0))
        finally:
            srv.close()
        self.assertIsNone(r)

    def _neg(self, proto, script):
        a, b = socket.socketpair()
        a.settimeout(2)

        def peer():
            for send, expect in script:
                if send:
                    b.sendall(send)
                if expect:
                    b.recv(100)
            b.close()
        t = threading.Thread(target=peer)
        t.start()
        try:
            return pqscan.starttls_negotiate(a, proto)
        finally:
            t.join()
            a.close()

    def test_imap_pop3(self):
        self.assertTrue(self._neg("imap", [(b"* OK ready\r\n", True), (b"* CAPABILITY X\r\na OK Begin TLS\r\n", False)]))
        self.assertFalse(self._neg("imap", [(b"* OK ready\r\n", True), (b"a BAD no\r\n", False)]))
        self.assertTrue(self._neg("pop3", [(b"+OK hi\r\n", False), (b"", True), (b"+OK go\r\n", False)]))
        self.assertFalse(self._neg("pop3", [(b"+OK hi\r\n", False), (b"", True), (b"-ERR no\r\n", False)]))


# ---------------- SSH ----------------
def name_list(*xs):
    return b"".join(struct.pack(">I", len(x)) + x.encode() for x in xs)


def kexinit_packet(kex, hostkeys) -> bytes:
    pl = b"\x14" + os.urandom(16) + name_list(",".join(kex), ",".join(hostkeys)) \
        + b"".join(name_list("aes256-gcm@openssh.com") for _ in range(8)) + b"\x00" + b"\x00" * 4
    pad = 8 - (len(pl) + 5) % 8 + 8
    return struct.pack(">IB", len(pl) + pad + 1, pad) + pl + b"\x00" * pad


class SshTest(unittest.TestCase):
    def _serve(self, kex, hk, banner=b"SSH-2.0-OpenSSH_9.9\r\n"):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)

        def go():
            c, _ = srv.accept()
            c.settimeout(3)
            c.sendall(b"hello\r\n" + banner)
            c.recv(100)
            c.sendall(kexinit_packet(kex, hk))
            c.close()
            srv.close()
        threading.Thread(target=go, daemon=True).start()
        return srv.getsockname()[1]

    def test_pq_kex_offered(self):
        port = self._serve(["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
                           ["ssh-ed25519", "rsa-sha2-512"])
        r = asyncio.run(sshscan.assess("127.0.0.1", port, 2.0))
        self.assertEqual((r["verdict"], r["kex"]["group"], r["ssh"]["pq_first"]), ("hybrid", "mlkem768x25519-sha256", True))
        self.assertEqual(r["ssh"]["pq_kex"], ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"])
        self.assertEqual(r["auth"], "classical")
        self.assertEqual(r["advice"], [])

    def test_classical_only(self):
        port = self._serve(["curve25519-sha256", "diffie-hellman-group14-sha1"], ["ssh-rsa"])
        r = asyncio.run(sshscan.assess("127.0.0.1", port, 2.0))
        self.assertEqual((r["verdict"], r["auth"], r["advice"]), ("classical", "weak", ["ssh_no_pq"]))

    def test_non_ssh_and_garbage_unknown(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        threading.Thread(target=lambda: (lambda c: (c.sendall(b"HTTP/1.1 400\r\n\r\n"), c.close()))(srv.accept()[0]), daemon=True).start()
        r = asyncio.run(sshscan.assess("127.0.0.1", srv.getsockname()[1], 1.0))
        srv.close()
        self.assertEqual(r["verdict"], "unknown")
        self.assertIsNone(sshscan.parse_kexinit(b"\x15junk"))

    def test_routing(self):
        self.assertTrue(pqscan.is_ssh_port({"port": 2222, "banner": "SSH-2.0-x"}))
        self.assertFalse(pqscan.is_ssh_port({"port": 443}))


# ---------------- cert OID-ok ----------------
class CertOidTest(unittest.TestCase):
    def test_composite_and_hash_slh(self):
        for oid, name in (("1.3.6.1.5.5.7.6.37", "Composite-ML-DSA"), ("1.3.6.1.5.5.7.6.54", "Composite-ML-DSA"),
                          ("2.16.840.1.101.3.4.3.35", "HashSLH-DSA-SHA2-128S"), ("2.16.840.1.101.3.4.3.46", "HashSLH-DSA-SHAKE-256F"),
                          ("2.16.840.1.101.3.4.3.33", "HashML-DSA-65")):
            c = pqscan.classify_cert(_cert(oid, oid))
            self.assertEqual(c["cert_status"], "pq", oid)
            self.assertTrue(c["key_alg"].startswith(name), c["key_alg"])
        c = pqscan.classify_cert(_cert("1.3.6.1.5.5.7.6.36", "1.3.6.1.5.5.7.6.36"))   # a tartományon kívül
        self.assertEqual(c["cert_status"], "unknown")


# ---------------- riport ----------------
def _x(port, verdict, **kw):
    d = {"port": port, "verdict": verdict, "auth": "classical", "kex": {"group": "x25519", "status": "classical", "tls": "1.3"},
         "cert": {}, "advice": kw.pop("advice", [])}
    d.update(kw)
    return d


class ReportTest(unittest.TestCase):
    def _host(self):
        main = _x(443, "pq_supported", browser="classical", advice=["not_selected"])
        main["others"] = [_x(25, "classical_negotiated", starttls="smtp", advice=["undecided"]),
                          _x(22, "classical", proto="ssh", advice=["ssh_no_pq"],
                             kex={"group": "curve25519-sha256", "status": "classical", "tls": None}),
                          _x(993, "unknown", kex={"group": None, "status": "unknown", "tls": None}, advice=["undecided"])]
        return {"host": "a.example.com", "alive": True, "ips": ["192.0.2.1"], "ports": [{"port": 443, "name": "HTTPS"}], "pq": main}

    def test_lines_and_advice(self):
        h = self._host()
        lines = report._pq_lines(h, report._RT["en"])
        self.assertTrue(lines[0].startswith("443: supported but not selected"))
        self.assertIn("browser gets: classical", lines[0])
        self.assertIn("STARTTLS SMTP", lines[1])
        self.assertIn("SSH", lines[2])
        self.assertTrue(lines[3].startswith("993: inconclusive"))
        adv = report._pq_advice(h, "hu")
        self.assertEqual(len(adv), 3)                              # az „undecided” egyszer szerepel

    def test_summary_not_counted_as_classical_when_unknown(self):
        s = report._pq_summary([self._host()])
        self.assertEqual((s["pq_supported"], s["undecided"], s["classical"]), (1, 1, 2))

    def test_exports_and_old_scans(self):
        scan = {"id": "s1", "domain": "example.com"}
        hosts = [self._host()] + _hosts()                      # a régi (browser/advice nélküli) eredmények is menjenek
        md = report.build_markdown(scan, hosts)
        self.assertIn("**Javítás:**", md)
        self.assertIn("KEMtrail", md)
        self.assertIn("Fix:", report.build_html(scan, hosts, lang="en"))
        self.assertTrue(report.build_pdf(scan, hosts, lang="en").startswith(b"%PDF"))
        js = report.build_json(scan, hosts)
        q = next(h for h in js["hosts"] if h["host"] == "a.example.com")["quantum"]
        self.assertEqual(q[0]["browser"], "classical")
        self.assertEqual(q[2]["proto"], "ssh")


if __name__ == "__main__":
    unittest.main()
