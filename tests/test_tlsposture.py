"""TLS-posture (6b): hálózat nélkül – kézzel épített DER-tanúsítvány és ServerHello, loopback hamis szerver."""
import asyncio
import socket
import struct
import threading
import unittest
from unittest import mock

from app import report, tlsposture as tp
from tests.test_pqscan import RSA, SEQ, SHA256RSA, _der, _oid


def _utc(s: str) -> bytes:
    return _der(0x17, s.encode())


def _cn(cn: str) -> bytes:
    return SEQ(_der(0x31, SEQ(_oid("2.5.4.3"), _der(0x0C, cn.encode()))))


def _cert(subject="www.example.com", issuer="Test CA", sans=("www.example.com",), nb="200101000000Z",
          na="491231000000Z", bits=2048) -> bytes:
    spki = SEQ(SEQ(_oid(RSA), _der(0x05, b"")),
               _der(0x03, b"\x00" + SEQ(_der(0x02, b"\x00" + b"\xff" * (bits // 8)), _der(0x02, b"\x01\x00\x01"))))
    exts = b""
    if sans:
        gn = SEQ(*[_der(0x82, n.encode()) for n in sans])
        exts = _der(0xA3, SEQ(SEQ(_oid("2.5.29.17"), _der(0x04, gn))))
    tbs = SEQ(_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x01"), SEQ(_oid(SHA256RSA)), _cn(issuer),
              SEQ(_utc(nb), _utc(na)), _cn(subject), spki, exts)
    return SEQ(tbs, SEQ(_oid(SHA256RSA)), _der(0x03, b"\x00\x01\x02"))


def _server_hello(version=0x0303, suite=0xC02F, extra=b"") -> bytes:
    body = struct.pack(">H", version) + b"\x11" * 32 + b"\x00" + struct.pack(">H", suite) + b"\x00"
    return b"\x02" + struct.pack(">I", len(body))[1:] + body + extra


def _rec(payload: bytes, typ=0x16) -> bytes:
    return bytes([typ, 3, 3]) + struct.pack(">H", len(payload)) + payload


def _msg(t: int, body=b"") -> bytes:
    return bytes([t]) + struct.pack(">I", len(body))[1:] + body


class CertParseTest(unittest.TestCase):
    def test_fields_and_san(self):
        c = tp.parse_cert(_cert(sans=("www.example.com", "*.api.example.com")))
        self.assertEqual(c["subject_cn"], "www.example.com")
        self.assertEqual(c["issuer_cn"], "Test CA")
        self.assertFalse(c["self_issued"])
        self.assertEqual(c["sans"], ["www.example.com", "*.api.example.com"])
        self.assertEqual(c["not_after"], 2524521600)    # 2049-12-31 (UTCTime: yy<50 → 20yy)
        self.assertEqual(len(c["fingerprint"]), 64)

    def test_self_signed(self):
        self.assertTrue(tp.parse_cert(_cert(subject="x", issuer="x"))["self_issued"])

    def test_host_matching(self):
        c = {"sans": ["example.com", "*.example.com"]}
        self.assertTrue(tp.host_matches("example.com", c))
        self.assertTrue(tp.host_matches("a.example.com", c))
        self.assertFalse(tp.host_matches("a.b.example.com", c))      # a joker egy címkét fed
        self.assertFalse(tp.host_matches("evil.com", c))
        self.assertFalse(tp.host_matches("a.com", {"sans": ["*.com"]}))
        self.assertTrue(tp.host_matches("old.example.com", {"sans": [], "subject_cn": "old.example.com"}))
        self.assertIsNone(tp.host_matches("192.0.2.1", c))


class FlightTest(unittest.TestCase):
    def test_parse_server_hello(self):
        r = tp.parse_flight(_server_hello(0x0301, 0x0005) + _msg(11, b"abc") + _msg(14))
        self.assertEqual((r["version"], r["suite"], r["stapled"]), (0x0301, 0x0005, False))
        self.assertEqual(r["msgs"], [2, 11, 14])

    def test_stapled(self):
        r = tp.parse_flight(_server_hello() + _msg(11) + _msg(22, b"\x01") + _msg(14))
        self.assertTrue(r["stapled"])

    def test_no_server_hello(self):
        self.assertEqual(tp.parse_flight(_msg(11, b"x")), {})

    def test_client_hello_versions(self):
        for v, name in ((0x0300, "ssl3"), (0x0301, "t10"), (0x0303, "t12")):
            ch = tp.client_hello(v, [0x002F, 0x000A], "example.com", status_request=(v == 0x0303))
            self.assertEqual(ch[0], 0x16)
            self.assertEqual(struct.unpack(">H", ch[9:11])[0], v, name)
        self.assertIn(b"example.com", tp.client_hello(0x0303, [0x002F], "example.com"))
        self.assertNotIn(b"192.0.2.1", tp.client_hello(0x0303, [0x002F], "192.0.2.1"))   # IP-re nincs SNI
        ssl3 = tp.client_hello(0x0300, [0x002F], "example.com")
        self.assertNotIn(b"example.com", ssl3)                                              # SSLv3: nincs kiterjesztés


class HstsTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(tp.parse_hsts('max-age=31536000; includeSubDomains; preload'),
                         {"max_age": 31536000, "include_subdomains": True, "preload": True})
        self.assertEqual(tp.parse_hsts("max-age=0")["max_age"], 0)
        self.assertIsNone(tp.parse_hsts("garbage")["max_age"])


def _base(**kw) -> dict:
    r = {"port": 443, "protocols": {"TLS 1.0": False, "TLS 1.1": False, "SSLv3": False}, "tls13": True,
         "cipher": {"negotiated": "TLS_AES_256_GCM_SHA384", "forward_secrecy": True, "non_fs_accepted": False,
                    "weak": []},
         "chain": {"ok": True}, "cert": {"days_left": 200, "hostname_ok": True, "self_signed": False,
                                          "key_alg": "RSA", "key_bits": 2048, "sig_alg": "RSA-SHA256"},
         "hsts": {"present": True, "max_age": 31536000}, "ocsp_stapled": True}
    r.update(kw)
    return r


class FindingsTest(unittest.TestCase):
    def ids(self, r):
        return {f["id"]: f["severity"] for f in tp.findings(r, "h.example.com")}

    def test_clean(self):
        self.assertEqual(self.ids(_base()), {})

    def test_legacy_protocols(self):
        r = _base(protocols={"TLS 1.0": True, "TLS 1.1": False, "SSLv3": True})
        self.assertEqual(self.ids(r), {"tls-proto-ssl3": "high", "tls-proto-legacy": "medium"})

    def test_weak_ciphers(self):
        r = _base(cipher={"negotiated": "X", "forward_secrecy": False, "non_fs_accepted": True,
                          "weak": [{"cipher": "RC4-SHA", "class": "rc4"}, {"cipher": "DES-CBC3-SHA", "class": "3des"}]})
        ids = self.ids(r)
        self.assertEqual(ids["tls-weak-cipher-rc4"], "high")
        self.assertEqual(ids["tls-weak-cipher-3des"], "medium")
        self.assertEqual(ids["tls-no-fs"], "medium")

    def test_cert_problems(self):
        r = _base(cert={"days_left": -3, "hostname_ok": False, "self_signed": False, "key_alg": "RSA",
                        "key_bits": 1024, "sig_alg": "RSA-SHA1", "sans": ["other.example"]},
                  chain={"ok": False, "error": "unknown_issuer", "message": "x"})
        ids = self.ids(r)
        for k in ("tls-cert-expired", "tls-chain-invalid", "tls-hostname-mismatch", "tls-weak-key", "tls-weak-sig"):
            self.assertEqual(ids[k], "medium", k)

    def test_expiring_selfsigned(self):
        r = _base(cert={"days_left": 12, "hostname_ok": True, "self_signed": True, "subject_cn": "x"},
                  chain={"ok": False, "error": "self_signed"})
        ids = self.ids(r)
        self.assertEqual(ids["tls-cert-expiring"], "low")
        self.assertEqual(ids["tls-cert-selfsigned"], "low")
        self.assertNotIn("tls-chain-invalid", ids)            # az önaláírtat nem duplázzuk

    def test_hsts_ocsp(self):
        self.assertEqual(self.ids(_base(hsts={"present": False})), {"tls-no-hsts": "low"})
        self.assertEqual(self.ids(_base(hsts={"present": True, "max_age": 60})), {"tls-hsts-weak": "low"})
        self.assertEqual(self.ids(_base(ocsp_stapled=False)), {"tls-no-ocsp-stapling": "info"})
        self.assertEqual(self.ids(_base(ocsp_stapled=None)), {})       # nem eldönthető ≠ hiány


class ReuseTest(unittest.TestCase):
    def test_reuse(self):
        def host(n, fp):
            return {"host": n, "tls": {"v": 1, "port": 443, "cert": {"fingerprint": fp}}}
        hs = [host("a.x", "f1"), host("b.x", "f1"), host("c.x", "f2")]
        ch = tp.apply_reuse(hs)
        self.assertEqual(set(ch), {"a.x", "b.x"})
        self.assertEqual(hs[0]["tls"]["reuse"], {"hosts": 2, "sample": ["b.x"]})
        self.assertNotIn("reuse", hs[2]["tls"])
        self.assertEqual(tp.apply_reuse(hs), {})                      # idempotens


def _serve(responses: list[bytes]):
    """Loopback hamis szerver: minden kapcsolatra elolvassa a ClientHello-t, és a soron következő választ adja."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    seen = []

    def run():
        i = 0
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                hdr = c.recv(5)
                ln = struct.unpack(">H", hdr[3:5])[0]
                body = b""
                while len(body) < ln:
                    body += c.recv(ln - len(body))
                seen.append(body)
                c.sendall(responses[min(i, len(responses) - 1)])
            except Exception:  # noqa: BLE001
                pass
            i += 1
            c.close()

    threading.Thread(target=run, daemon=True).start()
    return srv, seen


class RawProbeTest(unittest.TestCase):
    def probe(self, resp, version=0x0301, **kw):
        srv, seen = _serve([resp])
        try:
            return tp._raw_probe_sync("127.0.0.1", srv.getsockname()[1], "h.example.com", version, [0x002F], 3, **kw)
        finally:
            srv.close()

    def test_accepted(self):
        r = self.probe(_rec(_server_hello(0x0301, 0x002F)))
        self.assertEqual((r["accepted"], r["suite"]), (True, 0x002F))

    def test_alert_rejected(self):
        r = self.probe(_rec(b"\x02\x46", 0x15))
        self.assertEqual(r, {"accepted": False, "alert": 0x46})

    def test_higher_version_is_not_acceptance(self):
        self.assertFalse(self.probe(_rec(_server_hello(0x0303)))["accepted"])

    def test_close_is_undecided(self):
        self.assertTrue(self.probe(b"").get("error"))

    def test_ocsp_flight(self):
        r = self.probe(_rec(_server_hello() + _msg(11, b"c") + _msg(22, b"\x01") + _msg(14)), 0x0303,
                       status_request=True, until_done=True)
        self.assertTrue(r["accepted"] and r["stapled"])


class AssessTest(unittest.TestCase):
    def run_assess(self, hs, probes, **kw):
        def fake_raw(ip, port, sni, version, suites, timeout, starttls=None, status=False, done=False):
            return probes(version, suites, status)

        async def go():
            with mock.patch.object(tp, "_handshake_sync", return_value=hs), \
                    mock.patch.object(tp, "_raw_probe_sync", side_effect=fake_raw):
                return await tp.assess("www.example.com", "127.0.0.1", 443, http=True, timeout=1, **kw)
        return asyncio.run(go())

    def test_modern_server(self):
        der = _cert()
        hs = {"ok": True, "version": "TLSv1.3", "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), "der": der,
              "http": {"status": 200, "hsts": "max-age=31536000; includeSubDomains"}}

        def probes(v, suites, status):
            if v == 0x0303 and suites and suites[0] in tp._WEAK:
                return {"accepted": False, "alert": 40}
            if v == 0x0303 and status:
                return {"accepted": True, "version": 0x0303, "suite": 0xC02F, "stapled": True}
            return {"accepted": False, "alert": 70}
        r = self.run_assess(hs, probes)
        self.assertEqual(r["max_version"], "TLS 1.3")
        self.assertEqual(r["protocols"], {"TLS 1.0": False, "TLS 1.1": False, "SSLv3": False})
        self.assertTrue(r["cipher"]["forward_secrecy"])
        self.assertTrue(r["chain"]["ok"] and r["ocsp_stapled"])
        self.assertTrue(r["cert"]["hostname_ok"])
        self.assertTrue(r["hsts"]["present"] and r["hsts"]["include_subdomains"])
        self.assertEqual([f["id"] for f in r["findings"]], [])

    def test_legacy_server(self):
        hs = {"ok": False, "reason": "verify", "verify_code": 10, "verify_message": "certificate has expired"}
        unv = {"ok": True, "version": "TLSv1.2", "cipher": ("AES128-SHA", "TLSv1.2", 128),
               "der": _cert(na="200102000000Z"), "http": {"status": 200, "hsts": None}}
        calls = []

        def hs_fn(host, ip, port, timeout, starttls, verify, http):
            calls.append(verify)
            return hs if verify else unv

        def probes(v, suites, status):
            if v in (0x0301, 0x0302):
                return {"accepted": True, "version": v, "suite": 0x002F}
            if v == 0x0303 and suites and suites[0] in tp._WEAK:
                s = next((x for x in suites if x == 0x0005), None)
                return {"accepted": True, "version": 0x0303, "suite": s} if s else {"accepted": False, "alert": 40}
            if v == 0x0303:
                return {"accepted": True, "version": 0x0303, "suite": 0x002F, "stapled": False}
            return {"accepted": False, "alert": 40}

        async def go():
            with mock.patch.object(tp, "_handshake_sync", side_effect=hs_fn), \
                    mock.patch.object(tp, "_raw_probe_sync", side_effect=lambda *a: probes(a[3], a[4], a[7])):
                return await tp.assess("www.example.com", "127.0.0.1", 443, http=True, timeout=1)
        r = asyncio.run(go())
        self.assertEqual(calls, [True, False])
        ids = {f["id"] for f in r["findings"]}
        self.assertTrue({"tls-proto-legacy", "tls-weak-cipher-rc4", "tls-no-fs", "tls-cert-expired",
                         "tls-no-hsts", "tls-no-ocsp-stapling"} <= ids, ids)
        self.assertEqual(r["chain"]["error"], "expired")
        self.assertEqual(r["cipher"]["weak"][0]["cipher"], "RC4-SHA")

    def test_no_tls_at_all(self):
        def probes(v, suites, status):
            return {"error": True}
        hs = {"ok": False, "reason": "error"}
        self.assertIsNone(self.run_assess(hs, probes))


class ReportTest(unittest.TestCase):
    def test_lines_and_json(self):
        x = _base(v=1, max_version="TLS 1.3", reuse={"hosts": 3, "sample": ["a", "b"]})
        x["findings"] = tp.findings(x)
        h = {"host": "h.example.com", "alive": True, "tls": tp.host_summary([x]), "ports": [{"port": 443}]}
        line = report._tls_lines(h, "en")[0]
        self.assertIn("TLS 1.3", line)
        self.assertIn("HSTS 31536000", line)
        self.assertIn("shared by 3 hosts", line)
        self.assertEqual(report._tls_cell(h, 443), "TLS 1.3 · ok")
        self.assertEqual(report._host_clean(h)["tls_posture"][0]["port"], 443)


if __name__ == "__main__":
    unittest.main()
