"""Kvantumállóság (PQC): tanúsítvány-osztályozás, DNSSEC-algoritmusok, riport-összesítés.
Nincs hálózat: a tanúsítvány-DER-t és a DNS-választ kézzel építjük."""
import asyncio
import io
import struct
import unittest
from unittest import mock

from app import enrich, pqscan, report
from app import netchecks as nc


# ---------------- minimál DER-építő (csak amit a classify_cert olvas) ----------------
def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def _oid(dotted: str) -> bytes:
    p = [int(x) for x in dotted.split(".")]
    out = bytes([p[0] * 40 + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.insert(0, 0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(enc)
    return _der(0x06, out)


SEQ = lambda *xs: _der(0x30, b"".join(xs))  # noqa: E731
RSA, ECDSA, P256 = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.2.840.10045.3.1.7"
SHA256RSA, SHA1RSA, ECDSA256 = "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.5", "1.2.840.10045.4.3.2"
MLDSA65, SLH128S = "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.20"


def _cert(key_oid: str, sig_oid: str, rsa_bits: int = 0, curve: str | None = None) -> bytes:
    algid = SEQ(_oid(key_oid), _oid(curve) if curve else _der(0x05, b""))
    if rsa_bits:
        modulus = b"\x00" + b"\xff" * (rsa_bits // 8)            # vezető 0x00 + teljes bitszám
        key = SEQ(_der(0x02, modulus), _der(0x02, b"\x01\x00\x01"))
    else:
        key = b"\x04" + b"\x11" * 64
    spki = SEQ(algid, _der(0x03, b"\x00" + key))
    name = SEQ()
    tbs = SEQ(_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x01"), SEQ(_oid(sig_oid)), name,
              SEQ(), name, spki)
    return SEQ(tbs, SEQ(_oid(sig_oid)), _der(0x03, b"\x00\x01\x02"))


class CertTest(unittest.TestCase):
    def test_rsa_1024_sha1_is_weak(self):
        c = pqscan.classify_cert(_cert(RSA, SHA1RSA, rsa_bits=1024))
        self.assertEqual((c["key_alg"], c["key_bits"], c["sig_alg"]), ("RSA", 1024, "RSA-SHA1"))
        self.assertEqual(c["cert_status"], "weak")

    def test_rsa_1024_sha256_is_weak_by_size(self):
        self.assertEqual(pqscan.classify_cert(_cert(RSA, SHA256RSA, rsa_bits=1024))["cert_status"], "weak")

    def test_rsa_2048_is_classical(self):
        c = pqscan.classify_cert(_cert(RSA, SHA256RSA, rsa_bits=2048))
        self.assertEqual((c["key_bits"], c["cert_status"]), (2048, "classical"))

    def test_ecdsa_curve(self):
        c = pqscan.classify_cert(_cert(ECDSA, ECDSA256, curve=P256))
        self.assertEqual((c["key_alg"], c["cert_status"]), ("ECDSA P-256", "classical"))

    def test_ml_dsa_is_pq(self):
        c = pqscan.classify_cert(_cert(MLDSA65, MLDSA65))
        self.assertEqual((c["key_alg"], c["sig_alg"], c["cert_status"]), ("ML-DSA-65", "ML-DSA-65", "pq"))

    def test_slh_dsa_is_pq(self):
        """A CLAUDE.md régóta ígérte, de az OID hiányzott → most PQ-ként ismeri fel."""
        c = pqscan.classify_cert(_cert(SLH128S, SLH128S))
        self.assertEqual((c["key_alg"], c["cert_status"]), ("SLH-DSA-SHA2-128S", "pq"))

    def test_unknown_oid_is_not_classical(self):
        """Ismeretlen (pl. kompozit) algoritmus ne látsszon hamisan klasszikusnak."""
        c = pqscan.classify_cert(_cert("1.3.6.1.4.1.99999.1", "1.3.6.1.4.1.99999.2"))
        self.assertEqual((c["key_status"], c["sig_status"], c["cert_status"]), ("unknown", "unknown", "unknown"))

    def test_assess_reports_auth(self):
        der = _cert(RSA, SHA1RSA, rsa_bits=1024)
        sh = {"status": "serverhello", "group": 0x11EC, "share_len": 1120}
        with mock.patch.object(pqscan, "_probe_sync", return_value=sh), \
                mock.patch.object(pqscan, "_fetch_cert_sync", return_value=(der, "TLSv1.3")):
            r = asyncio.run(pqscan.assess("a.example", "192.0.2.1", 443))
        self.assertEqual((r["verdict"], r["auth"], r["kex"]["group"]), ("hybrid", "weak", "X25519MLKEM768"))


# ---------------- DNSSEC ----------------
def _dnskey_rsa(bits: int) -> bytes:
    return b"\x03\x01\x00\x01" + b"\x80" + b"\x00" * (bits // 8 - 1)   # kitevőhossz=3, 65537, modulus


class DnssecTest(unittest.TestCase):
    def test_dnskey_bits(self):
        self.assertEqual(nc._dnskey_bits(8, _dnskey_rsa(2048)), 2048)
        self.assertEqual(nc._dnskey_bits(8, _dnskey_rsa(1024)), 1024)
        self.assertEqual(nc._dnskey_bits(13, b"\x01" * 64), 0)        # ECDSA: nincs RSA-bit

    def test_dnskey_record_parsed(self):
        name = "example.org"
        q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
        rd = struct.pack(">HBB", 256, 3, 8) + _dnskey_rsa(1024)
        resp = (struct.pack(">HHHHHH", 1, 0x8000, 1, 1, 0, 0) + q + struct.pack(">HH", 48, 1)
                + b"\xc0\x0c" + struct.pack(">HHIH", 48, 1, 300, len(rd)) + rd)

        class S:
            def __init__(self, *a): pass
            def settimeout(self, *a): pass
            def sendto(self, *a): pass
            def recvfrom(self, n): return resp, None
            def close(self): pass
        with mock.patch.object(nc.socket, "socket", S), mock.patch.object(nc.random, "randint", lambda a, b: 1):
            _, recs = nc._dns_query_sync(name, "DNSKEY", "1.1.1.1", 2.0)
        self.assertEqual(recs, ["256 8 1024"])

    def test_crypto_classification(self):
        d = enrich.dnssec_crypto(["12345 13 2", "222 5 1"], ["257 13 0", "256 8 1024", "1 8 4096"])
        self.assertEqual([(a["name"], a["status"]) for a in d["dnssec_algs"]],
                         [("RSASHA1", "deprecated"), ("RSASHA256", "classical"), ("ECDSAP256SHA256", "classical")])
        keys = {(k["role"], k["name"]): k for k in d["dnssec_keys"]}
        self.assertEqual(keys[("KSK", "ECDSAP256SHA256")]["status"], "classical")
        self.assertEqual(keys[("ZSK", "RSASHA256")]["status"], "weak")
        self.assertEqual(len(d["dnssec_keys"]), 2)                   # a nem zónakulcs (flags=1) kimarad

    def test_posture_and_report_text(self):
        recs = {("example.org", "DS"): ["12345 8 2"], ("example.org", "DNSKEY"): ["257 8 2048", "256 8 1024"]}

        async def q(name, qtype="A", timeout=5.0):
            return 0, recs.get((name, qtype), [])
        with mock.patch.object(enrich.nc, "dns_query", q):
            p = asyncio.run(enrich.domain_posture("example.org"))
        self.assertTrue(p["dnssec"])
        txt = report._dnssec_txt(p, "en")
        self.assertIn("KSK RSASHA256 2048", txt)
        self.assertIn("ZSK RSASHA256 1024 ⚠ weak", txt)
        self.assertEqual(report._dnssec_txt({}, "hu"), "✗ hiányzik")


# ---------------- riport ----------------
def _pq(port, verdict, group, auth="classical"):
    return {"port": port, "verdict": verdict, "auth": auth, "kex": {"group": group, "status": "pq", "tls": "1.3"},
            "cert": {"key_alg": "RSA", "key_bits": 2048, "sig_alg": "RSA-SHA256"}}


def _hosts():
    main = _pq(443, "hybrid", "X25519MLKEM768")
    main["others"] = [_pq(993, "classical", "x25519", auth="weak")]
    return [{"host": "a.example.com", "alive": True, "ips": ["192.0.2.1"],
             "ports": [{"port": 443, "name": "HTTPS"}, {"port": 993, "name": "IMAPS"}], "pq": main},
            {"host": "b.example.com", "alive": True, "ips": ["192.0.2.2"],
             "ports": [{"port": 443, "name": "HTTPS"}], "pq": _pq(443, "classical", "x25519")}]


class ReportTest(unittest.TestCase):
    def test_lines_per_port(self):
        lines = report._pq_lines(_hosts()[0], report._RT["en"])
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("443: quantum-safe"))
        self.assertIn("weak certificate", lines[1])

    def test_summary(self):
        self.assertEqual(report._pq_summary(_hosts()), {"ports": 3, "hybrid": 1, "classical": 2, "weak_cert": 1, "pq_supported": 0, "undecided": 0})
        self.assertIn("1/3 port (TLS/STARTTLS/SSH)", report._pq_summary_txt(_hosts(), "hu"))

    def test_exports(self):
        scan = {"id": "s1", "domain": "example.com", "posture": {"dnssec": True, "dnssec_algs": [
            {"alg": 13, "name": "ECDSAP256SHA256", "status": "classical"}]}}
        md = report.build_markdown(scan, _hosts())
        self.assertIn("**Kvantum-reziliencia:** 1/3 port", md)
        self.assertIn("- 993: klasszikus", md)
        self.assertIn("DNSSEC:** ✓ van — ECDSAP256SHA256", md)
        html = report.build_html(scan, _hosts(), lang="en")
        self.assertIn("1/3 ports (TLS/STARTTLS/SSH) offer post-quantum", html)
        self.assertTrue(report.build_pdf(scan, _hosts(), lang="en").startswith(b"%PDF"))
        js = report.build_json(scan, _hosts())
        q = next(h for h in js["hosts"] if h["host"] == "a.example.com")["quantum"]
        self.assertEqual([x["port"] for x in q], [443, 993])

    def test_xlsx_column(self):
        from openpyxl import load_workbook
        ws = load_workbook(io.BytesIO(report.build_xlsx({"id": "s1", "domain": "example.com"}, _hosts()))).active
        self.assertEqual(ws["L4"].value, "PQ (TLS)")
        col = [ws.cell(r, 12).value for r in range(5, ws.max_row + 1)]
        self.assertIn("hybrid X25519MLKEM768", col)
        self.assertIn("classical x25519 · weak cert", col)


if __name__ == "__main__":
    unittest.main()
