"""netchecks DNS-kliens: EDNS0 + TC-bit → TCP-fallback (a nagy apex-TXT/SPF álnegatív regresszió ellen).
Nincs valódi hálózat: hamis socket adja a csonkolt UDP-t és a teljes TCP-választ."""
import struct
import unittest
from unittest import mock

from app import netchecks as nc


def _qname(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _txt_response(name, txt, tid=0x1234):
    """Valid DNS-válasz 1 TXT answerrel (QR=1, an=1)."""
    header = struct.pack(">HHHHHH", tid, 0x8000, 1, 1, 0, 0)
    q = _qname(name) + struct.pack(">HH", 16, 1)
    rdata = bytes([len(txt)]) + txt.encode("ascii")
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
    return header + q + ans


def _truncated_udp(name, tid=0x1234):
    """Csonkolt UDP-válasz: TC-bit beállítva, nincs answer."""
    header = struct.pack(">HHHHHH", tid, 0x8200, 1, 0, 0, 0)   # QR=1, TC=1
    return header + _qname(name) + struct.pack(">HH", 16, 1)


class FakeSock:
    """Egyetlen osztály UDP-re (sendto/recvfrom) és TCP-re (connect/sendall/recv)."""
    udp_payload = b""
    tcp_payload = b""
    last_query = b""
    addr = "1.1.1.1"

    def __init__(self, fam, kind, *a):
        self.kind = kind
        self._tcp_buf = b""

    def settimeout(self, *_):
        pass

    def sendto(self, data, _addr):
        FakeSock.last_query = data

    def recvfrom(self, _n):
        return FakeSock.udp_payload, (FakeSock.addr, 53)

    def connect(self, _addr):
        pass

    def sendall(self, data):
        # a TCP-kérés 2 bájtos hosszelőtaggal jön; a választ előkészítjük
        self._tcp_buf = struct.pack(">H", len(FakeSock.tcp_payload)) + FakeSock.tcp_payload

    def recv(self, n):
        chunk, self._tcp_buf = self._tcp_buf[:n], self._tcp_buf[n:]
        return chunk

    def close(self):
        pass


class DNSTest(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(nc.random, "randint", lambda a, b: 0x1234)
        p.start()
        self.addCleanup(p.stop)
        FakeSock.addr = "1.1.1.1"

    def test_query_has_edns_opt(self):
        """A kimenő kérés ARCOUNT=1 és OPT (type=41) rekordot visz (EDNS0)."""
        FakeSock.udp_payload = _txt_response("example.com", "v=spf1 -all")
        with mock.patch.object(nc.socket, "socket", FakeSock):
            nc._dns_query_sync("example.com", "TXT", "1.1.1.1", 2.0)
        pkt = FakeSock.last_query
        arcount = struct.unpack(">H", pkt[10:12])[0]
        self.assertEqual(arcount, 1)
        self.assertIn(struct.pack(">H", 41), pkt[-11:])   # OPT type a kérés végén

    def test_tc_bit_triggers_tcp_fallback(self):
        """Csonkolt UDP (TC) → TCP-tartalék a teljes TXT-vel (a nagy SPF-re)."""
        spf = "v=spf1 ip4:1.2.3.4 include:spf.protection.outlook.com -all"
        FakeSock.udp_payload = _truncated_udp("yettel.example")
        FakeSock.tcp_payload = _txt_response("yettel.example", spf)
        with mock.patch.object(nc.socket, "socket", FakeSock):
            rcode, recs = nc._dns_query_sync("yettel.example", "TXT", "1.1.1.1", 2.0)
        self.assertEqual(rcode, 0)
        self.assertTrue(any(r.lower().startswith("v=spf1") for r in recs))
        self.assertIn(spf, recs)

    def test_untruncated_udp_no_tcp(self):
        """Ha nincs TC-bit, a sima UDP-válasz elég (nem kell TCP)."""
        FakeSock.udp_payload = _txt_response("example.com", "v=spf1 -all")
        FakeSock.tcp_payload = b""   # ha mégis TCP-re menne, hibás választ adna
        with mock.patch.object(nc.socket, "socket", FakeSock):
            rcode, recs = nc._dns_query_sync("example.com", "TXT", "1.1.1.1", 2.0)
        self.assertEqual(recs, ["v=spf1 -all"])

    def _udp_fails(self, payload, addr="1.1.1.1"):
        FakeSock.udp_payload = payload
        FakeSock.addr = addr
        with mock.patch.object(nc.socket, "socket", FakeSock):
            with self.assertRaises(OSError):
                nc._dns_query_sync("example.com", "TXT", "1.1.1.1", 2.0)

    def test_wrong_transaction_id_rejected(self):
        self._udp_fails(_txt_response("example.com", "x", tid=0x9999))

    def test_query_bit_rejected(self):
        """QR=0 (kérés, nem válasz) nem fogadható el."""
        pkt = bytearray(_txt_response("example.com", "x"))
        pkt[2] &= 0x7F
        self._udp_fails(bytes(pkt))

    def test_wrong_question_rejected(self):
        self._udp_fails(_txt_response("other.example", "x"))

    def test_wrong_source_rejected(self):
        self._udp_fails(_txt_response("example.com", "x"), addr="6.6.6.6")

    def test_tcp_reply_validated(self):
        FakeSock.udp_payload = _truncated_udp("example.com")
        FakeSock.tcp_payload = _txt_response("example.com", "x", tid=0x1)
        with mock.patch.object(nc.socket, "socket", FakeSock):
            with self.assertRaises(OSError):
                nc._dns_query_sync("example.com", "TXT", "1.1.1.1", 2.0)


class RecordTypesTest(unittest.TestCase):
    """CAA (flag + tag + érték) és TLSA (usage, selector, matching type, hex) kézzel épített válaszból."""

    def _resp(self, name, qtype, rdata):
        header = struct.pack(">HHHHHH", 0x1234, 0x8000, 1, 1, 0, 0)
        q = _qname(name) + struct.pack(">HH", qtype, 1)
        return header + q + b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 300, len(rdata)) + rdata

    def _query(self, name, qtype_name, qtype, rdata):
        FakeSock.udp_payload = self._resp(name, qtype, rdata)
        with mock.patch.object(nc.random, "randint", lambda a, b: 0x1234), \
                mock.patch.object(nc.socket, "socket", FakeSock):
            return nc._dns_query_sync(name, qtype_name, "1.1.1.1", 1.0)

    def test_caa(self):
        rd = b"\x00" + bytes([5]) + b"issue" + b"letsencrypt.org"
        self.assertEqual(self._query("example.org", "CAA", 257, rd), (0, ["issue letsencrypt.org"]))

    def test_tlsa(self):
        digest = bytes(range(32))
        rd = bytes([3, 1, 1]) + digest
        self.assertEqual(self._query("_25._tcp.mx.example.org", "TLSA", 52, rd), (0, ["3 1 1 " + digest.hex()]))
        self.assertEqual(nc.QTYPES["TLSA"], 52)


if __name__ == "__main__":
    unittest.main()
