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

    def __init__(self, fam, kind, *a):
        self.kind = kind
        self._tcp_buf = b""

    def settimeout(self, *_):
        pass

    def sendto(self, data, _addr):
        FakeSock.last_query = data

    def recvfrom(self, _n):
        return FakeSock.udp_payload, ("1.1.1.1", 53)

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


if __name__ == "__main__":
    unittest.main()
