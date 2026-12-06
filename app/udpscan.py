"""UDP-próbák (opt-in, jogilag érzékeny): IKEv2 (500/4500, poszt-kvantum állapottal), DNS (53), NTP (123).

CSAK akkor fut, ha a felhasználó kifejezetten bekapcsolta (`dns_udp_probes`, alapból KI) és a célra írásos engedélye van;
az opt-int és a hatókört a hívó (Engine / AI Recon eszköz) kényszeríti. Portonként 1-2 csomag, rövid időkorlát, kis szünetek.
A csend NEM bizonyíték: nincs válasz = „nem válaszolt”, a PQ-verdikt ilyenkor `unknown` (soha nem `classical`).

IKEv2 (RFC 7296 IKE_SA_INIT, RFC 9370 ADDKE, draft-ietf-ipsecme-ikev2-mlkem):
- A próba: klasszikus ajánlat (DH 31/19/14) → válaszol-e, melyik DH-csoportot választja (SA vagy INVALID_KE_PAYLOAD).
- B próba: ugyanez + ADDKE1 átalakító ML-KEM-512/768/1024-gyel (+ IKE_INTERMEDIATE_EXCHANGE_SUPPORTED) → ha a válasz ADDKE1-et
  választ: `pq`; ha válaszolt, de nem választott (vagy NO_PROPOSAL_CHOSEN, miközben az A elfogadott): `classical`; minden más: `unknown`.
  Teljes IKE_INTERMEDIATE-kulcscserét nem csinálunk, a kötést nem építjük fel.
SNMP szándékosan NINCS: a „public” community egy alapértelmezett jelszóval való belépési kísérlet (hitelesítési próba), ami
ennél a keretnél nem elfogadható; az SNMP-kitettség jelzésére az ellenőrzött szolgáltatás-felderítés elég.
"""
from __future__ import annotations

import asyncio
import os
import socket
import struct
import time

from . import dnsactive as da
from .vulncheck import _xf

PORTS_IKE = (500, 4500)
PAUSE = 0.15
MAX_IPS = 40
DH_NAMES = {14: "modp2048", 15: "modp3072", 16: "modp4096", 19: "ecp256", 20: "ecp384", 21: "ecp521", 31: "curve25519", 32: "curve448"}
KE_LEN = {14: 256, 15: 384, 16: 512, 19: 64, 20: 96, 21: 132, 31: 32, 32: 56}
MLKEM = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
NOTIFY = {7: "INVALID_SYNTAX", 11: "INVALID_MAJOR_VERSION", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD", 16390: "COOKIE"}
N_INVALID_KE, N_NO_PROPOSAL, N_COOKIE, N_INTERMEDIATE = 17, 14, 16390, 16438
OFFERED = (31, 19, 14)


# ---------------- IKEv2 ----------------
def _transform(ttype: int, tid: int, keylen: int | None = None, last: bool = False) -> bytes:
    attrs = struct.pack(">HH", 0x800E, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def build_ike_sa_init(ispi: bytes, ke_group: int, addke: tuple[int, ...] = ()) -> bytes:
    """IKE_SA_INIT kérés. addke: ADDKE1 átalakító azonosítók (RFC 9370, 6-os típus); üres = klasszikus ajánlat."""
    tr = [(1, 12, 256), (2, 5, None), (3, 12, None)] + [(4, g, None) for g in OFFERED] + [(6, a, None) for a in addke]
    body = b"".join(_transform(t, i, k, last=n == len(tr) - 1) for n, (t, i, k) in enumerate(tr))
    prop = struct.pack(">BBHBBBB", 0, 0, 8 + len(body), 1, 1, 0, len(tr)) + body
    sa = struct.pack(">BBH", 34, 0, 4 + len(prop)) + prop
    ke = struct.pack(">BBHHH", 40, 0, 8 + KE_LEN[ke_group], ke_group, 0) + os.urandom(KE_LEN[ke_group])
    nonce_next = 41 if addke else 0
    nonce = struct.pack(">BBH", nonce_next, 0, 4 + 32) + os.urandom(32)
    payloads = sa + ke + nonce
    if addke:
        payloads += struct.pack(">BBHBBH", 0, 0, 8, 0, 0, N_INTERMEDIATE)
    return ispi + b"\x00" * 8 + struct.pack(">BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(payloads)) + payloads


def parse_ike(data: bytes, ispi: bytes) -> dict | None:
    """IKE_SA_INIT-válasz: {notify: [típusok], dh: [..], addke: [..], selected_dh, ke_group}. None = nem a mi válaszunk."""
    try:
        if len(data) < 28 or data[:8] != ispi or data[18] != 34 or not data[19] & 0x20:
            return None
        nxt = data[16]
        out = {"notify": [], "dh": [], "addke": [], "ke_group": None, "invalid_ke_group": None}
        off = 28
        while nxt and off + 4 <= len(data):
            pn, plen = data[off], struct.unpack(">H", data[off + 2:off + 4])[0]
            body = data[off + 4:off + plen]
            if nxt == 33:                                   # SA: a választott javaslat átalakítói
                po = 0
                while po + 8 <= len(body):
                    _n, _r, pl, _num, _proto, spis, nt = struct.unpack(">BBHBBBB", body[po:po + 8])
                    to = po + 8 + spis
                    for _ in range(nt):
                        _tn, _tr, tl, ttype, _x, tid = struct.unpack(">BBHBBH", body[to:to + 8])
                        if ttype == 4:
                            out["dh"].append(tid)
                        elif ttype == 6:
                            out["addke"].append(tid)
                        to += tl
                    po += pl or len(body)
            elif nxt == 41 and len(body) >= 4:               # Notify
                ntype = struct.unpack(">H", body[2:4])[0]
                out["notify"].append(ntype)
                if ntype == N_INVALID_KE and len(body) >= 6 + body[1]:
                    out["invalid_ke_group"] = struct.unpack(">H", body[4 + body[1]:6 + body[1]])[0]
            elif nxt == 34 and len(body) >= 2:               # KE: a válaszoló választott csoportja
                out["ke_group"] = struct.unpack(">H", body[:2])[0]
            nxt = pn
            off += plen or len(data)
        return out
    except Exception:  # noqa: BLE001
        return None


def _ike_exchange(ip: str, port: int, ke_group: int, addke: tuple[int, ...], timeout: float) -> dict | None:
    ispi = os.urandom(8)
    pkt = build_ike_sa_init(ispi, ke_group, addke)
    if port == 4500:
        pkt = b"\x00\x00\x00\x00" + pkt                    # non-ESP marker
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, port))
        for _ in range(3):
            d, addr = s.recvfrom(4096)
            if addr and addr[0] != ip:
                continue
            if port == 4500 and d[:4] == b"\x00\x00\x00\x00":
                d = d[4:]
            r = parse_ike(d, ispi)
            if r:
                return r
    except OSError:
        return None
    finally:
        s.close()
    return None


def ike_probe(ip: str, port: int, plog: da.ProbeLog, timeout: float = 3.0) -> dict:
    """Legfeljebb 2 csomag: A (klasszikus), majd B (ADDKE/ML-KEM). Verdikt: pq | classical | unknown."""
    a = _ike_exchange(ip, port, OFFERED[0], (), timeout)
    plog.add("udp-ike", ip, port, "IKE_SA_INIT, DH 31/19/14", "answered" if a else "no response", variant="classical")
    if not a:
        return {"answered": False, "port": port, "pq": "unknown", "why": "no response (silence is not proof)"}
    res = {"answered": True, "port": port, "offered_dh": [DH_NAMES[g] for g in OFFERED], "notify": [NOTIFY.get(n, str(n)) for n in a["notify"]]}
    sel = a["dh"][0] if a["dh"] else a["invalid_ke_group"] or a["ke_group"]
    if sel:
        res["dh"] = DH_NAMES.get(sel, str(sel))
    if N_COOKIE in a["notify"] or (not a["dh"] and not a["invalid_ke_group"]):
        res.update(pq="unknown", why="no usable proposal answer (cookie challenge / rejected / error notify)")
        return res
    time.sleep(PAUSE)
    kg = sel if sel in KE_LEN else OFFERED[0]
    b = _ike_exchange(ip, port, kg, tuple(MLKEM), timeout)
    plog.add("udp-ike", ip, port, "IKE_SA_INIT + ADDKE1 ML-KEM-512/768/1024", "answered" if b else "no response", variant="mlkem")
    if not b:
        res.update(pq="unknown", why="no response to the ML-KEM offer (silence is not proof)")
    elif any(x in MLKEM for x in b["addke"]):
        res.update(pq="pq", addke=[MLKEM[x] for x in b["addke"] if x in MLKEM])
    elif b["dh"] or N_NO_PROPOSAL in b["notify"]:
        res.update(pq="classical", why="answered the ML-KEM offer without selecting it" if b["dh"] else "rejected the ML-KEM offer (NO_PROPOSAL_CHOSEN) while accepting the classical one")
    else:
        res.update(pq="unknown", why="ambiguous answer to the ML-KEM offer")
    return res


# ---------------- NTP ----------------
def ntp_probe(ip: str, port: int = 123, timeout: float = 3.0) -> dict:
    """Mód-3 (kliens) kérés, 48 bájt; monlist / vezérlő-üzenet nincs."""
    pkt = bytes([0x23]) + b"\x00" * 47                      # LI=0, VN=4, mode=3
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, port))
        for _ in range(3):
            d, addr = s.recvfrom(1024)
            if addr and addr[0] != ip:
                continue
            if len(d) >= 48 and d[0] & 7 == 4:
                return {"answered": True, "version": (d[0] >> 3) & 7, "stratum": d[1], "leap": d[0] >> 6}
    except OSError:
        pass
    finally:
        s.close()
    return {"answered": False}


# ---------------- vezénylés ----------------
def _findings(ips: list[dict]) -> list[dict]:
    out = []
    for r in ips:
        ip = r["ip"]
        for k, v in (r.get("ike") or {}).items():
            if not v.get("answered"):
                continue
            base = {"target": ip, "ip": ip, "port": v["port"]}
            if v.get("pq") == "pq":
                f = _xf("udp-ike-pq", "info", f"IKEv2 poszt-kvantum (ML-KEM) elfogadva: {ip}:{v['port']}", f"IKEv2 accepts a post-quantum key exchange (ML-KEM): {ip}:{v['port']}",
                        f"ADDKE1: {', '.join(v.get('addke', []))}", f"ADDKE1: {', '.join(v.get('addke', []))}")
            elif v.get("pq") == "classical":
                f = _xf("udp-ike-classical", "low", f"IKEv2 csak klasszikus kulcscsere: {ip}:{v['port']}", f"IKEv2 classical key exchange only: {ip}:{v['port']}",
                        f"DH: {v.get('dh', '?')}; az ML-KEM ajánlatot nem választotta ({v.get('why', '')})",
                        f"DH: {v.get('dh', '?')}; the ML-KEM offer was not selected ({v.get('why', '')})")
            else:
                f = _xf("udp-ike-exposed", "info", f"IKEv2 válaszol az internet felől: {ip}:{v['port']}", f"IKEv2 answers from the internet: {ip}:{v['port']}",
                        f"PQ-állapot nem eldönthető: {v.get('why', '')}", f"PQ status undetermined: {v.get('why', '')}")
            out.append({**f, **base})
        if (r.get("ntp") or {}).get("answered"):
            n = r["ntp"]
            f = _xf("udp-ntp-exposed", "info", f"NTP-szolgáltatás elérhető: {ip}", f"NTP service reachable: {ip}",
                    f"stratum {n['stratum']}, v{n['version']}", f"stratum {n['stratum']}, v{n['version']}")
            out.append({**f, "target": ip, "ip": ip, "port": 123})
        if (r.get("dns") or {}).get("answered"):
            f = _xf("udp-dns-exposed", "info", f"DNS-szolgáltatás elérhető (UDP/53): {ip}", f"DNS service reachable (UDP/53): {ip}",
                    f"rcode {r['dns'].get('rcode')}", f"rcode {r['dns'].get('rcode')}")
            out.append({**f, "target": ip, "ip": ip, "port": 53})
    return out


async def collect(targets: dict[str, list[str]], *, ike_ports: tuple[int, ...] = PORTS_IKE, dns_port: int = 53,
                  ntp_port: int = 123, timeout: float = 3.0) -> dict:
    """targets: {ip: [hostnevek]} (a hívó már szűrt: hatókör, opt-in, nyilvános cím). Soronként 1 IP, párhuzamosan max 6."""
    plog = da.ProbeLog()
    sem = asyncio.Semaphore(6)

    async def one(ip: str, hosts: list[str]) -> dict:
        async with sem:
            row: dict = {"ip": ip, "hosts": hosts[:5], "ike": {}}
            for p in ike_ports:
                row["ike"][str(p)] = await asyncio.to_thread(ike_probe, ip, p, plog, timeout)
                await asyncio.sleep(PAUSE)
            r = await asyncio.to_thread(da.query, ip, dns_port, ".", 2, False, False, timeout)
            plog.add("udp-dns", ip, dns_port, "NS . RD=0", "answered" if r else "no response")
            row["dns"] = {"answered": True, "rcode": r["rcode"], "aa": r["aa"], "ra": r["ra"]} if r else {"answered": False}
            await asyncio.sleep(PAUSE)
            row["ntp"] = await asyncio.to_thread(ntp_probe, ip, ntp_port, timeout)
            plog.add("udp-ntp", ip, ntp_port, "NTP mode 3 request", "answered" if row["ntp"]["answered"] else "no response")
            return row

    rows = list(await asyncio.gather(*(one(ip, h) for ip, h in targets.items())))
    answered = [r for r in rows if any(v.get("answered") for v in r["ike"].values()) or r["dns"]["answered"] or r["ntp"]["answered"]]
    return {"probed": len(rows), "answered": len(answered), "ips": answered, "findings": _findings(rows), "log": plog.rows,
            "probes": len(plog.rows),
            "note": "UDP probes (opt-in, written authorization required): IKE_SA_INIT on udp/500 and 4500 (max 2 packets per port), a root NS "
                    "query on udp/53 and an NTP client request on udp/123. No reply is recorded as 'no response', never as a finding; "
                    "the IKE post-quantum verdict is 'unknown' unless the responder answered. SNMP is deliberately not probed."}
