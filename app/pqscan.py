"""Kvantum-reziliencia felmérés a host TLS-kriptográfiájára (kíméletes, kulcs nélküli).

Jelek:
  1) Kulcscsere (titkosság), két próbával:
     a) BÖNGÉSZŐSZERŰ próba: X25519MLKEM768 + x25519 csoport, MINDKETTŐHÖZ valódi formátumú kulcsréssel
        (az ML-KEM-768 kulcs véletlen, de a FIPS 203 bemeneti ellenőrzésén átmenő bájtsor). A ServerHello-ból
        olvassuk, mit választ a szerver, és ellenőrizzük a szerver kulcsrészének méretét (hibrid: 1088+32).
        Ez azt mutatja, mit kap egy mai böngésző (`browser`: pq | classical | unknown).
     b) CSAK-PQ próba: üres key_share, csak PQ csoportok → HelloRetryRequest a PQ csoporttal = a szerver
        TÁMOGATJA a PQ-t (akkor is, ha a böngészőnek nem azt választja). A módszer a KEMtrail dokumentációjából
        (docs/how-it-works.md) és a pqcheck-ből ismert; kód nem másolt, könyvtár nem kell.
  2) „Nem eldönthető” fegyelem: időtúllépés, bontás, váratlan alert vagy hibás válasz SOHA nem „klasszikus”.
     „Nincs PQ” csak kifejezett elutasítás (handshake_failure / insufficient_security) vagy más csoport
     választása után áll, és csak ha ugyanez a ClientHello-gyártó máshol TLS 1.3-választ kapott.
  3) Tanúsítvány (hitelesítés): RSA/ECDSA/EdDSA ma klasszikus; ML-DSA/SLH-DSA/kompozit → PQ. `auth`: weak =
     RSA <2048 bit vagy MD5/SHA-1 aláírás.
  4) STARTTLS (SMTP 25/587, IMAP 143, POP3 110): a protokoll-köszöntés után ugyanez a TLS-próba.

Portonként legfeljebb 5 rövid kapcsolat (böngészőszerű, csak-PQ, kontroll, tanúsítvány; STARTTLS-nél mind
saját egyeztetéssel). SSH: `sshscan.py`.
"""
from __future__ import annotations

import asyncio
import os
import random
import re
import socket
import ssl
import struct

# PQ (hibrid ML-KEM / Kyber) csoport-kódpontok → név
PQ_GROUPS = {4588: "X25519MLKEM768", 4587: "SecP256r1MLKEM768", 4589: "SecP384r1MLKEM1024",
             512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
             25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00"}
CLASSICAL_GROUPS = {29: "x25519", 23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 256: "ffdhe2048"}
ALL_NAMES = {**PQ_GROUPS, **CLASSICAL_GROUPS}
_BROWSER_GROUPS = [29, 23, 24]
HYBRID = 0x11EC                       # X25519MLKEM768
_BROWSER_PQ_GROUPS = [HYBRID, 29, 23, 24]
HYBRID_SERVER_SHARE = 1088 + 32       # ML-KEM-768 szövegtitok-borítás + x25519
MLKEM768_EK_LEN = 1184
_Q = 3329

STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3"}
ALERT_REJECT = {40, 71}               # handshake_failure, insufficient_security: kifejezett elutasítás

KEMTRAIL_FINDINGS = "https://github.com/Nextron-Labs/KEMtrail/blob/main/docs/FINDINGS.md"

_SUITES = (0x1301, 0x1302, 0x1303, 0xC02C, 0xC030, 0xC02B, 0xC02F, 0x009D)
_SIGALGS = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808)
_HRR = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def mlkem768_ek() -> bytes:
    """Valódi formátumú ML-KEM-768 kulcs: 3×256 együttható <3329, 12 bitesen csomagolva (ByteEncode12,
    1152 bájt) + 32 bájt rho = 1184 bájt. Átmegy a FIPS 203 bemeneti (modulus) ellenőrzésén."""
    rng = random.SystemRandom()
    out = bytearray()
    for _ in range(3 * 256 // 2):
        a, b = rng.randrange(_Q), rng.randrange(_Q)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)


def _ext(t, body):
    return struct.pack(">HH", t, len(body)) + body


def _client_hello(sni: str, groups, shares=None) -> bytes:
    """shares: [(group, kulcs), …] → böngészőszerű key_share; None → üres key_share (HRR-t kényszerít)."""
    suites = b"".join(struct.pack(">H", s) for s in _SUITES)
    sig = b"".join(struct.pack(">H", s) for s in _SIGALGS)
    grp = b"".join(struct.pack(">H", g) for g in groups)
    host = sni.encode("idna")
    exts = _ext(0, struct.pack(">HBH", len(host) + 3, 0, len(host)) + host)
    exts += _ext(10, struct.pack(">H", len(grp)) + grp)
    exts += _ext(11, b"\x01\x00")
    exts += _ext(13, struct.pack(">H", len(sig)) + sig)
    exts += _ext(43, b"\x02\x03\x04")
    exts += _ext(45, b"\x01\x01")
    if shares:
        ks = b"".join(struct.pack(">HH", g, len(k)) + k for g, k in shares)
        exts += _ext(51, struct.pack(">H", len(ks)) + ks)
    else:
        exts += _ext(51, b"\x00\x00")           # üres key_share → HRR
    body = struct.pack(">H", 0x0303) + os.urandom(32) + b"\x20" + os.urandom(32)
    body += struct.pack(">H", len(suites)) + suites + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _browser_shares():
    ek = mlkem768_ek()
    x = os.urandom(32)
    return [(HYBRID, ek + x), (29, x)]       # Chrome/Firefox: hibrid + önálló x25519 (azonos x25519 rész)


def _recv(sock, n):
    buf = b""
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise ConnectionError("closed")
        buf += c
    return buf


# ---------------- STARTTLS (a TLS előtti egyeztetés; hibánál False) ----------------
def _readline(s) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        c = s.recv(1)
        if not c:
            raise ConnectionError("closed")
        buf += c
        if len(buf) > 4096:
            raise ValueError("line too long")
    return buf


def _smtp_reply(s) -> tuple[int, list[str]]:
    lines = []
    while True:
        ln = _readline(s).decode("latin-1").rstrip("\r\n")
        lines.append(ln)
        if len(ln) < 4 or ln[3] != "-":
            return int(ln[:3]), lines
        if len(lines) > 60:
            raise ValueError("reply too long")


def starttls_negotiate(s, proto: str) -> bool:
    """A már kapcsolódott socketen végigviszi a STARTTLS-egyeztetést; True, ha a szerver mehet TLS-re."""
    try:
        if proto == "smtp":
            code, _ = _smtp_reply(s)
            if code != 220:
                return False
            s.sendall(b"EHLO scan.invalid\r\n")
            code, lines = _smtp_reply(s)
            if code != 250 or not any(re.search(r"\bSTARTTLS\b", x, re.I) for x in lines[1:]):
                return False
            s.sendall(b"STARTTLS\r\n")
            return _smtp_reply(s)[0] == 220
        if proto == "imap":
            if not _readline(s).startswith((b"* OK", b"* PREAUTH")):
                return False
            s.sendall(b"a STARTTLS\r\n")
            for _ in range(10):                 # előtte jöhetnek nem címkézett (*) sorok
                ln = _readline(s)
                if not ln.startswith(b"*"):
                    return ln.upper().startswith(b"A OK")
            return False
        if proto == "pop3":
            if not _readline(s).startswith(b"+OK"):
                return False
            s.sendall(b"STLS\r\n")
            return _readline(s).startswith(b"+OK")
    except (OSError, ConnectionError, ValueError):
        return False
    return False


# ---------------- ServerHello feldolgozás ----------------
def parse_server_flight(typ: int, rec: bytes) -> dict:
    """Egy TLS rekord (típus, törzs) → {status: hrr|serverhello|tls12|alert|garbage, group, share_len, alert}."""
    if typ == 0x15:
        if len(rec) >= 2 and rec[0] in (1, 2):
            return {"status": "alert", "alert": rec[1]}
        return {"status": "garbage"}
    if typ != 0x16 or len(rec) < 40 or rec[0] != 0x02:
        return {"status": "garbage"}
    try:
        p = 4 + 2
        rnd = rec[p:p + 32]; p += 32
        p += 1 + rec[p]
        p += 3
        extl = struct.unpack(">H", rec[p:p + 2])[0]; p += 2
        exts = rec[p:p + extl]
        e, selected, tls13, share_len = 0, None, False, None
        while e + 4 <= len(exts):
            et, el = struct.unpack(">HH", exts[e:e + 4])
            ev = exts[e + 4:e + 4 + el]
            if et == 43:
                tls13 = ev == b"\x03\x04"
            if et == 51 and len(ev) >= 2:
                selected = struct.unpack(">H", ev[:2])[0]
                if len(ev) >= 4:
                    share_len = struct.unpack(">H", ev[2:4])[0]
                    if len(ev) - 4 != share_len:
                        share_len = -1          # hibás hossz
            e += 4 + el
    except (struct.error, IndexError):
        return {"status": "garbage"}
    if not tls13:
        return {"status": "tls12"}
    return {"status": "hrr" if rnd == _HRR else "serverhello", "group": selected, "share_len": share_len}


def _probe_sync(ip, port, sni, groups, timeout, shares=None, starttls=None) -> dict:
    """Egy ClientHello → szerverválasz-osztályozás. Hálózati/bontási hiba: status = undecided."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if starttls and not starttls_negotiate(s, starttls):
                return {"status": "nostarttls"}
            s.sendall(_client_hello(sni, groups, shares))
            hdr = _recv(s, 5)
            typ, ln = hdr[0], struct.unpack(">H", hdr[3:5])[0]
            if ln > 20000:
                return {"status": "garbage"}
            return parse_server_flight(typ, _recv(s, ln))
    except (OSError, ConnectionError, struct.error, IndexError):
        return {"status": "undecided"}


def _tls13_answer(r: dict) -> bool:
    return r.get("status") in ("hrr", "serverhello")


def _browser_outcome(r: dict) -> tuple[str, dict]:
    """A böngészőszerű próba értelmezése → (pq | classical | alert_reject | undecided, részletek)."""
    st = r.get("status")
    if st == "serverhello":
        g = r.get("group")
        if g == HYBRID:
            if r.get("share_len") == HYBRID_SERVER_SHARE:
                return "pq", {"group": ALL_NAMES[g], "share_len": r["share_len"]}
            return "undecided", {"note": "bad_share_size", "share_len": r.get("share_len")}
        if g in CLASSICAL_GROUPS:
            return "classical", {"group": CLASSICAL_GROUPS[g]}
        return "undecided", {"note": "unexpected_group"}
    if st == "hrr":
        g = r.get("group")
        if g == HYBRID:
            return "pq", {"group": ALL_NAMES[g], "hrr": True}
        if g in CLASSICAL_GROUPS:
            return "classical", {"group": CLASSICAL_GROUPS[g]}
        return "undecided", {"note": "unexpected_group"}
    if st == "tls12":
        return "classical", {"group": "ECDHE/RSA", "tls": "1.2"}
    if st == "alert" and r.get("alert") in ALERT_REJECT:
        return "alert_reject", {"alert": r["alert"]}
    return "undecided", {"note": st or "undecided", **({"alert": r["alert"]} if "alert" in r else {})}


def _fetch_cert_sync(host, ip, port, timeout, starttls=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:                        # a gyenge (RSA-1024, SHA-1) certet is lássuk, ne bukjon el a kézfogás
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:   # IP-re csatlakozunk
            if starttls and not starttls_negotiate(raw, starttls):
                return None, None
            with ctx.wrap_socket(raw, server_hostname=host) as ss:            # de a hostnév a SNI
                return ss.getpeercert(binary_form=True), ss.version()
    except (OSError, ssl.SSLError):
        return None, None


# ---------------- tanúsítvány kulcs/aláírás ----------------
def _tlv(b, off):
    tag = b[off]; off += 1
    ln = b[off]; off += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[off:off + n], "big"); off += n
    return tag, off, ln


def _children(b):
    out, off = [], 0
    while off < len(b):
        tag, o, ln = _tlv(b, off)
        out.append((tag, b[o:o + ln]))
        off = o + ln
    return out


def _oid(b):
    if not b:
        return ""
    vals = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            vals.append(v); v = 0
    return ".".join(str(x) for x in vals)


_KEY_OID = {
    "1.2.840.113549.1.1.1": ("RSA", "classical"), "1.2.840.113549.1.1.10": ("RSA-PSS", "classical"),
    "1.2.840.10045.2.1": ("ECDSA", "classical"),
    "1.3.101.112": ("Ed25519", "classical"), "1.3.101.113": ("Ed448", "classical"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "pq"), "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "pq"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "pq"),
    # HashML-DSA (FIPS 204 pre-hash)
    "2.16.840.1.101.3.4.3.32": ("HashML-DSA-44", "pq"), "2.16.840.1.101.3.4.3.33": ("HashML-DSA-65", "pq"),
    "2.16.840.1.101.3.4.3.34": ("HashML-DSA-87", "pq"),
}
# SLH-DSA (FIPS 205, SPHINCS+) – NIST CSOR 2.16.840.1.101.3.4.3.20–31: kulcs és aláírás azonosítója ugyanaz
_SLH = ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
        "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f"]
_SLH_OID = {f"2.16.840.1.101.3.4.3.{20 + i}": (f"SLH-DSA-{n.upper()}", "pq") for i, n in enumerate(_SLH)}
_KEY_OID.update(_SLH_OID)
# HashSLH-DSA (FIPS 205 pre-hash) – 2.16.840.1.101.3.4.3.35–46, azonos sorrend
_HSLH_OID = {f"2.16.840.1.101.3.4.3.{35 + i}": (f"HashSLH-DSA-{n.upper()}", "pq") for i, n in enumerate(_SLH)}
# Kompozit ML-DSA (RFC 10073) – 1.3.6.1.5.5.7.6.37–54: ML-DSA + klasszikus aláírás együtt; a PQ-komponens miatt PQ
_COMP_OID = {f"1.3.6.1.5.5.7.6.{n}": (f"Composite-ML-DSA (id-{n})", "pq") for n in range(37, 55)}
_KEY_OID.update(_HSLH_OID)
_KEY_OID.update(_COMP_OID)
_CURVE = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}
_SIG_OID = {
    "1.2.840.113549.1.1.11": ("RSA-SHA256", "classical"), "1.2.840.113549.1.1.12": ("RSA-SHA384", "classical"),
    "1.2.840.113549.1.1.13": ("RSA-SHA512", "classical"), "1.2.840.113549.1.1.10": ("RSA-PSS", "classical"),
    "1.2.840.10045.4.3.2": ("ECDSA-SHA256", "classical"), "1.2.840.10045.4.3.3": ("ECDSA-SHA384", "classical"),
    "1.2.840.10045.4.3.4": ("ECDSA-SHA512", "classical"),
    "1.3.101.112": ("Ed25519", "classical"), "1.3.101.113": ("Ed448", "classical"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "pq"), "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "pq"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "pq"),
    "2.16.840.1.101.3.4.3.32": ("HashML-DSA-44", "pq"), "2.16.840.1.101.3.4.3.33": ("HashML-DSA-65", "pq"),
    "2.16.840.1.101.3.4.3.34": ("HashML-DSA-87", "pq"),
    # már kvantum nélkül is gyenge aláírások (ütközés): a cert_status „weak” lesz
    "1.2.840.113549.1.1.4": ("RSA-MD5", "classical"), "1.2.840.113549.1.1.5": ("RSA-SHA1", "classical"),
    "1.2.840.10045.4.1": ("ECDSA-SHA1", "classical"),
    **_SLH_OID, **_HSLH_OID, **_COMP_OID,
}
_WEAK_SIG = {"RSA-MD5", "RSA-SHA1", "ECDSA-SHA1"}
RSA_MIN_BITS = 2048          # ez alatt már ma is gyenge (NIST SP 800-57/131A)


def cert_status(c: dict) -> str:
    """pq | weak | classical | unknown – a tanúsítvány (hitelesítés) összesített állapota."""
    if not c or not c.get("key_alg"):
        return "unknown"
    if c.get("key_status") == "pq" and c.get("sig_status") == "pq":
        return "pq"
    if (c.get("key_bits") and str(c.get("key_alg", "")).startswith("RSA") and c["key_bits"] < RSA_MIN_BITS) \
            or c.get("sig_alg") in _WEAK_SIG:
        return "weak"
    if "unknown" in (c.get("key_status"), c.get("sig_status")):
        return "unknown"
    return "classical"


def classify_cert(der: bytes) -> dict:
    """{key_alg, key_bits, key_status, sig_alg, sig_status} a cert DER-ből (best-effort, stdlib)."""
    out = {}
    try:
        _, o, ln = _tlv(der, 0)
        cert = der[o:o + ln]
        top = _children(cert)                       # [tbs, sigAlg, sigValue]
        tbs = top[0][1]
        sigalg_oid = _oid(_children(top[1][1])[0][1])
        name, st = _SIG_OID.get(sigalg_oid, (sigalg_oid, "unknown"))   # ismeretlen ≠ klasszikus
        out["sig_alg"], out["sig_status"] = name, st
        elems = _children(tbs)
        i = 1 if elems and elems[0][0] == 0xA0 else 0   # optional [0] version
        spki = elems[i + 5][1]                        # serial,sigalg,issuer,validity,subject,SPKI
        sp = _children(spki)
        algid = _children(sp[0][1])
        key_oid = _oid(algid[0][1])
        kname, kst = _KEY_OID.get(key_oid, (key_oid, "unknown"))
        if kname == "ECDSA" and len(algid) > 1:
            kname = "ECDSA " + _CURVE.get(_oid(algid[1][1]), "?")
        out["key_alg"], out["key_status"] = kname, kst
        if key_oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"):   # RSA → modulus bit length
            bitstr = sp[1][1]
            inner = bitstr[1:] if bitstr and bitstr[0] == 0 else bitstr
            rsa = _children(inner)
            if rsa and rsa[0][0] == 0x30:              # RSAPublicKey ::= SEQUENCE { modulus, exponent }
                rsa = _children(rsa[0][1])
            if rsa and rsa[0][0] == 0x02:
                m = rsa[0][1].lstrip(b"\x00")
                out["key_bits"] = len(m) * 8
    except Exception:  # noqa: BLE001
        pass
    if out.get("key_alg"):
        out["cert_status"] = cert_status(out)
    return out



ADVICE = {  # leletkód → (HU, EN); a részletek: KEMTRAIL_FINDINGS
    "no_pq": ("Engedélyezd az X25519MLKEM768 csoportot (OpenSSL ≥ 3.5, friss nginx/Apache/Caddy/Go, vagy CDN/terheléselosztó beállítás).",
              "Enable the X25519MLKEM768 group (OpenSSL ≥ 3.5, current nginx/Apache/Caddy/Go, or a CDN/load-balancer setting)."),
    "not_selected": ("A szerver tud PQ-t, de a böngészőnek klasszikust választ: tedd az X25519MLKEM768-at a csoport-preferencia elejére (pl. nginx: ssl_ecdh_curve X25519MLKEM768:X25519).",
                     "The server supports PQ but picks a classical group for browsers: put X25519MLKEM768 first in the group preference (e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519)."),
    "undecided": ("A próba nem döntött el: WAF/IPS/terheléselosztó dobhatta a nagyobb (hibrid) ClientHello-t. Ellenőrizd a köztes eszközt, majd mérd újra.",
                  "Inconclusive: a WAF/IPS/load balancer may drop the larger (hybrid) ClientHello. Check the middlebox and re-measure."),
    "weak_cert": ("Cseréld a tanúsítványt (RSA ≥ 2048 bit vagy ECDSA, SHA-256+ aláírás).",
                  "Replace the certificate (RSA ≥ 2048 bit or ECDSA, SHA-256+ signature)."),
    "ssh_no_pq": ("Frissíts OpenSSH ≥ 9.0-ra (sntrup761x25519) vagy ≥ 9.9-re (mlkem768x25519-sha256), és tedd a KexAlgorithms elejére.",
                  "Upgrade to OpenSSH ≥ 9.0 (sntrup761x25519) or ≥ 9.9 (mlkem768x25519-sha256) and put it first in KexAlgorithms."),
}


def advice_codes(x: dict) -> list[str]:
    """Az eredményhez illő javítási útmutató-kódok (a szöveg ADVICE-ben, a link KEMTRAIL_FINDINGS)."""
    out = []
    v = x.get("verdict")
    if x.get("proto") == "ssh":
        if v == "classical":
            out.append("ssh_no_pq")
        return out
    if v == "classical":
        out.append("no_pq")
    elif v == "pq_supported":
        out.append("not_selected")
    elif v in ("classical_negotiated", "unknown"):
        out.append("undecided")
    if x.get("auth") == "weak":
        out.append("weak_cert")
    return out


async def assess(host: str, ip: str, port: int, timeout: float = 6.0) -> dict | None:
    """Kompakt kvantum-reziliencia értékelés a host adott TLS-portjára (vagy STARTTLS-képes portjára).
    None: STARTTLS-portnál a szerver nem ajánl STARTTLS-t (nincs TLS, nincs mit mérni)."""
    st = STARTTLS_PORTS.get(port)

    async def probe(groups, shares=None):
        return await asyncio.to_thread(_probe_sync, ip, port, host, groups, timeout, shares, st)

    # 1) böngészőszerű próba
    b = await probe(_BROWSER_PQ_GROUPS, _browser_shares())
    if b.get("status") == "nostarttls":
        return None
    if b.get("status") == "alert" and b.get("alert") == 50:
        # decode_error: egyes szerverek a (nem valódi) ML-KEM-kulcsot elutasítják. Nem elutasítás, ezért x25519-only
        # key_share-rel kérdezünk rá: ha a szerver HRR-ral a hibridet kéri, a böngésző is hibridet kapna.
        b2 = await probe(_BROWSER_PQ_GROUPS, [(29, os.urandom(32))])
        if b2.get("status") == "hrr" and b2.get("group") == HYBRID:
            b = b2
    bout, bdet = _browser_outcome(b)
    p = c = None
    control_ok = _tls13_answer(b) and bout in ("pq", "classical")   # ez a gyártó már kapott TLS 1.3-választ
    pq_supported = False
    if bout == "pq":
        pq_supported = True
    else:
        # 2) csak-PQ próba: támogatja-e a szerver a PQ-t (HRR a PQ csoporttal)
        p = await probe(list(PQ_GROUPS))
        pq_supported = _tls13_answer(p) and p.get("group") in PQ_GROUPS
        if not control_ok:
            # 3) kontroll: klasszikus, böngészőszerű ajánlat – mutatja, hogy a szerver beszél TLS 1.3-at
            c = await probe(_BROWSER_GROUPS, [(29, os.urandom(32))])
            control_ok = _tls13_answer(c) or c.get("status") == "tls12"
    # 4) tanúsítvány
    der, ver = await asyncio.to_thread(_fetch_cert_sync, host, ip, port, timeout, st)
    cert = classify_cert(der) if der else {}

    p_reject = p is not None and (
        (p.get("status") == "alert" and p.get("alert") in ALERT_REJECT)
        or (_tls13_answer(p) and p.get("group") not in PQ_GROUPS) or p.get("status") == "tls12")
    kex = {"group": None, "status": "unknown", "tls": None}
    note = bdet.get("note")
    if bout == "pq":
        verdict, browser = "hybrid", "pq"
        kex = {"group": bdet["group"], "status": "pq", "tls": "1.3"}
    elif bout == "classical":
        browser = "classical"
        kex = {"group": bdet["group"], "status": "classical", "tls": bdet.get("tls", "1.3")}
        if pq_supported:
            verdict = "pq_supported"                        # támogatja, de a böngészőnek klasszikust választ
        elif p_reject:
            verdict = "classical"
        else:
            verdict = "classical_negotiated"                # klasszikus jött, a PQ-támogatás nem eldönthető
        if bdet.get("tls") == "1.2":
            verdict = "classical"                           # TLS 1.2: PQ-kulcscsere nincs
    else:
        browser = "unknown"
        c_ok = c is not None and (_tls13_answer(c) or c.get("status") == "tls12")
        if pq_supported:
            verdict = "pq_supported"
            kex = {"group": ALL_NAMES.get(p.get("group")), "status": "unknown", "tls": "1.3"}
        elif c_ok:
            cg = c.get("group")
            kex = {"group": CLASSICAL_GROUPS.get(cg, "ECDHE/RSA" if c.get("status") == "tls12" else None),
                   "status": "classical", "tls": "1.2" if c.get("status") == "tls12" else "1.3"}
            verdict = "classical" if (p_reject or c.get("status") == "tls12") and control_ok else "classical_negotiated"
        else:
            verdict = "unknown"
        if verdict == "unknown" and ver in ("TLSv1.2", "TLSv1.1", "TLSv1"):
            kex.update({"group": "ECDHE/RSA", "status": "classical", "tls": ver.replace("TLSv", "")})
            verdict = "classical"                           # a cert-lekérés TLS 1.2-t mutatott: ez kifejezett válasz
    if ver and not kex.get("tls"):
        kex["tls"] = ver.replace("TLSv", "")
    kex["pq_supported"] = pq_supported
    out = {"kex": kex, "cert": cert, "verdict": verdict, "browser": browser,
           "auth": cert.get("cert_status", "unknown"), "port": port}
    if note:
        out["note"] = note
    if st:
        out["starttls"] = st
    out["advice"] = advice_codes(out)
    return out


def is_ssh_port(p: dict) -> bool:
    """A szkenner által talált port SSH-e (név vagy banner alapján; nem csak a 22)."""
    return p.get("port") == 22 or str(p.get("banner") or "").startswith("SSH-") or p.get("name") == "SSH"


async def assess_port(host: str, ip: str, port: int, ports: list[dict], timeout: float = 6.0) -> dict | None:
    """Egyetlen belépési pont a motornak: SSH-portra a KEXINIT-felmérés, egyébként TLS / STARTTLS."""
    me = next((p for p in ports if p.get("port") == port), {"port": port})
    if is_ssh_port(me) and port not in STARTTLS_PORTS and port not in TLS_PORTS_HINT:
        from . import sshscan
        return await sshscan.assess(ip, port, timeout)
    return await assess(host, ip, port, timeout)


TLS_PORTS_HINT = {443, 8443, 465, 993, 995, 636, 990, 2083, 2376, 5986, 6443, 10250}
