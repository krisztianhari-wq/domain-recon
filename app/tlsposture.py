"""TLS-posture: protokollok, cipherek, tanúsítvány-állapot, HSTS, OCSP-stapling, tanúsítvány-újrahasznosítás.

A kvantum-mérés (pqscan.py) mellé: portonként ugyanazon a TLS/STARTTLS-porton. A mérés kíméletes:
  * 1 teljes kézfogás a rendszer trust store-jával (lánc + a HSTS-fejléc ugyanazon a kapcsolaton),
  * ha a lánc nem érvényes, +1 ellenőrzés nélküli kézfogás (hogy a tanúsítványt így is lássuk),
  * legfeljebb 6 rövid nyers ClientHello (TLS 1.0 / 1.1 / SSLv3 / TLS 1.2 + OCSP / gyenge cipherek / nem-FS),
    mindegyik csak a ServerHello-ig megy, a kézfogást nem fejezi be; a gyenge-cipher próba legfeljebb 3 körös.
A nyers próbák a helyi OpenSSL-től függetlenek (az SSLv3/TLS 1.0 ma már gyakran ki van fordítva belőle).
A kapcsolatok a motor közös socket-korlátján (`sem`) mennek, kapcsolatonként egy hely.
Nem kihasználás: a szervernek csak ajánlunk, a kulcscserét nem hajtjuk végre. A leletek `_xf`-formátumúak.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import socket
import ssl
import struct
import time
from datetime import datetime, timezone

from . import pqscan
from .pqscan import _children, _ext, _oid, _recv, _tlv

VERSION = 1
HSTS_MIN_AGE = 15552000            # 180 nap: ez alatt „rövid”
EXPIRY_WARN_DAYS = 30
MAX_FLIGHT = 65536

_VER = {0x0300: "SSLv3", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2"}

# ---------------- cipher-csoportok (IANA kódpontok) ----------------
_NORMAL = [0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0xC009, 0xC00A,
           0x009C, 0x009D, 0x002F, 0x0035]
_LEGACY = [0xC013, 0xC014, 0xC009, 0xC00A, 0x0033, 0x0039, 0x002F, 0x0035, 0x000A, 0x0005]
_NONFS = [0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035]          # statikus RSA-kulcscsere: nincs FS
_WEAK = {                                                          # kódpont → (név, osztály)
    0x0005: ("RC4-SHA", "rc4"), 0x0004: ("RC4-MD5", "rc4"), 0xC011: ("ECDHE-RSA-RC4-SHA", "rc4"),
    0xC007: ("ECDHE-ECDSA-RC4-SHA", "rc4"),
    0x000A: ("DES-CBC3-SHA", "3des"), 0xC012: ("ECDHE-RSA-DES-CBC3-SHA", "3des"),
    0x0016: ("DHE-RSA-DES-CBC3-SHA", "3des"), 0xC008: ("ECDHE-ECDSA-DES-CBC3-SHA", "3des"),
    0x0009: ("DES-CBC-SHA", "des"), 0x0015: ("DHE-RSA-DES-CBC-SHA", "des"),
    0x0001: ("NULL-MD5", "null"), 0x0002: ("NULL-SHA", "null"), 0x003B: ("NULL-SHA256", "null"),
    0xC006: ("ECDHE-ECDSA-NULL-SHA", "null"), 0xC010: ("ECDHE-RSA-NULL-SHA", "null"),
    0x0003: ("EXP-RC4-MD5", "export"), 0x0006: ("EXP-RC2-CBC-MD5", "export"),
    0x0008: ("EXP-DES-CBC-SHA", "export"), 0x0014: ("EXP-EDH-RSA-DES-CBC-SHA", "export"),
    0x0011: ("EXP-EDH-DSS-DES-CBC-SHA", "export"),
    0x0018: ("ADH-RC4-MD5", "anon"), 0x001B: ("ADH-DES-CBC3-SHA", "anon"), 0x003A: ("ADH-AES256-SHA256", "anon"),
    0xC018: ("AECDH-AES128-SHA", "anon"), 0xC019: ("AECDH-AES256-SHA", "anon"),
}
_FS_MARK = ("ECDHE", "DHE", "EDH")      # a negotiált cipher nevében: forward secrecy


# ---------------- ClientHello (TLS 1.0–1.2, SSLv3) ----------------
def client_hello(version: int, suites, sni: str | None, status_request: bool = False) -> bytes:
    """Nyers ClientHello a megadott verzióval; az SNI csak hostnévre (IP-re nincs). SSLv3-hoz nincs kiterjesztés."""
    exts = b""
    if version >= 0x0301:
        if sni and not _is_ip(sni):
            h = sni.encode("idna")
            exts += _ext(0, struct.pack(">HBH", len(h) + 3, 0, len(h)) + h)
        exts += _ext(10, struct.pack(">H", 6) + struct.pack(">HHH", 29, 23, 24))
        exts += _ext(11, b"\x01\x00")
        if version >= 0x0303:
            sig = b"".join(struct.pack(">H", s) for s in (0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0201))
            exts += _ext(13, struct.pack(">H", len(sig)) + sig)
        if status_request:
            exts += _ext(5, b"\x01\x00\x00\x00\x00")           # status_request: OCSP, üres responder/extension lista
        exts += _ext(0xFF01, b"\x00")                           # renegotiation_info (üres)
    su = b"".join(struct.pack(">H", s) for s in suites)
    body = struct.pack(">H", version) + os.urandom(32) + b"\x00" + struct.pack(">H", len(su)) + su + b"\x01\x00"
    if exts:
        body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    rec_ver = 0x0300 if version == 0x0300 else 0x0301
    return b"\x16" + struct.pack(">H", rec_ver) + struct.pack(">H", len(hs)) + hs


def _is_ip(s: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, s)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, s)
        return True
    except OSError:
        return False


def parse_flight(data: bytes) -> dict:
    """A szerver kézfogás-üzeneteinek (a rekordok összefűzött törzse) értelmezése.
    {version, suite, msgs:[típusok], stapled}; hiba esetén {} ."""
    out = {"msgs": []}
    off = 0
    while off + 4 <= len(data):
        typ, ln = data[off], int.from_bytes(data[off + 1:off + 4], "big")
        body = data[off + 4:off + 4 + ln]
        out["msgs"].append(typ)
        if typ == 2 and len(body) >= 38:
            out["version"] = struct.unpack(">H", body[:2])[0]
            sl = body[34]
            if len(body) >= 35 + sl + 2:
                out["suite"] = struct.unpack(">H", body[35 + sl:37 + sl])[0]
        off += 4 + ln
    if 2 not in out["msgs"]:
        return {}
    out["stapled"] = 22 in out["msgs"]          # CertificateStatus (OCSP-válasz) a kézfogásban
    return out


def _read_flight(s, until_done: bool) -> dict:
    """Rekordok olvasása a ServerHello-ig (until_done=False) vagy a ServerHelloDone-ig.
    {"alert": kód} elutasításnál, {} érthetetlen válasznál, különben a parse_flight eredménye."""
    hs, total = b"", 0
    for _ in range(14):
        hdr = _recv(s, 5)
        typ, ln = hdr[0], struct.unpack(">H", hdr[3:5])[0]
        total += ln
        if ln > 20000 or total > MAX_FLIGHT:
            return {}
        body = _recv(s, ln)
        if typ == 0x15:
            return {"alert": body[1] if len(body) > 1 else 0}
        if typ != 0x16:
            return {}
        hs += body
        r = parse_flight(hs) if len(hs) >= 4 else {}
        if r and not until_done:
            return r
        if r and 14 in r["msgs"]:
            return r
    return parse_flight(hs)


def _raw_probe_sync(ip, port, sni, version, suites, timeout, starttls=None, status_request=False,
                    until_done=False) -> dict:
    """Egy nyers ClientHello. {accepted: bool, version, suite, stapled?} | {error: True} (nem eldönthető)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if starttls and not pqscan.starttls_negotiate(s, starttls):
                return {"error": True}
            s.sendall(client_hello(version, suites, sni, status_request))
            r = _read_flight(s, until_done)
    except (OSError, ConnectionError, struct.error, IndexError, UnicodeError):
        return {"error": True}
    if "alert" in r:
        return {"accepted": False, "alert": r["alert"]}
    if not r:
        return {"error": True}
    # elfogadás = a szerver pontosan a kért verziót választotta (TLS 1.2-nél a kért max, de nem kevesebb)
    return {"accepted": r.get("version") == version, "version": r.get("version"), "suite": r.get("suite"),
            "stapled": r.get("stapled")}


# ---------------- tanúsítvány ----------------
def _time(tag: int, v: bytes) -> int | None:
    try:
        t = v.decode("ascii")
        if tag == 0x17:
            yy = int(t[:2])
            t = ("19" if yy >= 50 else "20") + t
        return int(datetime.strptime(t[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp())
    except Exception:  # noqa: BLE001
        return None


def _cn(name_der: bytes) -> str | None:
    cn = None
    try:
        for _, rdn in _children(name_der):
            for _, atv in _children(rdn):
                kids = _children(atv)
                if _oid(kids[0][1]) == "2.5.4.3":
                    cn = kids[1][1].decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        pass
    return cn


def parse_cert(der: bytes) -> dict:
    """{fingerprint, subject_cn, issuer_cn, not_before, not_after, self_issued, sans[]} a DER-ből (stdlib)."""
    out = {"fingerprint": hashlib.sha256(der).hexdigest()}
    try:
        _, o, ln = _tlv(der, 0)
        tbs = _children(_children(der[o:o + ln])[0][1])
        i = 1 if tbs and tbs[0][0] == 0xA0 else 0
        issuer, validity, subject = tbs[i + 2][1], tbs[i + 3][1], tbs[i + 4][1]
        vt = _children(validity)
        out["not_before"], out["not_after"] = _time(*vt[0]), _time(*vt[1])
        out["subject_cn"], out["issuer_cn"] = _cn(subject), _cn(issuer)
        out["self_issued"] = subject == issuer
        sans = []
        for tag, body in tbs[i + 6:]:
            if tag != 0xA3:
                continue
            for _, ext in _children(_children(body)[0][1]):
                parts = _children(ext)
                if _oid(parts[0][1]) == "2.5.29.17":
                    for t, v in _children(_children(parts[-1][1])[0][1]):
                        if t == 0x82:
                            sans.append(v.decode("ascii", "replace").lower())
        out["sans"] = sans[:60]
    except Exception:  # noqa: BLE001
        out.setdefault("sans", [])
    return out


def host_matches(host: str, cert: dict) -> bool | None:
    """Hostnév-egyezés a SAN-lista szerint (RFC 6125: csak a bal szélső címke lehet helyettesítő jel; SAN
    nélküli régi tanúsítványnál a CN). IP-cél: None (nem értelmezzük)."""
    if not host or _is_ip(host):
        return None
    host = host.lower().rstrip(".")
    names = cert.get("sans") or ([cert["subject_cn"].lower()] if cert.get("subject_cn") else [])
    for n in names:
        if n == host:
            return True
        if n.startswith("*.") and n.count(".") >= 2 and "." in host:
            if host.split(".", 1)[1] == n[2:] and not host.startswith("."):
                return True
    return False


def parse_hsts(value: str) -> dict:
    out = {"max_age": None, "include_subdomains": False, "preload": False}
    for part in value.split(";"):
        p = part.strip().lower()
        if p.startswith("max-age="):
            with contextlib.suppress(ValueError):
                out["max_age"] = int(p[8:].strip('"'))
        elif p == "includesubdomains":
            out["include_subdomains"] = True
        elif p == "preload":
            out["preload"] = True
    return out


# ---------------- teljes kézfogás + HSTS ----------------
_VERIFY_KINDS = {18: "self_signed", 19: "self_signed_chain", 20: "unknown_issuer", 21: "incomplete_chain",
                 10: "expired", 9: "not_yet_valid", 2: "unknown_issuer"}


def _http_head(ss, host: str) -> dict | None:
    try:
        ss.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: domain-recon\r\nAccept: */*\r\n"
                   f"Connection: close\r\n\r\n".encode("ascii", "ignore"))
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            c = ss.recv(4096)
            if not c:
                break
            buf += c
    except (OSError, ssl.SSLError):
        return None
    head = buf.split(b"\r\n\r\n")[0].decode("latin-1", "replace").split("\r\n")
    if not head or not head[0].startswith("HTTP/"):
        return None
    try:
        status = int(head[0].split()[1])
    except (IndexError, ValueError):
        return None
    hdrs = {}
    for ln in head[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs.setdefault(k.strip().lower(), v.strip())
    return {"status": status, "hsts": hdrs.get("strict-transport-security")}


def _handshake_sync(host, ip, port, timeout, starttls, verify: bool, http: bool) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # a hostnevet külön (host_matches) vizsgáljuk: így a lánc és a név külön lelet
    if not verify:
        ctx.verify_mode = ssl.CERT_NONE
        with contextlib.suppress(ssl.SSLError):
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            if starttls and not pqscan.starttls_negotiate(raw, starttls):
                return {"ok": False, "reason": "nostarttls"}
            with ctx.wrap_socket(raw, server_hostname=None if _is_ip(host) else host) as ss:
                out = {"ok": True, "version": ss.version(), "cipher": ss.cipher(),
                       "der": ss.getpeercert(binary_form=True)}
                if http:
                    out["http"] = _http_head(ss, host)
                return out
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "reason": "verify", "verify_code": getattr(e, "verify_code", None),
                "verify_message": getattr(e, "verify_message", str(e))}
    except (OSError, ssl.SSLError, UnicodeError):
        return {"ok": False, "reason": "error"}


# ---------------- értékelés ----------------
def _wk(cls: str) -> str:
    return {"rc4": "RC4", "3des": "3DES", "des": "DES", "null": "NULL", "export": "EXPORT", "anon": "anonymous"}[cls]


async def assess(host: str, ip: str, port: int, *, http: bool = False, starttls: str | None = None,
                 timeout: float = 6.0, sem: asyncio.Semaphore | None = None) -> dict | None:
    """Egy TLS/STARTTLS-port teljes TLS-posture-je. None: a port nem beszél TLS-t (nincs mit mérni)."""
    sem = sem or asyncio.Semaphore(8)
    t0 = time.perf_counter()

    async def run(fn, *a):
        async with sem:
            return await asyncio.to_thread(fn, *a)

    # 1) teljes kézfogás a trust store-ral; elbukott láncnál ellenőrzés nélkül még egyszer
    hs = await run(_handshake_sync, host, ip, port, timeout, starttls, True, http)
    chain = {"ok": bool(hs.get("ok"))}
    if not hs.get("ok"):
        if hs.get("reason") == "nostarttls":
            return None
        if hs.get("reason") == "verify":
            kind = _VERIFY_KINDS.get(hs.get("verify_code"), "untrusted")
            chain.update(error=kind, message=str(hs.get("verify_message") or "")[:160])
        elif hs.get("reason") == "error":
            chain.update(error="handshake_failed")
        hs = await run(_handshake_sync, host, ip, port, timeout, starttls, False, http)

    sni = host

    async def raw(version, suites, status=False, done=False):
        return await run(_raw_probe_sync, ip, port, sni, version, suites, timeout, starttls, status, done)

    p10, p11, p30, p12, pnofs = await asyncio.gather(
        raw(0x0301, _LEGACY), raw(0x0302, _LEGACY), raw(0x0300, _LEGACY),
        raw(0x0303, _NORMAL, True, True), raw(0x0303, _NONFS))
    probes = {"TLS 1.0": p10, "TLS 1.1": p11, "SSLv3": p30}
    answered = [p for p in (p10, p11, p30, p12, pnofs, hs if hs.get("ok") else {}) if p and not p.get("error")]
    if not hs.get("ok") and not answered:
        return None

    # gyenge cipherek (TLS 1.2 ajánlat): kör-kiválasztás, a kiválasztottat kivéve, legfeljebb 3 kör
    weak, left = [], list(_WEAK)
    for _ in range(3):
        r = await raw(0x0303, left)
        if not r.get("accepted") or r.get("suite") not in _WEAK:
            break
        name, cls = _WEAK[r["suite"]]
        weak.append({"cipher": name, "class": cls})
        left = [s for s in left if s != r["suite"]]
        if not left:
            break

    res: dict = {"v": VERSION, "port": port, "ms": 0}
    if starttls:
        res["starttls"] = starttls
    res["protocols"] = {k: (True if v.get("accepted") else (None if v.get("error") else False))
                        for k, v in probes.items()}
    ver = hs.get("version") if hs.get("ok") else None
    res["tls12"] = (True if p12.get("accepted") else (None if p12.get("error") else False))
    res["max_version"] = {"TLSv1.3": "TLS 1.3", "TLSv1.2": "TLS 1.2", "TLSv1.1": "TLS 1.1",
                          "TLSv1": "TLS 1.0", "SSLv3": "SSLv3"}.get(ver or "")
    if not res["max_version"] and res["tls12"]:
        res["max_version"] = "TLS 1.2"
    res["tls13"] = (ver == "TLSv1.3") if ver else None

    cipher = hs.get("cipher")
    suite_name = cipher[0] if cipher else (_WEAK.get(p12.get("suite"), (None,))[0] if p12.get("suite") else None)
    fs_neg = None
    if ver == "TLSv1.3":
        fs_neg = True
    elif suite_name:
        fs_neg = any(m in suite_name for m in _FS_MARK)
    res["cipher"] = {"negotiated": suite_name, "forward_secrecy": fs_neg,
                     "non_fs_accepted": (True if pnofs.get("accepted") else (None if pnofs.get("error") else False)),
                     "weak": weak}
    res["chain"] = chain
    der = hs.get("der")
    if der:
        c = parse_cert(der)
        c.update({k: v for k, v in pqscan.classify_cert(der).items()
                  if k in ("key_alg", "key_bits", "sig_alg")})
        now = int(time.time())
        if c.get("not_after"):
            c["days_left"] = (c["not_after"] - now) // 86400
        c["hostname_ok"] = host_matches(host, c)
        c["self_signed"] = bool(c.get("self_issued"))
        res["cert"] = c
    if http:
        h = hs.get("http")
        if h:
            hs_v = h.get("hsts")
            res["hsts"] = {"status": h["status"], "present": bool(hs_v), **(parse_hsts(hs_v) if hs_v else {})}
    if p12.get("accepted") or p12.get("version") == 0x0303:
        res["ocsp_stapled"] = bool(p12.get("stapled"))
    else:
        res["ocsp_stapled"] = None          # TLS 1.3-only / nem eldönthető: a státusz a titkosított részben megy
    res["ms"] = round((time.perf_counter() - t0) * 1000)
    res["findings"] = findings(res, host)
    return res


# ---------------- leletek (a meglévő `_xf`-formátumban, a host `vuln` listájába) ----------------
def _xf(id_, sev, hu, en, ev_hu, ev_en):
    return {"id": id_, "severity": sev, "title": hu, "title_en": en, "evidence": ev_hu[:300],
            "evidence_en": ev_en[:300]}


def findings(r: dict, host: str = "") -> list[dict]:
    """Súlyosság: elavult/gyenge protokoll és cipher, lejárt/érvénytelen tanúsítvány = közepes vagy magasabb;
    a hiányzó HSTS, a közelgő lejárat, a nem-FS elfogadás alacsony; az OCSP-stapling hiánya info."""
    out, port = [], r.get("port")
    at = f"{host}:{port}" if port else host
    protos = r.get("protocols") or {}
    if protos.get("SSLv3"):
        out.append(_xf("tls-proto-ssl3", "high", "SSLv3 elérhető (POODLE)", "SSLv3 is accepted (POODLE)",
                       f"{at}: a szerver elfogadja az SSLv3 kézfogást", f"{at}: the server accepts an SSLv3 handshake"))
    old = [k for k in ("TLS 1.0", "TLS 1.1") if protos.get(k)]
    if old:
        out.append(_xf("tls-proto-legacy", "medium", f"Elavult TLS-verzió elérhető: {', '.join(old)}",
                       f"Deprecated TLS version(s) accepted: {', '.join(old)}",
                       f"{at}: a szerver elfogad {', '.join(old)} kézfogást (RFC 8996: elavult; letiltandó)",
                       f"{at}: the server accepts {', '.join(old)} handshakes (RFC 8996: deprecated, disable)"))
    cs = r.get("cipher") or {}
    by_cls: dict[str, list[str]] = {}
    for w in cs.get("weak") or []:
        by_cls.setdefault(w["class"], []).append(w["cipher"])
    for cls, names in by_cls.items():
        sev = "medium" if cls in ("3des", "des") else "high"
        out.append(_xf(f"tls-weak-cipher-{cls}", sev, f"Gyenge cipher elfogadva: {_wk(cls)}",
                       f"Weak cipher accepted: {_wk(cls)}",
                       f"{at}: elfogadott cipher: {', '.join(names)}", f"{at}: accepted cipher: {', '.join(names)}"))
    if cs.get("forward_secrecy") is False:
        out.append(_xf("tls-no-fs", "medium", "Nincs forward secrecy a választott cipherben",
                       "No forward secrecy in the negotiated cipher",
                       f"{at}: választott cipher: {cs.get('negotiated')} (statikus kulcscsere)",
                       f"{at}: negotiated cipher: {cs.get('negotiated')} (static key exchange)"))
    elif cs.get("non_fs_accepted") and not r.get("tls13"):
        out.append(_xf("tls-fs-optional", "low", "A szerver nem-FS ciphert is elfogad",
                       "Server also accepts non-forward-secret ciphers",
                       f"{at}: statikus RSA-kulcscserés cipher is elfogadva (TLS 1.2)",
                       f"{at}: a static-RSA key-exchange cipher is accepted (TLS 1.2)"))
    ch, c = r.get("chain") or {}, r.get("cert") or {}
    if c.get("days_left") is not None and c["days_left"] < 0:
        out.append(_xf("tls-cert-expired", "medium", "Lejárt tanúsítvány", "Expired certificate",
                       f"{at}: a tanúsítvány {-c['days_left']} napja lejárt", f"{at}: certificate expired {-c['days_left']} day(s) ago"))
    elif c.get("days_left") is not None and c["days_left"] < EXPIRY_WARN_DAYS:
        out.append(_xf("tls-cert-expiring", "low", "A tanúsítvány hamarosan lejár", "Certificate expires soon",
                       f"{at}: {c['days_left']} nap múlva jár le", f"{at}: expires in {c['days_left']} day(s)"))
    if c.get("self_signed"):
        out.append(_xf("tls-cert-selfsigned", "low", "Önaláírt tanúsítvány", "Self-signed certificate",
                       f"{at}: a kiállító megegyezik a tárggyal ({c.get('subject_cn')})",
                       f"{at}: issuer equals subject ({c.get('subject_cn')})"))
    elif ch.get("ok") is False and ch.get("error") not in (None, "expired", "handshake_failed"):
        out.append(_xf("tls-chain-invalid", "medium", "A tanúsítványlánc nem érvényes",
                       "Certificate chain does not validate",
                       f"{at}: {ch.get('message') or ch.get('error')} (a rendszer trust store-ja szerint)",
                       f"{at}: {ch.get('message') or ch.get('error')} (system trust store)"))
    if c.get("hostname_ok") is False:
        out.append(_xf("tls-hostname-mismatch", "medium", "A tanúsítvány nem fedi a hostnevet",
                       "Certificate does not cover the hostname",
                       f"{at}: SAN/CN: {', '.join((c.get('sans') or [c.get('subject_cn') or '?'])[:5])}",
                       f"{at}: SAN/CN: {', '.join((c.get('sans') or [c.get('subject_cn') or '?'])[:5])}"))
    if c.get("key_alg", "").startswith("RSA") and c.get("key_bits") and c["key_bits"] < 2048:
        out.append(_xf("tls-weak-key", "medium", f"Gyenge tanúsítványkulcs (RSA {c['key_bits']})",
                       f"Weak certificate key (RSA {c['key_bits']})", f"{at}: RSA {c['key_bits']} bit < 2048",
                       f"{at}: RSA {c['key_bits']} bit < 2048"))
    if c.get("sig_alg") in ("RSA-MD5", "RSA-SHA1", "ECDSA-SHA1") and not c.get("self_signed"):
        out.append(_xf("tls-weak-sig", "medium", f"Gyenge tanúsítvány-aláírás ({c['sig_alg']})",
                       f"Weak certificate signature ({c['sig_alg']})", f"{at}: {c['sig_alg']}", f"{at}: {c['sig_alg']}"))
    hs = r.get("hsts")
    if hs is not None:
        if not hs.get("present"):
            out.append(_xf("tls-no-hsts", "low", "Nincs HSTS-fejléc", "No HSTS header",
                           f"{at}: a HTTPS-válasz nem tartalmaz Strict-Transport-Security fejlécet",
                           f"{at}: the HTTPS response has no Strict-Transport-Security header"))
        elif (hs.get("max_age") or 0) < HSTS_MIN_AGE:
            out.append(_xf("tls-hsts-weak", "low", "Rövid HSTS max-age", "Short HSTS max-age",
                           f"{at}: max-age={hs.get('max_age')} (< {HSTS_MIN_AGE} s, ~180 nap)",
                           f"{at}: max-age={hs.get('max_age')} (< {HSTS_MIN_AGE} s, ~180 days)"))
    if r.get("ocsp_stapled") is False and not (c.get("self_signed")):
        out.append(_xf("tls-no-ocsp-stapling", "info", "Nincs OCSP-stapling", "No OCSP stapling",
                       f"{at}: a TLS 1.2 kézfogásban nincs CertificateStatus (TLS 1.3-nál nem látható)",
                       f"{at}: no CertificateStatus in the TLS 1.2 handshake (not visible for TLS 1.3)"))
    return out


# ---------------- host- és scan-szint ----------------
def host_summary(ports: list[dict]) -> dict:
    """Host-szintű `tls` mező: az első (443 előnyben) a legfelső szint, a többi `others`."""
    ports = [p for p in ports if p]
    if not ports:
        return {}
    top = dict(ports[0])
    if len(ports) > 1:
        top["others"] = ports[1:]
    return top


def tls_ports(h: dict) -> list[dict]:
    t = h.get("tls") or {}
    return [x for x in [t, *(t.get("others") or [])] if x and x.get("v")]


def apply_reuse(hosts: list[dict]) -> dict[str, dict]:
    """A tanúsítvány (SHA-256) hány hoston szerepel: {host: tls-mező-frissítés}. Csak ahol >1 host osztozik."""
    by: dict[str, set[str]] = {}
    for h in hosts:
        for p in tls_ports(h):
            fp = (p.get("cert") or {}).get("fingerprint")
            if fp:
                by.setdefault(fp, set()).add(h["host"])
    changed = {}
    for h in hosts:
        t = h.get("tls")
        if not t:
            continue
        upd = False
        for p in tls_ports(h):
            fp = (p.get("cert") or {}).get("fingerprint")
            names = by.get(fp or "", set())
            want = ({"hosts": len(names), "sample": sorted(names - {h["host"]})[:5]} if len(names) > 1 else None)
            if p.get("reuse") != want:
                upd = True
                if want:
                    p["reuse"] = want
                else:
                    p.pop("reuse", None)
        if upd:
            changed[h["host"]] = t
    return changed


def compact(x: dict) -> dict:
    """Az AI-eszköz és a riport számára tömör nézet egy port eredményéről (a nyers `findings` nélkül)."""
    c = x.get("cert") or {}
    out = {"port": x.get("port"), "max_version": x.get("max_version"), "protocols": x.get("protocols"),
           "cipher": x.get("cipher"), "chain_ok": (x.get("chain") or {}).get("ok"),
           "ocsp_stapled": x.get("ocsp_stapled"),
           "finding_ids": [f["id"] for f in x.get("findings") or []]}
    if (x.get("chain") or {}).get("error"):
        out["chain_error"] = x["chain"]["error"]
    if x.get("starttls"):
        out["starttls"] = x["starttls"]
    if c:
        out["cert"] = {k: c.get(k) for k in ("subject_cn", "issuer_cn", "days_left", "hostname_ok", "self_signed",
                                             "key_alg", "key_bits", "sig_alg", "fingerprint") if c.get(k) is not None}
    if x.get("hsts") is not None:
        out["hsts"] = x["hsts"]
    if x.get("reuse"):
        out["cert_shared_with"] = x["reuse"]
    return out
