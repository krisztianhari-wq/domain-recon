"""SSH kulcscsere-felmérés: a szerver KEXINIT-listájának beolvasása (hitelesítés NÉLKÜL, kulcscsere nélkül).

Saját `SSH-2.0-…` banner, a szerver nem titkosított KEXINIT csomagja (üzenettípus 20), majd bontás.
Kiolvasott: `kex_algorithms` (PQ: sntrup761x25519-sha512[@openssh.com], mlkem768x25519-sha256, …) és
`server_host_key_algorithms`. Egy rövid kapcsolat. A host key algoritmusok listája KÍNÁLT, nem a ténylegesen
használt kulcs: az SSH-nak ma nincs széles körben telepített PQ host key algoritmusa.
"""
from __future__ import annotations

import asyncio
import socket
import struct

BANNER = b"SSH-2.0-domain-recon_pqcheck\r\n"
_PQ_PREFIXES = ("sntrup761x25519", "mlkem", "x25519-kyber", "kyber")
_WEAK_HOSTKEY = {"ssh-rsa", "ssh-dss"}       # SHA-1 / DSA aláírás: ma is gyenge


def is_pq_kex(name: str) -> bool:
    return name.lower().startswith(_PQ_PREFIXES)


def parse_kexinit(payload: bytes) -> dict | None:
    """Az SSH_MSG_KEXINIT (20) törzse → {kex, host_keys} vagy None."""
    try:
        if not payload or payload[0] != 20:
            return None
        p = 1 + 16                                      # típus + cookie
        lists = []
        for _ in range(10):
            n = struct.unpack(">I", payload[p:p + 4])[0]
            p += 4
            if n > 8192 or p + n > len(payload):
                return None
            lists.append(payload[p:p + n].decode("ascii", "replace"))
            p += n
        split = lambda s: [x for x in s.split(",") if x]  # noqa: E731
        return {"kex": split(lists[0]), "host_keys": split(lists[1])}
    except (struct.error, IndexError):
        return None


def _recv(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("closed")
        buf += c
    return buf


def _fetch_kexinit_sync(ip, port, timeout) -> dict | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = b""
            for _ in range(32):                          # a banner előtt jöhet szöveg (RFC 4253 4.2)
                ln = b""
                while not ln.endswith(b"\n"):
                    ch = s.recv(1)
                    if not ch:
                        raise ConnectionError("closed")
                    ln += ch
                    if len(ln) > 512:
                        return None
                if ln.startswith(b"SSH-"):
                    banner = ln.strip()
                    break
            if not banner.startswith(b"SSH-2.0-") and not banner.startswith(b"SSH-1.99-"):
                return None
            s.sendall(BANNER)
            plen = struct.unpack(">I", _recv(s, 4))[0]
            if not 20 <= plen <= 35000:
                return None
            pkt = _recv(s, plen)
            pad = pkt[0]
            r = parse_kexinit(pkt[1:plen - pad])
            if r:
                r["banner"] = banner.decode("ascii", "replace")[:100]
            return r
    except (OSError, ConnectionError, struct.error, IndexError):
        return None


def summarize(k: dict | None, port: int) -> dict:
    """KEXINIT-adatból a pqscan-nal azonos alakú eredmény: verdict hybrid | classical | unknown."""
    if not k or not k.get("kex"):
        return {"proto": "ssh", "port": port, "verdict": "unknown", "browser": "unknown",
                "kex": {"group": None, "status": "unknown", "tls": None}, "cert": {}, "auth": "unknown",
                "advice": []}
    pq = [x for x in k["kex"] if is_pq_kex(x)]
    hk = k.get("host_keys") or []
    weak = bool(hk) and all(x in _WEAK_HOSTKEY for x in hk)
    out = {
        "proto": "ssh", "port": port,
        "verdict": "hybrid" if pq else "classical",
        "browser": "unknown",
        "kex": {"group": pq[0] if pq else k["kex"][0], "status": "pq" if pq else "classical", "tls": None,
                "pq_supported": bool(pq)},
        "cert": {}, "auth": "weak" if weak else ("classical" if hk else "unknown"),
        "ssh": {"kex_algorithms": k["kex"][:40], "host_key_algorithms": hk[:20], "pq_kex": pq,
                "pq_first": bool(pq) and is_pq_kex(k["kex"][0]), "banner": k.get("banner")},
    }
    from .pqscan import advice_codes  # késői import: a körkörös függés elkerülésére
    out["advice"] = advice_codes(out)
    return out


async def assess(ip: str, port: int, timeout: float = 6.0) -> dict:
    return summarize(await asyncio.to_thread(_fetch_kexinit_sync, ip, port, timeout), port)
