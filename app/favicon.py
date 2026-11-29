"""Favicon-hash (Shodan-kompatibilis mmh3) – azonos favicon = valószínűleg azonos alkalmazás / üzemeltető.

A hash a Shodan `http.favicon.hash:<n>` keresésével kézzel pivotálható (kulcs nélkül a Shodan webes keresője),
a leltáron belül pedig az azonos hash-ű hostok csoportosíthatók. Egy GET a /favicon.ico-ra, átirányítás nélkül.
"""
from __future__ import annotations

import base64
import struct

MAX_BYTES = 200_000


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32 bit, előjeles (a Python `mmh3.hash` viselkedése)."""
    c1, c2, h = 0xCC9E2D51, 0x1B873593, seed & 0xFFFFFFFF
    n = len(data) // 4
    for i in range(n):
        k = struct.unpack_from("<I", data, i * 4)[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[n * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def shodan_hash(content: bytes) -> int:
    """A Shodan a base64.encodebytes (76 karakteres sorok, sorvége-jelekkel) kimenetét hasheli."""
    return mmh3_32(base64.encodebytes(content))


async def fetch(client, base: str, timeout: float = 6.0) -> dict | None:
    """GET {base}/favicon.ico → {"hash", "bytes"} vagy None (nincs, nem kép, túl nagy, hiba)."""
    try:
        r = await client.get(f"{base}/favicon.ico", timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    body = r.content or b""
    ctype = (r.headers.get("content-type") or "").lower()
    if r.status_code != 200 or not body or len(body) > MAX_BYTES or "html" in ctype:
        return None
    return {"hash": shodan_hash(body), "bytes": len(body)}
