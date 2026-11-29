"""Megtévesztő (typosquat / lookalike) domainek felderítése – csak DNS.

A dnstwist ötletei alapján egyszerű permutációk a domain első címkéjén (kihagyás, ismétlés, csere, szomszédos
billentyű, beszúrás, kötőjel, hasonló betűk) és gyakori TLD-cserék. Minden jelöltre A, MX és NS lekérdezés a publikus
resolvereken; regisztráltnak számít, ha bármelyik válaszol. A jelölt oldalát NEM kérjük le (az másé).
"""
from __future__ import annotations

import asyncio

from app import netchecks as nc

MAX_CANDIDATES = 400
TLDS = ["com", "net", "org", "info", "biz", "io", "co", "eu", "hu", "app", "online", "site", "shop", "xyz"]
_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
_GLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l"], "e": ["3"], "a": ["4"],
           "s": ["5"], "m": ["rn"], "w": ["vv"], "g": ["q"], "b": ["d"], "d": ["b"]}
_VALID = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def _adjacent(c: str) -> str:
    out = ""
    for r, row in enumerate(_ROWS):
        i = row.find(c)
        if i < 0:
            continue
        for rr in (r - 1, r, r + 1):
            if 0 <= rr < len(_ROWS):
                for j in (i - 1, i, i + 1):
                    if 0 <= j < len(_ROWS[rr]) and _ROWS[rr][j] != c:
                        out += _ROWS[rr][j]
    return out


def permutations(domain: str) -> list[tuple[str, str]]:
    """(jelölt domain, fajta) párok, az eredeti nélkül, legfeljebb MAX_CANDIDATES."""
    domain = domain.lower().strip(".")
    name, _, tld = domain.partition(".")
    if not name or not tld:
        return []
    labels: dict[str, str] = {}

    def add(lbl: str, kind: str):
        if lbl and lbl != name and set(lbl) <= _VALID and not lbl.startswith("-") and not lbl.endswith("-") \
                and lbl not in labels and len(lbl) <= 63:
            labels[lbl] = kind

    for i in range(len(name)):
        add(name[:i] + name[i + 1:], "omission")
        add(name[:i] + name[i] + name[i:], "repetition")
        if i < len(name) - 1:
            add(name[:i] + name[i + 1] + name[i] + name[i + 2:], "transposition")
        for a in _adjacent(name[i]):
            add(name[:i] + a + name[i + 1:], "replacement")
            add(name[:i] + a + name[i:], "insertion")
        for g in _GLYPHS.get(name[i], []):
            add(name[:i] + g + name[i + 1:], "homoglyph")
        if 0 < i < len(name):
            add(name[:i] + "-" + name[i:], "hyphenation")
    out = [(f"{lbl}.{tld}", kind) for lbl, kind in labels.items()]
    out += [(f"{name}.{t}", "tld-swap") for t in TLDS if t != tld]
    # TLD-csere előre (a leggyakrabban regisztrált fajta), aztán a többi
    out.sort(key=lambda x: (x[1] != "tld-swap", x[0]))
    return out[:MAX_CANDIDATES]


async def scan(domain: str, progress=None) -> dict:
    """-> {"domain", "tried", "registered": [{domain, kind, a, mx, ns}]}"""
    cands = permutations(domain)
    sem = asyncio.Semaphore(24)
    found: list[dict] = []
    done = 0

    async def one(d: str, kind: str):
        nonlocal done
        async with sem:
            (_, a), (_, mx), (_, ns) = await asyncio.gather(
                nc.dns_query(d, "A"), nc.dns_query(d, "MX"), nc.dns_query(d, "NS"))
        done += 1
        if progress and done % 20 == 0:
            progress(done, len(cands))
        if a or mx or ns:
            found.append({"domain": d, "kind": kind, "a": a[:4], "mx": mx[:3], "ns": bool(ns)})

    await asyncio.gather(*(one(d, k) for d, k in cands))
    found.sort(key=lambda x: (not x["mx"], x["domain"]))
    return {"domain": domain, "tried": len(cands), "registered": found}
