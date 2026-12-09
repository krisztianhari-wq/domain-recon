"""Megtévesztő (typosquat / lookalike) domainek felderítése – csak DNS.

A dnstwist ötletei alapján egyszerű permutációk a domain első címkéjén (kihagyás, ismétlés, csere, szomszédos
billentyű, beszúrás, kötőjel, hasonló betűk), gyakori TLD-cserék, márkanév + adathalász-kulcsszó (pl. brand-login) és
cirill hasonmás betűs IDN-változatok (punycode). Minden jelöltre A, MX és NS lekérdezés a publikus
resolvereken; regisztráltnak számít, ha bármelyik válaszol. A jelölt oldalát NEM kérjük le (az másé).
"""
from __future__ import annotations

import asyncio

from app import netchecks as nc

MAX_CANDIDATES = 600
# Adathalász-kulcsszavak a márkanév mellé (2026-12-09, pl. yettel-login.com): a kombó-domain ma gyakoribb csalás,
# mint az elgépelés. Rövid lista: minden kulcsszó 4 alakban × (saját TLD + .com).
KEYWORDS = ["login", "secure", "account", "support", "online", "pay", "my", "app", "help", "verify", "portal", "web"]
# Latin betű → vizuálisan azonos cirill betű (IDN-hasonmás, punycode-ként regisztrálható: xn--...)
_CYRILLIC = {"a": "а", "c": "с", "e": "е", "i": "і", "o": "о", "p": "р", "x": "х", "y": "у", "s": "ѕ", "j": "ј", "h": "һ"}
# rangsor a MAX_CANDIDATES vágás előtt: a leggyakrabban regisztrált / legveszélyesebb fajták előre
_ORDER = {"tld-swap": 0, "keyword": 1, "idn-homoglyph": 2}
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
    for kw in KEYWORDS:
        for lbl in (f"{name}-{kw}", f"{kw}-{name}", f"{name}{kw}", f"{kw}{name}"):
            add(lbl, "keyword")
    for i, ch in enumerate(name):
        if ch in _CYRILLIC:
            add(_idn(name[:i] + _CYRILLIC[ch] + name[i + 1:]), "idn-homoglyph")
    if sum(ch in _CYRILLIC for ch in name) > 1:
        add(_idn("".join(_CYRILLIC.get(ch, ch) for ch in name)), "idn-homoglyph")
    out = [(f"{lbl}.{tld}", kind) for lbl, kind in labels.items()]
    if tld != "com":                                   # a kulcsszavas kombók a .com alatt is
        out += [(f"{lbl}.com", kind) for lbl, kind in labels.items() if kind == "keyword"]
    out += [(f"{name}.{t}", "tld-swap") for t in TLDS if t != tld]
    out.sort(key=lambda x: (_ORDER.get(x[1], 3), x[0]))
    return out[:MAX_CANDIDATES]


def _idn(label: str) -> str:
    """Unicode címke → punycode (xn--…); hibánál üres (az add() eldobja)."""
    try:
        return label.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def unicode_of(domain: str) -> str | None:
    """A punycode domain olvasható alakja (xn--… → Unicode), különben None."""
    if "xn--" not in domain:
        return None
    try:
        return domain.encode("ascii").decode("idna")
    except UnicodeError:
        return None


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
            row = {"domain": d, "kind": kind, "a": a[:4], "mx": mx[:3], "ns": bool(ns)}
            if unicode_of(d):
                row["unicode"] = unicode_of(d)
            found.append(row)

    await asyncio.gather(*(one(d, k) for d, k in cands))
    found.sort(key=lambda x: (not x["mx"], x["domain"]))
    return {"domain": domain, "tried": len(cands), "registered": found}
