"""Előfizetői (ügyfél) reverse-DNS nevek kiszűrése a passzív felderítésből.

Az ISP-k a vezetékes/mobil előfizetők IP-it automatikus PTR-névvel látják el (pl. `05bb9bfc.dsl.pool.<isp>.<tld>`),
ezek a CT-naplóból / Wayback-ből / HackerTargetből bekerülnek az aldomén-listába. Nem az ISP saját szerverei:
a leltárt, a számokat és a CVE/aktív fázist elszennyezik, ráadásul magánszemélyek IP-it érintenék.

Alapból kihagyja őket (kapcsoló: RECON_KEEP_SUBSCRIBER=1). Konkrétan megadott (importált) hostot nem szűrünk.
Bővítés: RECON_SUBSCRIBER_PATTERNS = vesszővel elválasztott reguláris kifejezések a TELJES hostnévre.
A minta konzervatív (a `.pool.` ág + ismert hozzáférés-típus-címke), hogy valódi szervert ne dobjon el.
"""
from __future__ import annotations

import os
import re

_ACCESS = r"(?:dsl|adsl|vdsl|fttx|ftth|catv|cable|docsis|mobile|mob|nat|cgn|cgnat|fixip|fixed|dyn|dynamic|ppp|pppoe|" \
          r"dhcp|unconfigured|access|wifi|wlan|lte|5g)"
# 1) <azonosító>.<hozzáférés-típus>.pool.<isp>.<tld>   2) <azonosító>.pool.<isp>.<tld>
_BUILTIN = [
    re.compile(rf"(^|\.){_ACCESS}\.pool\.[^.]+\.[a-z]{{2,}}$", re.I),
    re.compile(r"^[0-9a-f]{6,}(?:\.[a-z0-9-]+)?\.pool\.[^.]+\.[a-z]{2,}$", re.I),
]


def _extra() -> list[re.Pattern]:
    out = []
    for p in (os.getenv("RECON_SUBSCRIBER_PATTERNS") or "").split(","):
        p = p.strip()
        if p:
            try:
                out.append(re.compile(p, re.I))
            except re.error:
                pass
    return out


def enabled() -> bool:
    return os.getenv("RECON_KEEP_SUBSCRIBER", "") not in ("1", "true", "yes")


def is_subscriber(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return any(p.search(h) for p in _BUILTIN + _extra())


def split(hosts) -> tuple[list[str], list[str]]:
    """(megtartott, kihagyott). Kikapcsolt szűrésnél mindent megtart."""
    hosts = list(hosts)
    if not enabled():
        return hosts, []
    kept, dropped = [], []
    for h in hosts:
        (dropped if is_subscriber(h) else kept).append(h)
    return kept, dropped
