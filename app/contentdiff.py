"""Zajszűrt tartalom-hash és durva méretkülönbség két vizsgálat között.

Best-effort jelzés, NEM biztonsági lelet: a célja, hogy észrevegyük, ha egy figyelt (pl. hasonmás)
domain tartalma gyanúsan megváltozott két klasszikus vizsgálat között. A script/style/komment
blokkokat és a tageket kivágjuk, a whitespace-t összevonjuk, és erre a szövegre számítunk SHA-256-ot.
A teljes törzset nem tároljuk (sok host × sok vizsgálat esetén túl drága lenne): csak a hash és a
hossz marad meg, ezért a változás mértékét csak a hossz-különbségből becsüljük, nem valódi diffből.
"""
from __future__ import annotations

import hashlib
import re

_SCRIPT_STYLE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")

MAX_AGE_DAYS = 60   # ennél régebbi korábbi vizsgálathoz nem hasonlítunk
_SIGNIFICANT = 0.30  # méretkülönbség-arány, afelett "low", alatta "info"


def strip_noise(html: str) -> str:
    """Script/style/comment és tag nélküli, összevont whitespace-ű szöveg."""
    text = _SCRIPT_STYLE.sub(" ", html or "")
    text = _COMMENT.sub(" ", text)
    text = _TAG.sub(" ", text)
    return _WS.sub(" ", text).strip()


def content_hash(stripped: str) -> str | None:
    """A zajszűrt szöveg SHA-256 hexdigestje, vagy None, ha üres."""
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest() if stripped else None


def diff_finding(old_len: int | None, new_len: int | None) -> dict:
    """A két (zajszűrt) hossz közti eltérés — durva becslés, nem valódi diff."""
    old_len, new_len = old_len or 0, new_len or 0
    ratio = abs(new_len - old_len) / max(old_len, new_len, 1)
    severity = "low" if ratio >= _SIGNIFICANT else "info"
    pct = round(ratio * 100)
    return {
        "severity": severity, "ratio": round(ratio, 3), "old_len": old_len, "new_len": new_len,
        "title": f"A weboldal tartalma megváltozott az előző vizsgálat óta (kb. {pct}% méretkülönbség)",
        "title_en": f"Website content changed since the previous scan (roughly {pct}% size difference)",
        "evidence": f"Zajszűrt (script/style/komment nélküli) szöveghossz: korábban {old_len}, most {new_len} karakter.",
        "evidence_en": f"Noise-stripped (no script/style/comment) text length: {old_len} chars before, {new_len} now.",
    }
