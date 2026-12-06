"""KEMtrail (Nextron-Labs, Apache-2.0) – OPCIONÁLIS „mély PQ” mód.

A KEMtrail egy külön, nyílt forráskódú PQ-TLS/SSH szkenner (Rust, `kemtrail scan <cél> -f json`). Itt NEM szállítjuk és NEM
töltjük le: csak ha a `kemtrail` futtatható a PATH-on (vagy `RECON_KEMTRAIL` a bináris útvonala), akkor futtatjuk
alfolyamatként (argumentumlista, soha shell), időkorláttal, szigorúan ellenőrzött hostnévvel, és a JSON-kimenet egy
szűk, ellenőrzött részét tesszük a host `kemtrail` mezőjébe a saját `pq` eredmény mellé. Nélküle: „nem elérhető”, semmi nem törik.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil

MAX_TARGETS = 40
TIMEOUT = 180                   # a teljes futás időkorlátja (mp)
MAX_OUT = 8 * 1024 * 1024
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def path() -> str | None:
    """A futtatható útvonala: `RECON_KEMTRAIL` (létező, futtatható fájl), különben a PATH."""
    p = (os.getenv("RECON_KEMTRAIL") or "").strip()
    if p:
        return p if os.path.isfile(p) and os.access(p, os.X_OK) else None
    return shutil.which("kemtrail")


def available() -> bool:
    return path() is not None


def target_arg(host: str, port: int) -> str | None:
    """`host:port` argumentum, csak szigorúan érvényes (kisbetűs, ponttal tagolt) hostnévre; kötőjellel nem kezdődhet
    (az argumentum sosem értelmeződhet kapcsolóként). IP-címet nem fogadunk (a host leltárnevet kap)."""
    h = (host or "").strip().lower().rstrip(".")
    if not _HOST_RE.match(h) or h[0] == "-" or h.rsplit(".", 1)[1].isdigit() or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    return f"{h}:{port}"


def parse(text: str) -> dict[str, dict]:
    """A KEMtrail `-f json` kimenetéből: {"host:port": szűk rekord}. Hibás/ismeretlen szerkezet → üres."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    targets = doc.get("targets") if isinstance(doc, dict) else None
    out: dict[str, dict] = {}
    for t in (targets if isinstance(targets, list) else [])[:MAX_TARGETS * 4]:
        if not isinstance(t, dict) or not isinstance(t.get("target"), dict):
            continue
        tg, kx, au = t["target"], t.get("key_exchange") or {}, t.get("authentication") or {}
        if not isinstance(kx, dict) or not isinstance(au, dict):
            continue
        host, port = str(tg.get("host") or "").lower(), tg.get("port")
        if not host or not isinstance(port, int):
            continue
        neg = kx.get("negotiated") if isinstance(kx.get("negotiated"), dict) else {}
        out[f"{host}:{port}"] = {
            "port": port, "protocol": str(tg.get("protocol") or "")[:20], "state": str(t.get("state") or "")[:30],
            "kx_status": str(kx.get("status") or "")[:40], "kx_summary": str(kx.get("summary") or "")[:300],
            "pq_supported": str(kx.get("pq_supported") or "")[:12],
            "modern_negotiates_pq": str(kx.get("modern_client_negotiates_pq") or "")[:12],
            "classical_accepted": str(kx.get("classical_accepted") or "")[:12],
            "negotiated": str(neg.get("algorithm") or "")[:60],
            "pq_options": [str(o.get("name"))[:40] for o in (kx.get("pq_options") or [])
                           if isinstance(o, dict) and o.get("supported") == "yes"][:8],
            "auth_status": str(au.get("status") or "")[:40], "auth_summary": str(au.get("summary") or "")[:300],
            "findings": [{"id": str(f.get("id"))[:60], "priority": str(f.get("priority"))[:10], "title": str(f.get("title"))[:160]}
                         for f in (t.get("findings") or []) if isinstance(f, dict)][:12],
        }
    return out


async def run(targets: list[str], timeout: float = TIMEOUT) -> dict:
    """`targets`: már ellenőrzött `host:port` sztringek. -> {"available", "version"?, "results": {...}, "error"?}."""
    exe = path()
    if not exe:
        return {"available": False, "results": {}}
    targets = [t for t in targets if re.fullmatch(r"[a-z0-9.-]+:\d{1,5}", t)][:MAX_TARGETS]
    if not targets:
        return {"available": True, "results": {}}
    try:
        p = await asyncio.create_subprocess_exec(exe, "scan", "-f", "json", "--", *targets, stdin=asyncio.subprocess.DEVNULL,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except OSError as e:
        return {"available": False, "results": {}, "error": f"{e.__class__.__name__}"}
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill()
        await p.wait()
        return {"available": True, "results": {}, "error": "timeout"}
    res = parse(out[:MAX_OUT].decode("utf-8", "replace"))
    r = {"available": True, "results": res}
    if not res:
        r["error"] = f"no parsable output (exit {p.returncode})"
    return r
