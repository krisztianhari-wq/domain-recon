"""AI Recon: pillanatkép a futás végén és eltérés az előző futáshoz ugyanazokra a seedekre.

Pillanatkép hostonként: él-e, a megerősített (nem `silent`) nyitott portok, és a találatok (fajta:id).
Az eltérés: új / eltűnt hostok, hostonként új / bezárt portok és új / megszűnt találatok.
Portot és találatot csak akkor hasonlít, ha a host MINDKÉT futásban portszkennelve lett: amit az ügynök most nem
szkennelt újra, az a `not_rescanned` listába kerül, nem „bezárt portként” (v0.17.4). Az IP-k nincsenek a
pillanatképben, így a CDN-ek IP-forgatása nem látszik változásnak. Régi pillanatképben nincs `scanned` → igaznak veszi.
"""
from __future__ import annotations

from app.airecon.tools import _findings


def snapshot(db, scan_id: str) -> dict:
    snap = {}
    for h in db.hosts(scan_id):
        snap[h["host"]] = {
            "alive": bool(h.get("alive")),
            "scanned": bool(h.get("scanned")),
            "ports": sorted(p["port"] for p in h.get("ports") or [] if not p.get("silent")),
            "findings": sorted({f"{f['kind']}:{f['id']}" for f in _findings(h) if f.get("id")}),
        }
    return snap


def diff(prev: dict, cur: dict) -> dict:
    out = {"new_hosts": sorted(set(cur) - set(prev)), "gone_hosts": sorted(set(prev) - set(cur)), "changed": {},
           "not_rescanned": []}
    for h in sorted(set(cur) & set(prev)):
        a, b = prev[h], cur[h]
        ch = {}
        if a.get("scanned", True) and b.get("scanned", True):
            for key, (plus, minus) in (("ports", ("opened", "closed")), ("findings", ("new", "resolved"))):
                add, rem = sorted(set(b[key]) - set(a[key])), sorted(set(a[key]) - set(b[key]))
                if add:
                    ch[f"{key}_{plus}"] = add
                if rem:
                    ch[f"{key}_{minus}"] = rem
        elif a.get("scanned", True) and b["alive"]:
            out["not_rescanned"].append(h)       # most nem szkennelte újra: nincs mihez hasonlítani
        if a["alive"] != b["alive"]:
            ch["alive"] = b["alive"]
        if ch:
            out["changed"][h] = ch
    out["empty"] = not (out["new_hosts"] or out["gone_hosts"] or out["changed"])
    return out
