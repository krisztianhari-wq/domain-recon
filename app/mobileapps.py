"""Mobilalkalmazás-leltár – CSAK passzív, nyilvános forrásokból.

Nem tölt le APK/IPA-t, nem fordít vissza semmit, a Google Play oldalait nem olvassa (csak a nyilvános áruházi URL-t
építi a csomagnévből). Források:
  1. `/.well-known/assetlinks.json` (Android: csomagnév + tanúsítvány SHA-256 ujjlenyomat) és
     `/.well-known/apple-app-site-association` (+ régi `/apple-app-site-association`; iOS: team + bundle ID, útvonalak)
     a hatókörbeli domaineken (GET, méretkorlát, hibatűrő JSON-elemzés, átirányítást nem követ);
  2. az Apple hivatalos, ingyenes iTunes Lookup/Search API-ja: bundle ID → név, kiadó, verzió, utolsó frissítés, áruházi URL.
     A kulcsszavas (cég/kiadó nevére) keresés találatai „névegyezés, nem megerősített” jelöléssel külön listába kerülnek.
A leletek mindig „review” jellegűek: megszemélyesítést SOHA nem állítunk.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import quote

MAX_BYTES = 256 * 1024          # egy well-known fájl felső korlátja
MAX_DOMAINS = 12                # egy fázisban vizsgált domain/host
MAX_LOOKUPS = 20                # iTunes lookup/search hívások felső korlátja
STALE_DAYS = 730                # 2 év frissítés nélkül
ITUNES = "https://itunes.apple.com"
AASA_PATHS = ("/.well-known/apple-app-site-association", "/apple-app-site-association")
ASSETLINKS_PATH = "/.well-known/assetlinks.json"
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,150}$")
_TEAM_RE = re.compile(r"^[A-Z0-9]{10}$")
_FP_RE = re.compile(r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")


def _f(id_: str, sev: str, hu: str, en: str, where: str, ev_hu: str = "", ev_en: str = "") -> dict:
    return {"id": id_, "severity": sev, "title": hu, "title_en": en, "where": where,
            "evidence": ev_hu or where, "evidence_en": ev_en or where}


# ------------------------------------------------------------------ lekérés
async def _fetch(client, url: str, timeout: float):
    """(status, text) vagy None. A törzset MAX_BYTES-nál levágja."""
    try:
        async with client.stream("GET", url, timeout=timeout) as r:
            buf = b""
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) >= MAX_BYTES:
                    break
            return r.status_code, buf[:MAX_BYTES].decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 – hálózati/TLS hiba: a domain kimarad
        return None


def _json(text: str):
    try:
        return json.loads(text.lstrip("﻿"))
    except (ValueError, RecursionError):
        return None


# ------------------------------------------------------------------ elemzés
def parse_assetlinks(text: str, where: str) -> tuple[list[dict], list[dict]]:
    """-> (android alkalmazások, leletek). Az alkalmazás: {package, fingerprints, play_url}."""
    doc, fnd = _json(text), []
    if not isinstance(doc, list):
        return [], [_f("mobile-assetlinks-invalid", "low", "Érvénytelen assetlinks.json (nem JSON-lista)",
                       "Invalid assetlinks.json (not a JSON list)", where)]
    apps: dict[str, dict] = {}
    for st in doc[:200]:
        tg = st.get("target") if isinstance(st, dict) else None
        if not isinstance(tg, dict) or tg.get("namespace") != "android_app":
            continue
        pkg = str(tg.get("package_name") or "")
        if not _PKG_RE.match(pkg):
            fnd.append(_f("mobile-assetlinks-bad-package", "low", "Érvénytelen csomagnév az assetlinks.json-ban",
                          "Invalid package name in assetlinks.json", where, pkg[:80]))
            continue
        a = apps.setdefault(pkg, {"package": pkg, "fingerprints": [], "play_url": "https://play.google.com/store/apps/details?id=" + quote(pkg)})
        for fp in tg.get("sha256_cert_fingerprints") or []:
            fp = str(fp).upper()
            if _FP_RE.match(fp):
                if fp not in a["fingerprints"]:
                    a["fingerprints"].append(fp)
            else:
                fnd.append(_f("mobile-assetlinks-bad-fingerprint", "low", "Hibás formátumú tanúsítvány-ujjlenyomat (32 bájt, kettősponttal várt)",
                              "Malformed certificate fingerprint (expected 32 colon-separated bytes)", where, f"{pkg}: {fp[:40]}"))
    return list(apps.values()), fnd


def _wild(p: str) -> bool:
    return p.strip() in ("*", "/*", "/", "") or p.strip().startswith("*")


def parse_aasa(text: str, where: str) -> tuple[list[dict], list[dict]]:
    """-> (iOS alkalmazások, leletek). Az alkalmazás: {app_id, team_id, bundle_id, paths}. Régi (paths) és új (components) formátum."""
    doc, fnd = _json(text), []
    if not isinstance(doc, dict):
        return [], [_f("mobile-aasa-invalid", "low", "Érvénytelen apple-app-site-association (nem JSON-objektum)",
                       "Invalid apple-app-site-association (not a JSON object)", where)]
    apps: dict[str, dict] = {}

    def add(app_id, paths):
        app_id = str(app_id or "")
        team, _, bundle = app_id.partition(".")
        if not _TEAM_RE.match(team) or not _BUNDLE_RE.match(bundle):
            fnd.append(_f("mobile-aasa-bad-appid", "low", "Érvénytelen appID az AASA-ban (TEAMID.bundleid várt)",
                          "Invalid appID in AASA (expected TEAMID.bundleid)", where, app_id[:80]))
            return
        a = apps.setdefault(app_id, {"app_id": app_id, "team_id": team, "bundle_id": bundle, "paths": []})
        for p in paths:
            if p not in a["paths"] and len(a["paths"]) < 30:
                a["paths"].append(p)

    al = doc.get("applinks") if isinstance(doc.get("applinks"), dict) else {}
    for det in (al.get("details") or [])[:100]:
        if not isinstance(det, dict):
            continue
        ids = list(det.get("appIDs") or []) + ([det["appID"]] if det.get("appID") else [])
        paths = [str(p) for p in (det.get("paths") or []) if isinstance(p, str)]
        paths += [str(c.get("/")) for c in (det.get("components") or []) if isinstance(c, dict) and "/" in c]
        for i in ids[:50]:
            add(i, paths)
    for key in ("webcredentials", "appclips"):
        sub = doc.get(key) if isinstance(doc.get(key), dict) else {}
        for i in (sub.get("apps") or [])[:50]:
            add(i, [])
    for i in (doc.get("apps") or [])[:50] if isinstance(doc.get("apps"), list) else []:
        add(i, [])
    allp = [p for a in apps.values() for p in a["paths"]]
    if any(_wild(p) for p in allp):
        fnd.append(_f("mobile-aasa-wildcard-paths", "info", "Az AASA minden útvonalat (*) átadhat az appnak – ellenőrizendő, szándékos-e",
                      "AASA may hand every path (*) to the app – review whether intended", where, ", ".join(allp[:6]),
                      ", ".join(allp[:6])))
    if not apps and not fnd:
        fnd.append(_f("mobile-aasa-empty", "info", "Az AASA nem sorol fel appot", "AASA lists no app", where))
    return list(apps.values()), fnd


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def same_org(seller: str, names: list[str]) -> bool:
    """A kiadó neve tartalmazza (vagy benne van) a szervezet valamelyik nevét/márkáját."""
    s = _norm(seller)
    return bool(s) and any(len(n) >= 3 and (n in s or s in n) for n in (_norm(x) for x in names))


def _age_days(iso: str, now: float) -> int | None:
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int((now - dt.timestamp()) // 86400)
    except (ValueError, TypeError):
        return None


def _store(r: dict, now: float) -> dict:
    return {"name": str(r.get("trackName") or "")[:120], "seller": str(r.get("sellerName") or r.get("artistName") or "")[:120],
            "version": str(r.get("version") or "")[:30], "updated": str(r.get("currentVersionReleaseDate") or "")[:25],
            "age_days": _age_days(r.get("currentVersionReleaseDate"), now), "bundle_id": str(r.get("bundleId") or "")[:150],
            "url": str(r.get("trackViewUrl") or "")[:300]}


async def _itunes(client, path: str, timeout: float) -> list[dict] | None:
    """iTunes API (hivatalos, kulcs nélküli). None = a hívás nem sikerült (≠ nincs találat)."""
    try:
        r = await client.get(ITUNES + path, timeout=timeout)
        if r.status_code != 200:
            return None
        j = _json(r.text[:MAX_BYTES * 4])
        return [x for x in (j or {}).get("results", []) if isinstance(x, dict)] if isinstance(j, dict) else None
    except Exception:  # noqa: BLE001
        return None


# ------------------------------------------------------------------ gyűjtés
async def collect(client, itunes_client, domains: list[str], names: list[str], keywords: list[str] | None = None,
                  timeout: float = 8.0, now: float | None = None) -> dict:
    """`client`: SSRF-védett kliens a well-known fájlokhoz; `itunes_client`: sima kliens az Apple API-hoz.
    `names`: a szervezet nevei/márkái (a kiadó-egyezéshez); `keywords`: opcionális névkeresés az áruházban."""
    now = now or time.time()
    domains = list(dict.fromkeys(domains))[:MAX_DOMAINS]
    sem = asyncio.Semaphore(6)

    async def one(dom: str) -> dict:
        rec: dict = {"domain": dom, "android": [], "ios": [], "findings": []}
        async with sem:
            url = f"https://{dom}{ASSETLINKS_PATH}"
            res = await _fetch(client, url, timeout)
            if res and res[0] == 200:
                rec["android"], f = parse_assetlinks(res[1], dom + ASSETLINKS_PATH)
                rec["findings"] += f
            elif res and 300 <= res[0] < 400:
                rec["findings"].append(_f("mobile-assetlinks-redirect", "info", "Az assetlinks.json átirányít (a Google nem követi)",
                                          "assetlinks.json redirects (Google does not follow)", dom + ASSETLINKS_PATH))
            for p in AASA_PATHS:
                res = await _fetch(client, f"https://{dom}{p}", timeout)
                if not res:
                    continue
                if 300 <= res[0] < 400:
                    rec["findings"].append(_f("mobile-aasa-redirect", "info", "Az AASA átirányít (az Apple nem követi)",
                                              "AASA redirects (Apple does not follow)", dom + p))
                elif res[0] == 200:
                    rec["ios"], f = parse_aasa(res[1], dom + p)
                    rec["findings"] += f
                    break
        return rec

    recs = await asyncio.gather(*(one(d) for d in domains))
    ios: dict[str, dict] = {}
    android: dict[str, dict] = {}
    for rec in recs:
        for a in rec["android"]:
            x = android.setdefault(a["package"], {**a, "domains": []})
            x["domains"].append(rec["domain"])
        for a in rec["ios"]:
            x = ios.setdefault(a["bundle_id"], {"bundle_id": a["bundle_id"], "team_ids": [], "domains": [], "store": None})
            if a["team_id"] not in x["team_ids"]:
                x["team_ids"].append(a["team_id"])
            x["domains"].append(rec["domain"])
    findings = [dict(f, domain=r["domain"]) for r in recs for f in r["findings"]]

    calls, failed = 0, 0
    for b, x in list(ios.items()):
        if calls >= MAX_LOOKUPS:
            break
        calls += 1
        rs = await _itunes(itunes_client, f"/lookup?bundleId={quote(b)}&entity=software", timeout)
        if rs is None:
            failed += 1
        elif rs:
            x["store"] = _store(rs[0], now)
            st = x["store"]
            where = f"{b} · {st['seller']}"
            if st["seller"] and not same_org(st["seller"], names):
                findings.append(_f("mobile-app-seller-differs", "info", "Az iOS app kiadója eltér a szervezettől – review (lehet partner/beszállító)",
                                   "iOS app seller differs from the organisation – review (may be a partner/vendor)", where,
                                   f"{st['name']} · {st['seller']} ({st['url']})") | {"domain": x["domains"][0]})
            if st["age_days"] is not None and st["age_days"] > STALE_DAYS:
                findings.append(_f("mobile-app-stale", "low", f"Az iOS app {st['age_days'] // 365}+ éve nem frissült",
                                   f"iOS app not updated for {st['age_days'] // 365}+ years", where,
                                   f"{st['name']} · {st['version']} · {st['updated'][:10]}") | {"domain": x["domains"][0]})
    matches = []
    for kw in list(dict.fromkeys(k.strip() for k in (keywords or []) if k and k.strip()))[:4]:
        if calls >= MAX_LOOKUPS:
            break
        calls += 1
        rs = await _itunes(itunes_client, f"/search?term={quote(kw)}&entity=software&limit=10", timeout)
        if rs is None:
            failed += 1
            continue
        for r in rs:
            s = _store(r, now)
            if s["bundle_id"] and s["bundle_id"] not in ios and all(m["bundle_id"] != s["bundle_id"] for m in matches):
                matches.append({**s, "keyword": kw, "confirmed": False, "same_seller": same_org(s["seller"], names)})
    findings.sort(key=lambda f: SEV_RANK.get(f["severity"], 5))
    return {"checked": len(domains), "android": sorted(android.values(), key=lambda a: a["package"]),
            "ios": sorted(ios.values(), key=lambda a: a["bundle_id"]), "name_matches": matches[:30],
            "findings": findings, "lookup_failed": failed,
            "note": ("Passzív: csak a domainek well-known fájljai és az Apple nyilvános iTunes API-ja; APK/IPA nem töltődik le, "
                     "a Google Play oldalait nem olvassuk. A „névegyezés” nem megerősített (nem bizonyít tulajdont), a kiadó-eltérés "
                     "csak review-jelzés. / Passive: domain well-known files and Apple's public iTunes API only; no APK/IPA download, "
                     "no Google Play scraping. A name match is unconfirmed and a seller difference is only a review lead.")}
