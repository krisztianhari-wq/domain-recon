"""CVE-illesztés a sadrobot vuln-feed exportja ellen: (vendor, product, version) → ismert CVE.

A Visor (netaudit) `app/cvedb.py` módszere, a domain-recon leletformátumára igazítva:
- Az export (`EXPORT_URL`, NVD + CISA KEV + FIRST EPSS, CPE-verziótartománnyal) helyben, a `RECON_DATA`
  könyvtárban van (`vulndb.sqlite`). Letöltés csak explicit lépésben: `update()` (CLI `vulndb update`,
  `POST /api/vulndb-update`, háttérszálon: hiányzik vagy 2 napnál régebbi, óránként ellenőrzi). Szkennelés közben
  ez a modul SOHA nem megy ki a hálózatra; kifelé csak a vulndb letöltése megy, a célpontról semmi.
- Illesztés: CPE (vendor, product) + `CPE_ALIASES`, verziótartomány a `_version_key`-jel (`8.9p1` → 8, 9, p, 1).
  Verzió nélkül nincs találat; a verzió és tartomány nélküli NVD-sort („minden verzió”) kihagyjuk.
- Enyhítés: `client_only` CVE (csak a kliensprogramot érinti) → low; disztró-csomagos banner (`Ubuntu`, `deb12u3`
  …) → egy szinttel enyhébb (KEV-esnél nem), `method="version-distro"`.
A verzió-egyezés nem bizonyít kihasználhatóságot – a leletek bizonyítéka ezt kimondja.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib

EXPORT_URL = "https://sadrobot.eu/vuln/export/vulndb.sqlite.gz"
_UA = "domain-recon/1.0 (+https://sadrobot.eu/vuln/)"
MAX_AGE = 2 * 24 * 3600                 # ennél régebbi exportot frissítünk (induláskor és óránkénti ellenőrzéssel)
CHECK_EVERY = 3600                      # a futó szerver ilyen gyakran nézi meg, kell-e frissíteni
MAX_DOWNLOAD = 600 * 1024 * 1024        # tömörített export felső korlátja
MAX_UNPACKED = 1024 * 1024 * 1024       # kicsomagolt felső korlát (gzip-bomba ellen)
CHUNK = 1024 * 1024                     # letöltés és kibontás darabmérete (a memóriában egyszerre ennyi van)
_update_lock = threading.Lock()         # a kézi és az automatikus frissítés ne írja egyszerre ugyanazt


def data_dir() -> str:
    return os.getenv("RECON_DATA", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"))


def export_path() -> str:
    return os.path.join(data_dir(), "vulndb.sqlite")


def available() -> bool:
    return os.path.exists(export_path())


def status() -> dict:
    """A letöltött export jelenléte/mérete/kora, hálózati hívás nélkül."""
    path = export_path()
    if not os.path.exists(path):
        return {"available": False, "updating": _update_lock.locked()}
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        n_cve = db.execute("SELECT count(*) FROM cve").fetchone()[0]
        n_match = db.execute("SELECT count(*) FROM cpe_match").fetchone()[0]
        generated = db.execute("SELECT v FROM meta WHERE k='generated'").fetchone()
    finally:
        db.close()
    st = os.stat(path)
    return {"available": True, "cve_count": n_cve, "cpe_match_count": n_match,
            "generated": generated[0] if generated else None, "size": st.st_size,
            "age_days": round((time.time() - st.st_mtime) / 86400, 1), "updating": _update_lock.locked()}


def _read_limited(resp, limit: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = resp.read(1024 * 1024)
        if not chunk:
            return bytes(buf)
        buf += chunk
        if len(buf) > limit:
            raise OSError(f"a letöltés meghaladja a {limit} bájtos korlátot")


def _expected_sha256(timeout: float) -> str | None:
    """A kiadó által közzétett `<export>.sha256` (404 → nincs közzétéve, a többi védelem marad)."""
    try:
        req = urllib.request.Request(EXPORT_URL + ".sha256", headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 – fix https URL
            m = re.match(r"\s*([0-9a-fA-F]{64})", _read_limited(r, 4096).decode("ascii", "replace"))
            return m.group(1).lower() if m else None
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def _validate(path: str, min_cves: int = 1000) -> None:
    """Csere előtt: nyitható, ép SQLite, megvannak az illesztéshez kellő táblák (hamis export ne írja felül a jót)."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise OSError("a letöltött vulndb sérült (quick_check)")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"cve", "cpe_match", "meta"} <= tables:
            raise OSError("a letöltött vulndb sémája hibás")
        if db.execute("SELECT count(*) FROM cve").fetchone()[0] < min_cves:
            raise OSError("a letöltött vulndb gyanúsan kevés CVE-t tartalmaz")
    finally:
        db.close()


def update(timeout: float = 180.0) -> dict:
    """Letölti a friss exportot és atomikusan lecseréli a helyi példányt. Védelmek: méretkorlát a tömörített és
    a kicsomagolt adatra, SHA-256 (ha a kiadó közzéteszi), sémavalidáció csere előtt, egyszerre egy frissítés."""
    data = data_dir()
    os.makedirs(data, mode=0o700, exist_ok=True)
    if not _update_lock.acquire(blocking=False):
        raise OSError("már fut egy vulndb-frissítés")
    # Streamelve, darabonként (CHUNK): az éles konténer memóriakorlátja szűk (512 MB), a teljes letöltés (~44 MB)
    # és a kibontott adat (~220 MB) egyben OOM-killt okozna (a vuln-feed exportjánál pontosan ez történt).
    gz_tmp = tmp = None
    try:
        want = _expected_sha256(timeout)
        fd, gz_tmp = tempfile.mkstemp(prefix="vulndb-", suffix=".gz.tmp", dir=data)
        h, size = hashlib.sha256(), 0
        req = urllib.request.Request(EXPORT_URL, headers={"User-Agent": _UA})
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 – fix https URL
            while chunk := r.read(CHUNK):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise OSError(f"a letöltés meghaladja a {MAX_DOWNLOAD} bájtos korlátot")
                h.update(chunk)
                out.write(chunk)
        if want and h.hexdigest() != want:
            raise OSError("a vulndb SHA-256 ellenőrzőösszege nem egyezik")
        fd, tmp = tempfile.mkstemp(prefix="vulndb-", suffix=".tmp", dir=data)
        d, total = zlib.decompressobj(16 + zlib.MAX_WBITS), 0
        with os.fdopen(fd, "wb") as out, open(gz_tmp, "rb") as src:
            def emit(buf: bytes) -> None:
                nonlocal total
                total += len(buf)
                if total > MAX_UNPACKED:
                    raise OSError("a kicsomagolt vulndb meghaladja a korlátot")
                out.write(buf)
            while (chunk := src.read(CHUNK)) and not d.eof:
                emit(d.decompress(chunk, CHUNK))
                while d.unconsumed_tail and not d.eof:   # max_length: egy kis bemenet sem bonthat ki sokat egyszerre
                    emit(d.decompress(d.unconsumed_tail, CHUNK))
            if not d.eof:
                raise OSError("a vulndb gzip csonka")
        os.remove(gz_tmp)
        gz_tmp = None
        _validate(tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, export_path())
        tmp = None
    except zlib.error as e:
        raise OSError(f"a vulndb nem érvényes gzip: {e}") from e
    except sqlite3.DatabaseError as e:
        raise OSError(f"a letöltött vulndb nem érvényes SQLite-fájl: {e}") from e
    finally:
        for p in (gz_tmp, tmp):
            if p and os.path.exists(p):
                os.remove(p)
        _update_lock.release()
    return status()


def needs_update() -> bool:
    path = export_path()
    return not os.path.exists(path) or time.time() - os.stat(path).st_mtime > MAX_AGE


def auto_update_in_background() -> threading.Thread | None:
    """Induláskor háttérszálat indít: ha az export hiányzik vagy `MAX_AGE`-nél (2 nap) régebbi, frissít, majd a futó
    szerver `CHECK_EVERY`-nként újra megnézi (hosszan futó szervert/asztali appot nem kell újraindítani).
    `RECON_VULNDB_AUTO=0` kikapcsolja (pl. offline gép). Hiba esetén a régi példány (vagy a tartalék szabályok) marad,
    a következő ellenőrzés újrapróbálja."""
    if os.getenv("RECON_VULNDB_AUTO", "1").strip().lower() in ("0", "false", "no"):
        return None

    def run():
        while True:
            try:
                if needs_update():
                    update()
            except Exception:  # noqa: BLE001
                pass
            time.sleep(CHECK_EVERY)
    t = threading.Thread(target=run, name="vulndb-update", daemon=True)
    t.start()
    return t


# Felismert név (vendor, product) → NVD-beli név(ek). Csak egyértelműen azonos termék kerülhet ide.
CPE_ALIASES: dict[tuple[str, str], list[tuple[str, str]]] = {
    ("nginx", "nginx"): [("f5", "nginx")],
    ("atlassian", "confluence"): [("atlassian", "confluence server"), ("atlassian", "confluence data center")],
    ("atlassian", "jira"): [("atlassian", "jira server"), ("atlassian", "jira data center"),
                            ("atlassian", "jira software data center")],
    ("owncloud", "owncloud"): [("owncloud", "owncloud server"), ("owncloud", "graph api")],
    ("exim", "exim"): [("exim", "exim internet mailer")],
    ("cacti", "cacti"): [("the cacti group", "cacti")],
    # JS-könyvtárak (supply.py): az NVD régi bejegyzései más vendor alatt vannak
    ("getbootstrap", "bootstrap"): [("twitter", "bootstrap")],
    ("jqueryui", "jquery_ui"): [("jquery", "jquery_ui")],
    ("angularjs", "angular.js"): [("google", "angularjs")],
}


def _version_key(v: str):
    # szám- és betűcsoportokra bontva (8.9p1 → 8, 9, p, 1); a betűcsoport kisebb bármely számnál,
    # így nincs str–int összehasonlítás, és 8.9 < 8.9p1 < 8.10
    return tuple((1, int(p)) if p.isdigit() else (0, p.lower()) for p in re.findall(r"\d+|[A-Za-z]+", v))


def _in_range(version: str, start_incl, start_excl, end_incl, end_excl) -> bool:
    vk = _version_key(version)
    if start_incl and vk < _version_key(start_incl):
        return False
    if start_excl and vk <= _version_key(start_excl):
        return False
    if end_incl and vk > _version_key(end_incl):
        return False
    if end_excl and vk >= _version_key(end_excl):
        return False
    return True


def _severity(score, sev) -> str:
    if sev:
        return str(sev).lower()
    if score is None:
        return "medium"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


_DISTRO_RX = re.compile(r"\b(debian|ubuntu|raspbian|deb\d+u\d+|ubuntu\d|el[6-9]|rhel|centos|red hat|rocky|almalinux|"
                        r"fedora|suse|alpine)\b", re.IGNORECASE)
_SEV_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "low", "info": "info"}


def distro_build(version: str | None, banner: str | None = None) -> str | None:
    """Disztró-csomagból fut-e a szolgáltatás (pl. `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`, `Apache/2.4.41 (Ubuntu)`) →
    a disztró neve, különben None. A disztrók a javítást a régi upstream verzióba backportolják."""
    m = _DISTRO_RX.search(" ".join(x for x in (version, banner) if x))
    if not m:
        return None
    v = m.group(1).lower()
    return "Debian" if v.startswith("deb") else "Ubuntu" if v.startswith("ubuntu") else m.group(1)


def apply_distro_caveat(findings: list[dict], distro: str) -> list[dict]:
    """Verzió-alapú leletek disztró-csomagon: egy szinttel enyhébb súlyosság (KEV-esnél nem), `method=
    "version-distro"`, és a bizonyíték kimondja, hogy a disztró backportolhatta a javítást."""
    for f in findings:
        if f.get("method") != "version":
            continue
        if not f.get("kev"):
            f["severity"] = _SEV_DOWN.get(f["severity"], f["severity"])
        f["method"] = "version-distro"
        f["evidence"] += (f" – {distro}-csomag: a disztró backportolhatta a javítást, ellenőrizd a {distro} "
                          "biztonsági közleményeit és a csomagfrissítéseket")
        f["evidence_en"] += (f" – {distro} package: the distro may have backported the fix, check the {distro} "
                             "security advisories and package updates")
    return findings


def _connect():
    db = sqlite3.connect(f"file:{export_path()}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def _names(vendor: str, product: str) -> list[tuple[str, str]]:
    first = (vendor.lower(), product.lower())
    return [first] + CPE_ALIASES.get(first, [])


def known(cves, products) -> set[str]:
    """Mely CVE-kről van CPE-sor az exportban a megadott (vendor, product) termékekre (aliasokkal) – ezekről a
    vulndb dönt. A többi NVD-rés (még CPE nélküli CVE), vagy olyan termék, amit nem illesztettünk."""
    ids = sorted({c.upper() for c in cves})
    names = sorted({n for v, p in products for n in _names(v, p)})
    if not ids or not names or not available():
        return set()
    db = _connect()
    try:
        q = (f"SELECT DISTINCT cve FROM cpe_match WHERE cve IN ({','.join('?' * len(ids))}) "
             "AND lower(vendor)=? AND lower(product)=?")
        return {r[0] for v, p in names for r in db.execute(q, [*ids, v, p])}
    finally:
        db.close()


def match(vendor: str, product: str, version: str | None, banner: str | None = None,
          method: str = "version", source: str = "") -> list[dict]:
    """(vendor, product, version) → CVE-leletek a domain-recon formátumában (kétnyelvű title/evidence, `method`,
    `cve`, `severity`, `kev`/`kev_added`/`epss`/`cvss` az exportból). Verzió vagy export nélkül üres lista.
    `banner`: a nyers fejléc/banner a disztró-felismeréshez; `source`: honnan jött a verzió (bizonyítékhoz)."""
    if not version or not available():
        return []
    names = _names(vendor, product)
    label = f"{product} {version}"
    src_hu = f" ({source})" if source else ""
    db = _connect()
    out, seen = [], set()
    try:
        has_client = any(r[1] == "client_only" for r in db.execute("PRAGMA table_info(cve)"))
        rows = [r for v, p in names for r in db.execute(
            "SELECT * FROM cpe_match WHERE lower(vendor)=? AND lower(product)=?", (v, p))]
        for r in rows:
            bounds = (r["version_start_incl"], r["version_start_excl"], r["version_end_incl"], r["version_end_excl"])
            exact = r["version"] if r["version"] not in (None, "", "*", "-") else None   # "-" = NA, "*" = bármely
            # verzió és tartomány nélküli NVD-sor („minden verzió”) főleg régi, pontatlan adat → téves riasztás
            if not exact and not any(bounds):
                continue
            if exact and exact != version:
                continue
            if not _in_range(version, *bounds) or r["cve"] in seen:
                continue
            c = db.execute("SELECT * FROM cve WHERE id=?", (r["cve"],)).fetchone()
            if not c:
                continue
            seen.add(r["cve"])
            client = has_client and bool(c["client_only"])
            sev = "low" if client and not c["kev_added"] else _severity(c["score"], c["sev"])
            cvss = f"CVSS {c['score']}" if c["score"] is not None else "CVSS ?"
            out.append({
                "id": f"vulndb-{c['id'].lower()}", "cve": c["id"], "severity": sev, "method": method,
                "source": "vulndb", "product": label, "client_only": client,
                "title": f"{label} – {c['id']} (NVD, {cvss})" + (" – csak kliensoldali" if client else ""),
                "title_en": f"{label} – {c['id']} (NVD, {cvss})" + (" – client-side only" if client else ""),
                "evidence": f"{label}{src_hu} – CPE-illesztés ({r['vendor']}:{r['product']}), verzió-egyezés, "
                            "nem megerősített kihasználhatóság"
                            + (" – a CVE a kliensprogramot érinti, nem a szolgáltatást" if client else ""),
                "evidence_en": f"{label}{src_hu} – CPE match ({r['vendor']}:{r['product']}), version match, "
                               "exploitability not confirmed"
                               + (" – the CVE affects the client program, not the service" if client else ""),
                "kev": bool(c["kev_added"]), **({"kev_added": c["kev_added"]} if c["kev_added"] else {}),
                **({"epss": round(c["epss"], 4)} if c["epss"] is not None else {}),
                "cvss": c["score"],
            })
    finally:
        db.close()
    if method == "version":
        distro = distro_build(version, banner)
        if distro:
            apply_distro_caveat(out, distro)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda f: (order.get(f["severity"], 5), -(f["cvss"] or 0), f["cve"]))
    return out
