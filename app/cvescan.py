"""Ismert kritikus CVE-k felismerése a domain-recon CVE-fázisához – KÉT csoport, külön reportolva:

  method="version":     verzió-alapú egyezés ismert sebezhető tartományokkal. Két forrásból:
                        (A) a `Server` / `X-Powered-By` HTTP-fejlécből (PHP, Apache httpd); és
                        (C) a nem-webes szolgáltatás-bannerekből (SSH/SMTP: OpenSSH, Erlang/OTP SSH,
                        Exim), amelyeket az aktív fázis grab_banner-je kapott el. Nem kihasználás.
  method="fingerprint": kíméletes, GET-only ujjlenyomat (pl. Confluence verzió a HTML-ből) →
                        ismert kritikus CVE. Szintén nem kihasználás; a verzióegyezés nem bizonyít
                        kihasználhatóságot.

A találatok KÉTNYELVŰEK: title/evidence (HU) + title_en/evidence_en (EN); a riport/UI a kiválasztott
nyelv szerinti mezőt mutatja. Minden ellenőrzés hibatűrő.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from . import cvedb


class Product(NamedTuple):
    """Felismert termék + verzió a vulndb-illesztéshez. `(vendor, product, version)` a vulndb-név;
    `banner` a nyers fejléc/banner (disztró-felismeréshez), `method` a lelet csoportja, `source` a bizonyítékhoz."""
    vendor: str
    product: str
    version: str
    banner: str = ""
    method: str = "version"
    source: str = ""


def _prod(prods, vendor, product, version, banner="", method="version", source=""):
    if prods is not None and version:
        prods.append(Product(vendor, product, str(version), banner or "", method, source))


def _ver_tuple(s: str):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else None


def _f(id_, cve, sev, title_hu, title_en, ev_hu, ev_en, method):
    return {"id": id_, "cve": cve, "severity": sev, "method": method,
            "title": title_hu, "title_en": title_en, "evidence": ev_hu, "evidence_en": ev_en}


# ---------------- PHP ----------------
_PHP2SHELL_FIXED = {(8, 5): (8, 5, 12), (8, 4): (8, 4, 27), (8, 3): (8, 3, 36), (8, 2): (8, 2, 35)}
_PHP_4577_FIXED = {(8, 1): (8, 1, 29), (8, 2): (8, 2, 20), (8, 3): (8, 3, 8)}
_PHP2_FIX = "8.5.12 / 8.4.27 / 8.3.36 / 8.2.35"


def _php_version(server: str, powered_by: str):
    m = re.search(r"PHP/[\d.]+", (powered_by or "") + " " + (server or ""))
    return _ver_tuple(m.group(0)) if m else None


def _php_findings(ver, server: str) -> list[dict]:
    out = []
    vs = ".".join(map(str, ver))
    branch = ver[:2]
    fixed = _PHP2SHELL_FIXED.get(branch)
    if (fixed and ver < fixed) or (not fixed and ver < (8, 2)):
        out.append(_f("php2shell", "CVE-2026-109618 / CVE-2026-109619", "critical",
                      "PHP php2shell RCE", "PHP php2shell RCE",
                      f"PHP {vs} — javítva: {_PHP2_FIX} (alap konfig érintett)",
                      f"PHP {vs} — fixed: {_PHP2_FIX} (default config affected)", "version"))
    f4577 = _PHP_4577_FIXED.get(branch)
    win = bool(re.search(r"win(dows|32|64)|microsoft-iis", server or "", re.I))
    if f4577 and ver < f4577:
        sev = "critical" if win else "high"
        note_hu = "Windows+CGI megerősítve" if win else "csak Windows+CGI – ellenőrzendő"
        note_en = "Windows+CGI confirmed" if win else "Windows+CGI only – verify"
        out.append(_f("php-cgi-arginject", "CVE-2024-4577", sev,
                      "PHP-CGI argumentuminjekció (RCE)", "PHP-CGI argument injection (RCE)",
                      f"PHP {vs} — javítva: 8.1.29 / 8.2.20 / 8.3.8 ({note_hu})",
                      f"PHP {vs} — fixed: 8.1.29 / 8.2.20 / 8.3.8 ({note_en})", "version"))
    return out


# ---------------- Apache httpd ----------------
def _apache_findings(server: str) -> list[dict]:
    m = re.search(r"Apache/(\d+)\.(\d+)\.(\d+)", server or "")
    if not m:
        return []
    ver = tuple(int(x) for x in m.groups())
    vs = ".".join(map(str, ver))
    out = []
    if ver in ((2, 4, 49), (2, 4, 50)):
        cve = "CVE-2021-42013" + (" / CVE-2021-41773" if ver == (2, 4, 49) else "")
        out.append(_f("apache-path-traversal", cve, "critical",
                      "Apache path traversal → RCE", "Apache path traversal → RCE",
                      f"Apache {vs} — javítva: 2.4.51", f"Apache {vs} — fixed: 2.4.51", "version"))
    if (2, 4, 0) <= ver <= (2, 4, 48):
        out.append(_f("apache-mod-proxy-ssrf", "CVE-2021-40438", "critical",
                      "Apache mod_proxy SSRF", "Apache mod_proxy SSRF",
                      f"Apache {vs} — javítva: 2.4.49 (mod_proxy esetén)",
                      f"Apache {vs} — fixed: 2.4.49 (mod_proxy only)", "version"))
    if (2, 4, 55) <= ver <= (2, 4, 70):
        out.append(_f("apache-http2-rce", "CVE-2026-119618", "high",
                      "Apache mod_http2 heap-RCE (ha HTTP/2 aktív)", "Apache mod_http2 heap RCE (if HTTP/2 enabled)",
                      f"Apache {vs} — javítva: 2.4.71 (csak ha mod_http2 + h2/h2c engedélyezett)",
                      f"Apache {vs} — fixed: 2.4.71 (only if mod_http2 + h2/h2c enabled)", "version"))
    return out


_HDR_PRODUCTS = (   # (regex a Server/X-Powered-By fejlécre, vendor, product) – a vulndb-illesztéshez
    (re.compile(r"\bPHP/(\d+\.\d+\.\d+)"), "php", "php"),
    (re.compile(r"\bApache/(\d+\.\d+\.\d+)"), "apache", "http server"),
    (re.compile(r"\bnginx/(\d+\.\d+\.\d+)"), "nginx", "nginx"),
    (re.compile(r"\bOpenSSL/(\d+\.\d+\.\d+[a-z]?)"), "openssl", "openssl"),
)


def version_cves(server: str = "", powered_by: str = "", prods: list | None = None) -> list[dict]:
    """A) Fejléc/verzió-alapú ismert CVE-k (method=version). `prods`-ba a felismert (vendor, product, version) kerül."""
    for rx, vendor, product in _HDR_PRODUCTS:
        for hdr, name in ((server, "Server"), (powered_by, "X-Powered-By")):
            m = rx.search(hdr or "")
            if m:
                # disztró-kontextus mindkét fejlécből (pl. `PHP/7.4.3` egy `Apache/2.4.41 (Ubuntu)` mögött)
                _prod(prods, vendor, product, m.group(1), f"{server or ''} {powered_by or ''}", "version",
                      f"{name}: {hdr.strip()[:80]}")
                break
    out = []
    pv = _php_version(server, powered_by)
    if pv:
        out += _php_findings(pv, server)
    out += _apache_findings(server)
    return out


# ---------------- B) Ujjlenyomat-alapú (kíméletes GET) ----------------
def _mmp(s: str):
    """major.minor.patch (patch alapból 0) – a 4. tagot (pl. build) figyelmen kívül hagyja."""
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", s or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


_CONF_VER = re.compile(r'ajs-version-number"\s+content="(\d+)\.(\d+)\.(\d+)', re.I)
_CONF_26134_FIXED = {(7, 4): (7, 4, 17), (7, 13): (7, 13, 7), (7, 14): (7, 14, 3), (7, 15): (7, 15, 2),
                     (7, 16): (7, 16, 4), (7, 17): (7, 17, 4), (7, 18): (7, 18, 1)}
_CONF_22515_FIXED = {(8, 0): (8, 5, 2), (8, 1): (8, 5, 2), (8, 2): (8, 5, 2),
                     (8, 3): (8, 3, 3), (8, 4): (8, 4, 3), (8, 5): (8, 5, 2)}


def _confluence(body: str, out: list, prods: list | None = None):
    """Atlassian Confluence a root HTML-ből (ajs-version-number). Verzió-alapú ujjlenyomat, GET-only."""
    if "ajs-version-number" not in body and "Confluence" not in body:
        return
    m = _CONF_VER.search(body)
    if not m:
        out.append(_f("confluence", "—", "info", "Atlassian Confluence észlelve", "Atlassian Confluence detected",
                      "verzió nem olvasható ki – ellenőrizd a CVE-2022-26134 / CVE-2023-22515 / CVE-2026-90436 / CVE-2026-21589 ellen",
                      "version not readable – check against CVE-2022-26134 / CVE-2023-22515 / CVE-2026-90436 / CVE-2026-21589", "fingerprint"))
        return
    ver = tuple(int(x) for x in m.groups()); vs = ".".join(map(str, ver)); branch = ver[:2]
    _prod(prods, "atlassian", "confluence", vs, method="fingerprint", source="HTML ajs-version-number")
    f1 = _CONF_26134_FIXED.get(branch)
    if f1 and ver < f1:
        fx = ".".join(map(str, f1))
        out.append(_f("confluence-ognl", "CVE-2022-26134", "critical",
                      "Confluence OGNL-injekció (RCE)", "Confluence OGNL injection (RCE)",
                      f"Confluence {vs} — javítva: {fx}", f"Confluence {vs} — fixed: {fx}", "fingerprint"))
    f2 = _CONF_22515_FIXED.get(branch)
    if f2 and ver < f2:
        fx = ".".join(map(str, f2))
        out.append(_f("confluence-authbypass", "CVE-2023-22515", "critical",
                      "Confluence jogosultság-megkerülés", "Confluence broken access control",
                      f"Confluence {vs} — javítva: {fx}", f"Confluence {vs} — fixed: {fx}", "fingerprint"))
    # CVE-2026-90436 (Apache Axis / Remote API, aktívan kihasználva): 10.x nem érintett, javítva 9.2.28
    if ver < (9, 2, 28):
        out.append(_f("confluence-axis-rce", "CVE-2026-90436", "high",
                      "Confluence Axis/Remote API RCE (ha a Remote API aktív)",
                      "Confluence Axis/Remote API RCE (if Remote API enabled)",
                      f"Confluence {vs} — javítva: 9.2.28 (10.x nem érintett; csak ha a Remote API (XML-RPC/SOAP) be van kapcsolva)",
                      f"Confluence {vs} — fixed: 9.2.28 (10.x not affected; only if Remote API (XML-RPC/SOAP) enabled)", "fingerprint"))
    # CVE-2026-21589 – hitelesítés nélküli tetszőleges fájlolvasás (Atlassian advisory 2026-10-05, CISA KEV, aktívan kihasználva).
    # Javított Confluence DC: 9.2.26 (9.2 LTS) és 10.2.19 (10.2 LTS); minden korábbi érintett.
    cfix = "9.2.26" if ver < (9, 2, 26) else ("10.2.19" if (10, 0, 0) <= ver < (10, 2, 19) else None)
    if cfix:
        out.append(_f("confluence-file-read", "CVE-2026-21589", "high",
                      "Confluence tetszőleges fájlolvasás (hitelesítés nélkül)",
                      "Confluence unauthenticated arbitrary file read",
                      f"Confluence {vs} — javítva: {cfix} (aktívan kihasználva, CISA KEV)",
                      f"Confluence {vs} — fixed: {cfix} (actively exploited, CISA KEV)", "fingerprint"))
    # Java4Shell (CVE-2026-114938) – JVM-szintű, kívülről nem ellenőrizhető: csak emlékeztető a belső JDK-ellenőrzésre
    out.append(_f("java4shell-hint", "CVE-2026-114938", "info",
                  "Java-alapú (Confluence) – a bundled JDK-t belül ellenőrizd (Java4Shell)",
                  "Java-based (Confluence) – verify the bundled JDK internally (Java4Shell)",
                  "JDK-verzió kívülről nem látszik; javított: 17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1",
                  "JDK version not externally visible; fixed: 17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1", "fingerprint"))


# WordPress – a core verziója a generator metából vagy a wp-* assetek ?ver= paraméteréből (a core verziója).
_WP_GEN = re.compile(r'name=["\']generator["\']\s+content=["\']WordPress\s+(\d+\.\d+(?:\.\d+)?)', re.I)
_WP_ASSET = re.compile(r'/wp-(?:includes|admin|content)/[^"\']*?[?&]ver=(\d+\.\d+(?:\.\d+)?)', re.I)
# CVE-2026-119977 (core, full-package-upgrade RCE; CISA KEV): érintett 4.7.0–7.1.3, javítva ágakra visszaportolva.
# A javítás a core teljes csomagos (automatikus) frissítésének rövid ablakában kihasználható versenyhelyzetet zárja.
_WP_119977_FIXED = {(7, 1): (7, 1, 4), (7, 0): (7, 0, 8), (6, 9): (6, 9, 11), (6, 8): (6, 8, 12),
                    (6, 7): (6, 7, 11), (6, 6): (6, 6, 11), (6, 5): (6, 5, 14), (6, 4): (6, 4, 14),
                    (6, 3): (6, 3, 14)}


def _wordpress(body: str, out: list, prods: list | None = None):
    """WordPress core wp2shell (CVE-2026-63030 + CVE-2026-60137). Verzió a root HTML-ből, GET-only."""
    if "wp-content" not in body and "wp-includes" not in body and "WordPress" not in body:
        return
    m = _WP_GEN.search(body)
    ver = _mmp(m.group(1)) if m else None
    if not ver:
        m2 = _WP_ASSET.search(body)   # ha a generator el van rejtve, az asset ?ver= a core verziója
        ver = _mmp(m2.group(1)) if m2 else None
    if not ver:
        out.append(_f("wordpress", "—", "info", "WordPress észlelve", "WordPress detected",
                      "verzió nem olvasható ki – ellenőrizd a CVE-2026-63030 / CVE-2026-60137 (wp2shell) ellen",
                      "version not readable – check against CVE-2026-63030 / CVE-2026-60137 (wp2shell)", "fingerprint"))
        return
    vs = ".".join(map(str, ver))
    _prod(prods, "wordpress", "wordpress", vs, method="fingerprint", source="HTML generator / ?ver=")
    # Teljes, hitelesítés nélküli RCE-lánc (wp2shell): 6.9.0–6.9.4 → 6.9.5, 7.0.0–7.0.1 → 7.0.2. KEV, aktívan kihasználva.
    if (6, 9, 0) <= ver <= (6, 9, 4) or (7, 0, 0) <= ver <= (7, 0, 1):
        fx = "6.9.5" if ver[:2] == (6, 9) else "7.0.2"
        out.append(_f("wp2shell", "CVE-2026-63030 / CVE-2026-60137", "critical",
                      "WordPress wp2shell RCE (hitelesítés nélkül)", "WordPress wp2shell RCE (unauthenticated)",
                      f"WordPress {vs} — javítva: {fx} (aktívan kihasználva, CISA KEV)",
                      f"WordPress {vs} — fixed: {fx} (actively exploited, CISA KEV)", "fingerprint"))
    # A 6.8 ágat csak az SQLi-fél (CVE-2026-60137) érinti, a teljes lánc nem: 6.8.0–6.8.5 → 6.8.6.
    elif (6, 8, 0) <= ver <= (6, 8, 5):
        out.append(_f("wp-sqli-60137", "CVE-2026-60137", "high",
                      "WordPress SQL-injekció (WP_Query)", "WordPress SQL injection (WP_Query)",
                      f"WordPress {vs} — javítva: 6.8.6 (a teljes wp2shell-lánc a 6.8 ágat nem érinti)",
                      f"WordPress {vs} — fixed: 6.8.6 (the full wp2shell chain does not affect the 6.8 branch)", "fingerprint"))
    # CVE-2026-119977 – core RCE a teljes csomagos core-frissítés ablakában (verseny). Érintett 4.7.0–7.1.3,
    # a javítás ágakra visszaportolva. Független a wp2shell-lánctól (külön finding fut, ha a verzió érintett).
    if (4, 7, 0) <= ver <= (7, 1, 3):
        f977 = _WP_119977_FIXED.get(ver[:2])
        if f977 is None:                         # 4.7–6.2: nincs ágankénti térképünk, de a tartományban érintett
            fx, note_hu, note_en = None, "régi ág – frissítés egy támogatott, javított kiadásra", "legacy branch – upgrade to a supported fixed release"
        else:
            fx, note_hu, note_en = (f977 if ver < f977 else "__ok__"), "", ""
        if fx != "__ok__":
            fxs = ".".join(map(str, fx)) if fx else "7.1.4"
            extra_hu = f" (ágankénti javítás: {fxs})" if fx else f" ({note_hu})"
            extra_en = f" (branch fix: {fxs})" if fx else f" ({note_en})"
            out.append(_f("wp-upgrade-rce-119977", "CVE-2026-119977", "high",
                          "WordPress core RCE a frissítési ablakban", "WordPress core RCE during the upgrade window",
                          f"WordPress {vs} — érintett 4.7.0–7.1.3; csak a teljes csomagos core-frissítés rövid ideje "
                          f"alatt kihasználható versenyhelyzet{extra_hu} (aktívan kihasználva, CISA KEV)",
                          f"WordPress {vs} — affected 4.7.0–7.1.3; exploitable only during the brief full-package core "
                          f"upgrade race window{extra_en} (actively exploited, CISA KEV)", "fingerprint"))


# ---------------- GitLab (self-managed) ----------------
# Verzió best-effort a root/bejelentkező oldal HTML-jéből: CSAK akkor jelzünk CVE-t, ha a verzió ténylegesen
# kiolvasható (pl. a lábléc/„Help" kiírja a kiadást). A modern GitLab a verziót hitelesítés nélkül NEM mutatja →
# ilyenkor csak „észlelve" info marad (a webpack-hash alapú verzióbecslés karbantartott szótárat igényelne – nem tesszük).
_GL_MARK = re.compile(r'content=["\']GitLab["\']\s+property=["\']og:site_name'
                      r'|property=["\']og:site_name["\']\s+content=["\']GitLab'
                      r'|<title>[^<]*\bGitLab\b|gl-sign-in|js-sign-in|data-testid=["\']sign-in'
                      r'|/assets/webpack/', re.I)
_GL_VER = re.compile(r'GitLab(?:\s+(?:Community|Enterprise)\s+Edition)?\s+v?(\d+)\.(\d+)\.(\d+)', re.I)
# Ágankénti javított kiadások az advisory/CVE-rekord alapján (2026-11..12).
_GL_85706 = {(18, 11): (18, 11, 12), (19, 0): (19, 0, 9), (19, 1): (19, 1, 8), (19, 2): (19, 2, 6), (19, 3): (19, 3, 2)}
_GL_110264 = {(18, 11): (18, 11, 13), (19, 0): (19, 0, 10), (19, 1): (19, 1, 9), (19, 2): (19, 2, 9),
              (19, 3): (19, 3, 6), (19, 4): (19, 4, 3), (19, 5): (19, 5, 1)}
_GL_97229 = {(19, 2): (19, 2, 8), (19, 3): (19, 3, 5), (19, 4): (19, 4, 2)}


def _gitlab(body: str, out: list, prods: list | None = None):
    """GitLab self-managed ujjlenyomat a root/bejelentkező HTML-ből. GET-only; verzió-alapú, ha kiolvasható."""
    b = body or ""
    if ("GitLab" not in b and "gitlab" not in b) or not _GL_MARK.search(b):
        return
    m = _GL_VER.search(b)
    if not m:
        out.append(_f("gitlab", "—", "info", "GitLab (self-managed) észlelve", "GitLab (self-managed) detected",
                      "verzió nem olvasható ki (hitelesítés nélkül rejtett) – ellenőrizd a "
                      "CVE-2026-85706 / CVE-2026-97229 / CVE-2026-110264 ellen",
                      "version not readable (hidden without auth) – check against "
                      "CVE-2026-85706 / CVE-2026-97229 / CVE-2026-110264", "fingerprint"))
        return
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3))); vs = ".".join(map(str, ver)); branch = ver[:2]
    _prod(prods, "gitlab", "gitlab", vs, method="fingerprint", source="HTML")
    # CVE-2026-110264 – hitelesítés nélküli RCE (CVSS 10). Ágankénti javítás; a 18.10 és régebbi ágakra nincs javítás.
    f1 = _GL_110264.get(branch)
    if f1 and ver < f1:
        out.append(_f("gitlab-rce-110264", "CVE-2026-110264", "critical",
                      "GitLab hitelesítés nélküli RCE", "GitLab unauthenticated RCE",
                      f"GitLab {vs} — javítva: {'.'.join(map(str, f1))} (CVSS 10)",
                      f"GitLab {vs} — fixed: {'.'.join(map(str, f1))} (CVSS 10)", "fingerprint"))
    elif not f1 and (10, 0, 0) <= ver < (18, 11, 0):
        out.append(_f("gitlab-rce-110264", "CVE-2026-110264", "critical",
                      "GitLab hitelesítés nélküli RCE", "GitLab unauthenticated RCE",
                      f"GitLab {vs} — érintett (a ≤18.10 ágakra nincs javítás; frissíts támogatott kiadásra; CVSS 10)",
                      f"GitLab {vs} — affected (no patch for ≤18.10 branches; upgrade to a supported release; CVSS 10)",
                      "fingerprint"))
    # CVE-2026-97229 – CI/CD regex-fordító RCE (CVSS 10, CISA KEV). Csak a 19.2–19.4 ágakat érinti.
    f2 = _GL_97229.get(branch)
    if f2 and ver < f2:
        out.append(_f("gitlab-ci-regex-97229", "CVE-2026-97229", "critical",
                      "GitLab CI/CD regex-fordító RCE", "GitLab CI/CD regex compiler RCE",
                      f"GitLab {vs} — javítva: {'.'.join(map(str, f2))} (aktívan kihasználva, CISA KEV)",
                      f"GitLab {vs} — fixed: {'.'.join(map(str, f2))} (actively exploited, CISA KEV)", "fingerprint"))
    # CVE-2026-85706 – hitelesítés nélküli path traversal / fájlolvasás (CISA KEV). A 18.7–18.10 ágakra nincs javítás.
    f3 = _GL_85706.get(branch)
    if f3 and ver < f3:
        out.append(_f("gitlab-file-read-85706", "CVE-2026-85706", "high",
                      "GitLab hitelesítés nélküli path traversal (fájlolvasás)",
                      "GitLab unauthenticated path traversal (file read)",
                      f"GitLab {vs} — javítva: {'.'.join(map(str, f3))} (aktívan kihasználva, CISA KEV)",
                      f"GitLab {vs} — fixed: {'.'.join(map(str, f3))} (actively exploited, CISA KEV)", "fingerprint"))
    elif not f3 and (18, 7, 0) <= ver < (18, 11, 0):
        out.append(_f("gitlab-file-read-85706", "CVE-2026-85706", "high",
                      "GitLab hitelesítés nélküli path traversal (fájlolvasás)",
                      "GitLab unauthenticated path traversal (file read)",
                      f"GitLab {vs} — érintett (a 18.7–18.10 ágakra nincs javítás; frissíts támogatott kiadásra; CISA KEV)",
                      f"GitLab {vs} — affected (no patch for 18.7–18.10 branches; upgrade to a supported release; CISA KEV)",
                      "fingerprint"))


def _sharepoint(headers, out: list):
    """Microsoft SharePoint on-prem CVE-2026-56164. Build a MicrosoftSharePointTeamServices fejlécből.
    A termékvonalat a build nagyságrendje adja: <10000 → 2016, 10000–13999 → 2019, ≥14000 → Subscription Edition."""
    try:
        val = headers.get("microsoftsharepointteamservices", "") or ""
    except Exception:  # noqa: BLE001
        return
    if not val:
        return
    m = re.search(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", val)
    if not m or int(m.group(1)) != 16:
        out.append(_f("sharepoint", "—", "info", "Microsoft SharePoint észlelve", "Microsoft SharePoint detected",
                      f"MicrosoftSharePointTeamServices: {val} – ellenőrizd a build-et a CVE-2026-56164 ellen",
                      f"MicrosoftSharePointTeamServices: {val} – check the build against CVE-2026-56164", "fingerprint"))
        return
    build = int(m.group(4))
    if build < 10000:
        line, fixb = "SharePoint 2016", 5561
    elif build < 14000:
        line, fixb = "SharePoint 2019", 10417
    else:
        line, fixb = "SharePoint Subscription Edition", 19725
    if build < fixb:
        out.append(_f("sharepoint-missing-auth", "CVE-2026-56164", "high",
                      "SharePoint hitelesítés nélküli jogosultság-emelés",
                      "SharePoint missing-authentication privilege elevation",
                      f"{line} build 16.0.0.{build} — javítva: build {fixb} (aktívan kihasználva, CISA KEV)",
                      f"{line} build 16.0.0.{build} — fixed: build {fixb} (actively exploited, CISA KEV)", "fingerprint"))
    # CVE-2026-70193 – SharePoint path traversal / RCE (CVSS 9.9, MSRC). Javított SE-build: 16.0.20326.20190
    # (KB5002927, 2026. október). A header a build-számot a CU-verzió 4. komponenseként adja – ugyanazzal a
    # (CU-trainek közt nem tökéletes) build-összevetéssel, mint a CVE-2026-56164; csak a Subscription Edition
    # vonalra (a 2016/2019 javított build-je nincs megerősítve → nem jelezzük). Verzió-alapú, nem kihasználás.
    if line == "SharePoint Subscription Edition" and build < 20190:
        out.append(_f("sharepoint-path-traversal-70193", "CVE-2026-70193", "high",
                      "SharePoint path traversal → RCE", "SharePoint path traversal → RCE",
                      f"{line} build 16.0.0.{build} — javítva: build 20190 (16.0.20326.20190, KB5002927; CVSS 9.9)",
                      f"{line} build 16.0.0.{build} — fixed: build 20190 (16.0.20326.20190, KB5002927; CVSS 9.9)", "fingerprint"))


# ---------------- Appliance-ek (jelenlét-alapú, verzió kívülről nem olvasható) ----------------
# Ivanti Connect Secure / Citrix NetScaler / FortiMail: a build hitelesítés nélkül NEM látszik (nem építünk
# asset-hash-szótárat → álpozitív-kockázat). Ezért csak az észlelés alapján „ellenőrizendő" lelet, az
# evidence kimondja, hogy a verzió nem igazolható. Csak a root válasz fejléce/törzse, GET-only.
_ICS_RE = re.compile(r"/dana-na/|/dana/|Ivanti Connect Secure|Pulse Secure", re.I)
_FMAIL_TITLE = re.compile(r"<title>[^<]*\bFortiMail\b", re.I)


def _appliances(body: str, headers, out: list, location: str = ""):
    b = body or ""

    def hv(k):
        try:
            return headers.get(k, "") or ""
        except Exception:  # noqa: BLE001
            return ""

    # Ivanti Connect Secure – CVE-2026-104935 (auth bypass by spoofing → RCE, CVSS 8.6, CISA KEV).
    # Érintett: 25.1.1.1 és korábbi (fix 25.1.1.2), 25.1.2.2 és korábbi (fix 25.1.3.0/25.1.3.1),
    # 22.8R2.4 és korábbi (fix 22.8R2.5); a 22.7.x és régebbi NEM érintett (Ivanti advisory / Rapid7).
    if _ICS_RE.search(location) or _ICS_RE.search(b[:60000]):
        out.append(_f("ivanti-ics-104935", "CVE-2026-104935", "medium",
                      "Ivanti Connect Secure észlelve — CVE-2026-104935 ellenőrizendő (KEV)",
                      "Ivanti Connect Secure detected — verify CVE-2026-104935 (KEV)",
                      "Ivanti Connect Secure bejelentkező felület; a verzió hitelesítés nélkül nem olvasható. "
                      "Érintett: 25.1.1.1 és korábbi (fix 25.1.1.2), 25.1.2.2 és korábbi (fix 25.1.3.0/25.1.3.1), "
                      "22.8R2.4 és korábbi (fix 22.8R2.5); a 22.7.x és régebbi nem érintett (aktívan kihasználva, CISA KEV)",
                      "Ivanti Connect Secure login surface; the version is not readable without authentication. "
                      "Affected: 25.1.1.1 and earlier (fix 25.1.1.2), 25.1.2.2 and earlier (fix 25.1.3.0/25.1.3.1), "
                      "22.8R2.4 and earlier (fix 22.8R2.5); 22.7.x and older are not affected "
                      "(actively exploited, CISA KEV)", "fingerprint"))
    # Citrix NetScaler ADC / Gateway – CVE-2026-88771 (unauth RCE, CVSS 4.0 9.5, kihasználva; CTX697096).
    # Alapkonfigurációban minden telepítést érint; fix: 14.1-73.37, 13.1-64.23, 14.1-FIPS 73.37, 13.1-FIPS/NDcPP 37.279.
    sc = hv("set-cookie")
    if "NSC_" in sc or "NS-CACHE" in hv("via").upper() or re.search(r"(NetScaler|Citrix) Gateway", b[:60000]):
        out.append(_f("netscaler-88771", "CVE-2026-88771", "medium",
                      "Citrix NetScaler ADC/Gateway észlelve — CVE-2026-88771 ellenőrizendő",
                      "Citrix NetScaler ADC/Gateway detected — verify CVE-2026-88771",
                      "NetScaler jelenlét (fejléc/süti/oldal); a build hitelesítés nélkül nem olvasható. "
                      "Hitelesítés nélküli RCE, alapkonfigurációban érinti: 14.1 < 14.1-73.37, 13.1 < 13.1-64.23, "
                      "13.1-FIPS/NDcPP < 13.1-37.279 (a Citrix szerint kihasználást észleltek; CTX697096)",
                      "NetScaler presence (header/cookie/page); the build is not readable without authentication. "
                      "Unauthenticated RCE affecting the default configuration: 14.1 < 14.1-73.37, 13.1 < 13.1-64.23, "
                      "13.1-FIPS/NDcPP < 13.1-37.279 (exploitation observed per Citrix; CTX697096)", "fingerprint"))
    # Fortinet FortiMail – CVE-2026-104286 (path traversal + NULL byte → hitelesítés nélküli fájlírás, CVSS 9.8, KEV;
    # FG-IR-26-175). Érintett: 8.0.0–8.0.1 (fix 8.0.2), 7.6.0–7.6.6 (7.6.7), 7.4.0–7.4.8 (7.4.9), 7.2.0–7.2.9 (nincs javítás, 7.4+).
    if _FMAIL_TITLE.search(b[:60000]):
        out.append(_f("fortimail-104286", "CVE-2026-104286", "medium",
                      "Fortinet FortiMail észlelve — CVE-2026-104286 ellenőrizendő (KEV)",
                      "Fortinet FortiMail detected — verify CVE-2026-104286 (KEV)",
                      "FortiMail webfelület; a verzió hitelesítés nélkül nem olvasható. Érintett: 8.0.0–8.0.1 (fix 8.0.2), "
                      "7.6.0–7.6.6 (fix 7.6.7), 7.4.0–7.4.8 (fix 7.4.9), 7.2.0–7.2.9 (nincs javítás, frissíts 7.4+-ra); "
                      "megkerülés: IBE kikapcsolása vagy a felület korlátozása (aktívan kihasználva, CISA KEV)",
                      "FortiMail web interface; the version is not readable without authentication. Affected: 8.0.0–8.0.1 "
                      "(fix 8.0.2), 7.6.0–7.6.6 (fix 7.6.7), 7.4.0–7.4.8 (fix 7.4.9), 7.2.0–7.2.9 (no fix, move to 7.4+); "
                      "workaround: disable IBE or restrict the interface (actively exploited, CISA KEV)", "fingerprint"))


# ---------------- 2026-12-07: KEV-kör (Drupal, REDCap, jelenlét-csomag) ----------------
# Csak a root válasz fejléce/törzse (hálózat nélkül) + célzott, olvasó GET-ek (`_path_probes`). A verziót csak ott
# állítjuk, ahol nyilvános mintán igazolt forrásból olvasható: REDCap `/redcap_vX.Y.Z/` útvonal. A Drupal `?v=` értéke
# a könyvtár saját verziója (pl. jquery.min.js?v=4.0.0), NEM a core-é; a /core/CHANGELOG.txt gyakran tiltott → a
# Drupal, GeoServer, vCenter, Expressway, MiCollab, Roller, Exchange… jelenlét-alapú „ellenőrizendő" lelet, az
# evidence a gyártói/vulndb-határokat sorolja. Kihasználás nincs, állapotot módosító kérés nincs.
_DRUPAL_SIG = re.compile(r'(?i)<meta[^>]+name=["\']generator["\'][^>]*content=["\']Drupal\s*(\d+)|/core/misc/drupal(?:\.init)?\.js|'
                         r'/core/(?:assets|themes|modules)/|drupalSettings')
_DRUPAL_FULLVER = re.compile(r'(?i)generator["\'][^>]*content=["\']Drupal\s+(\d+\.\d+\.\d+)')
_DRUPAL_INSTALL = re.compile(r"(?i)<title>[^<]*(Choose language|Select an installation profile|Set up database|Verify requirements)[^<]*\|\s*Drupal")
_REDCAP_RE = re.compile(r"/redcap_v(\d+)\.(\d+)\.(\d+)/")
_REDCAP_RANGES = (((13, 3, 0), (16, 0, 49)), ((16, 1, 0), (17, 3, 10)), ((17, 4, 0), (17, 4, 4)))
_HFS_VER = re.compile(r"(?i)^HFS[ /](\d+\.\d+\.\d+)")


def _pres(out: list, id_, cves: str, sev, t_hu, t_en, ev_hu, ev_en):
    out.append(_f(id_, cves, sev, t_hu, t_en, ev_hu, ev_en, "fingerprint"))


def _drupal(body: str, out: list, headers=None):
    """Drupal core CVE-2026-132165 / -136716 (installer reinstall / takeover, KEV). Pontos core-verziót a HTML nem ad
    (generator: csak főverzió) → jelenlét-alapú. Teljes x.y.z generatornál a `fingerprint.tech_detect` → vulndb dönt."""
    b = body[:60000]
    try:
        xg = headers.get("x-generator", "") or "" if headers is not None else ""
    except Exception:  # noqa: BLE001
        xg = ""
    if not (_DRUPAL_SIG.search(b) or re.search(r"(?i)drupal", xg)) or _DRUPAL_FULLVER.search(b) \
            or re.search(r"(?i)drupal\s+\d+\.\d+\.\d+", xg):
        return False
    _pres(out, "drupal-installer-132165", "CVE-2026-132165, CVE-2026-136716", "medium",
          "Drupal core észlelve — CVE-2026-132165 / -136716 ellenőrizendő (KEV)",
          "Drupal core detected — verify CVE-2026-132165 / -136716 (KEV)",
          "Drupal oldal; a core pontos verziója kívülről nem olvasható (az asset ?v= a könyvtár verziója). Javítva: "
          "10.6.22 / 11.3.22 / 11.4.13 (CVE-2026-132165) és 10.6.23 / 11.3.23 / 11.4.14 (CVE-2026-136716); a régebbi "
          "ágak érintettek (aktívan kihasználva, CISA KEV)",
          "Drupal site; the exact core version is not readable externally (the asset ?v= is the library version). Fixed: "
          "10.6.22 / 11.3.22 / 11.4.13 (CVE-2026-132165) and 10.6.23 / 11.3.23 / 11.4.14 (CVE-2026-136716); older "
          "branches are affected (actively exploited, CISA KEV)")
    return True


def _redcap(body: str, out: list, prods: list | None):
    """REDCap CVE-2026-90817 (unauth kódinjekció). Verzió a `/redcap_vX.Y.Z/` erőforrás-útvonalból (nyilvános mintán igazolt)."""
    m = _REDCAP_RE.search(body[:120000])
    if not m:
        return
    ver = tuple(int(x) for x in m.groups())
    vs = ".".join(map(str, ver))
    _prod(prods, "vanderbilt", "redcap", vs, method="fingerprint", source="/redcap_vX.Y.Z/ útvonal")
    if any(lo <= ver <= hi for lo, hi in _REDCAP_RANGES):
        _pres(out, "redcap-code-injection", "CVE-2026-90817", "critical",
              "REDCap hitelesítés nélküli kódinjekció", "REDCap unauthenticated code injection",
              f"REDCap {vs} — érintett: 13.3.0–16.0.49, 16.1.0–17.3.10, 17.4.0–17.4.4 (aktívan kihasználva, CISA KEV)",
              f"REDCap {vs} — affected: 13.3.0–16.0.49, 16.1.0–17.3.10, 17.4.0–17.4.4 (actively exploited, CISA KEV)")


def _webapps(body: str, headers, out: list, prods: list | None = None):
    """Root-válasz alapú jelenlét-szabályok (Cisco Expressway, MiCollab, Roller, HFS, Xen Orchestra, MONAI Label)."""
    b = (body or "")[:60000]

    def hv(k):
        try:
            return headers.get(k, "") or ""
        except Exception:  # noqa: BLE001
            return ""

    if re.search(r"(?i)<title>[^<]*Cisco (?:Expressway|TelePresence Video Communication Server)", b):
        _pres(out, "expressway-76466", "CVE-2026-76466", "medium",
              "Cisco Expressway észlelve — CVE-2026-76466 ellenőrizendő",
              "Cisco Expressway detected — verify CVE-2026-76466",
              "Cisco Expressway/VCS webfelület; a verzió hitelesítés nélkül nem olvasható. Beégetett hitelesítő adat "
              "(Cisco advisory cisco-sa-vcs-static-cred-hr7EWZ8t; aktívan kihasználva, CISA KEV) – a javított kiadást a Cisco advisory-ból ellenőrizd",
              "Cisco Expressway/VCS web interface; the version is not readable without authentication. Hard-coded credential "
              "(Cisco advisory cisco-sa-vcs-static-cred-hr7EWZ8t; actively exploited, CISA KEV) – check the fixed release in the Cisco advisory")
    if re.search(r"(?i)<title>[^<]*MiCollab", b):
        _pres(out, "micollab-awv", "CVE-2026-133303, CVE-2026-133323, CVE-2026-133324, CVE-2026-133275, CVE-2026-133311", "medium",
              "Mitel MiCollab észlelve — 5 KEV-CVE ellenőrizendő (AWV)",
              "Mitel MiCollab detected — verify 5 KEV CVEs (AWV)",
              "MiCollab felület; a verzió hitelesítés nélkül nem olvasható. Érintett: 10.3.0.18 és korábbi "
              "(MISA-2026-0012; CVE-2026-133303/-133323 CVSS 9,8; aktívan kihasználva, CISA KEV)",
              "MiCollab interface; the version is not readable without authentication. Affected: 10.3.0.18 and earlier "
              "(MISA-2026-0012; CVE-2026-133303/-133323 CVSS 9.8; actively exploited, CISA KEV)")
    if re.search(r"(?i)Powered by\s+(?:<[^>]+>\s*)*Apache Roller", b):
        _pres(out, "roller-129448", "CVE-2026-129448", "medium",
              "Apache Roller észlelve — CVE-2026-129448 ellenőrizendő (XML-RPC deszerializáció, KEV)",
              "Apache Roller detected — verify CVE-2026-129448 (XML-RPC deserialization, KEV)",
              "Apache Roller blog (lábléc); az érintett/javított kiadást az Apache Roller advisory szerint ellenőrizd, az XML-RPC "
              "végpontot nem hívjuk (aktívan kihasználva, CISA KEV)",
              "Apache Roller blog (footer); check the affected/fixed releases in the Apache Roller advisory, the XML-RPC "
              "endpoint is not called (actively exploited, CISA KEV)")
    srv = hv("server")
    mh = _HFS_VER.search(srv)
    if mh or (re.search(r"(?i)<title>\s*HFS\b", b) and "/~/" in b):
        vs = mh.group(1) if mh else ""
        if vs:
            _prod(prods, "rejetto", "http file server", vs, method="fingerprint", source="Server fejléc")
        if not vs or (3, 0, 0) <= tuple(int(x) for x in vs.split(".")) <= (3, 2, 1):
            _pres(out, "hfs-61500", "CVE-2026-61500", "high" if vs else "medium",
                  "Rejetto HFS — CVE-2026-61500 (gyenge PRNG, süti-kulcs; KEV)" + ("" if vs else " ellenőrizendő"),
                  "Rejetto HFS — CVE-2026-61500 (weak PRNG, cookie key; KEV)" + ("" if vs else " verify"),
                  f"Rejetto HFS {vs or '(verzió nem olvasható)'} — érintett: 3.0.0–3.2.1 (aktívan kihasználva, CISA KEV)",
                  f"Rejetto HFS {vs or '(version unreadable)'} — affected: 3.0.0–3.2.1 (actively exploited, CISA KEV)")
    if re.search(r"(?i)<title>[^<]*Xen Orchestra", b):
        _pres(out, "xo-133469", "CVE-2026-133469", "medium",
              "Xen Orchestra észlelve — CVE-2026-133469 ellenőrizendő (auth bypass, KEV)",
              "Xen Orchestra detected — verify CVE-2026-133469 (auth bypass, KEV)",
              "Xen Orchestra felület; a verzió hitelesítés nélkül nem olvasható. Érintett: xo-web < 6.9.2 és 6.10.0–6.10.1; "
              "xo-server < 5.211.2 és 5.213.0–5.213.1 (aktívan kihasználva, CISA KEV)",
              "Xen Orchestra interface; the version is not readable without authentication. Affected: xo-web < 6.9.2 and 6.10.0–6.10.1; "
              "xo-server < 5.211.2 and 5.213.0–5.213.1 (actively exploited, CISA KEV)")
    if re.search(r"(?i)<title>[^<]*MONAI\s?Label", b):
        _pres(out, "monai-133968", "CVE-2026-133968", "medium",
              "MONAI Label észlelve — CVE-2026-133968 ellenőrizendő (path traversal, KEV)",
              "MONAI Label detected — verify CVE-2026-133968 (path traversal, KEV)",
              "MONAI Label API-felület; a javított kiadást a GitHub advisory (GHSA-qc22-rmgc-vg94) szerint ellenőrizd "
              "(aktívan kihasználva, CISA KEV)",
              "MONAI Label API surface; check the fixed release in the GitHub advisory (GHSA-qc22-rmgc-vg94) "
              "(actively exploited, CISA KEV)")


# ---------------- 2026-12-10: NemesIIS, F5 APM, Cisco ESA, nyílt Forti-kezelőfelület ----------------
# Mind jelenlét-alapú (a javítottság kívülről nem látszik), csak a root válasz fejléce/törzse + a /ui/ útvonal.
_IIS_RE = re.compile(r"(?i)Microsoft-IIS/(\d+)\.(\d+)")
_ASPX_LOC = re.compile(r"(?i)\.(?:aspx|ashx|asmx|axd)\b|/owa/")
_APM_RE = re.compile(r"(?i)\b(?:MRHSession|LastMRH_Session|F5_ST)=|/my\.policy|/vdesk/")
_ESA_TITLE = re.compile(r"(?i)<title>[^<]*(?:Cisco (?:Secure )?Email (?:Security|Gateway)|IronPort)")
_FORTI_MGMT = re.compile(r"(?i)<title>\s*(FortiManager|FortiAnalyzer)\b")


def _add_once(out: list, f: dict) -> None:
    if not any(x.get("id") == f["id"] for x in out):
        out.append(f)


def _nemesiis(body: str, headers, out: list, location: str = "") -> None:
    """NemesIIS – CVE-2026-142748 (klasszikus ASP.NET dinamikus fordítás, hitelesítés nélküli RCE egy kéréssel; KEV,
    tömegesen kihasználva 2026-12-09 óta). Érintett: .NET Framework 3.5 / 4.6.2 / 4.7–4.7.2 / 4.8–4.8.1 klasszikus ASP.NET;
    ASP.NET Core (Kestrel) nem. Javítás: 2026-12-08-i .NET Framework biztonsági frissítés + újraindítás. Az
    X-AspNet-Version minden 4.x-en 4.0.30319 → a javítottság kívülről nem olvasható, jelenlét-alapú lelet."""
    def hv(k):
        try:
            return str(headers.get(k, "") or "")
        except Exception:  # noqa: BLE001
            return ""
    srv, pb, sc = hv("server"), hv("x-powered-by"), hv("set-cookie")
    # Kizárva: ASP.NET Core (Kestrel) és a Microsoft-üzemeltette SaaS (Dynamics 365 / Power Apps portál) – utóbbit a
    # Microsoft javítja. Az X-FEServer csak IIS mellett számít: az Exchange Online (autodiscover → outlook.com) is küldi.
    if re.search(r"(?i)kestrel", srv) or "Dynamics365Portal" in sc:
        return
    iis = _IIS_RE.search(srv)
    classic = bool(hv("x-aspnet-version") or hv("x-aspnetmvc-version") or "ASP.NET_SessionId" in sc
                   or (iis and hv("x-feserver")) or "__VIEWSTATE" in (body or "")[:120000]
                   or _ASPX_LOC.search(location or ""))
    if not (classic or (iis and re.search(r"(?i)\bASP\.NET\b", pb))):
        return
    sev, ev_os, ev_os_en = "medium", "", ""
    if iis:
        v = (int(iis.group(1)), int(iis.group(2)))
        if v <= (7, 5):
            sev = "high"
            ev_os = f"; IIS {v[0]}.{v[1]} → Windows Server 2008 / 2008 R2 – erre nincs javítás, elszigetelni vagy kivezetni"
            ev_os_en = f"; IIS {v[0]}.{v[1]} → Windows Server 2008 / 2008 R2 – no fix, isolate or retire"
        elif v <= (8, 5):
            ev_os = f"; IIS {v[0]}.{v[1]} → Windows Server 2012 / 2012 R2 – javítás csak ESU-val"
            ev_os_en = f"; IIS {v[0]}.{v[1]} → Windows Server 2012 / 2012 R2 – fix only with ESU"
    _add_once(out, _f("nemesiis-142748", "CVE-2026-142748", sev,
                      "Klasszikus ASP.NET (IIS) — NemesIIS CVE-2026-142748 ellenőrizendő (KEV)",
                      "Classic ASP.NET (IIS) — verify NemesIIS CVE-2026-142748 (KEV)",
                      "Klasszikus ASP.NET jel (X-AspNet-Version / ASP.NET süti / .aspx / Exchange); a javítottság kívülről nem "
                      "olvasható. Hitelesítés nélküli RCE egy kéréssel, tömegesen kihasználva 2026-12-09 óta (CISA KEV). Javítás: "
                      "a 2026-12-08-i .NET Framework frissítés + újraindítás; gyanú esetén a machineKey cseréje is kell" + ev_os,
                      "Classic ASP.NET signal (X-AspNet-Version / ASP.NET cookie / .aspx / Exchange); patch level is not readable "
                      "externally. Unauthenticated one-request RCE, mass-exploited since 2026-12-09 (CISA KEV). Fix: the "
                      "2026-12-08 .NET Framework update + restart; rotate the machineKey if compromise is suspected" + ev_os_en,
                      "fingerprint"))


def _dec10(body: str, headers, out: list, location: str = "") -> None:
    def hv(k):
        try:
            return str(headers.get(k, "") or "")
        except Exception:  # noqa: BLE001
            return ""
    b = (body or "")[:60000]
    _nemesiis(body, headers, out, location)
    # F5 BIG-IP APM – CVE-2026-145717 (TMM, hitelesítés nélküli kódfuttatás, CVSS 9,8; KEV 12-09; K000163963).
    # Csak APM + VDI-profil esetén; érintett 17.1.0–17.1.3, 17.5.0–17.5.1, 21.1.0 – javítás: engineering hotfix.
    if _APM_RE.search(hv("set-cookie")) or _APM_RE.search(location or ""):
        _add_once(out, _f("f5-apm-145717", "CVE-2026-145717", "medium",
                          "F5 BIG-IP APM észlelve — CVE-2026-145717 ellenőrizendő (KEV)",
                          "F5 BIG-IP APM detected — verify CVE-2026-145717 (KEV)",
                          "APM hozzáférési felület (MRHSession süti / my.policy); a verzió és a VDI-profil kívülről nem "
                          "látszik. Csak VDI-profillal érintett: 17.1.0–17.1.3, 17.5.0–17.5.1, 21.1.0 – javítás az F5 "
                          "K000163963 hotfixe (aktívan kihasználva, CISA KEV)",
                          "APM access surface (MRHSession cookie / my.policy); version and VDI profile are not visible "
                          "externally. Affected only with a VDI profile: 17.1.0–17.1.3, 17.5.0–17.5.1, 21.1.0 – fix: F5 "
                          "K000163963 hotfix (actively exploited, CISA KEV)", "fingerprint"))
    if _ESA_TITLE.search(b):
        _esa(out, "webfelület", "web interface")
    _forti_mgmt(b, out)


def _esa(out: list, where_hu: str, where_en: str) -> None:
    # Cisco Secure Email Gateway (AsyncOS) – CVE-2026-131530 (Anti-Spam fejléc-feldolgozás, root RCE e-maillel; KEV 12-09).
    _add_once(out, _f("cisco-esa-131530", "CVE-2026-131530", "medium",
                      "Cisco Secure Email Gateway észlelve — CVE-2026-131530 ellenőrizendő (KEV)",
                      "Cisco Secure Email Gateway detected — verify CVE-2026-131530 (KEV)",
                      f"AsyncOS / IronPort jel ({where_hu}); a verzió kívülről nem olvasható. Hitelesítés nélküli, root "
                      "szintű kódfuttatás egy speciális e-maillel (cisco-sa-esa-code-inj-8zUTerfW; aktívan kihasználva, CISA KEV)",
                      f"AsyncOS / IronPort signal ({where_en}); the version is not readable externally. Unauthenticated "
                      "root-level code execution via a crafted e-mail (cisco-sa-esa-code-inj-8zUTerfW; actively exploited, CISA KEV)",
                      "fingerprint"))


def _forti_mgmt(body: str, out: list) -> None:
    m = _FORTI_MGMT.search(body or "")
    if not m:
        return
    prod = m.group(1)
    _add_once(out, _f("forti-mgmt-exposed", "CVE-2024-47575", "medium",
                      f"{prod} kezelőfelület az interneten — CVE-2024-47575 (FortiJump) ellenőrizendő",
                      f"{prod} management interface exposed — verify CVE-2024-47575 (FortiJump)",
                      f"{prod} bejelentkező oldal kívülről elérhető; a verzió hitelesítés nélkül nem olvasható. A nyílt "
                      "FortiManager/FortiAnalyzer okozta a FortiJump-incidenst (CVE-2024-47575, hitelesítés nélküli RCE, CISA KEV, "
                      "tömeges konfigurációlopás) – a kezelőfelületet VPN vagy IP-szűrés mögé kell tenni",
                      f"{prod} login page reachable from the internet; the version is not readable without authentication. "
                      "Exposed FortiManager/FortiAnalyzer led to the FortiJump incident (CVE-2024-47575, unauthenticated RCE, "
                      "CISA KEV, mass config theft) – put the management interface behind VPN or an IP allowlist",
                      "fingerprint"))


_OWA_BUILD = re.compile(r"/owa/auth/(\d+\.\d+\.\d+\.\d+)/")


def _probe_exchange(status: int, body: str, out: list, prods: list | None = None):
    if status != 200 or not re.search(r"(?i)/owa/auth/|Outlook Web App|Outlook on the web", body[:60000]):
        return
    m = _OWA_BUILD.search(body[:120000])
    if m:      # Exchange SE = 15.2.2562+ ; a vulndb CPE-je a build-számot használja (CVE-2026-70279)
        b = tuple(int(x) for x in m.group(1).split("."))
        if b[:2] == (15, 2) and b[2] >= 2562:
            _prod(prods, "microsoft", "exchange server subscription edition", m.group(1), method="fingerprint",
                  source="OWA asset-útvonal")
    bld = f"; az asset-útvonal build-je: {m.group(1)} (a könyvtárnév elmaradhat a valódi buildtől)" if m else ""
    bld_en = f"; asset-path build: {m.group(1)} (the directory name can lag the real build)" if m else ""
    _pres(out, "exchange-owa-145693", "CVE-2026-145693", "medium",
          "Exchange OWA észlelve — CVE-2026-145693 ellenőrizendő (0-day, KEV)",
          "Exchange OWA detected — verify CVE-2026-145693 (0-day, KEV)",
          "Exchange Outlook Web Access bejelentkező oldal; tárolt XSS, aktívan kihasználva (CISA KEV). Javítás a felvételkor "
          "nincs, a Microsoft mitigációját alkalmazd" + bld,
          "Exchange Outlook Web Access login page; stored XSS, actively exploited (CISA KEV). No patch at listing time, "
          "apply Microsoft's mitigation" + bld_en)


def _probe_vcenter(status: int, body: str, out: list, prods: list | None = None):
    if status == 200 and re.search(r"(?i)<title>\s*(?:ID_VC_Welcome|vSphere Client|VMware vCenter)", body[:60000]):
        _pres(out, "vcenter-123890", "CVE-2026-123890", "medium",
              "VMware vCenter észlelve — CVE-2026-123890 ellenőrizendő (VMDir auth bypass, KEV)",
              "VMware vCenter detected — verify CVE-2026-123890 (VMDir auth bypass, KEV)",
              "vCenter /ui/ bejelentkező lap; a build hitelesítés nélkül nem olvasható – a javított kiadást a Broadcom "
              "biztonsági közleménye szerint ellenőrizd (aktívan kihasználva, CISA KEV)",
              "vCenter /ui/ login page; the build is not readable without authentication – check the fixed release in the "
              "Broadcom security advisory (actively exploited, CISA KEV)")


def _probe_geoserver(status: int, body: str, out: list, prods: list | None = None):
    if status == 200 and re.search(r"(?i)<title>[^<]*GeoServer|org\.geoserver\.web", body[:60000]):
        _pres(out, "geoserver-120705", "CVE-2026-120705, CVE-2026-129243", "medium",
              "GeoServer észlelve — CVE-2026-120705 / -129243 ellenőrizendő (KEV)",
              "GeoServer detected — verify CVE-2026-120705 / -129243 (KEV)",
              "GeoServer webfelület; az újabb kiadások a verziót hitelesítés nélkül elrejtik. Javítva: 2.27.7 / 2.28.6 / 3.0.2 "
              "(XML-injekció, hibás jogosultság-ellenőrzés; aktívan kihasználva, CISA KEV)",
              "GeoServer web interface; newer releases hide the version without authentication. Fixed: 2.27.7 / 2.28.6 / 3.0.2 "
              "(XML injection, incorrect authorization; actively exploited, CISA KEV)")


def _probe_axis(status: int, body: str, out: list, prods: list | None = None):
    if status == 200 and re.search(r"(?i)Welcome to Apache-Axis", body[:20000]):
        _pres(out, "axis-90436", "CVE-2026-90436", "low",
              "Önálló Apache Axis észlelve — CVE-2026-90436 ellenőrizendő (KEV)",
              "Standalone Apache Axis detected — verify CVE-2026-90436 (KEV)",
              "Apache Axis kezdőlap (/axis/); a verzió kívülről nem olvasható, az érintett kiadásokat az Apache/Atlassian "
              "közlemény szerint ellenőrizd (a Confluence-ágon külön szabály van; aktívan kihasználva, CISA KEV)",
              "Apache Axis welcome page (/axis/); the version is not readable externally, check the affected releases in the "
              "Apache/Atlassian advisory (a separate rule covers the Confluence branch; actively exploited, CISA KEV)")


def _probe_sap(status: int, body: str, out: list, prods: list | None = None):
    if status == 200 and re.search(r"(?i)SAP NetWeaver Portal|SAP Enterprise Portal|/irj/portalapps", body[:60000]):
        _pres(out, "sap-ep-42884", "CVE-2025-42884", "low",
              "SAP NetWeaver Enterprise Portal észlelve — CVE-2025-42884 ellenőrizendő",
              "SAP NetWeaver Enterprise Portal detected — verify CVE-2025-42884",
              "SAP Enterprise Portal (/irj/portal); a kiadás kívülről nem olvasható, a javítást az SAP biztonsági jegyzet szerint ellenőrizd "
              "(CVSS 6,5; CISA KEV)",
              "SAP Enterprise Portal (/irj/portal); the release is not readable externally, check the fix in the SAP security note "
              "(CVSS 6.5; CISA KEV)")


def _probe_ui(status: int, body: str, out: list, prods: list | None = None):
    _probe_vcenter(status, body, out, prods)
    if status == 200:
        _forti_mgmt(body[:60000], out)


_PATH_PROBES = (("/owa/auth/logon.aspx", _probe_exchange), ("/ui/", _probe_ui),
                ("/geoserver/web/", _probe_geoserver), ("/axis/", _probe_axis), ("/irj/portal", _probe_sap))


async def _path_probes(client, base: str, out: list, drupal: bool = False, prods: list | None = None):
    """Célzott, olvasó GET-ek (egyszerre): a jelenlét-szabályok útvonalai + (csak ha a root Drupalt mutat) a /core/install.php
    elérhetősége. Az install.php-t csak lekérjük (GET, állapotot nem módosít); a találat az exponált telepítő."""
    async def one(path, fn):
        try:
            r = await client.get(base + path, timeout=8)
            fn(int(r.status_code), (r.text or "")[:120000], out, prods)
        except Exception:  # noqa: BLE001
            pass

    def inst(status, body, o, _p=None):
        if status == 200 and _DRUPAL_INSTALL.search(body[:60000]):
            _pres(o, "drupal-installer-exposed", "—", "high",
                  "Drupal telepítő (/core/install.php) kívülről elérhető",
                  "Drupal installer (/core/install.php) reachable from outside",
                  "A /core/install.php telepítő-lépést ad (nem 'már telepítve'); a CVE-2026-136716 (installer takeover, aktívan "
                  "kihasználva, CISA KEV) feltétele az exponált telepítő – a kérés csak GET, nem léptünk tovább",
                  "/core/install.php serves an installer step (not 'already installed'); CVE-2026-136716 (installer takeover, actively "
                  "exploited, CISA KEV) requires an exposed installer – the request was GET only, we did not proceed")

    import asyncio
    jobs = [one(p, f) for p, f in _PATH_PROBES]
    if drupal:
        jobs.append(one("/core/install.php", inst))
    await asyncio.gather(*jobs)



async def _owncloud(client, base: str, out: list, prods: list | None = None):
    """ownCloud core CVE-2023-49105 (WebDAV auth-bypass). Verzió a /status.php unauth JSON-ból.
    A Nextcloud külön termék (azonos /status.php szerkezet), ezért kizárjuk."""
    try:
        r = await client.get(base + "/status.php", timeout=8)
        if r.status_code != 200:
            return
        j = r.json()
    except Exception:  # noqa: BLE001
        return
    if not isinstance(j, dict) or "owncloud" not in str(j.get("productname") or "").lower():
        return
    ver = _mmp(str(j.get("versionstring") or j.get("version") or ""))
    if not ver:
        out.append(_f("owncloud", "—", "info", "ownCloud észlelve", "ownCloud detected",
                      "verzió nem olvasható – ellenőrizd a CVE-2023-49105 ellen",
                      "version unreadable – check against CVE-2023-49105", "fingerprint"))
        return
    vs = ".".join(map(str, ver))
    _prod(prods, "owncloud", "owncloud", vs, method="fingerprint", source="/status.php")
    if (10, 6, 0) <= ver <= (10, 13, 0):
        out.append(_f("owncloud-webdav-bypass", "CVE-2023-49105", "high",
                      "ownCloud WebDAV hitelesítés-megkerülés", "ownCloud WebDAV auth bypass",
                      f"ownCloud {vs} — javítva: 10.13.1 (kihasználhatóság konfigfüggő: nincs beállított signing key)",
                      f"ownCloud {vs} — fixed: 10.13.1 (exploitability config-dependent: unset signing key)", "fingerprint"))


async def _jira(client, base: str, out: list, prods: list | None = None):
    """Atlassian Jira (Software / Service Management) CVE-2026-21589. Verzió a /rest/api/2/serverInfo unauth JSON-ból.
    Javított DC: 9.12.40, 10.3.26, 11.3.12; minden korábbi érintett (Atlassian advisory 2026-10-05, CISA KEV)."""
    try:
        r = await client.get(base + "/rest/api/2/serverInfo", timeout=8)
        if r.status_code != 200:
            return
        j = r.json()
    except Exception:  # noqa: BLE001
        return
    if not isinstance(j, dict) or "version" not in j:
        return
    ver = _mmp(str(j.get("version") or ""))
    if not ver:
        return
    vs = ".".join(map(str, ver)); dt = str(j.get("deploymentType") or "")
    _prod(prods, "atlassian", "jira", vs, method="fingerprint", source="/rest/api/2/serverInfo")
    fix = "9.12.40" if ver < (9, 12, 40) else (
          "10.3.26" if (10, 0, 0) <= ver < (10, 3, 26) else (
          "11.3.12" if (11, 0, 0) <= ver < (11, 3, 12) else None))
    if fix:
        suf = f" · {dt}" if dt else ""
        out.append(_f("jira-file-read", "CVE-2026-21589", "high",
                      "Jira tetszőleges fájlolvasás (hitelesítés nélkül)",
                      "Jira unauthenticated arbitrary file read",
                      f"Jira {vs}{suf} — javítva: {fix} (aktívan kihasználva, CISA KEV)",
                      f"Jira {vs}{suf} — fixed: {fix} (actively exploited, CISA KEV)", "fingerprint"))


def _techfp(headers, body: str, prods: list | None) -> None:
    """A root válasz fejléce + HTML-je → a `fingerprint.tech_detect` verziós találatai `Product`-ként (csak a vulndb-névvel
    bíró, pontos verziójú termékek: JS-könyvtárak, Tomcat/Jetty/lighttpd/…). Hálózat nincs; a CVE-t a `combine` illeszti."""
    if prods is None:
        return
    from . import fingerprint
    try:
        cookies = [c.split("=", 1)[0] for c in headers.get_list("set-cookie")]
    except Exception:  # noqa: BLE001 – sima dict (teszt)
        cookies = []
    for x in fingerprint.tech_detect(headers, cookies, body):
        if x["vendor"] and x["version"]:
            _prod(prods, x["vendor"], x["product"], x["version"], method="fingerprint",
                  source=f"{x['name']} {x['version']} (HTML/header)")


async def fingerprint_cves(client, host: str, ports: list[int] | None = None,
                           prods: list | None = None) -> list[dict]:
    """B) Ujjlenyomat-alapú ismert CVE-k (method=fingerprint). Kíméletes, GET-only.
    A root oldalt egyszer kérjük le (Confluence/WordPress onnan a HTML-ből, SharePoint a fejlécből),
    majd két célzott, hitelesítés nélküli verzió-végpontot próbálunk (ownCloud /status.php, Jira serverInfo)."""
    out: list[dict] = []
    body, headers, root_base, location = "", {}, None, ""
    for scheme in ("https", "http"):
        base = f"{scheme}://{host}"
        try:
            r = await client.get(base + "/", timeout=8)
            body, headers, root_base = r.text[:120000], r.headers, base
            try:
                location = str(r.headers.get("location", "") or "") + " " + str(getattr(r, "url", "") or "")
            except Exception:  # noqa: BLE001
                location = ""
            break
        except Exception:  # noqa: BLE001
            continue
    if root_base is None:
        return out
    for fn in (_confluence, _wordpress, _gitlab):     # root HTML-alapú
        try:
            fn(body, out, prods)
        except Exception:  # noqa: BLE001
            pass
    try:
        _sharepoint(headers, out)            # root fejléc-alapú
    except Exception:  # noqa: BLE001
        pass
    try:
        _appliances(body, headers, out, location)   # appliance-ek, jelenlét-alapú
    except Exception:  # noqa: BLE001
        pass
    drupal = False
    try:                                     # KEV-kör (2026-12): Drupal / REDCap / jelenlét-csomag a root válaszból
        drupal = _drupal(body, out, headers) or bool(_DRUPAL_SIG.search(body[:60000]))
        _redcap(body, out, prods)
        _webapps(body, headers, out, prods)
    except Exception:  # noqa: BLE001
        pass
    try:                                     # 2026-12-10: NemesIIS, F5 APM, Cisco ESA, Forti-kezelőfelület
        _dec10(body, headers, out, location)
    except Exception:  # noqa: BLE001
        pass
    try:
        await _path_probes(client, root_base, out, drupal, prods)
    except Exception:  # noqa: BLE001
        pass
    try:                                     # bővített ujjlenyomat (fingerprint.tech_detect): pontos verziójú termékek a vulndb-hez
        _techfp(headers, body, prods)
    except Exception:  # noqa: BLE001
        pass
    for probe in (_owncloud, _jira):         # célzott, kíméletes verzió-végpontok
        try:
            await probe(client, root_base, out, prods)
        except Exception:  # noqa: BLE001
            pass
    return out


# ---------------- C) Nem-webes, banner-alapú (verzió, banner-grab only) ----------------
# Az AKTÍV fázis által elkapott szolgáltatás-bannerekből (fingerprint.grab_banner: SSH/SMTP magától
# köszön) olvassuk a terméket+verziót → ismert, INTERNETRŐL vizsgálható CVE. Nem kihasználás; a
# verzióegyezés nem bizonyít kihasználhatóságot (a disztró-backport verzióemelés nélkül is javíthat).
# A találatok method="version"-nel mennek (verzió-alapúak), így a meglévő riport/UI változtatás nélkül mutatja.
_SSH_OPENSSH_RE = re.compile(r"OpenSSH[_/](\d+)\.(\d+)(?:p(\d+))?", re.I)
_SSH_ERLANG_RE = re.compile(r"SSH-[0-9.]+-Erlang", re.I)
_EXIM_RE = re.compile(r"\bExim\s+(\d+)\.(\d+)(?:\.(\d+))?", re.I)


def _banner_findings_one(banner: str, port, out: list) -> None:
    b = banner or ""
    # OpenSSH regreSSHion – CVE-2024-6387 (hitelesítés nélküli RCE). Sebezhető 8.5p1–9.7p1 (bezárólag),
    # javítva 9.8p1; glibc-Linux. Verzió-összevetés (major, minor, portable): 8.5p1=(8,5,1) .. 9.7p1=(9,7,1).
    m = _SSH_OPENSSH_RE.search(b)
    if m:
        t = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
        vs = f"{m.group(1)}.{m.group(2)}" + (f"p{m.group(3)}" if m.group(3) else "")
        if (8, 5, 1) <= t <= (9, 7, 1):
            out.append(_f("openssh-regresshion", "CVE-2024-6387", "medium",
                          "OpenSSH regreSSHion (hitelesítés nélküli RCE)",
                          "OpenSSH regreSSHion (unauthenticated RCE)",
                          f"OpenSSH {vs} (SSH banner, {port}. port) — sebezhető 8.5p1–9.7p1, javítva 9.8p1; "
                          "glibc-Linux, a disztró-backport verzióemelés nélkül is javíthatta (ellenőrizd)",
                          f"OpenSSH {vs} (SSH banner, port {port}) — vulnerable 8.5p1–9.7p1, fixed 9.8p1; "
                          "glibc Linux, distro backports may fix without a version bump (verify)", "version"))
        # OpenSSH *sshole – CVE-2026-123158 (jelszó-hitelesítés megkerülése, CISA KEV, aktívan kihasználva).
        # Javítva 10.6p2 (2026-11-05). CSAK Linux + musl libc + PAM nélkül érintett (jellemzően Alpine) –
        # a banner ezt NEM árulja el (a glibc-alapú disztrók, a PAM-ot használó és a nem-Linux rendszerek
        # NEM érintettek). Ezért jelenlét/verzió-alapú „ellenőrizendő" jelzés, alacsony súllyal, nem egyezés.
        if t < (10, 6, 2):
            out.append(_f("openssh-sshole", "CVE-2026-123158", "low",
                          "OpenSSH *sshole — jelszó-megkerülés musl libc-n (ellenőrizendő, KEV)",
                          "OpenSSH *sshole — password bypass on musl libc (verify, KEV)",
                          f"OpenSSH {vs} (SSH banner, {port}. port) — javítva 10.6p2; CSAK Linux + musl libc + "
                          "PAM nélkül érintett (jellemzően Alpine), ez a bannerből nem dönthető el; a glibc-alapú / "
                          "PAM-os rendszerek NEM érintettek (aktívan kihasználva, CISA KEV – ellenőrizd a libc/PAM-ot)",
                          f"OpenSSH {vs} (SSH banner, port {port}) — fixed 10.6p2; affected ONLY on Linux + musl libc "
                          "without PAM (typically Alpine), which the banner cannot confirm; glibc / PAM systems are "
                          "NOT affected (actively exploited, CISA KEV – verify libc/PAM)", "version"))
    elif _SSH_ERLANG_RE.search(b):
        # Erlang/OTP SSH – CVE-2025-32433 (CVSS 10, CISA KEV, aktívan kihasználva). A banner az SSH-app
        # verzióját adja, NEM az OTP-verziót → jelenlét-alapú „ellenőrizd" jelzés, nem pontos verzióegyezés.
        out.append(_f("erlang-ssh-rce", "CVE-2025-32433", "high",
                      "Erlang/OTP SSH — hitelesítés nélküli RCE (KEV)",
                      "Erlang/OTP SSH — unauthenticated RCE (KEV)",
                      f"Erlang/OTP SSH szerver ({port}. port) — a banner nem adja az OTP-verziót; ellenőrizd a "
                      "CVE-2025-32433 ellen (javítva OTP-25.3.2.20 / 26.2.5.11 / 27.3.3; aktívan kihasználva, CISA KEV)",
                      f"Erlang/OTP SSH server (port {port}) — banner does not reveal the OTP version; check against "
                      "CVE-2025-32433 (fixed OTP-25.3.2.20 / 26.2.5.11 / 27.3.3; actively exploited, CISA KEV)", "version"))
    if re.search(r"(?i)IronPort|AsyncOS|Cisco Secure Email", b):
        _esa(out, f"SMTP banner, {port}. port", f"SMTP banner, port {port}")
    # Exim – CVE-2023-42115 (OOB write az EXTERNAL authenticatorban, RCE). Sebezhető < 4.96.1, csak ha az
    # EXTERNAL authenticator aktív. A verzió az SMTP-bannerből ("220 host ESMTP Exim 4.xx …").
    m = _EXIM_RE.search(b)
    if m:
        ev = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
        vs = f"{m.group(1)}.{m.group(2)}" + (f".{m.group(3)}" if m.group(3) else "")
        if ev < (4, 96, 1):
            out.append(_f("exim-ext-oob", "CVE-2023-42115", "medium",
                          "Exim — OOB write az EXTERNAL authenticatorban (RCE)",
                          "Exim — OOB write in the EXTERNAL authenticator (RCE)",
                          f"Exim {vs} (SMTP banner, {port}. port) — sebezhető < 4.96.1, csak ha az EXTERNAL "
                          "authenticator aktív; a disztró-backport verzióemelés nélkül is javíthatta (ellenőrizd)",
                          f"Exim {vs} (SMTP banner, port {port}) — vulnerable < 4.96.1, only if the EXTERNAL "
                          "authenticator is enabled; distro backports may fix without a version bump (verify)", "version"))


_BANNER_PRODUCTS = (   # (regex a szolgáltatás-bannerre, vendor, product) – a vulndb-illesztéshez
    (re.compile(r"OpenSSH[_/](\d+\.\d+(?:p\d+)?)", re.I), "openbsd", "openssh"),
    (re.compile(r"\bExim\s+(\d+\.\d+(?:\.\d+)?)", re.I), "exim", "exim"),
)


def banner_cves(ports: list, prods: list | None = None) -> list:
    """C) Nem-webes, banner-alapú ismert CVE-k (method=version). Az aktív fázis szolgáltatás-bannereiből
    (SSH/SMTP) olvassa a verziót → ismert, internetről vizsgálható CVE. Banner-grab only, NEM kihasználás."""
    out: list = []
    for p in ports or []:
        b = p.get("banner")
        if not b:
            continue
        try:
            _banner_findings_one(b, p.get("port") or 0, out)
            for rx, vendor, product in _BANNER_PRODUCTS:
                m = rx.search(b)
                if m:
                    _prod(prods, vendor, product, m.group(1), b, "version",
                          f"banner :{p.get('port') or 0}")
        except Exception:  # noqa: BLE001
            pass
    return out


# ---------------- Hibrid: vulndb-illesztés + kézi szabályok tartaléknak ----------------
# A felismerők (fent) a kézi leleteken túl (vendor, product, version)-t is adnak (`Product`); ezeket a letöltött
# vulndb ellen illesztjük (`cvedb.match`). A kézi szabályok tartalékok: (1) ha nincs letöltött vulndb, mind marad;
# (2) a jelenlét-alapú, verzió nélküli leletek (`PRESENCE_IDS`, illetve CVE nélküli „észlelve” jelzések) maradnak;
# (3) a verzió-alapú kézi lelet akkor esik ki, ha a vulndb-ben van CPE-sor a CVE-jére a ténylegesen illesztett
# termék(ek)re (akkor a vulndb dönt); NVD-résnél (friss, még CPE nélküli CVE) vagy nem illesztett terméknél (pl.
# SharePoint-build) marad. Ugyanaz a CVE egyszer szerepel, a vulndb-találat az elsődleges.
PRESENCE_IDS = {"erlang-ssh-rce", "ivanti-ics-104935", "netscaler-88771", "fortimail-104286", "java4shell-hint",
                "drupal-installer-132165", "exchange-owa-145693", "vcenter-123890", "geoserver-120705",
                "expressway-76466", "micollab-awv", "roller-129448", "hfs-61500", "xo-133469", "monai-133968", "axis-90436",
                "sap-ep-42884", "nemesiis-142748", "f5-apm-145717", "cisco-esa-131530", "forti-mgmt-exposed"}

# Kívülről nem látható feltételhez kötött CVE-k (a kézi szabályok tudása): a vulndb-találat súlyossága legfeljebb
# ennyi, és a bizonyíték kimondja a feltételt. (max_severity vagy None, HU, EN)
CAVEATS = {
    "CVE-2024-4577": ("high", "csak Windows + PHP-CGI esetén kihasználható", "exploitable only on Windows + PHP-CGI"),
    "CVE-2021-40438": (None, "csak mod_proxy esetén", "only if mod_proxy is used"),
    "CVE-2026-119618": ("high", "csak ha mod_http2 + h2/h2c engedélyezett", "only if mod_http2 + h2/h2c is enabled"),
    "CVE-2026-90436": ("high", "csak ha a Remote API (XML-RPC/SOAP) be van kapcsolva",
                       "only if the Remote API (XML-RPC/SOAP) is enabled"),
    "CVE-2024-6387": ("medium", "glibc-Linux; a disztró-backport verzióemelés nélkül is javíthatta",
                      "glibc Linux; distro backports may fix it without a version bump"),
    "CVE-2023-42115": ("medium", "csak ha az EXTERNAL authenticator aktív", "only if the EXTERNAL authenticator is enabled"),
    "CVE-2026-123158": ("low", "CSAK Linux + musl libc + PAM nélkül érintett (jellemzően Alpine)",
                        "affected ONLY on Linux + musl libc without PAM (typically Alpine)"),
    "CVE-2026-70279": ("medium", "az OWA asset-útvonal build-je elmaradhat a valódi buildtől – ellenőrizd az Exchange-ben (Get-ExchangeServer)",
                       "the OWA asset-path build can lag the real build – verify on the Exchange server (Get-ExchangeServer)"),
    "CVE-2023-49105": ("high", "kihasználhatóság konfigfüggő (nincs beállított signing key)",
                       "exploitability config-dependent (unset signing key)"),
}
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _ids(f: dict) -> set[str]:
    return {m.upper() for m in _CVE_RE.findall(str(f.get("cve") or ""))}


def _caveat(f: dict) -> None:
    c = CAVEATS.get(f["cve"])
    if not c:
        return
    cap, hu, en = c
    if cap and _RANK.get(f["severity"], 0) > _RANK[cap]:
        f["severity"] = cap
    f["evidence"] += f" – {hu}"
    f["evidence_en"] += f" – {en}"


def combine(manual: list[dict], prods: list) -> list[dict]:
    """A kézi leletek és a felismert termékek vulndb-illesztésének összefésülése (lásd fent). Hálózatot nem használ."""
    if not cvedb.available():
        return manual
    hits, seen = [], set()
    for p in dict.fromkeys(prods or []):
        try:
            found = cvedb.match(p.vendor, p.product, p.version, p.banner, p.method, p.source)
        except Exception:  # noqa: BLE001 – sérült/zárolt vulndb: a kézi leletek maradnak
            return manual
        for f in found:
            if f["cve"] in seen:
                continue
            seen.add(f["cve"])
            _caveat(f)
            hits.append(f)
    try:
        known = cvedb.known({c for f in manual for c in _ids(f)}, {(p.vendor, p.product) for p in prods or []}) | seen
    except Exception:  # noqa: BLE001
        known = seen
    keep = []
    for f in manual:
        ids = _ids(f)
        if ids and ids <= (seen if f.get("id") in PRESENCE_IDS else known):
            continue
        keep.append(f)
    return hits + keep
