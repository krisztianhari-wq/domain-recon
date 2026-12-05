"""Domain-szintű metaadatok, kulcs nélkül és kíméletesen (néhány DNS-lekérdezés + pár GET, bejelentkezés nélkül):
security.txt (RFC 9116), regisztráció (RDAP), CAA/DANE, SaaS-bérlő jelek.

Az eredmény `posture["meta"]` = {"v": 1, "items": [{id, level, hu, en}], "security_txt": …, "registration": …,
"caa": …, "dane": …, "saas": …}. level: ok | warn | bad | info. A régi mezők (`caa`, `mx`, …) változatlanok.
Csak tényt jelez; sérülékenységet nem állít, és semmit nem kihasznál.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone

HTTP_TIMEOUT = 8.0
MAX_BYTES = 65536

AREAS = ("sectxt", "registration", "caa", "dane", "saas")
_RANK = {"ok": 0, "info": 1, "warn": 2, "bad": 3}


def worst(levels) -> str:
    lv = [x for x in levels if x in _RANK]
    return max(lv, key=_RANK.get) if lv else "info"


def _it(area: str, level: str, hu: str, en: str) -> dict:
    return {"id": area, "level": level, "hu": hu, "en": en}


# ---------------- security.txt (RFC 9116) ----------------
SEC_PATHS = ("/.well-known/security.txt", "/security.txt")
_URI = re.compile(r"^(mailto:[^@\s]+@[^@\s]+|https?://\S+|tel:\+?[\d\s().-]+)$", re.I)
_ENC_OK = re.compile(r"^(https://\S+|dns:\S+|openpgp4fpr:[0-9a-f]+)$", re.I)


def parse_security_txt(text: str) -> dict:
    """Mezők (kisbetűs név → értéklista), aláírás-jelzés. Megjegyzés (#) és üres sor kimarad."""
    signed = "-----BEGIN PGP SIGNED MESSAGE-----" in text
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-----") or line.lower().startswith("hash:"):
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if re.fullmatch(r"[a-z][a-z0-9-]*", k):
            fields.setdefault(k, []).append(v.strip())
    return {"fields": fields, "signed": signed,
            "sig_block": "-----BEGIN PGP SIGNATURE-----" in text}


def _parse_expires(v: str):
    try:
        dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def sectxt_items(label: str, res: dict, now: datetime | None = None) -> list[dict]:
    """Egy host értékelése. res: {found, url, https, location, parsed, status}."""
    A = "sectxt"
    now = now or datetime.now(timezone.utc)
    if not res.get("found"):
        return [_it(A, "info", f"{label}: nincs security.txt (/.well-known/security.txt, tartalék: /security.txt).",
                    f"{label}: no security.txt (/.well-known/security.txt, fallback /security.txt).")]
    out = []
    f = res["parsed"]["fields"]
    if not res.get("https"):
        out.append(_it(A, "bad", f"{label}: a security.txt csak titkosítatlan HTTP-n érhető el (az RFC 9116 HTTPS-t kér).",
                       f"{label}: security.txt is served over plain HTTP only (RFC 9116 requires HTTPS)."))
    if res.get("location") == "root":
        out.append(_it(A, "info", f"{label}: csak a gyökérben van (/security.txt); az elsődleges hely a /.well-known/.",
                       f"{label}: only at the root (/security.txt); the primary location is /.well-known/."))
    contacts = f.get("contact", [])
    if not contacts:
        out.append(_it(A, "bad", f"{label}: nincs Contact mező (kötelező).", f"{label}: no Contact field (required)."))
    else:
        badc = [c for c in contacts if not _URI.match(c)]
        if badc:
            out.append(_it(A, "warn", f"{label}: a Contact nem mailto:/https:/tel: URI.",
                           f"{label}: Contact is not a mailto:/https:/tel: URI."))
        else:
            out.append(_it(A, "ok", f"{label}: Contact megadva ({len(contacts)} db).", f"{label}: Contact present ({len(contacts)})."))
    exp = f.get("expires", [])
    if not exp:
        out.append(_it(A, "bad", f"{label}: nincs Expires mező (kötelező).", f"{label}: no Expires field (required)."))
    else:
        dt = _parse_expires(exp[0])
        if dt is None:
            out.append(_it(A, "warn", f"{label}: az Expires nem értelmezhető ISO 8601 dátum.", f"{label}: Expires is not a valid ISO 8601 date."))
        elif dt < now:
            out.append(_it(A, "bad", f"{label}: az Expires lejárt ({dt.date()}), a fájl elavult.",
                           f"{label}: Expires has passed ({dt.date()}); the file is stale."))
        elif (dt - now).days > 366:
            out.append(_it(A, "warn", f"{label}: az Expires több mint egy év múlva van ({dt.date()}); az RFC legfeljebb egy évet javasol.",
                           f"{label}: Expires is more than a year ahead ({dt.date()}); the RFC recommends at most one year."))
        else:
            out.append(_it(A, "ok", f"{label}: Expires érvényes ({dt.date()}).", f"{label}: Expires is valid ({dt.date()})."))
    pol, enc = f.get("policy", []), f.get("encryption", [])
    out.append(_it(A, "ok" if pol else "info", f"{label}: Policy " + ("megadva." if pol else "nincs (ajánlott)."),
                   f"{label}: Policy " + ("present." if pol else "absent (recommended).")))
    if enc:
        if any(not _ENC_OK.match(e) for e in enc):
            out.append(_it(A, "warn", f"{label}: az Encryption nem https:/dns:/openpgp4fpr: URI.",
                           f"{label}: Encryption is not an https:/dns:/openpgp4fpr: URI."))
        else:
            out.append(_it(A, "ok", f"{label}: Encryption megadva.", f"{label}: Encryption present."))
    else:
        out.append(_it(A, "info", f"{label}: Encryption nincs (opcionális).", f"{label}: Encryption absent (optional)."))
    if res["parsed"]["signed"] and res["parsed"]["sig_block"]:
        out.append(_it(A, "info", f"{label}: PGP-aláírt (az aláírást nem ellenőrizzük).", f"{label}: PGP-signed (signature not verified)."))
    elif res["parsed"]["signed"]:
        out.append(_it(A, "warn", f"{label}: PGP-fejléc van, de az aláírás-blokk hiányzik.", f"{label}: PGP header present but the signature block is missing."))
    else:
        out.append(_it(A, "info", f"{label}: nem aláírt (az aláírás ajánlott, nem kötelező).", f"{label}: not signed (recommended, not required)."))
    return out


async def _default_fetch(url: str, accept: str | None = None, max_bytes: int = MAX_BYTES):
    """(status, text, final_url) – kötött, SSRF-védett kliens, méret- és időkorláttal; átirányítást kövess, a kapcsolatok IP-je ellenőrzött."""
    import os
    from . import pin
    from .engine import scannable
    if os.getenv("RECON_DOMAINMETA_NET") == "0":     # a tesztek nem hívhatnak külső szolgáltatást
        raise OSError("disabled")
    async with pin.pinned_client(lambda ip: scannable(ip, False), headers={"User-Agent": "domain-recon-meta", **({"Accept": accept} if accept else {})},
                                 timeout=HTTP_TIMEOUT, follow_redirects=True, verify=True) as c:
        c.max_redirects = 3
        async with c.stream("GET", url) as r:
            buf = b""
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > max_bytes:
                    break
            return r.status_code, buf[:max_bytes].decode("utf-8", "replace"), str(r.url)


async def fetch_security_txt(host: str, fetch=None) -> dict:
    """Egy hostra: HTTPS /.well-known, majd HTTPS /security.txt, végül sima HTTP /.well-known (csak jelzésnek)."""
    fetch = fetch or _default_fetch
    tries = [(f"https://{host}{p}", "well-known" if "well-known" in p else "root") for p in SEC_PATHS]
    tries.append((f"http://{host}{SEC_PATHS[0]}", "well-known"))
    for url, loc in tries:
        try:
            status, text, final = await fetch(url)
        except Exception:  # noqa: BLE001
            continue
        low = text.lstrip()[:300].lower()
        if status == 200 and "contact:" in text.lower() and not low.startswith(("<!doctype", "<html")):
            return {"found": True, "url": final or url, "https": (final or url).startswith("https://"), "location": loc,
                    "parsed": parse_security_txt(text), "status": status}
    return {"found": False}


async def security_txt(domain: str, fetch=None) -> tuple[list[dict], dict]:
    """Az apexen és a www-n (egy lekérés-sorozat hostonként)."""
    hosts = [domain, f"www.{domain}"]
    results = await asyncio.gather(*(fetch_security_txt(h, fetch) for h in hosts))
    items, det = [], {}
    for h, r in zip(hosts, results):
        items += sectxt_items(h, r)
        if r.get("found"):
            f = r["parsed"]["fields"]
            det[h] = {"url": r["url"], "https": r["https"], "contact": f.get("contact", [])[:5], "expires": (f.get("expires") or [None])[0],
                      "policy": f.get("policy", [])[:2], "encryption": f.get("encryption", [])[:2], "signed": r["parsed"]["signed"]}
        else:
            det[h] = None
    # ha az apexen és a www-n is azonos (vagy az egyik hiányzik), a hiányzó sor zaj: csak akkor hagyjuk el, ha a másik megvan
    if det[hosts[0]] and not det[hosts[1]]:
        items = [i for i in items if not i["hu"].startswith(f"{hosts[1]}: nincs security.txt")]
    return items, det


# ---------------- regisztráció (RDAP) ----------------
EXPIRY_WARN_DAYS = 60
RDAP_BASE = "https://rdap.org/domain/"
RDAP_MAX_BYTES = 262144


def parse_rdap(data: dict) -> dict:
    """Az RDAP-JSON-ból a megjelenítendő mezők (dátumok ISO-szövegként)."""
    ev = {}
    for e in data.get("events") or []:
        a, d = str(e.get("eventAction") or "").lower(), e.get("eventDate")
        if d and a not in ev:
            ev[a] = d
    registrar = None
    for ent in data.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            for v in (ent.get("vcardArray") or [[], []])[1]:
                if v and v[0] == "fn":
                    registrar = v[3]
    ns = sorted({str(n.get("ldhName") or "").lower().rstrip(".") for n in data.get("nameservers") or [] if n.get("ldhName")})
    return {"expires": ev.get("expiration") or ev.get("registration expiration"), "registered": ev.get("registration"),
            "changed": ev.get("last changed"), "registrar": registrar,
            "status": [str(x) for x in (data.get("status") or [])], "ns": ns}


async def rdap(domain: str, fetch=None) -> dict:
    """{available: bool, error?, …parse_rdap}. A nem támogatott TLD (404) = nem elérhető, nem hiba."""
    import json
    from . import psl
    reg = psl.registrable(domain)
    try:
        if fetch:
            status, text, _ = await fetch(RDAP_BASE + reg)
        else:
            status, text, _ = await _default_fetch(RDAP_BASE + reg, "application/rdap+json", RDAP_MAX_BYTES)
    except Exception as e:  # noqa: BLE001
        return {"available": False, "error": type(e).__name__, "domain": reg}
    if status in (404, 400, 501):
        return {"available": False, "domain": reg}
    if status != 200:
        return {"available": False, "error": f"HTTP {status}", "domain": reg}
    try:
        data = json.loads(text)
    except ValueError:
        return {"available": False, "error": "invalid JSON", "domain": reg}
    return {"available": True, "domain": reg, **parse_rdap(data)}


def _rdap_date(s):
    return _parse_expires(s) if s else None


def registration_items(r: dict, now: datetime | None = None) -> list[dict]:
    A = "registration"
    now = now or datetime.now(timezone.utc)
    if not r.get("available"):
        if r.get("error"):
            return [_it(A, "info", f"RDAP-lekérdezés sikertelen ({r['error']}); ez nem bizonyíték semmire.",
                        f"RDAP lookup failed ({r['error']}); this proves nothing.")]
        return [_it(A, "info", f"Nincs RDAP-adat a(z) {r.get('domain', '')} TLD-jéhez (nem elérhető, nem hiba).",
                    f"No RDAP data for the TLD of {r.get('domain', '')} (not available, not an error).")]
    out = []
    exp = _rdap_date(r.get("expires"))
    if exp is None:
        out.append(_it(A, "info", "Az RDAP nem közöl lejárati dátumot.", "RDAP gives no expiry date."))
    else:
        days = (exp - now).days
        if days < 0:
            out.append(_it(A, "bad", f"A domain lejárt ({exp.date()}).", f"The domain has expired ({exp.date()})."))
        elif days <= EXPIRY_WARN_DAYS:
            out.append(_it(A, "warn", f"A domain {days} nap múlva lejár ({exp.date()}).", f"The domain expires in {days} days ({exp.date()})."))
        else:
            out.append(_it(A, "ok", f"Lejárat: {exp.date()} ({days} nap).", f"Expires {exp.date()} ({days} days)."))
    if r.get("registrar"):
        out.append(_it(A, "info", f"Regisztrátor: {r['registrar']}.", f"Registrar: {r['registrar']}."))
    st = r.get("status") or []
    if st:
        out.append(_it(A, "info", "Státuszok: " + ", ".join(st) + ".", "Status codes: " + ", ".join(st) + "."))
        low = {x.lower().replace(" ", "") for x in st}
        if not low & {"clienttransferprohibited", "servertransferprohibited"}:
            out.append(_it(A, "warn", "Nincs transfer-zár (clientTransferProhibited / serverTransferProhibited).",
                           "No transfer lock (clientTransferProhibited / serverTransferProhibited)."))
    if r.get("ns"):
        out.append(_it(A, "info", "Névszerverek (RDAP): " + ", ".join(r["ns"][:8]) + ".", "Name servers (RDAP): " + ", ".join(r["ns"][:8]) + "."))
    return out


# ---------------- összefogás ----------------
async def analyze(domain: str, q, *, mx: list[str] | None = None, caa: list[str] | None = None, fetch=None,
                  rdap_fetch=None, **_) -> dict:
    items: list[dict] = []
    out: dict = {"v": 1}
    try:
        i, d = await security_txt(domain, fetch)
        items += i
        out["security_txt"] = d
    except Exception:  # noqa: BLE001
        pass
    try:
        r = await rdap(domain, rdap_fetch)
        items += registration_items(r)
        out["registration"] = r
    except Exception:  # noqa: BLE001
        pass
    out["items"] = items
    return out


def view(p: dict | None) -> dict:
    """area → {level, items} a megjelenítéshez (régi scannél üres)."""
    items = ((p or {}).get("meta") or {}).get("items") or []
    out: dict = {}
    for a in AREAS:
        its = [i for i in items if i["id"] == a]
        if its:
            out[a] = {"level": worst(i["level"] for i in its), "items": its}
    return out


async def run(domain: str) -> dict:
    """Önállóan (az AI-eszköznek): a szükséges MX/CAA-t maga kérdezi le, a teljes posture nélkül."""
    from . import netchecks as nc

    async def q(name, qt):
        return (await nc.dns_query(name, qt))[1]
    mx, caa = await asyncio.gather(q(domain, "MX"), q(domain, "CAA"))
    return await analyze(domain, q, mx=mx, caa=caa)
