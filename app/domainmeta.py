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


# ---------------- CAA szemantika + DANE/TLSA ----------------
# CAA-domain → a tanúsítványban látható kibocsátó-névrészek (kisbetűsen); ismeretlen CAA-domainről nem döntünk
CA_NAMES = {
    "letsencrypt.org": ("let's encrypt", "isrg"), "digicert.com": ("digicert", "geotrust", "thawte", "rapidssl", "symantec"),
    "sectigo.com": ("sectigo", "comodo", "usertrust"), "comodoca.com": ("sectigo", "comodo", "usertrust"),
    "pki.goog": ("google trust services", "gts"), "amazon.com": ("amazon",), "amazonaws.com": ("amazon",),
    "amazontrust.com": ("amazon",), "awstrust.com": ("amazon",), "globalsign.com": ("globalsign",),
    "godaddy.com": ("go daddy", "godaddy"), "ssl.com": ("ssl.com",), "zerossl.com": ("zerossl",),
    "buypass.com": ("buypass",), "microsoft.com": ("microsoft",), "entrust.net": ("entrust",),
    "certum.pl": ("certum", "unizeto"), "harica.gr": ("harica",), "actalis.it": ("actalis",),
}


def parse_caa(recs: list[str]) -> dict:
    """A `tag érték` sorokból: issue / issuewild (CA-domainek, `;` = senki), iodef, ismeretlen tagek."""
    out = {"issue": [], "issuewild": [], "iodef": [], "other": []}
    for r in recs or []:
        tag, _, val = r.partition(" ")
        tag, val = tag.lower(), val.strip().strip('"')
        if tag in ("issue", "issuewild"):
            out[tag].append(val.split(";", 1)[0].strip().lower())   # a paraméterek (accounturi=…) nem kellenek
        elif tag == "iodef":
            out["iodef"].append(val)
        else:
            out["other"].append(tag)
    return out


def issuer_matches(caa_domains: list[str], issuer: str) -> bool | None:
    """True/False, ha minden listázott CA-domain ismert; None, ha nem eldönthető."""
    iss = issuer.lower()
    known = [d for d in caa_domains if d]
    if not known:
        return False
    unknown = False
    for d in known:
        names = CA_NAMES.get(d)
        if names is None:
            unknown = True
        elif any(n in iss for n in names):
            return True
    return None if unknown else False


def caa_items(c: dict | None, issuer: str | None) -> list[dict]:
    A = "caa"
    if not c or not (c["issue"] or c["issuewild"] or c["iodef"]):
        return [_it(A, "warn", "Nincs CAA-rekord: bármely CA kiadhat tanúsítványt a domainre.",
                    "No CAA record: any CA may issue certificates for the domain.")]
    out = []
    allowed = sorted({d for d in c["issue"] if d})
    if not c["issue"]:
        out.append(_it(A, "info", "Nincs `issue` tag: a tanúsítvány-kibocsátást a CAA nem korlátozza (csak issuewild/iodef van).",
                       "No `issue` tag: CAA does not restrict certificate issuance (only issuewild/iodef present)."))
    elif not allowed:
        out.append(_it(A, "info", "Az `issue` tilt minden CA-t (`;`): a domainre nem adható ki tanúsítvány.",
                       "`issue` forbids every CA (`;`): no certificate may be issued for the domain."))
    else:
        out.append(_it(A, "ok", "Kibocsátásra jogosult CA-k (issue): " + ", ".join(allowed) + ".",
                       "CAs allowed to issue (issue): " + ", ".join(allowed) + "."))
    wild = sorted({d for d in c["issuewild"] if d})
    if c["issuewild"]:
        if not wild:
            out.append(_it(A, "info", "Az `issuewild` tilt minden CA-t: wildcard tanúsítvány nem adható ki.",
                           "`issuewild` forbids every CA: no wildcard certificate may be issued."))
        else:
            out.append(_it(A, "info", "Wildcardra jogosult CA-k (issuewild): " + ", ".join(wild) + ".",
                           "CAs allowed for wildcards (issuewild): " + ", ".join(wild) + "."))
    if c["iodef"]:
        bad = [x for x in c["iodef"] if not re.match(r"^(mailto:[^@\s]+@\S+|https?://\S+)$", x, re.I)]
        out.append(_it(A, "warn" if bad else "ok", "Az `iodef` " + ("formátuma hibás." if bad else "megadva (jelentési cím)."),
                       "`iodef` " + ("is malformed." if bad else "present (reporting address).")))
    else:
        out.append(_it(A, "info", "Nincs `iodef`: a CA-nak nincs hova jelentenie jogosulatlan kérést.",
                       "No `iodef`: no address for CAs to report unauthorized requests."))
    if issuer:
        m = issuer_matches(allowed, issuer) if c["issue"] else None
        if not c["issue"] or (not allowed):
            pass
        elif m is True:
            out.append(_it(A, "ok", f"A weboldal tanúsítványának kibocsátója ({issuer}) szerepel a CAA-ban.",
                           f"The site certificate issuer ({issuer}) is allowed by CAA."))
        elif m is False:
            out.append(_it(A, "warn", f"A weboldal tanúsítványának kibocsátója ({issuer}) NEM szerepel a CAA-ban (a CAA a kibocsátáskor számít; ellenőrizendő).",
                           f"The site certificate issuer ({issuer}) is NOT in CAA (CAA applies at issuance; verify)."))
        else:
            out.append(_it(A, "info", f"A weboldal kibocsátója: {issuer}; a CAA ismeretlen CA-domaint is tartalmaz, ezért nem dönthető el az egyezés.",
                           f"Site certificate issuer: {issuer}; CAA lists a CA domain we cannot map, so the match is undecidable."))
    return out


def cert_issuer_from_der(der: bytes) -> str | None:
    """A tanúsítvány kibocsátójának O (vagy CN) értéke, stdlib DER-értelmezéssel."""
    from . import pqscan
    try:
        _, o, ln = pqscan._tlv(der, 0)
        tbs = pqscan._children(der[o:o + ln])[0][1]
        elems = pqscan._children(tbs)
        i = 1 if elems and elems[0][0] == 0xA0 else 0
        vals = {}
        for _t, rdn in pqscan._children(elems[i + 2][1]):            # serial, sigalg, ISSUER
            for _t2, atv in pqscan._children(rdn):
                ch = pqscan._children(atv)
                vals[pqscan._oid(ch[0][1])] = ch[1][1].decode("utf-8", "replace")
        return vals.get("2.5.4.10") or vals.get("2.5.4.3")
    except (IndexError, ValueError):
        return None


def _issuer_sync(host: str) -> str | None:
    import socket
    import ssl
    from .engine import scannable
    try:
        ip = next(a[4][0] for a in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM) if scannable(a[4][0], False))
    except (OSError, StopIteration):
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((ip, 443), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    return cert_issuer_from_der(der) if der else None


async def site_issuer(domain: str) -> str | None:
    """A weboldal tényleges kibocsátója: egyetlen TLS-kapcsolat az apexre (tartalék: www). Hibánál None."""
    import os
    if os.getenv("RECON_DOMAINMETA_NET") == "0":
        return None
    for h in (domain, f"www.{domain}"):
        iss = await asyncio.to_thread(_issuer_sync, h)
        if iss:
            return iss
    return None


# DANE (RFC 7672): az SMTP-hez a 2 (DANE-TA) és 3 (DANE-EE) használat ajánlott
_TLSA_LEN = {1: 64, 2: 128}
MAX_DANE_MX = 5


def dane_items(res: dict[str, list[str]], has_mx: bool, dnssec: bool | None, domain: str) -> list[dict]:
    """res: MX-host → TLSA-rekordok (`u s m hex`)."""
    from . import psl
    A = "dane"
    if not has_mx:
        return []
    have = {h: r for h, r in res.items() if r}
    if not have:
        return [_it(A, "info", "Nincs DANE/TLSA az MX-hostokon (_25._tcp): a bejövő levelek TLS-e nem kötött tanúsítványhoz.",
                    "No DANE/TLSA on the MX hosts (_25._tcp): inbound mail TLS is not pinned to a certificate.")]
    out = []
    for h, recs in have.items():
        out.append(_it(A, "ok", f"{h}: TLSA-rekord van ({len(recs)} db).", f"{h}: TLSA record present ({len(recs)})."))
        for r in recs:
            p = r.split()
            if len(p) < 4 or not all(x.isdigit() for x in p[:3]):
                out.append(_it(A, "warn", f"{h}: értelmezhetetlen TLSA-rekord.", f"{h}: unparseable TLSA record."))
                continue
            u, sel, m = int(p[0]), int(p[1]), int(p[2])
            if u in (0, 1):
                out.append(_it(A, "warn", f"{h}: TLSA-használat {u} (PKIX); SMTP-hez a 2 vagy 3 ajánlott (RFC 7672).",
                               f"{h}: TLSA usage {u} (PKIX); RFC 7672 recommends 2 or 3 for SMTP."))
            if sel not in (0, 1) or m not in (0, 1, 2) or (m in _TLSA_LEN and len(p[3]) != _TLSA_LEN[m]):
                out.append(_it(A, "warn", f"{h}: a TLSA selector/matching type vagy a hash hossza hibás.",
                               f"{h}: TLSA selector/matching type or hash length is invalid."))
        if dnssec is False and psl.registrable(h) == psl.registrable(domain):
            out.append(_it(A, "warn", f"{h}: a TLSA DNSSEC nélkül nem hitelesíthető (a domainnek nincs DS-rekordja).",
                           f"{h}: TLSA cannot be authenticated without DNSSEC (the domain has no DS record)."))
    return out


# ---------------- SaaS-bérlő jelek (csak tény: melyik szolgáltatás látszik) ----------------
LOGIN_LABELS = ("login", "sso", "auth", "id", "accounts", "idp", "signin")
_M365_MX = re.compile(r"\.mail\.protection\.outlook\.com\.?$", re.I)
_GOOGLE_MX = re.compile(r"(^|\.)(aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)\.?$", re.I)
_OKTA = re.compile(r"\.(okta|oktapreview|okta-emea)\.com\.?$", re.I)
_AUTH0 = re.compile(r"\.auth0\.com\.?$", re.I)
_TENANT = re.compile(r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/", re.I)


def saas_items(s: dict) -> list[dict]:
    A = "saas"
    out = []
    m = s.get("m365")
    if m:
        how = ", ".join(m["signals"])
        tail_hu = f" Névtér: {m['namespace']}." if m.get("namespace") else ""
        tail_en = f" Namespace: {m['namespace']}." if m.get("namespace") else ""
        tid = m.get("tenant_id")
        out.append(_it(A, "info", f"Microsoft 365 / Entra látszik ({how}).{tail_hu}" + (f" Tenant-azonosító: {tid}." if tid else ""),
                       f"Microsoft 365 / Entra is visible ({how}).{tail_en}" + (f" Tenant ID: {tid}." if tid else "")))
    g = s.get("google")
    if g:
        how = ", ".join(g["signals"])
        if g.get("mx"):
            out.append(_it(A, "info", f"Google Workspace látszik ({how}).", f"Google Workspace is visible ({how})."))
        else:
            out.append(_it(A, "info", f"Google-szolgáltatás tulajdonjog-igazolása ({how}); ez nem feltétlenül Workspace (Search Console is használja).",
                           f"Google service ownership verification ({how}); not necessarily Workspace (Search Console uses it too)."))
    for key, name in (("okta", "Okta"), ("auth0", "Auth0")):
        o = s.get(key)
        if o:
            how = ", ".join(o["signals"])
            out.append(_it(A, "info", f"{name} látszik ({how}).", f"{name} is visible ({how})."))
    if not out:
        out.append(_it(A, "info", "Nem látszik Microsoft 365, Google Workspace, Okta vagy Auth0 jel a nyilvános DNS-ben / metaadatban.",
                       "No Microsoft 365, Google Workspace, Okta or Auth0 signal in public DNS / metadata."))
    return out


async def saas_signals(domain: str, q, mx: list[str], txt: list[str] | None = None, fetch=None) -> dict:
    """DNS (MX, TXT, autodiscover/login CNAME) + legfeljebb két nyilvános, hitelesítés nélküli Microsoft-GET (csak ha DNS-jel van).
    q(name, type) → rekordlista."""
    import json
    mxh = [m.split()[-1] for m in (mx or []) if m.split()]
    txt = txt if txt is not None else await q(domain, "TXT")
    names = ["autodiscover", *LOGIN_LABELS]
    cn = dict(zip(names, await asyncio.gather(*(q(f"{n}.{domain}", "CNAME") for n in names))))
    oktaver = await q(f"_oktaverification.{domain}", "TXT")
    out: dict = {}
    sig = []
    if any(_M365_MX.search(h) for h in mxh):
        sig.append("MX: *.mail.protection.outlook.com")
    if any(re.search(r"autodiscover\.outlook\.com\.?$", c, re.I) for c in cn["autodiscover"]):
        sig.append("autodiscover CNAME")
    if any(t.startswith("MS=ms") for t in txt):
        sig.append("TXT MS=…")
    if sig:
        out["m365"] = {"signals": sig}
    # a Microsoft-végpontok akkor is megkérdezhetők, ha a levelezés nem Microsoftnál van (Entra külön is lehet): egy realm-GET
    f = fetch
    try:
        if f is None:
            f = _default_fetch
        st, body, _ = await f(f"https://login.microsoftonline.com/getuserrealm.srf?login=user@{domain}&json=1")
        if st == 200:
            j = json.loads(body)
            ns = j.get("NameSpaceType")
            if ns in ("Managed", "Federated"):
                m = out.setdefault("m365", {"signals": []})
                m["signals"].append("getuserrealm: " + ns)
                m["namespace"] = ns
                if ns == "Federated" and j.get("AuthURL"):
                    m["federation_host"] = re.sub(r"^https?://([^/]+).*$", r"\1", str(j["AuthURL"]))[:100]
                st2, b2, _ = await f(f"https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration")
                if st2 == 200:
                    mt = _TENANT.search(b2)
                    if mt:
                        m["tenant_id"] = mt.group(1).lower()
                        m["signals"].append("OpenID configuration")
    except Exception:  # noqa: BLE001
        pass
    gs = []
    if any(_GOOGLE_MX.search(h) for h in mxh):
        gs.append("MX: Google")
    if any(t.startswith("google-site-verification=") for t in txt):
        gs.append("TXT google-site-verification")
    if gs:
        out["google"] = {"signals": gs, "mx": any(x.startswith("MX") for x in gs)}
    for key, rx, txtsig in (("okta", _OKTA, bool(oktaver)), ("auth0", _AUTH0, False)):
        sg = [f"{n}.{domain} CNAME → {c.rstrip('.')}" for n, cs in cn.items() for c in cs if rx.search(c)][:3]
        if txtsig:
            sg.append("TXT _oktaverification")
        if sg:
            out[key] = {"signals": sg}
    return out


# ---------------- összefogás ----------------
async def analyze(domain: str, q, *, mx: list[str] | None = None, caa: list[str] | None = None, fetch=None,
                  rdap_fetch=None, dnssec: bool | None = None, issuer: str | None = None, saas_fetch=None, **_) -> dict:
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
    try:
        c = parse_caa(caa or []) if caa else None
        iss = issuer if issuer is not None else (await site_issuer(domain) if c and c["issue"] else None)
        items += caa_items(c, iss)
        out["caa"] = {**(c or {}), "site_issuer": iss}
    except Exception:  # noqa: BLE001
        pass
    try:
        hosts = [h.split()[-1].rstrip(".").lower() for h in (mx or []) if h.split()[-1] not in ("", ".")][:MAX_DANE_MX]

        async def tl(h):
            return h, (await q(f"_25._tcp.{h}", "TLSA")) if q else []
        res = dict(await asyncio.gather(*(tl(h) for h in hosts))) if hosts else {}
        items += dane_items(res, bool(hosts), dnssec, domain)
        out["dane"] = {h: r for h, r in res.items()}
    except Exception:  # noqa: BLE001
        pass
    try:
        if q is not None:
            sg = await saas_signals(domain, q, mx or [], fetch=saas_fetch)
            items += saas_items(sg)
            out["saas"] = sg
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
    return await analyze(domain, q, mx=mx, caa=caa, dnssec=bool(await q(domain, "DS")))
