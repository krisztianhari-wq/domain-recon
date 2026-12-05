"""E-mail- és DNS-posture tartalmi elemzése (nem csak „van-e rekord”): SPF (lánc, 10 lookup), DMARC (kikényszerítés,
külső rua jogosultság), DKIM (kulcstípus/-méret), MTA-STS (policy-fájl + MX-fedés), TLS-RPT, DNSSEC törött lánc.

Az eredmény `posture["mail"]` = {"v": 1, "items": [{id, level, hu, en}], "spf": {...}, "dmarc": {...}, "dkim": [...],
"mta_sts": {...}, "tls_rpt": {...}}. level: ok | warn | bad | info. Minden lekérdezés csak DNS + egy GET a
MTA-STS policy-fájlra (kötött, SSRF-védett kliens, méret- és időkorláttal). Soha nem hív SMTP-t, nem hamisít levelet.
"""
from __future__ import annotations

import base64
import re

from . import psl

SPF_MAX_LOOKUPS = 10        # RFC 7208 4.6.4
SPF_MAX_DEPTH = 10
SPF_MAX_QUERIES = 40        # kemény korlát a bejáráson
POLICY_MAX_BYTES = 65536
POLICY_TIMEOUT = 8.0
MAX_EXT_RUA = 5
_EMAIL = re.compile(r"^[^@\s,;<>]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$")

AREAS = ("spf", "dmarc", "dkim", "mta_sts", "tls_rpt", "dnssec")
_RANK = {"ok": 0, "info": 1, "warn": 2, "bad": 3}


def worst(levels) -> str:
    lv = [x for x in levels if x in _RANK]
    return max(lv, key=_RANK.get) if lv else "info"


def _it(area: str, level: str, hu: str, en: str) -> dict:
    return {"id": area, "level": level, "hu": hu, "en": en}


# ---------------- SPF ----------------
def is_spf(t: str) -> bool:
    return bool(re.match(r"(?i)^v=spf1(\s|$)", t.strip()))


def spf_terms(rec: str) -> list[dict]:
    out = []
    for tok in rec.split()[1:]:
        if re.match(r"^[A-Za-z][A-Za-z0-9_.-]*=", tok):                       # módosító: redirect=, exp=
            k, v = tok.split("=", 1)
            out.append({"kind": "mod", "name": k.lower(), "value": v})
            continue
        q = "+"
        if tok[0] in "+-~?":
            q, tok = tok[0], tok[1:]
        name = re.split(r"[:/]", tok, maxsplit=1)[0].lower()
        val = tok[len(name) + 1:] if len(tok) > len(name) and tok[len(name)] == ":" else ""
        out.append({"kind": "mech", "q": q, "name": name, "value": val.split("/")[0]})
    return out


async def spf_walk(domain: str, q) -> dict:
    """Az SPF include/redirect láncának bejárása. q(name, type) → rekordlista. Lookup = include, a, mx, ptr, exists,
    redirect (RFC 7208 4.6.4); hurok- (úton lévő név), mélység- és lekérdezés-korlát."""
    res = {"records": [], "lookups": 0, "all": None, "ptr": False, "errors": [], "loop": False,
           "depth": 0, "truncated": False, "chain": []}
    cache: dict[str, list[str]] = {}
    state = {"queries": 0}

    async def txt(name):
        if name in cache:
            return cache[name]
        if state["queries"] >= SPF_MAX_QUERIES:
            res["truncated"] = True
            return None
        state["queries"] += 1
        cache[name] = await q(name, "TXT")
        return cache[name]

    async def rec(name, depth, path, top, effective):
        res["depth"] = max(res["depth"], depth)
        if name in path:
            res["loop"] = True
            res["errors"].append(("loop", name))
            return
        if depth > SPF_MAX_DEPTH:
            res["errors"].append(("depth", name))
            return
        t = await txt(name)
        if t is None:
            return
        recs = [x for x in t if is_spf(x)]
        if top:
            res["records"] = recs
        if not recs:
            if not top:
                res["errors"].append(("nospf", name))
            return
        if len(recs) > 1:
            if not top:
                res["errors"].append(("multi", name))
            return
        if not top:
            res["chain"].append(name)
        terms = spf_terms(recs[0])
        for tm in terms:
            if tm["kind"] == "mech":
                if tm["name"] == "all" and effective and res["all"] is None:
                    res["all"] = tm["q"]
                elif tm["name"] == "ptr":
                    res["ptr"] = True
                    res["lookups"] += 1
                elif tm["name"] in ("a", "mx", "exists"):
                    res["lookups"] += 1
                elif tm["name"] == "include":
                    res["lookups"] += 1
                    if tm["value"]:
                        await rec(tm["value"].lower().rstrip("."), depth + 1, path | {name}, False, False)
        has_all = any(tm["kind"] == "mech" and tm["name"] == "all" for tm in terms)
        red = next((tm for tm in terms if tm["kind"] == "mod" and tm["name"] == "redirect"), None)
        if red and not has_all:
            res["lookups"] += 1
            await rec(red["value"].lower().rstrip("."), depth + 1, path | {name}, False, effective)

    await rec(domain.lower().rstrip("."), 0, frozenset(), True, True)
    return res


_ALL_HU = {"+": "+all (bárkinek engedi a küldést)", "-": "-all (kemény elutasítás)", "~": "~all (softfail)",
           "?": "?all (semleges)"}


def spf_items(spf_walk_res: dict | None, spf_rec: str | None, partial: bool = False) -> list[dict]:
    """Értékelés a bejárás eredményéből. partial=True: régi tárolt scan, csak a rekord szövege van meg (nincs lánc)."""
    A = "spf"
    r = spf_walk_res
    if r is None:
        recs = [spf_rec] if spf_rec else []
    else:
        recs = r["records"]
    if not recs:
        return [_it(A, "bad", "Nincs SPF-rekord: bárki hamisíthatja a domain nevében küldött leveleket.",
                    "No SPF record: anyone can spoof mail from this domain.")]
    if len(recs) > 1:
        return [_it(A, "bad", f"{len(recs)} SPF-rekord van; RFC 7208 szerint ez permerror, az SPF érvénytelen.",
                    f"{len(recs)} SPF records: this is a permerror per RFC 7208, SPF is invalid.")]
    items = []
    terms = spf_terms(recs[0])
    if r is None:
        allq = next((t["q"] for t in terms if t["kind"] == "mech" and t["name"] == "all"), None)
        ptr = any(t["kind"] == "mech" and t["name"] == "ptr" for t in terms)
        has_red = any(t["kind"] == "mod" and t["name"] == "redirect" for t in terms)
    else:
        allq, ptr, has_red = r["all"], r["ptr"], any(t["kind"] == "mod" and t["name"] == "redirect" for t in terms)
    if allq == "+":
        items.append(_it(A, "bad", "Az SPF vége +all: minden küldőt engedélyez, a védelem hatástalan.",
                         "SPF ends in +all: every sender is allowed, the protection is void."))
    elif allq == "?":
        items.append(_it(A, "warn", "Az SPF vége ?all (semleges): nem mond ki elutasítást.",
                         "SPF ends in ?all (neutral): no rejection is expressed."))
    elif allq in ("-", "~"):
        items.append(_it(A, "ok", f"Az SPF zárása {'-all (elutasít)' if allq == '-' else '~all (softfail)'}.",
                         f"SPF ends in {'-all (reject)' if allq == '-' else '~all (softfail)'}."))
    elif allq is None and not has_red:
        items.append(_it(A, "warn", "Az SPF-ből hiányzik az `all` zárás (és nincs redirect).",
                         "SPF has no terminating `all` (and no redirect)."))
    if ptr:
        items.append(_it(A, "warn", "A `ptr` mechanizmus használata elavult (RFC 7208) és lassú.",
                         "The `ptr` mechanism is deprecated (RFC 7208) and slow."))
    if r is not None and not partial:
        n = r["lookups"]
        if n > SPF_MAX_LOOKUPS:
            items.append(_it(A, "bad", f"{n} DNS-lookup az SPF-láncban (max {SPF_MAX_LOOKUPS}): permerror, az SPF nem érvényesül.",
                             f"{n} DNS lookups in the SPF chain (max {SPF_MAX_LOOKUPS}): permerror, SPF is not enforced."))
        elif n >= SPF_MAX_LOOKUPS - 1:
            items.append(_it(A, "warn", f"{n}/{SPF_MAX_LOOKUPS} DNS-lookup: a korlát közelében.",
                             f"{n}/{SPF_MAX_LOOKUPS} DNS lookups: close to the limit."))
        else:
            items.append(_it(A, "ok", f"{n}/{SPF_MAX_LOOKUPS} DNS-lookup az SPF-láncban.",
                             f"{n}/{SPF_MAX_LOOKUPS} DNS lookups in the SPF chain."))
        for kind, name in r["errors"]:
            if kind == "loop":
                items.append(_it(A, "bad", f"Hurok az SPF-láncban ({name}).", f"Loop in the SPF chain ({name})."))
            elif kind == "nospf":
                items.append(_it(A, "bad", f"Az include/redirect cél ({name}) nem tartalmaz SPF-et: permerror.",
                                 f"The include/redirect target ({name}) has no SPF: permerror."))
            elif kind == "multi":
                items.append(_it(A, "bad", f"Az include/redirect célnak ({name}) több SPF-rekordja van: permerror.",
                                 f"The include/redirect target ({name}) has multiple SPF records: permerror."))
            elif kind == "depth":
                items.append(_it(A, "bad", f"Az SPF-lánc túl mély ({name}).", f"The SPF chain is too deep ({name})."))
        if r["truncated"]:
            items.append(_it(A, "info", "A bejárás a lekérdezés-korlát miatt részleges.",
                             "The walk is partial because of the query cap."))
    elif partial:
        items.append(_it(A, "info", "A lookup-szám nem ismert (régi vizsgálat): újraszkenneléssel kapható meg.",
                         "Lookup count unknown (older scan): rescan to get it."))
    return items


# ---------------- DMARC ----------------
def parse_tags(rec: str) -> dict:
    out = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def dmarc_uris(v: str | None) -> list[str]:
    out = []
    for u in (v or "").split(","):
        u = u.strip()
        if not u:
            continue
        out.append(re.sub(r"![0-9]+[kmgtKMGT]?$", "", u))
    return out


def _uri_addr(u: str) -> str | None:
    return u[7:] if u.lower().startswith("mailto:") else None


def dmarc_policy(rec: str) -> dict:
    t = parse_tags(rec)
    try:
        pct = int(t.get("pct", "100"))
    except ValueError:
        pct = None
    p = t.get("p", "").lower() or None
    sp = t.get("sp", "").lower() or None
    state = ("missing_p" if p not in ("none", "quarantine", "reject") else
             "monitor" if p == "none" else
             "partial" if (pct is not None and pct < 100) else "enforced")
    return {"p": p, "sp": sp, "pct": pct, "adkim": (t.get("adkim") or "r").lower(), "aspf": (t.get("aspf") or "r").lower(),
            "rua": dmarc_uris(t.get("rua")), "ruf": dmarc_uris(t.get("ruf")), "state": state}


def dmarc_items(recs: list[str], ext_auth: dict[str, bool] | None = None, domain: str = "") -> tuple[list[dict], dict | None]:
    """recs: a `_dmarc.<domain>` v=DMARC1 rekordjai. ext_auth: külső rua-domain → van-e jogosultsági rekord."""
    A = "dmarc"
    if not recs:
        return [_it(A, "bad", "Nincs DMARC-rekord: a fogadók nem kapnak utasítást a hamisított levelekre.",
                    "No DMARC record: receivers get no instruction for spoofed mail.")], None
    if len(recs) > 1:
        return [_it(A, "bad", f"{len(recs)} DMARC-rekord van: a fogadók figyelmen kívül hagyják.",
                    f"{len(recs)} DMARC records: receivers ignore them.")], None
    pol = dmarc_policy(recs[0])
    items = []
    st = pol["state"]
    if st == "missing_p":
        items.append(_it(A, "bad", "A DMARC-rekordban nincs érvényes p= (none/quarantine/reject).",
                         "The DMARC record has no valid p= (none/quarantine/reject)."))
    elif st == "monitor":
        items.append(_it(A, "warn", "DMARC p=none: csak monitoroz, a hamisított levelet nem tartja vissza.",
                         "DMARC p=none: monitoring only, spoofed mail is not held back."))
    elif st == "partial":
        items.append(_it(A, "warn", f"DMARC p={pol['p']}, de pct={pol['pct']}: csak a levelek egy részére érvényes.",
                         f"DMARC p={pol['p']} but pct={pol['pct']}: applies to only part of the mail."))
    else:
        items.append(_it(A, "ok", f"DMARC kikényszerítve (p={pol['p']}).", f"DMARC enforced (p={pol['p']})."))
    if st in ("partial", "enforced") and pol["sp"] == "none":
        items.append(_it(A, "warn", "Az sp=none miatt az aldomének védtelenek.",
                         "sp=none leaves subdomains unprotected."))
    if pol["pct"] is None:
        items.append(_it(A, "warn", "Érvénytelen pct érték a DMARC-ban.", "Invalid pct value in DMARC."))
    if not pol["rua"]:
        items.append(_it(A, "warn", "Nincs rua: aggregált jelentést senki nem kap, a hatás nem mérhető.",
                         "No rua: nobody receives aggregate reports, the effect cannot be measured."))
    else:
        bad = [u for u in pol["rua"] if not (_uri_addr(u) and _EMAIL.match(_uri_addr(u) or "")) and not u.lower().startswith("https:")]
        if bad:
            items.append(_it(A, "warn", f"Hibás rua cím: {', '.join(bad[:3])}.", f"Malformed rua address: {', '.join(bad[:3])}."))
    for u in pol["rua"] + pol["ruf"]:
        a = _uri_addr(u)
        if not a or not _EMAIL.match(a) or not domain:
            continue
        rd = a.rsplit("@", 1)[1].lower()
        if psl.registrable(rd) == psl.registrable(domain):
            continue
        ok = (ext_auth or {}).get(rd)
        if ok is False:
            items.append(_it(A, "warn", f"Külső jelentés-cím ({rd}) jogosultsági rekordja (_report._dmarc) hiányzik: a jelentések nem érkeznek meg.",
                             f"The external report address ({rd}) has no authorization record (_report._dmarc): reports will not be delivered."))
    items.append(_it(A, "info", f"Igazítás: adkim={pol['adkim']}, aspf={pol['aspf']} ({'szigorú' if 's' in (pol['adkim'], pol['aspf']) else 'laza'}).",
                     f"Alignment: adkim={pol['adkim']}, aspf={pol['aspf']} ({'strict' if 's' in (pol['adkim'], pol['aspf']) else 'relaxed'})."))
    return items, pol


# ---------------- DKIM ----------------
def _der(b: bytes, i: int):
    tag = b[i]
    ln = b[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise ValueError("der")
        ln = int.from_bytes(b[j:j + n], "big")
        j += n
    if j + ln > len(b):
        raise ValueError("der")
    return tag, b[j:j + ln], j + ln


def rsa_bits(der: bytes) -> int | None:
    """SubjectPublicKeyInfo vagy nyers RSAPublicKey DER → a modulus bitszáma (stdlib)."""
    try:
        tag, body, _ = _der(der, 0)
        if tag != 0x30:
            return None
        t1, b1, e1 = _der(body, 0)
        if t1 == 0x30:                                    # SPKI: AlgorithmIdentifier, BIT STRING
            t2, b2, _ = _der(body, e1)
            if t2 != 0x03:
                return None
            tag, body, _ = _der(b2[1:], 0)                # a BIT STRING első bájtja a kitöltés
            if tag != 0x30:
                return None
            t1, b1, e1 = _der(body, 0)
        if t1 != 0x02:
            return None
        n = int.from_bytes(b1, "big")
        return n.bit_length()
    except (ValueError, IndexError):
        return None


def dkim_key(rec: str) -> dict:
    t = parse_tags(rec)
    k = (t.get("k") or "rsa").lower()
    p = re.sub(r"\s+", "", t.get("p", ""))
    out = {"k": k, "revoked": False, "bits": None, "test": "y" in (t.get("t") or "").lower().split(":"), "error": None}
    if not p:
        out["revoked"] = "p" in t
        out["error"] = None if out["revoked"] else "no_p"
        return out
    try:
        raw = base64.b64decode(p + "=" * (-len(p) % 4), validate=False)
    except Exception:  # noqa: BLE001
        out["error"] = "b64"
        return out
    if k == "rsa":
        out["bits"] = rsa_bits(raw)
        if out["bits"] is None:
            out["error"] = "parse"
    elif k == "ed25519":
        out["bits"] = 256 if len(raw) == 32 else None
        if out["bits"] is None:
            out["error"] = "parse"
    return out


def dkim_items(keys: dict[str, str], tried: int) -> tuple[list[dict], list[dict]]:
    """keys: selector → a TXT rekord. A selectorok kitalálhatók → a hiány nem bizonyíték."""
    A = "dkim"
    items, det = [], []
    if not keys:
        return [_it(A, "info", f"Nem találtunk DKIM-selectort a {tried} kitalálható név között; ez NEM bizonyítja a hiányát "
                               f"(a selector tetszőleges név).",
                    f"No DKIM selector found among {tried} guessable names; this does NOT prove there is none "
                    f"(selectors can be any name).")], []
    for sel in sorted(keys):
        k = dkim_key(keys[sel])
        det.append({"selector": sel, **k})
        s = f"`{sel}`"
        if k["revoked"]:
            items.append(_it(A, "warn", f"{s}: üres p= — a kulcs vissza van vonva.", f"{s}: empty p= — the key is revoked."))
        elif k["error"]:
            items.append(_it(A, "warn", f"{s}: a kulcs nem értelmezhető ({k['error']}).", f"{s}: the key cannot be parsed ({k['error']})."))
        elif k["k"] == "rsa":
            b = k["bits"]
            if b < 1024:
                items.append(_it(A, "bad", f"{s}: RSA-{b}, gyenge, törhető kulcs.", f"{s}: RSA-{b}, weak, breakable key."))
            elif b == 1024:
                items.append(_it(A, "warn", f"{s}: RSA-1024; 2048 bitre cserélendő.", f"{s}: RSA-1024; rotate to 2048 bits."))
            else:
                items.append(_it(A, "ok", f"{s}: RSA-{b}.", f"{s}: RSA-{b}."))
        elif k["k"] == "ed25519":
            items.append(_it(A, "ok", f"{s}: Ed25519.", f"{s}: Ed25519."))
        else:
            items.append(_it(A, "info", f"{s}: ismeretlen kulcstípus ({k['k']}).", f"{s}: unknown key type ({k['k']})."))
        if k["test"]:
            items.append(_it(A, "warn", f"{s}: t=y tesztmód — a fogadók nem kötelesek elutasítani.",
                             f"{s}: t=y test mode — receivers need not reject failures."))
    items.append(_it(A, "info", f"Csak a {tried} kitalálható selector lett vizsgálva; egyéb selectorok nem látszanak.",
                     f"Only {tried} guessable selectors were checked; other selectors are not visible."))
    return items, det


# ---------------- MTA-STS / TLS-RPT ----------------
def parse_sts_policy(text: str) -> dict:
    out = {"version": None, "mode": None, "mx": [], "max_age": None}
    for ln in text.splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "version":
            out["version"] = v
        elif k == "mode":
            out["mode"] = v.lower()
        elif k == "mx":
            out["mx"].append(v.lower().rstrip("."))
        elif k == "max_age":
            try:
                out["max_age"] = int(v)
            except ValueError:
                out["max_age"] = -1
    return out


def mx_covered(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        if p.startswith("*."):
            sfx = p[1:]
            if host.endswith(sfx) and "." not in host[: -len(sfx)] and host[: -len(sfx)]:
                return True
        elif p == host:
            return True
    return False


def mx_hosts(mx: list[str]) -> list[str]:
    out = []
    for r in mx:
        p = r.split()
        h = (p[-1] if p else "").lower().rstrip(".")
        if h and h != "":
            out.append(h)
    return out


def sts_items(txt_rec: str | None, policy: dict | None, fetch_err: str | None, mx: list[str]) -> list[dict]:
    A = "mta_sts"
    hosts = mx_hosts(mx)
    if not txt_rec:
        return [_it(A, "warn" if hosts else "info",
                    "Nincs MTA-STS: a bejövő SMTP titkosítása letéríthető (downgrade).",
                    "No MTA-STS: inbound SMTP encryption can be downgraded.")]
    if policy is None:
        return [_it(A, "bad", f"Van MTA-STS TXT, de a policy-fájl nem érhető el ({fetch_err or 'ismeretlen hiba'}): a védelem nem működik.",
                    f"MTA-STS TXT exists but the policy file is unreachable ({fetch_err or 'unknown error'}): the protection does not work.")]
    items = []
    if policy["version"] != "STSv1":
        items.append(_it(A, "bad", "A policy `version` nem STSv1.", "The policy `version` is not STSv1."))
    m = policy["mode"]
    if m == "enforce":
        items.append(_it(A, "ok", "MTA-STS mode=enforce.", "MTA-STS mode=enforce."))
    elif m == "testing":
        items.append(_it(A, "warn", "MTA-STS mode=testing: csak jelent, nem utasít el.", "MTA-STS mode=testing: reports only, does not reject."))
    elif m == "none":
        items.append(_it(A, "warn", "MTA-STS mode=none: a policy ki van kapcsolva.", "MTA-STS mode=none: the policy is switched off."))
    else:
        items.append(_it(A, "bad", f"Érvénytelen MTA-STS mode ({m}).", f"Invalid MTA-STS mode ({m})."))
    ma = policy["max_age"]
    if ma is None or ma < 0:
        items.append(_it(A, "bad", "Hiányzó vagy hibás max_age.", "Missing or invalid max_age."))
    elif ma < 86400:
        items.append(_it(A, "warn", f"max_age={ma} s (<1 nap): túl rövid a védelemhez.", f"max_age={ma} s (<1 day): too short to protect."))
    if m != "none":
        if not policy["mx"]:
            items.append(_it(A, "bad", "A policy nem sorol fel mx mintát.", "The policy lists no mx patterns."))
        elif hosts:
            miss = [h for h in hosts if not mx_covered(h, policy["mx"])]
            if miss:
                items.append(_it(A, "bad" if m == "enforce" else "warn",
                                 f"A policy mx mintái nem fedik a valódi MX-et: {', '.join(miss[:3])}"
                                 + (" — enforce módban a levél elutasítható." if m == "enforce" else "."),
                                 f"The policy mx patterns do not cover the real MX: {', '.join(miss[:3])}"
                                 + (" — in enforce mode mail can be rejected." if m == "enforce" else ".")))
            else:
                items.append(_it(A, "ok", "A policy mx mintái lefedik a valódi MX-eket.", "The policy mx patterns cover the real MX hosts."))
    return items


def tlsrpt_items(recs: list[str], has_sts: bool) -> tuple[list[dict], dict | None]:
    A = "tls_rpt"
    if not recs:
        return [_it(A, "warn" if has_sts else "info", "Nincs TLS-RPT: a TLS-hibákról nem érkezik jelentés.",
                    "No TLS-RPT: TLS failures are not reported.")], None
    if len(recs) > 1:
        return [_it(A, "bad", f"{len(recs)} TLS-RPT rekord van: érvénytelen.", f"{len(recs)} TLS-RPT records: invalid.")], None
    t = parse_tags(recs[0])
    uris = dmarc_uris(t.get("rua"))
    det = {"rua": uris}
    if not uris:
        return [_it(A, "bad", "A TLS-RPT rekordban nincs rua.", "The TLS-RPT record has no rua.")], det
    bad = []
    for u in uris:
        a = _uri_addr(u)
        if a is not None:
            if not _EMAIL.match(a):
                bad.append(u)
        elif not re.match(r"^https://[^\s/]+", u, re.I):
            bad.append(u)
    if bad:
        return [_it(A, "bad", f"Hibás TLS-RPT cím: {', '.join(bad[:3])} (mailto: vagy https: kell).",
                    f"Malformed TLS-RPT address: {', '.join(bad[:3])} (needs mailto: or https:).")], det
    return [_it(A, "ok", f"TLS-RPT: {len(uris)} érvényes jelentés-cím.", f"TLS-RPT: {len(uris)} valid report address(es).")], det


# ---------------- DNSSEC lánc ----------------
def dnssec_items(ds: list[str] | None, dnskey_present: bool | None, ds_present: bool, ds_algs: set[int],
                 key_algs: set[int], crypto_status: list[str]) -> list[dict]:
    A = "dnssec"
    if dnskey_present is None:                           # régi vizsgálat: a DNSKEY-ről nincs adat
        if ds_present:
            return [_it(A, "info", "DS van a szülőzónában (a DNSKEY-ellenőrzéshez újraszkennelés kell).",
                        "DS exists in the parent zone (rescan to check the DNSKEY).")]
        return [_it(A, "info", "Nincs DNSSEC.", "No DNSSEC.")]
    if not ds_present and not dnskey_present:
        return [_it(A, "info", "A zóna nincs DNSSEC-kel aláírva.", "The zone is not DNSSEC-signed.")]
    if ds_present and not dnskey_present:
        return [_it(A, "bad", "Törött DNSSEC-lánc: a szülő DS-t közöl, de a zónának nincs DNSKEY-e — validáló feloldók SERVFAIL-t adnak.",
                    "Broken DNSSEC chain: the parent publishes a DS but the zone has no DNSKEY — validating resolvers return SERVFAIL.")]
    if dnskey_present and not ds_present:
        return [_it(A, "warn", "A zóna alá van írva, de nincs DS a szülőben: a lánc nincs lehorgonyozva, a védelem nem működik.",
                    "The zone is signed but there is no DS in the parent: the chain is not anchored, no protection.")]
    items = []
    if ds_algs and key_algs and not (ds_algs & key_algs):
        items.append(_it(A, "bad", "A DS algoritmusa egyik DNSKEY-hez sem illik: valószínűleg törött lánc (kulcscsere félbemaradt?).",
                         "The DS algorithm matches no DNSKEY: likely a broken chain (interrupted key rollover?)."))
    else:
        items.append(_it(A, "ok", "DS és DNSKEY is megvan, az algoritmusuk egyezik.", "DS and DNSKEY both exist, algorithms match."))
    if "deprecated" in crypto_status:
        items.append(_it(A, "warn", "Elavult DNSSEC-algoritmus (RFC 8624): cserélendő.", "Deprecated DNSSEC algorithm (RFC 8624): rotate."))
    if "weak" in crypto_status:
        items.append(_it(A, "warn", "Gyenge DNSSEC-kulcs (RSA <2048 bit).", "Weak DNSSEC key (RSA <2048 bit)."))
    return items


# ---------------- összefogás ----------------
async def fetch_policy(domain: str, fetch=None) -> tuple[dict | None, str | None]:
    """A MTA-STS policy lekérése; fetch(url) → (status, text) – tesztben cserélhető. Hibánál (None, ok)."""
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        status, text = await (fetch or _default_fetch)(url)
    except Exception as e:  # noqa: BLE001
        return None, type(e).__name__
    if status != 200:
        return None, f"HTTP {status}"
    return parse_sts_policy(text), None


async def _default_fetch(url: str):
    import httpx
    from . import pin
    from .engine import scannable
    async with pin.pinned_client(lambda ip: scannable(ip, False), headers={"User-Agent": "domain-recon-mailposture"},
                                 timeout=POLICY_TIMEOUT, follow_redirects=False, verify=True) as c:
        async with c.stream("GET", url) as r:
            buf = b""
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > POLICY_MAX_BYTES:
                    break
            return r.status_code, buf[:POLICY_MAX_BYTES].decode("utf-8", "replace")


async def analyze(domain: str, q, *, mx: list[str], spf_recs: list[str], dmarc_recs: list[str], sts_recs: list[str],
                  tlsrpt_recs: list[str], dkim_keys: dict[str, str], dkim_tried: int, ds: list[str], dnskey: list[str],
                  crypto: dict, fetch=None) -> dict:
    import asyncio
    walk = await spf_walk(domain, q) if spf_recs else {"records": [], "lookups": 0, "all": None, "ptr": False, "errors": [],
                                                       "loop": False, "depth": 0, "truncated": False, "chain": []}
    items = spf_items(walk, spf_recs[0] if spf_recs else None)
    # DMARC + külső rua jogosultság
    ext_auth: dict[str, bool] = {}
    if len(dmarc_recs) == 1:
        pol = dmarc_policy(dmarc_recs[0])
        doms = []
        for u in pol["rua"] + pol["ruf"]:
            a = _uri_addr(u)
            if a and _EMAIL.match(a):
                rd = a.rsplit("@", 1)[1].lower()
                if psl.registrable(rd) != psl.registrable(domain) and rd not in doms:
                    doms.append(rd)

        async def chk(rd):
            r = await q(f"{domain}._report._dmarc.{rd}", "TXT")
            ext_auth[rd] = any(x.lower().startswith("v=dmarc1") for x in r)
        await asyncio.gather(*(chk(d) for d in doms[:MAX_EXT_RUA]))
    di, dpol = dmarc_items(dmarc_recs, ext_auth, domain)
    items += di
    ki, kdet = dkim_items(dkim_keys, dkim_tried)
    items += ki
    sts_txt = next((t for t in sts_recs if t.lower().startswith("v=stsv1")), None)
    policy, err = (await fetch_policy(domain, fetch)) if sts_txt else (None, None)
    items += sts_items(sts_txt, policy, err, mx)
    tl = [t for t in tlsrpt_recs if t.lower().startswith("v=tlsrptv1")]
    ti, tdet = tlsrpt_items(tl, bool(sts_txt))
    items += ti
    ds_algs = {int(r.split()[1]) for r in ds if len(r.split()) >= 2 and r.split()[1].isdigit()}
    key_algs = set()
    for r in dnskey:
        p = r.split()
        if len(p) >= 3 and all(x.isdigit() for x in p[:3]) and int(p[0]) & 0x0100:
            key_algs.add(int(p[1]))
    cs = [k["status"] for k in crypto.get("dnssec_keys", [])]
    items += dnssec_items(ds, bool(key_algs), bool(ds), ds_algs, key_algs, cs)
    return {"v": 1, "items": items,
            "spf": {"records": len(walk["records"]), "lookups": walk["lookups"], "all": walk["all"], "ptr": walk["ptr"],
                    "chain": walk["chain"], "loop": walk["loop"], "depth": walk["depth"]},
            "dmarc": dpol, "dkim": kdet,
            "mta_sts": ({"mode": policy["mode"], "mx": policy["mx"], "max_age": policy["max_age"]} if policy else
                        ({"error": err} if sts_txt else None)),
            "tls_rpt": tdet}


def static_items(p: dict) -> list[dict]:
    """Régi tárolt scan (nincs `mail`): a tárolt rekord-szövegekből, hálózat nélkül, a lánc-ellenőrzés nélkül."""
    items = spf_items(None, p.get("spf"), partial=True)
    di, _ = dmarc_items([p["dmarc"]] if p.get("dmarc") else [], None, "")
    items += di
    d = p.get("dkim") or []
    items.append(_it("dkim", "ok" if d else "info",
                     ("Selector(ek): " + ", ".join(d) + " (kulcsméret: újraszkenneléssel).") if d else
                     "Nem találtunk DKIM-selectort a kitalálható nevek között; ez nem bizonyíték a hiányra.",
                     ("Selector(s): " + ", ".join(d) + " (key size: rescan).") if d else
                     "No DKIM selector among the guessable names; this is not proof of absence."))
    if p.get("mta_sts"):
        items.append(_it("mta_sts", "info", "MTA-STS TXT van (a policy-fájl tartalmához újraszkennelés kell).",
                         "MTA-STS TXT exists (rescan for the policy file contents)."))
    else:
        items += sts_items(None, None, None, p.get("mx") or [])
    ti, _ = tlsrpt_items([p["tls_rpt"]] if p.get("tls_rpt") else [], bool(p.get("mta_sts")))
    items += ti
    ds_present = bool(p.get("dnssec"))
    items += dnssec_items(None, p.get("dnskey_present"), ds_present, set(), set(), [])
    return items


def view(p: dict | None) -> dict:
    """A megjelenítéshez: a `mail` blokk, vagy régi vizsgálatnál a tárolt szövegekből számolt. area → {level, items}."""
    if not p:
        return {}
    items = (p.get("mail") or {}).get("items") or static_items(p)
    out: dict = {}
    for a in AREAS:
        its = [i for i in items if i["id"] == a]
        if its:
            out[a] = {"level": worst(i["level"] for i in its), "items": its}
    return out
