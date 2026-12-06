"""Ellátási lánc térkép (8. fázis): külső scriptek / stíluslapok / iframe-ek, CSP-célok, gazdátlan külső erőforrások.

Kíméletes és csak olvasó: hostonként legfeljebb 2 HTML-lekérés (a kapott, SSRF-védett és IP-hez kötött klienssel), a HTML
mérete korlátozott. A hivatkozott JS/CSS fájlok tartalmát NEM töltjük le – csak az URL-jüket elemezzük (a verzió a
fájlnévből / útvonalból jön; a fejkommentből való kiolvasást szándékosan kihagytuk: kevés a haszna, és minden külső
scriptfájl egy további kérés lenne harmadik fél felé). Harmadik fél domainjét aktívan NEM vizsgáljuk: rájuk csak DNS
és RDAP megy.

Mit mér:
1. A főoldal `<script src>`, `<link rel=stylesheet|preload|modulepreload>`, `<iframe>` és `preconnect`/`dns-prefetch`
   célpontjai; csoportosítás harmadik fél (regisztrálható domain) és ismert szolgáltató szerint; SRI (`integrity`)
   a külső scripteken/stíluslapokon; verziós könyvtár-URL → (vendor, product, version) a vulndb-illesztésnek.
2. A CSP (fejléc és `<meta>`) `script-src`/`connect-src`/`frame-src` (és `default-src`) domainjei, túl tág források.
3. Gazdátlan külső erőforrás (a legfontosabb): a hivatkozott külső host NXDOMAIN-t ad és a regisztrálható domainje
   szabad / lejárt / ismeretlen állapotú (RDAP), vagy ismert szolgáltatónál lógó (`takeover.py` szabályai).
4. SaaS-végpontok (analitika, chat, fizetés, azonosítás …) – csak tényként, sérülékenységet nem állítunk.
"""
from __future__ import annotations

import asyncio
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from . import cvescan, discovery, netchecks as nc, takeover
from .psl import registrable
from .vulncheck import _xf

MAX_HTML = 512 * 1024
MAX_HOSTS = 120               # egy fázisban vizsgált élő hostok felső korlátja
MAX_ASSESS = 60               # egy fázisban DNS-sel értékelt külső hostnevek felső korlátja
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# ------------------------------------------------------------------ ismert szolgáltatók
# (hostnév-utótag, név, kategória, sri) – a leghosszabb utótag nyer. `sri` False: a szolgáltató a saját (változó)
# scriptjét adja, SRI-t nem lehet rá tenni (GTM, analitika, chat) – a hiánya nem hiba.
PROVIDERS: list[tuple[str, str, str, bool]] = [
    ("googletagmanager.com", "Google Tag Manager", "tag-manager", False),
    ("google-analytics.com", "Google Analytics", "analytics", False),
    ("analytics.google.com", "Google Analytics", "analytics", False),
    ("ajax.googleapis.com", "Google Hosted Libraries", "cdn", True),
    ("fonts.googleapis.com", "Google Fonts", "fonts", True),
    ("fonts.gstatic.com", "Google Fonts", "fonts", True),
    ("maps.googleapis.com", "Google Maps", "maps", False),
    ("recaptcha.net", "reCAPTCHA", "captcha", False),
    ("gstatic.com", "Google static", "cdn", False),
    ("doubleclick.net", "Google Ads (DoubleClick)", "ads", False),
    ("googlesyndication.com", "Google Ads", "ads", False),
    ("googleadservices.com", "Google Ads", "ads", False),
    ("facebook.net", "Meta (Facebook) pixel/SDK", "ads", False),
    ("facebook.com", "Meta (Facebook)", "social", False),
    ("hotjar.com", "Hotjar", "analytics", False),
    ("clarity.ms", "Microsoft Clarity", "analytics", False),
    ("cdn.jsdelivr.net", "jsDelivr", "cdn", True),
    ("jsdelivr.net", "jsDelivr", "cdn", True),
    ("unpkg.com", "unpkg", "cdn", True),
    ("cdnjs.cloudflare.com", "cdnjs", "cdn", True),
    ("challenges.cloudflare.com", "Cloudflare Turnstile", "captcha", False),
    ("cloudflareinsights.com", "Cloudflare Web Analytics", "analytics", False),
    ("code.jquery.com", "jQuery CDN", "cdn", True),
    ("bootstrapcdn.com", "BootstrapCDN", "cdn", True),
    ("cloudfront.net", "Amazon CloudFront", "cdn", True),
    ("akamaized.net", "Akamai", "cdn", True),
    ("fastly.net", "Fastly", "cdn", True),
    ("azureedge.net", "Azure CDN", "cdn", True),
    ("intercom.io", "Intercom", "chat", False),
    ("intercomcdn.com", "Intercom", "chat", False),
    ("zdassets.com", "Zendesk", "support", False),
    ("zendesk.com", "Zendesk", "support", False),
    ("tawk.to", "Tawk.to", "chat", False),
    ("crisp.chat", "Crisp", "chat", False),
    ("livechatinc.com", "LiveChat", "chat", False),
    ("drift.com", "Drift", "chat", False),
    ("hs-scripts.com", "HubSpot", "marketing", False),
    ("hs-analytics.net", "HubSpot", "marketing", False),
    ("hsforms.net", "HubSpot", "marketing", False),
    ("hubspot.com", "HubSpot", "marketing", False),
    ("stripe.com", "Stripe", "payment", False),
    ("paypal.com", "PayPal", "payment", False),
    ("paypalobjects.com", "PayPal", "payment", False),
    ("adyen.com", "Adyen", "payment", False),
    ("braintreegateway.com", "Braintree", "payment", False),
    ("auth0.com", "Auth0", "identity", False),
    ("okta.com", "Okta", "identity", False),
    ("oktacdn.com", "Okta", "identity", False),
    ("cookiebot.com", "Cookiebot", "consent", False),
    ("onetrust.com", "OneTrust", "consent", False),
    ("cookielaw.org", "OneTrust", "consent", False),
    ("segment.com", "Segment", "analytics", False),
    ("segment.io", "Segment", "analytics", False),
    ("mixpanel.com", "Mixpanel", "analytics", False),
    ("amplitude.com", "Amplitude", "analytics", False),
    ("sentry.io", "Sentry", "monitoring", False),
    ("sentry-cdn.com", "Sentry", "monitoring", False),
    ("newrelic.com", "New Relic", "monitoring", False),
    ("nr-data.net", "New Relic", "monitoring", False),
    ("datadoghq-browser-agent.com", "Datadog RUM", "monitoring", False),
    ("datadoghq.com", "Datadog", "monitoring", False),
    ("youtube.com", "YouTube", "video", False),
    ("youtube-nocookie.com", "YouTube", "video", False),
    ("vimeo.com", "Vimeo", "video", False),
    ("twitter.com", "X (Twitter)", "social", False),
    ("twimg.com", "X (Twitter)", "social", False),
    ("linkedin.com", "LinkedIn", "social", False),
    ("licdn.com", "LinkedIn", "social", False),
    ("typekit.net", "Adobe Fonts", "fonts", False),
    ("fontawesome.com", "Font Awesome", "fonts", False),
]
_PROV_SORTED = sorted(PROVIDERS, key=lambda p: -len(p[0]))

# Terjesztési domainek, amelyeket nyilvánosan jelentettek kompromittáltként / visszaélésként (2024-es polyfill.io-eset
# és a vele együtt jelentett kínai CDN-ek): scriptet innen tölteni magas kockázat. Kis, kézzel válogatott lista.
KNOWN_BAD = {"polyfill.io": "reported compromised in 2024 (malicious redirects injected into served scripts)",
             "bootcss.com": "named in the 2024 polyfill.io supply-chain campaign report",
             "staticfile.org": "named in the 2024 polyfill.io supply-chain campaign report",
             "staticfile.net": "named in the 2024 polyfill.io supply-chain campaign report",
             "unionadjs.com": "named in the 2024 polyfill.io supply-chain campaign report"}


def provider(host: str) -> tuple[str, str, bool] | None:
    h = host.lower().rstrip(".")
    for suf, name, cat, sri in _PROV_SORTED:
        if h == suf or h.endswith("." + suf):
            return name, cat, sri
    return None


# ------------------------------------------------------------------ verziós könyvtárak → (vendor, product)
# Csak egyértelmű leképezés (mint a Visor CPE_ALIASES): a vendor/product az NVD CPE-neve, a kulcs a CDN-ekben látott név.
LIBS: dict[str, tuple[str, str, str]] = {
    "jquery": ("jQuery", "jquery", "jquery"),
    "jquery-ui": ("jQuery UI", "jqueryui", "jquery_ui"),
    "jqueryui": ("jQuery UI", "jqueryui", "jquery_ui"),
    "bootstrap": ("Bootstrap", "getbootstrap", "bootstrap"),
    "lodash": ("Lodash", "lodash", "lodash"),
    "lodash.js": ("Lodash", "lodash", "lodash"),
    "angular.js": ("AngularJS", "angularjs", "angular.js"),
    "angularjs": ("AngularJS", "angularjs", "angular.js"),
    "moment": ("Moment.js", "momentjs", "moment"),
    "moment.js": ("Moment.js", "momentjs", "moment"),
    "handlebars": ("Handlebars", "handlebarsjs", "handlebars"),
    "handlebars.js": ("Handlebars", "handlebarsjs", "handlebars"),
    "underscore": ("Underscore.js", "underscorejs", "underscore"),
    "underscore.js": ("Underscore.js", "underscorejs", "underscore"),
    "vue": ("Vue.js", "vuejs", "vue"),
    "axios": ("Axios", "axios", "axios"),
    "dompurify": ("DOMPurify", "cure53", "dompurify"),
    "highlight.js": ("highlight.js", "highlightjs", "highlight.js"),
    "chart.js": ("Chart.js", "chartjs", "chart.js"),
}
_LIB_RES = [
    re.compile(r"(?:/npm/|unpkg\.com/)(@[\w.-]+/[\w.-]+|[\w.-]+)@(\d[\w.+-]*)"),
    re.compile(r"/ajax/libs/([\w.-]+)/(\d[\w.+-]*)/"),
    re.compile(r"/([a-z][a-z0-9_.-]*?)[-@](\d+\.\d+(?:\.\d+)*(?:-[a-z0-9.]+)?)(?:\.min)?\.(?:js|css)(?:$|\?)"),
    re.compile(r"/([a-z][a-z0-9_.-]*)/(\d+\.\d+(?:\.\d+)*)/"),
]


def detect_lib(url: str) -> dict | None:
    """Verziós könyvtár-URL → {name, vendor, product, version, url}. Verzió nélküli vagy ismeretlen név: None."""
    u = urlsplit(url)
    path = ((u.hostname or "") + u.path + ("?" + u.query if u.query else "")).lower()
    if (u.hostname or "").lower() == "code.jquery.com":
        path = path.replace("/ui/", "/jquery-ui/", 1)
    for rx in _LIB_RES:
        for m in rx.finditer(path):
            name = m.group(1).split("/")[-1] if m.group(1).startswith("@") else m.group(1)
            ver = m.group(2).rstrip(".-")
            lib = LIBS.get(name)
            if lib and re.match(r"\d+\.\d+", ver):
                return {"name": lib[0], "vendor": lib[1], "product": lib[2], "version": ver, "url": url[:300]}
    return None


# ------------------------------------------------------------------ HTML
class _Refs(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.meta_csp: str | None = None
        self.refs: list[dict] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]
        elif tag == "meta" and a.get("http-equiv", "").lower() == "content-security-policy" and self.meta_csp is None:
            self.meta_csp = a.get("content", "")
        elif tag == "script" and a.get("src"):
            self.refs.append({"kind": "script", "url": a["src"], "sri": bool(a.get("integrity")),
                              "type": a.get("type", "")})
        elif tag == "iframe" and a.get("src"):
            self.refs.append({"kind": "iframe", "url": a["src"], "sri": False})
        elif tag == "link" and a.get("href"):
            rel = set(a.get("rel", "").lower().split())
            if "stylesheet" in rel:
                self.refs.append({"kind": "style", "url": a["href"], "sri": bool(a.get("integrity"))})
            elif rel & {"preload", "modulepreload", "prefetch"} and (a.get("as", "") in ("script", "style", "") or "modulepreload" in rel):
                k = "style" if a.get("as") == "style" else "script"
                self.refs.append({"kind": k, "url": a["href"], "sri": bool(a.get("integrity")), "preload": True})
            elif rel & {"preconnect", "dns-prefetch"}:
                self.refs.append({"kind": "hint", "url": a["href"], "sri": False})


def parse_html(html: str, page_url: str) -> dict:
    """{refs[{kind, url(abs), host, scheme, sri, ...}], meta_csp}. Csak http(s) hivatkozás; data:/javascript:/relatív
    ugyanarra az eredetre is bekerül (host = az oldal hostja), hogy az első fél száma látszódjon."""
    p = _Refs()
    try:
        p.feed(html[:MAX_HTML])
        p.close()
    except Exception:  # noqa: BLE001 – hibás HTML: amit eddig kigyűjtöttünk, megmarad
        pass
    base = urljoin(page_url, p.base) if p.base else page_url
    out, seen = [], set()
    for r in p.refs:
        raw = r["url"].strip()
        if not raw or raw.lower().startswith(("data:", "javascript:", "blob:", "about:", "mailto:")):
            continue
        absu = urljoin(base, raw)
        s = urlsplit(absu)
        if s.scheme not in ("http", "https") or not s.hostname:
            continue
        key = (r["kind"], absu)
        if key in seen:
            continue
        seen.add(key)
        out.append({**r, "url": absu[:400], "host": s.hostname.lower().rstrip("."), "scheme": s.scheme})
    return {"refs": out, "meta_csp": p.meta_csp}


# ------------------------------------------------------------------ CSP
_SRC_KW = {"'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'", "'wasm-unsafe-eval'",
           "'report-sample'"}


def parse_csp(header: str) -> list[dict[str, list[str]]]:
    """A fejléc (több szabály `,`-vel) → szabályonként {direktíva: [források]}."""
    out = []
    for pol in (header or "").split(","):
        d: dict[str, list[str]] = {}
        for part in pol.split(";"):
            toks = part.split()
            if toks and toks[0].lower() not in d:
                d[toks[0].lower()] = toks[1:]
        if d:
            out.append(d)
    return out


def _src_host(tok: str) -> tuple[str, bool] | None:
    """Forrás-kifejezés → (hostnév, wildcard-e). Kulcsszavak, sémák, nonce/hash, IP: None."""
    t = tok.strip()
    if not t or t.lower() in _SRC_KW or t.startswith("'") or t == "*" or re.fullmatch(r"[a-z][a-z0-9+.-]*:", t.lower()):
        return None
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t, flags=re.I).split("/")[0].split("?")[0]
    t = re.sub(r":(\d+|\*)$", "", t).lower().rstrip(".")
    wild = t.startswith("*.")
    t = t[2:] if wild else t
    if "." not in t or re.fullmatch(r"[\d.]+", t) or ":" in t or "*" in t:
        return None
    return t, wild


def csp_view(header: str | None, meta: str | None = None, report_only: str | None = None) -> dict:
    """{present, report_only, script/connect/frame: [(host)], wildcards, weak: [...]}. A weak csak akkor jelez, ha
    MINDEN szabály gyenge (több szabály metszete érvényes). A script-src hiányában a default-src számít."""
    pols = parse_csp(header or "") + parse_csp(meta or "")
    view = {"present": bool(pols), "report_only": bool(report_only) and not pols, "script": [], "connect": [], "frame": [],
            "wildcards": [], "weak": []}
    if not pols:
        return view
    weak_sets = []
    for pol in pols:
        script = pol.get("script-src") or pol.get("script-src-elem") or pol.get("default-src")
        for key, dirs in (("script", ("script-src", "script-src-elem", "default-src")), ("connect", ("connect-src", "default-src")),
                          ("frame", ("frame-src", "child-src", "default-src"))):
            for dname in dirs:
                for tok in pol.get(dname, []):
                    h = _src_host(tok)
                    if h:
                        if h[0] not in view[key]:
                            view[key].append(h[0])
                        if h[1] and h[0] not in view["wildcards"]:
                            view["wildcards"].append(h[0])
        weak = set()
        if script is not None:
            low = [s.lower() for s in script]
            hardened = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in low) or "'strict-dynamic'" in low
            if "*" in low:
                weak.add("wildcard (*)")
            for sch in ("https:", "http:"):
                if sch in low:
                    weak.add(f"scheme-wide {sch}")
            if "data:" in low:
                weak.add("data:")
            if "'unsafe-inline'" in low and not hardened:
                weak.add("unsafe-inline")
            if "'unsafe-eval'" in low:
                weak.add("unsafe-eval")
        weak_sets.append(weak)
    view["weak"] = sorted(set.intersection(*weak_sets)) if weak_sets else []
    return view


# ------------------------------------------------------------------ lekérés
async def _fetch(client, url: str, timeout: float):
    """(status, headers, text, final_url) vagy None. A törzset MAX_HTML bájtnál levágja."""
    try:
        async with client.stream("GET", url, timeout=timeout) as r:
            buf = b""
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) >= MAX_HTML:
                    break
            return r.status_code, {k.lower(): v for k, v in r.headers.items()}, buf[:MAX_HTML].decode("utf-8", "replace"), str(r.url or url)
    except Exception:  # noqa: BLE001 – hálózati/TLS hiba: a host kimarad
        return None


def _same_site(a: str, b: str) -> bool:
    return registrable(a) == registrable(b)


async def fetch_page(client, d: dict, timeout: float = 8.0) -> dict | None:
    """A főoldal HTML-je + fejlécei; legfeljebb 2 kérés (az 1. átirányítását követi, ha ugyanarra a webhelyre mutat)."""
    wb = discovery._web_base(d)
    if not wb:
        return None
    base, host = wb
    url = base + "/"
    for hop in range(2):
        res = await _fetch(client, url, timeout)
        if not res:
            return None
        status, hdr, text, final = res
        loc = hdr.get("location")
        if status in (301, 302, 303, 307, 308) and loc and hop == 0:
            nxt = urljoin(url, loc)
            ns = urlsplit(nxt)
            if ns.scheme in ("http", "https") and ns.hostname and _same_site(ns.hostname, host):
                url = nxt
                continue
        return {"status": status, "headers": hdr, "html": text, "url": url}
    return None


# ------------------------------------------------------------------ gazdátlan erőforrás
def _expired(info: dict) -> str | None:
    st = " ".join(info.get("status") or []).lower()
    if any(x in st for x in ("pending delete", "redemption", "pendingdelete")):
        return "RDAP status: " + ", ".join(info["status"])
    exp = info.get("expires")
    if exp:
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt < datetime.now(timezone.utc):
                return f"registration expired {dt.date()}"
        except ValueError:
            pass
    return None


async def assess_host(host: str, *, dns=None, rdap=None) -> dict | None:
    """Egy hivatkozott külső hostnév állapota: csak DNS és RDAP. None = rendben (feloldódik), vagy nem eldönthető.
    {state: unregistered|expiring|unverified|registered_nx|dangling_claimable|dangling, reg, evidence}."""
    dns = dns or nc.dns_query
    if rdap is None:
        from . import domainmeta
        rdap = domainmeta.rdap
    rc, recs = await dns(host, "A")
    if rc is None:
        return None
    if rc != 3:
        return None
    reg = registrable(host)
    # lógó CNAME ismert szolgáltatóra (a hostnév NXDOMAIN, de a lánc a szolgáltatónál végződik)
    rule = takeover.rule_for(host)
    cn_target = None
    if not rule:
        _, cn = await dns(host, "CNAME")
        for c in cn or []:
            cand = str(c).strip().rstrip(".")
            if takeover.rule_for(cand):
                cn_target, rule = cand, takeover.rule_for(cand)
                break
    if rule:
        status, ev = takeover.classify(rule, True, None)
        st = "dangling_claimable" if status == "likely_claimable" else "dangling"
        return {"state": st, "reg": reg, "service": rule["service"], "evidence": ev + (f" (CNAME {cn_target})" if cn_target else "")}
    rc_reg, _ = await dns(reg, "NS")
    if rc_reg is None:
        return None
    if rc_reg != 3:
        return {"state": "registered_nx", "reg": reg,
                "evidence": f"{host} does not resolve, but its domain {reg} is delegated (the zone owner removed the name)"}
    info = await rdap(reg)
    if info.get("available"):
        why = _expired(info)
        if why:
            return {"state": "expiring", "reg": reg, "evidence": f"{reg} has no name servers (NXDOMAIN) and {why}"}
        return {"state": "registered_nx", "reg": reg,
                "evidence": f"{reg} is registered ({info.get('registrar') or 'registrar unknown'}) but not delegated (NXDOMAIN)"}
    if info.get("error"):
        return {"state": "unverified", "reg": reg,
                "evidence": f"{reg} is NXDOMAIN; RDAP lookup failed ({info['error']}), registration state unverified"}
    return {"state": "unregistered", "reg": reg,
            "evidence": f"{reg} is NXDOMAIN and RDAP has no registration record: the domain looks registrable by anyone"}


_STATE_SEV = {"unregistered": "high", "expiring": "high", "dangling_claimable": "high", "unverified": "high",
              "dangling": "medium", "registered_nx": "medium"}
_STATE_ID = {"unregistered": "supply-unregistered-domain", "expiring": "supply-expiring-domain",
             "dangling_claimable": "supply-dangling-claimable", "unverified": "supply-unresolved-domain",
             "dangling": "supply-dangling-host", "registered_nx": "supply-unresolved-domain"}
_KIND_HU = {"script": "script", "style": "stíluslap", "iframe": "iframe", "hint": "kapcsolat-előzetes", "csp-script": "CSP script-src",
            "csp-connect": "CSP connect-src", "csp-frame": "CSP frame-src"}


def unowned_finding(host: str, a: dict, kinds: set[str]) -> dict:
    """A gazdátlan hivatkozás leletté. A ténylegesen betöltött script/stíluslap/iframe és a CSP script-src a legsúlyosabb
    (aki megszerzi a domaint, kódot futtat a célon); a connect-src / előzetes csak adatkapcsolat, egy szinttel lejjebb."""
    sev = _STATE_SEV[a["state"]]
    loaded = bool(kinds & {"script", "style", "iframe", "csp-script", "csp-frame"})
    if not loaded and sev == "high":
        sev = "medium"
    k = ", ".join(sorted(kinds))
    hu = ("aki megszerzi, a hivatkozott tartalommal kódot futtathat a célon" if loaded
          else "adatkapcsolat / előzetes hivatkozás gazdátlan domainre")
    en = ("whoever acquires it can run code on the target through the referenced content" if loaded
          else "a data connection / hint pointing at an unowned domain")
    return _xf(_STATE_ID[a["state"]], sev,
               f"Gazdátlan külső hivatkozás: {host}", f"Unowned external reference: {host}",
               f"{host} ({k}): {a['evidence']} – {hu}", f"{host} ({k}): {a['evidence']} – {en}")


async def assess_all(hosts: dict[str, set[str]], *, dns=None, rdap=None, limit: int = MAX_ASSESS) -> dict[str, dict]:
    """Külső hostnevek → értékelés (csak a gyanús/lógó; a rendben lévők kimaradnak). A fontosabb hivatkozás-fajták
    (script, iframe, CSP script-src) kerülnek előre, ha a korlát miatt nem fér mindenki."""
    pri = {"script": 0, "csp-script": 0, "iframe": 1, "csp-frame": 1, "style": 2, "csp-connect": 3, "hint": 4}
    order = sorted(hosts, key=lambda h: (min(pri.get(k, 5) for k in hosts[h]), h))[:limit]
    sem = asyncio.Semaphore(8)
    cache: dict[str, dict | None] = {}
    rd_cache: dict[str, dict] = {}

    async def rd(reg):
        if reg not in rd_cache:
            if rdap is not None:
                rd_cache[reg] = await rdap(reg)
            else:
                from . import domainmeta
                rd_cache[reg] = await domainmeta.rdap(reg)
        return rd_cache[reg]

    async def one(h):
        async with sem:
            try:
                cache[h] = await assess_host(h, dns=dns, rdap=rd)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                cache[h] = None
    await asyncio.gather(*(one(h) for h in order))
    return {h: v for h, v in cache.items() if v}


# ------------------------------------------------------------------ egy host
def analyze_page(d: dict, page: dict) -> dict:
    """A host `supply` rekordja a letöltött oldalból (hálózat nélkül): harmadik felek, SRI, könyvtárak, CSP, SaaS,
    helyi leletek. A gazdátlan-értékelés (DNS/RDAP) domain-szinten külön fut (`collect`)."""
    host = d["host"]
    parsed = parse_html(page["html"], page["url"])
    hdr = page.get("headers") or {}
    csp = csp_view(hdr.get("content-security-policy"), parsed["meta_csp"], hdr.get("content-security-policy-report-only"))
    page_https = page["url"].lower().startswith("https://")
    reg = registrable(host)
    third: dict[str, dict] = {}
    libs: dict[tuple, dict] = {}
    first = 0
    ext_hosts: dict[str, set[str]] = {}
    no_sri: list[str] = []
    http_active: list[str] = []
    n_sri = [0, 0, 0]      # van, nincs, nem alkalmazható
    for r in parsed["refs"]:
        lib = detect_lib(r["url"]) if r["kind"] in ("script", "style") else None
        if lib:
            libs.setdefault((lib["product"], lib["version"]), {**lib, "third_party": registrable(r["host"]) != reg})
        if registrable(r["host"]) == reg:
            first += 1
            continue
        pv = provider(r["host"])
        e = third.setdefault(registrable(r["host"]), {"reg": registrable(r["host"]), "name": pv[0] if pv else None,
                                                      "category": pv[1] if pv else None, "hosts": [], "script": 0, "style": 0,
                                                      "iframe": 0, "hint": 0, "sri": 0})
        if r["host"] not in e["hosts"]:
            e["hosts"].append(r["host"])
        e[r["kind"]] += 1
        ext_hosts.setdefault(r["host"], set()).add(r["kind"])
        if r["kind"] in ("script", "style"):
            if r["sri"]:
                n_sri[0] += 1
                e["sri"] += 1
            elif pv and not pv[2]:
                n_sri[2] += 1
            else:
                n_sri[1] += 1
                no_sri.append(r["url"] if r["kind"] == "script" else "")
            if r["scheme"] == "http" and page_https and r["kind"] == "script":
                http_active.append(r["url"])
    for kind, key in (("csp-script", "script"), ("csp-connect", "connect"), ("csp-frame", "frame")):
        for h in csp[key]:
            if registrable(h) != reg:
                ext_hosts.setdefault(h, set()).add(kind)
                pv = provider(h)
                e = third.setdefault(registrable(h), {"reg": registrable(h), "name": pv[0] if pv else None,
                                                      "category": pv[1] if pv else None, "hosts": [], "script": 0, "style": 0,
                                                      "iframe": 0, "hint": 0, "sri": 0})
                if h not in e["hosts"]:
                    e["hosts"].append(h)
    saas = []
    for h, kinds in sorted(ext_hosts.items()):
        pv = provider(h)
        if pv and pv[1] not in ("cdn", "fonts"):
            saas.append({"name": pv[0], "category": pv[1], "host": h, "via": sorted(kinds)})
    findings = []
    for h, kinds in sorted(ext_hosts.items()):
        bad = next((dom for dom in KNOWN_BAD if h == dom or h.endswith("." + dom)), None)
        if bad and kinds & {"script", "style", "iframe", "csp-script"}:
            findings.append(_xf("supply-known-bad-host", "high", f"Ismert visszaélés-gyanús terjesztési domain: {h}",
                                f"Script delivery domain with reported abuse: {h}",
                                f"{h} ({', '.join(sorted(kinds))}): nyilvánosan jelentett kompromittálás, a scriptet másik forrásból érdemes tölteni",
                                f"{h} ({', '.join(sorted(kinds))}): {KNOWN_BAD[bad]}; serve the script from a source you control"))
        if re.fullmatch(r"[\d.]+", h):
            findings.append(_xf("supply-ip-host", "low", f"Külső erőforrás nyers IP-ről: {h}", f"External resource from a raw IP: {h}",
                                f"{h}: scriptet/stíluslapot IP-címről tölt, az IP gazdája változhat",
                                f"{h}: script/stylesheet loaded from an IP address whose owner can change"))
    scripts_no_sri = [u for u in no_sri if u]
    if scripts_no_sri:
        cdn = any((provider(urlsplit(u).hostname or "") or ("", "", False))[1] == "cdn" for u in scripts_no_sri)
        findings.append(_xf("supply-no-sri", "medium" if cdn else "low",
                            f"{len(scripts_no_sri)} külső script Subresource Integrity nélkül",
                            f"{len(scripts_no_sri)} external script(s) without Subresource Integrity",
                            "külső script `integrity=` nélkül; ha a szolgáltató kompromittálódik, a módosított kód lefut: "
                            + ", ".join(sorted({urlsplit(u).hostname or "" for u in scripts_no_sri})[:6]),
                            "external script without `integrity=`; if the provider is compromised the altered code runs: "
                            + ", ".join(sorted({urlsplit(u).hostname or "" for u in scripts_no_sri})[:6])))
    if http_active:
        findings.append(_xf("supply-mixed-script", "medium", "Titkosítatlan (http://) külső script https-oldalon",
                            "Unencrypted (http://) external script on an https page",
                            "a script titkosítatlanul töltődik, útközben módosítható: " + ", ".join(sorted({urlsplit(u).hostname or "" for u in http_active})[:5]),
                            "the script loads unencrypted and can be altered in transit: " + ", ".join(sorted({urlsplit(u).hostname or "" for u in http_active})[:5])))
    if csp["weak"]:
        sev = "medium" if set(csp["weak"]) - {"unsafe-eval"} else "low"
        findings.append(_xf("supply-csp-weak", sev, "Túl tág script-forrás a CSP-ben", "Overly broad script source in the CSP",
                            "a CSP script-src (vagy default-src) tág: " + ", ".join(csp["weak"]) + " – nem korlátozza a betölthető kódot",
                            "the CSP script-src (or default-src) is broad: " + ", ".join(csp["weak"]) + " – it does not restrict the code that can load"))
    sri_total = sum(n_sri)
    return {"v": 1, "checked": int(time.time()), "status": "ok", "page": page["url"][:300], "http": page["status"],
            "first_party": first, "third_parties": sorted(third.values(), key=lambda e: (-(e["script"] + e["iframe"]), e["reg"])),
            "sri": {"with": n_sri[0], "without": n_sri[1], "na": n_sri[2],
                    "rate": round(n_sri[0] / (n_sri[0] + n_sri[1]), 2) if (n_sri[0] + n_sri[1]) else None},
            "libs": sorted(libs.values(), key=lambda x: (x["name"], x["version"])), "csp": csp, "saas": saas,
            "ext_hosts": {h: sorted(k) for h, k in ext_hosts.items()}, "findings": findings, "cve": [], "unowned": []}


def lib_cves(libs: list[dict]) -> list[dict]:
    """A felismert könyvtárak vulndb-illesztése (a többi felismert termékkel azonos úton: `cvescan.combine`).
    Kliensoldali könyvtár: a súly legfeljebb high, és az evidence kimondja, hogy a használt függvény is számít."""
    prods = [cvescan.Product(x["vendor"], x["product"], x["version"], "", "fingerprint", f"supply chain: {x['url']}") for x in libs]
    if not prods:
        return []
    out = [f for f in cvescan.combine([], prods) if f.get("source") == "vulndb"]
    for f in out:
        if f["severity"] == "critical" and not f.get("kev"):
            f["severity"] = "high"
        f["evidence"] += " – JS-könyvtár: a hatás attól függ, hogy az oldal használja-e az érintett függvényt"
        f["evidence_en"] += " – client-side library: impact depends on the page using the affected function"
    return out


async def host_supply(client, d: dict, timeout: float = 8.0) -> dict | None:
    """Egy élő host ellátási lánc rekordja (None: nincs web / nem jött válasz). HTML-lekérés legfeljebb 2."""
    page = await fetch_page(client, d, timeout)
    if page is None:
        return None
    ct = (page["headers"].get("content-type") or "").lower()
    if ct and "html" not in ct:
        return {"v": 1, "checked": int(time.time()), "status": "not_html", "http": page["status"], "findings": [], "cve": [],
                "unowned": [], "third_parties": [], "libs": [], "saas": [], "ext_hosts": {}}
    rec = analyze_page(d, page)
    rec["cve"] = lib_cves(rec["libs"])
    return rec


# ------------------------------------------------------------------ domain-szintű összesítés
def _sum_sri(rows: list[dict]) -> dict:
    w = sum(r["sri"]["with"] for r in rows)
    wo = sum(r["sri"]["without"] for r in rows)
    return {"with": w, "without": wo, "na": sum(r["sri"]["na"] for r in rows), "rate": round(w / (w + wo), 2) if (w + wo) else None}


def summarize(per_host: dict[str, dict], unowned: dict[str, dict], checked: int) -> dict:
    ok = {h: r for h, r in per_host.items() if r.get("status") == "ok"}
    tp: dict[str, dict] = {}
    for h, r in ok.items():
        for e in r["third_parties"]:
            t = tp.setdefault(e["reg"], {"reg": e["reg"], "name": e["name"], "category": e["category"], "hosts": [], "refs": 0, "sri": 0,
                                          "loaded": 0})
            t["hosts"].append(h)
            t["refs"] += e["script"] + e["style"] + e["iframe"] + e["hint"]
            t["loaded"] += e["script"] + e["style"] + e["iframe"]
            t["sri"] += e["sri"]
    third = sorted(({**t, "hosts_n": len(t["hosts"]), "hosts": sorted(t["hosts"])[:8]} for t in tp.values()),
                   key=lambda t: (-t["hosts_n"], t["reg"]))
    libs: dict[tuple, dict] = {}
    for h, r in ok.items():
        for x in r["libs"]:
            e = libs.setdefault((x["product"], x["version"]), {**x, "hosts": []})
            e["hosts"].append(h)
    cves = sum(len(r["cve"]) for r in ok.values())
    findings = [f for r in per_host.values() for f in r.get("findings", [])]
    own = [{"host": h, **u} for h, u in sorted(unowned.items())]
    return {"v": 1, "checked": checked, "analyzed": len(ok), "hosts_with_third_party": sum(1 for r in ok.values() if r["third_parties"]),
            "third_parties": third[:60], "third_parties_n": len(third), "sri": _sum_sri(list(ok.values())) if ok else
            {"with": 0, "without": 0, "na": 0, "rate": None},
            "unowned": own, "libs": sorted(({**x, "hosts": sorted(x["hosts"])[:8], "hosts_n": len(x["hosts"])} for x in libs.values()),
                                           key=lambda x: (x["name"], x["version"])),
            "lib_cves": cves, "findings_total": len(findings),
            "saas": sorted({(s["category"], s["name"]) for r in ok.values() for s in r["saas"]}),
            "note": "Page HTML and CSP only (max 2 GETs per host, script files are not downloaded). Third-party domains get DNS and "
                    "RDAP lookups only. A missing SRI attribute or an old library version is a hint, not proof of compromise."}


async def collect(client, hosts: list[dict], timeout: float = 8.0, sem: asyncio.Semaphore | None = None, *,
                  dns=None, rdap=None, fetcher=None) -> tuple[dict, dict[str, dict]]:
    """(összesítés, host → `supply` rekord). A hívó adja a klienst és a párhuzamosság-korlátot.
    1) hostonként a főoldal (≤2 GET), 2) az összes külső hostnév egyszer DNS+RDAP, 3) a leletek visszaosztása."""
    sem = sem or asyncio.Semaphore(6)
    targets = [h for h in hosts if h.get("alive")][:MAX_HOSTS]
    fetcher = fetcher or host_supply

    async def one(d):
        async with sem:
            try:
                return d["host"], await fetcher(client, d, timeout)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                return d["host"], None
    per_host = {h: r for h, r in await asyncio.gather(*(one(d) for d in targets)) if r}
    refs: dict[str, set[str]] = {}
    for r in per_host.values():
        for h, kinds in (r.get("ext_hosts") or {}).items():
            refs.setdefault(h, set()).update(kinds)
    bad = await assess_all(refs, dns=dns, rdap=rdap)
    unowned: dict[str, dict] = {}
    for h, a in bad.items():
        unowned[h] = {**a, "refs": sorted(refs[h]), "referenced_by": sorted(x for x, r in per_host.items() if h in (r.get("ext_hosts") or {}))[:10]}
    for h, a in bad.items():
        f = unowned_finding(h, a, refs[h])
        for x, r in per_host.items():
            if h in (r.get("ext_hosts") or {}):
                r["findings"].append(f)
                r["unowned"].append({"host": h, "state": a["state"], "reg": a["reg"]})
    for r in per_host.values():
        r["findings"].sort(key=lambda f: SEV_RANK.get(f["severity"], 5))
    return summarize(per_host, unowned, len(targets)), per_host
