"""Könnyű szolgáltatás-ujjlenyomatozás a nyitott portokon.

  - banner : kis TCP-banner (ami magától szól, pl. SSH/FTP/SMTP), írás nélkül.
  - http   : HTTP(S) HEAD/GET – Server-fejléc + <title>.
  - tls    : a tanúsítvány CN / SAN / lejárat (kiegészítő host-felderítéshez is: SAN-ból új nevek).

Minden kíméletes: rövid időtúllépés, méretkorlát, csak olvasás.
"""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time

from . import contentdiff
from .ports import HTTP_PORTS, TLS_PORTS

_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_SERVER = re.compile(r"^server:\s*(.+)$", re.I | re.M)
_BANNER_MAX = 512
_HTTP_MAX = 65536


# ---------------- Bővített technológia-ujjlenyomat (saját szabálykészlet) ----------------
# FIGYELEM (licenc): a szabályok SAJÁT írásúak, nem másolat. A Wappalyzer-szerű GPL/AGPL szabálykészletekből (webappanalyzer,
# fork-ok) NEM másolunk, mert a projekt zárt forráskódú. Új szabályt is önállóan, a szolgáltató dokumentációja / megfigyelt
# válasz alapján írj.
# Szabály: (név, kategória, (vendor, product) | None, jelek, verzió-források)
#   jel: ("h", fejléc, regex) | ("c", süti-név regex) | ("b", regex a törzsre – URL-ek is benne) | ("g", regex a meta generatorra)
#   verzió: ("h", fejléc, regex) | ("g", regex) | ("b", regex) – az 1. csoport a verzió; csak pontos, látható verziót olvasunk.
# (vendor, product): a vulndb-névvel, CSAK ha a verzió megbízhatóan kiolvasható (x.y vagy x.y.z); egyébként nincs CVE-illesztés.
_VER = r"(\d+\.\d+(?:\.\d+)?)"


def _lib(n: str) -> list:
    """JS-könyvtár verziója a script-URL-ből: név-1.2.3(.min).js, név@1.2.3/…, …/név/1.2.3/…, név(.min).js?ver=1.2.3."""
    return [("b", rf"(?i)\b{n}[-@/]{_VER}(?:\.min)?(?:\.js|/|\b)"), ("b", rf"(?i)\b{n}(?:\.min)?\.js\?ver={_VER}")]


def _libsig(n: str) -> list:
    return [("b", rf"(?i)[/\"'(]{n}(?:[-.@/]|\.min\.js)")]


_RULES: list[tuple] = [
    # --- CMS / site-építők ---
    ("WordPress", "cms", None, [("g", r"(?i)^wordpress"), ("b", r"wp-content/|wp-includes/|wp-json")], [("g", r"(?i)wordpress " + _VER)]),
    ("Drupal", "cms", ("drupal", "drupal"), [("g", r"(?i)^drupal"), ("h", "x-generator", r"(?i)drupal"), ("h", "x-drupal-cache", r".")],
     [("g", r"(?i)drupal (\d+(?:\.\d+)*)"), ("h", "x-generator", r"(?i)drupal (\d+(?:\.\d+)*)")]),
    ("Joomla", "cms", None, [("g", r"(?i)^joomla"), ("b", r"/media/system/js/|/templates/[^/\"']+/css/template")], []),
    ("TYPO3", "cms", None, [("g", r"(?i)^typo3"), ("b", r"typo3conf/|typo3temp/")], []),
    ("MediaWiki", "cms", ("mediawiki", "mediawiki"), [("g", r"(?i)^mediawiki"), ("b", r"/load\.php\?[^\"']*modules=")], [("g", r"(?i)mediawiki " + _VER)]),
    ("Ghost", "cms", None, [("g", r"(?i)^ghost"), ("h", "x-powered-by", r"(?i)^ghost")], [("g", r"(?i)ghost " + _VER)]),
    ("Discourse", "cms", ("discourse", "discourse"), [("g", r"(?i)^discourse"), ("b", r"data-discourse-")], [("g", r"(?i)discourse (\d+\.\d+\.\d+)")]),
    ("Craft CMS", "cms", None, [("h", "x-powered-by", r"(?i)craft cms")], []),
    ("Strapi", "cms", None, [("h", "x-powered-by", r"(?i)^strapi")], []),
    ("Liferay", "cms", ("liferay", "liferay_portal"), [("h", "liferay-portal", r"."), ("b", r"Liferay\.ThemeDisplay|/o/frontend-js")],
     [("h", "liferay-portal", r"(\d+\.\d+\.\d+)")]),
    ("Umbraco", "cms", None, [("g", r"(?i)^umbraco"), ("b", r"/umbraco/|umbraco_")], []),
    ("Sitecore", "cms", None, [("c", r"(?i)^sc_(?:analytics_global_cookie|os_session)$"), ("b", r"/sitecore/(?:shell|login)")], []),
    ("HubSpot CMS", "cms", None, [("h", "x-hs-hub-id", r"."), ("g", r"(?i)^hubspot")], []),
    ("Squarespace", "cms", None, [("g", r"(?i)^squarespace"), ("h", "server", r"(?i)^squarespace")], []),
    ("Webflow", "cms", None, [("g", r"(?i)^webflow"), ("b", r"data-wf-(?:site|page)=")], []),
    ("Wix", "cms", None, [("h", "x-wix-request-id", r".")], []),
    ("Jekyll", "static", None, [("g", r"(?i)^jekyll")], [("g", r"(?i)jekyll v?(\d+\.\d+(?:\.\d+)?)")]),
    ("Hugo", "static", None, [("g", r"(?i)^hugo")], [("g", r"(?i)hugo " + _VER)]),
    ("Docusaurus", "static", None, [("g", r"(?i)^docusaurus")], [("g", r"(?i)docusaurus v?" + _VER)]),
    ("Astro", "static", None, [("g", r"(?i)^astro"), ("b", r"astro-island|/_astro/")], [("g", r"(?i)astro v?" + _VER)]),
    ("Gatsby", "static", None, [("g", r"(?i)^gatsby"), ("b", r"id=\"___gatsby\"")], [("g", r"(?i)gatsby " + _VER)]),
    # --- e-kereskedelem ---
    ("WooCommerce", "ecommerce", ("woocommerce", "woocommerce"), [("g", r"(?i)^woocommerce"), ("b", r"/plugins/woocommerce/|wc-ajax=")],
     [("g", r"(?i)woocommerce " + _VER), ("b", r"(?i)plugins/woocommerce/[^\"']+\?ver=" + _VER)]),
    ("Magento", "ecommerce", None, [("c", r"(?i)^(?:mage-cache-sessid|mage-messages|form_key)$"), ("b", r"Magento_[A-Z][A-Za-z]+/|/static/version\d+/frontend/")], []),
    ("PrestaShop", "ecommerce", None, [("g", r"(?i)^prestashop"), ("c", r"(?i)^prestashop-"), ("b", r"/modules/ps_|prestashop\.(?:core|modules)")], []),
    ("OpenCart", "ecommerce", None, [("b", r"catalog/view/(?:theme|javascript)/"), ("c", r"(?i)^OCSESSID$")], []),
    ("Shopify", "ecommerce", None, [("h", "x-shopid", r"."), ("h", "x-shopify-stage", r"."), ("c", r"(?i)^_shopify_[a-z]$"), ("b", r"cdn\.shopify\.com")], []),
    ("BigCommerce", "ecommerce", None, [("b", r"cdn\d*\.bigcommerce\.com")], []),
    ("Elementor", "plugin", None, [("g", r"(?i)^elementor"), ("b", r"/plugins/elementor/")], [("g", r"(?i)elementor " + _VER)]),
    ("Yoast SEO", "plugin", None, [("g", r"(?i)yoast seo"), ("b", r"yoast seo plugin")], [("b", r"(?i)yoast seo plugin v?" + _VER)]),
    # --- szerverek / futtatókörnyezet (fejléc) ---
    ("Apache Tomcat", "server", ("apache", "tomcat"), [("h", "server", r"(?i)apache tomcat")], [("h", "server", r"(?i)apache tomcat[/ ]" + _VER)]),
    ("Jetty", "server", ("eclipse", "jetty"), [("h", "server", r"(?i)^jetty")], [("h", "server", r"(?i)jetty[(/ ](\d+\.\d+\.\d+)")]),
    ("lighttpd", "server", ("lighttpd", "lighttpd"), [("h", "server", r"(?i)^lighttpd")], [("h", "server", r"(?i)lighttpd/(\d+\.\d+\.\d+)")]),
    ("OpenResty", "server", ("openresty", "openresty"), [("h", "server", r"(?i)^openresty")], [("h", "server", r"(?i)openresty/(\d+\.\d+\.\d+(?:\.\d+)?)")]),
    ("Werkzeug", "framework", ("palletsprojects", "werkzeug"), [("h", "server", r"(?i)werkzeug/")], [("h", "server", r"(?i)werkzeug/(\d+\.\d+\.\d+)")]),
    ("gunicorn", "server", ("gunicorn", "gunicorn"), [("h", "server", r"(?i)^gunicorn")], [("h", "server", r"(?i)gunicorn/(\d+\.\d+(?:\.\d+)?)")]),
    ("Phusion Passenger", "server", ("phusion", "passenger"), [("h", "x-powered-by", r"(?i)passenger")], [("h", "x-powered-by", r"(?i)passenger[ /]" + _VER)]),
    ("Kestrel", "server", None, [("h", "server", r"(?i)^kestrel")], []),
    ("Envoy", "server", None, [("h", "server", r"(?i)^envoy")], []),
    ("Microsoft IIS", "server", None, [("h", "server", r"(?i)microsoft-iis")], [("h", "server", r"(?i)microsoft-iis/(\d+\.\d+)")]),
    ("Varnish", "cache", None, [("h", "x-varnish", r"."), ("h", "via", r"(?i)varnish")], [("h", "via", r"(?i)varnish[ /(]*" + _VER)]),
    ("Express", "framework", None, [("h", "x-powered-by", r"(?i)^express")], []),
    ("Plesk", "hosting", None, [("h", "x-powered-by", r"(?i)plesk")], []),
    # --- keretrendszerek ---
    ("Next.js", "framework", None, [("h", "x-nextjs-cache", r"."), ("h", "x-powered-by", r"(?i)^next\.js"), ("b", r"/_next/static/|__NEXT_DATA__")],
     [("h", "x-powered-by", r"(?i)next\.js " + _VER)]),
    ("Nuxt", "framework", None, [("b", r"/_nuxt/|window\.__NUXT__")], []),
    ("SvelteKit", "framework", None, [("b", r"/_app/immutable/|data-sveltekit-")], []),
    ("Angular", "framework", None, [("b", r"\bng-version=")], [("b", r"ng-version=[\"'](\d+\.\d+\.\d+)")]),
    ("Django", "framework", None, [("c", r"(?i)^csrftoken$"), ("b", r"csrfmiddlewaretoken")], []),
    ("Laravel", "framework", None, [("c", r"(?i)^(?:laravel_session|XSRF-TOKEN)$")], []),
    ("Symfony", "framework", None, [("h", "x-debug-token", r"."), ("h", "x-debug-token-link", r"."), ("c", r"(?i)^sf_redirect$")], []),
    ("ASP.NET", "framework", None, [("c", r"(?i)^(?:ASP\.NET_SessionId|\.AspNetCore\.[A-Za-z]+)$"), ("b", r"__VIEWSTATE\b")], []),
    ("Ruby on Rails", "framework", None, [("b", r"name=\"csrf-param\" content=\"authenticity_token\""), ("h", "x-runtime", r"^\d+\.\d+$")], []),
    ("CodeIgniter", "framework", None, [("c", r"(?i)^ci_session$")], []),
    ("CakePHP", "framework", None, [("c", r"^CAKEPHP$")], []),
    ("Yii", "framework", None, [("c", r"(?i)^(?:YII_CSRF_TOKEN|_csrf-(?:frontend|backend))$")], []),
    ("Java servlet", "framework", None, [("c", r"^JSESSIONID$")], []),
    ("PHP session", "framework", None, [("c", r"^PHPSESSID$")], []),
    # --- CDN / WAF / hosting ---
    ("Cloudflare", "cdn", None, [("h", "cf-ray", r"."), ("h", "server", r"(?i)^cloudflare"), ("c", r"(?i)^(?:__cf_bm|__cflb|cf_clearance)$")], []),
    ("Amazon CloudFront", "cdn", None, [("h", "x-amz-cf-id", r"."), ("h", "via", r"(?i)cloudfront")], []),
    ("Akamai", "cdn", None, [("h", "x-akamai-transformed", r"."), ("h", "server", r"(?i)^akamaighost"), ("h", "x-akamai-request-id", r".")], []),
    ("Fastly", "cdn", None, [("h", "x-fastly-request-id", r"."), ("h", "x-served-by", r"(?i)^cache-")], []),
    ("Sucuri", "waf", None, [("h", "x-sucuri-id", r"."), ("h", "server", r"(?i)sucuri")], []),
    ("Imperva Incapsula", "waf", None, [("h", "x-iinfo", r"."), ("c", r"(?i)^(?:incap_ses_|visid_incap_)")], []),
    ("F5 BIG-IP", "waf", None, [("c", r"(?i)^BIGipServer"), ("h", "server", r"(?i)^bigip")], []),
    ("Barracuda", "waf", None, [("c", r"(?i)^barra_counter_session$")], []),
    ("AWS load balancer", "hosting", None, [("c", r"(?i)^AWSALB(?:CORS)?$|^AWSELB$")], []),
    ("Azure Front Door", "cdn", None, [("h", "x-azure-ref", r".")], []),
    ("Vercel", "hosting", None, [("h", "x-vercel-id", r"."), ("h", "server", r"(?i)^vercel")], []),
    ("Netlify", "hosting", None, [("h", "x-nf-request-id", r"."), ("h", "server", r"(?i)^netlify")], []),
    ("GitHub Pages", "hosting", None, [("h", "server", r"^GitHub\.com$"), ("h", "x-github-request-id", r".")], []),
    ("Heroku", "hosting", None, [("h", "via", r"(?i)vegur")], []),
    ("BunnyCDN", "cdn", None, [("h", "server", r"(?i)^bunnycdn")], []),
    ("KeyCDN", "cdn", None, [("h", "server", r"(?i)^keycdn")], []),
    # --- analitika / követők / beágyazott szolgáltatások ---
    ("Google Analytics", "analytics", None, [("b", r"google-analytics\.com/(?:ga|analytics)\.js|googletagmanager\.com/gtag/js")], []),
    ("Google Tag Manager", "tag-manager", None, [("b", r"googletagmanager\.com/gtm\.js")], []),
    ("Matomo", "analytics", None, [("b", r"(?i)/(?:matomo|piwik)\.(?:js|php)\b")], []),
    ("Meta Pixel", "analytics", None, [("b", r"connect\.facebook\.net/[a-z_A-Z]+/fbevents\.js")], []),
    ("Hotjar", "analytics", None, [("b", r"static\.hotjar\.com")], []),
    ("Microsoft Clarity", "analytics", None, [("b", r"clarity\.ms/tag/")], []),
    ("Plausible", "analytics", None, [("b", r"plausible\.io/js/")], []),
    ("Segment", "analytics", None, [("b", r"cdn\.segment\.com/analytics\.js")], []),
    ("HubSpot", "marketing", None, [("b", r"js(?:-eu1)?\.hs-scripts\.com|js\.hsforms\.net")], []),
    ("Intercom", "chat", None, [("b", r"widget\.intercom\.io")], []),
    ("Sentry", "monitoring", None, [("b", r"browser\.sentry-cdn\.com|js\.sentry-cdn\.com")], []),
    ("Cookiebot", "consent", None, [("b", r"consent\.cookiebot\.com")], []),
    ("Stripe.js", "payments", None, [("b", r"js\.stripe\.com/")], []),
    ("reCAPTCHA", "captcha", None, [("b", r"google\.com/recaptcha/|gstatic\.com/recaptcha/")], []),
    ("hCaptcha", "captcha", None, [("b", r"hcaptcha\.com/1/api\.js")], []),
    # --- JS-könyvtárak (verzió a script-URL-ből; (vendor, product) csak a ténylegesen CVE-s könyvtáraknál) ---
    ("jQuery", "js", ("jquery", "jquery"), _libsig("jquery"), _lib("jquery")),
    ("jQuery UI", "js", ("jqueryui", "jquery_ui"), _libsig("jquery-ui"), _lib("jquery-ui")),
    ("Bootstrap", "js", ("getbootstrap", "bootstrap"), _libsig("bootstrap"), _lib("bootstrap")),
    ("AngularJS", "js", ("angularjs", "angular.js"), [("b", r"(?i)\bng-app\b|angular(?:js)?[-@/.]")], [("b", rf"(?i)\bangular(?:js|\.js)?[-@/]{_VER}")]),
    ("Vue.js", "js", ("vuejs", "vue"), [("b", r"(?i)\bvue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js|\bdata-v-[0-9a-f]{6,8}\b")], _lib("vue")),
    ("React", "js", None, [("b", r"data-reactroot|react-dom|reactroot|\breact(?:\.production)?\.min\.js")], _lib("react(?:-dom)?")),
    ("lodash", "js", ("lodash", "lodash"), _libsig("lodash"), _lib("lodash(?:\\.js)?")),
    ("Moment.js", "js", ("momentjs", "moment"), _libsig("moment"), _lib("moment(?:\\.js)?")),
    ("Handlebars", "js", ("handlebarsjs", "handlebars"), _libsig("handlebars"), _lib("handlebars(?:\\.js)?")),
    ("TinyMCE", "js", ("tiny", "tinymce"), _libsig("tinymce"), _lib("tinymce")),
    ("Font Awesome", "ui", None, _libsig("font-?awesome"), _lib("font-?awesome")),
    ("Chart.js", "js", None, _libsig("chart(?:\\.js)?"), _lib("chart(?:\\.js)?")),
    ("axios", "js", None, _libsig("axios"), _lib("axios")),
    ("Alpine.js", "js", None, [("b", r"\bx-data=|alpinejs")], _lib("alpinejs")),
    ("htmx", "js", None, [("b", r"\bhx-(?:get|post|trigger)=|htmx(?:\.min)?\.js")], _lib("htmx(?:\\.org)?")),
]

_COMPILED: list[tuple] | None = None
_GEN_RE = re.compile(r"<meta\s[^>]*?name=[\"']generator[\"'][^>]*?content=[\"']([^\"']{1,200})[\"']|"
                     r"<meta\s[^>]*?content=[\"']([^\"']{1,200})[\"'][^>]*?name=[\"']generator[\"']", re.I)
_VER_OK = re.compile(r"^\d+(?:\.\d+){0,3}$")


def _compiled() -> list[tuple]:
    global _COMPILED
    if _COMPILED is None:
        def cp(sig):
            return tuple(sig[:-1]) + (re.compile(sig[-1]),)
        _COMPILED = [(n, c, prod, [cp(x) for x in sigs], [cp(v) for v in vers]) for n, c, prod, sigs, vers in _RULES]
    return _COMPILED


def tech_detect(headers: dict | None, cookies: list[str] | None, body: str | None) -> list[dict]:
    """Bővített ujjlenyomat: fejléc + süti-nevek + meta generator + törzs (HTML, script/link URL-ek). Csak olvasás,
    nincs új kérés. -> [{name, cat, version (str|''), vendor, product}]; vendor/product csak CVE-illeszthető, pontos
    (x.y[.z]) verziónál van kitöltve – megbízhatatlan verziót nem adunk, a CVE-illesztés kihagyja."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    ck = [str(c) for c in cookies or []]
    b = (body or "")[:_HTTP_MAX]
    gens = [g[0] or g[1] for g in _GEN_RE.findall(b)]
    gen = " | ".join(gens)

    def sig_hit(sg) -> bool:
        k = sg[0]
        if k == "h":
            return sg[1] in h and bool(sg[2].search(h[sg[1]]))
        if k == "c":
            return any(sg[1].search(c) for c in ck)
        if k == "g":
            return any(sg[1].search(g) for g in gens)
        return bool(sg[1].search(b))

    out: list[dict] = []
    for name, cat, prod, sigs, vers in _compiled():
        if not any(sig_hit(sg) for sg in sigs):
            continue
        ver = ""
        for v in vers:
            src = (h.get(v[1], "") if v[0] == "h" else gen if v[0] == "g" else b)
            rx = v[2] if v[0] == "h" else v[1]
            m = rx.search(src)
            if m and _VER_OK.match(m.group(1) or ""):
                ver = m.group(1)
                break
        full = bool(prod) and bool(re.match(r"^\d+\.\d+", ver))
        out.append({"name": name, "cat": cat, "version": ver, "vendor": prod[0] if full else "", "product": prod[1] if full else ""})
    return out


def tech_labels(found: list[dict]) -> list[str]:
    return [f"{x['name']} {x['version']}".strip() for x in found]


async def grab_banner(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """Passzív banner: csatlakozás után rövid ideig olvasunk (sok szolgáltatás magától köszön)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return None
    try:
        data = await asyncio.wait_for(reader.read(_BANNER_MAX), timeout=timeout)
        txt = data.decode("latin-1", "replace").strip()
        txt = "".join(c for c in txt if c.isprintable() or c in "\t")
        return txt[:200] or None
    except (asyncio.TimeoutError, OSError):
        return None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass


# CDN/WAF-felismeréshez (app/edge.py) eltárolt válaszfejlécek
_EDGE_HDR = ("cf-ray", "cf-cache-status", "x-amz-cf-id", "x-amz-cf-pop", "x-akamai-transformed", "x-akamai-request-id",
             "x-fastly-request-id", "x-served-by", "x-sucuri-id", "x-sucuri-cache", "x-iinfo", "x-cdn", "x-azure-ref", "via")


async def probe_http(host: str, ip: str, port: int, tls: bool, timeout: float = 6.0) -> dict | None:
    """HTTP(S) próba az IP-n, a hostnév Host-fejléccel (vhost). -> {status, server, title} vagy None."""
    scheme = "https" if tls else "http"

    def _sync():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((ip, port), timeout=timeout)
        sock = raw
        try:
            if tls:
                sock = ctx.wrap_socket(raw, server_hostname=host)
            req = (f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: domain-recon/1.0 (+sadrobot)\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n").encode()
            sock.sendall(req)
            buf = b""
            while len(buf) < _HTTP_MAX:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buf += chunk
            return buf
        finally:
            try:
                sock.close()
            except Exception:  # noqa: BLE001
                pass

    try:
        buf = await asyncio.wait_for(asyncio.to_thread(_sync), timeout=timeout + 2)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return None
    if not buf:
        return None
    head, _, body = buf.partition(b"\r\n\r\n")
    head_txt = head.decode("latin-1", "replace")
    status = None
    m = re.match(r"HTTP/\d\.\d\s+(\d{3})", head_txt)
    if m:
        status = int(m.group(1))
    headers: dict[str, str] = {}
    cookies: list[str] = []                      # a Set-Cookie fejlécek neve (a dict csak az utolsót tartaná meg)
    for line in head_txt.split("\r\n")[1:]:
        k, _, v = line.partition(":")
        if v:
            headers[k.strip().lower()] = v.strip()
            if k.strip().lower() == "set-cookie":
                cookies.append(v.strip().split("=", 1)[0][:60])
    server = headers.get("server", "")[:120] or None
    body_txt = body[:_HTTP_MAX].decode("utf-8", "replace")
    title = None
    mt = _TITLE.search(body[:_HTTP_MAX])
    if mt:
        title = re.sub(r"\s+", " ", mt.group(1).decode("utf-8", "replace")).strip()[:160]
    from . import enrich                         # technológia-ujjlenyomat (fejléc + törzs)
    tech = enrich.detect_tech(headers, body_txt)
    found = tech_detect(headers, cookies, body_txt)         # bővített szabálykészlet (CMS, webshop, CDN/WAF, analitika, JS-lib)
    have = {t.lower() for t in tech}
    for x in found:
        lbl = f"{x['name']} {x['version']}".strip()
        first = x["name"].lower().split(" ")[0]
        old = next((t for t in tech if t.lower().split(" ")[0] == first), None)
        # a régi (enrich.detect_tech) címkét nem írjuk át: a seocheck/discovery pontos névre illeszt (a verzió a tech_detail-ben van)
        if not old and lbl.lower() not in have:
            tech.append(lbl)
        have.add(lbl.lower())
    tech = tech[:24]
    ctype = (headers.get("content-type") or "").split(";")[0].strip().lower()
    chash = clen = None
    if not ctype or "html" in ctype:
        stripped = contentdiff.strip_noise(body_txt)
        if stripped:
            chash, clen = contentdiff.content_hash(stripped), len(stripped)
    return {"scheme": scheme, "status": status, "server": server, "title": title or None,
            "powered_by": headers.get("x-powered-by"), "tech": tech,
            "tech_detail": [x for x in found if x["version"]][:20] or None,   # verziós találatok (CVE-illesztéshez)
            # a SEO-jelöltszűréshez: hova irányít, és HTML-e a válasz
            "location": (headers.get("location") or "")[:300] or None,
            "ctype": ctype[:80] or None,
            # tartalom-diffhez (app/contentdiff.py): zajszűrt (script/style/komment nélküli) szöveg hash-e és hossza
            "content_hash": chash, "content_len": clen,
            # CDN/WAF-felismeréshez (app/edge.py): a válaszfejlécek kis, rögzített részhalmaza
            "edge_hdr": {k: headers[k][:120] for k in _EDGE_HDR if k in headers} or None}


async def probe_tls(host: str, ip: str, port: int, timeout: float = 6.0) -> dict | None:
    """TLS-tanúsítvány: CN, SAN-nevek, lejárat. A SAN új aldomain-neveket is adhat."""
    def _sync():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((ip, port), timeout=timeout)
        try:
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                return ss.getpeercert(binary_form=False), ss.getpeercert(binary_form=True)
        finally:
            try:
                raw.close()
            except Exception:  # noqa: BLE001
                pass

    try:
        cert, der = await asyncio.wait_for(asyncio.to_thread(_sync), timeout=timeout + 2)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return None
    # getpeercert verify_mode=CERT_NONE esetén {} → DER-ből olvassuk ki a mezőket
    if not cert and der:
        cert = _parse_der(der)
    if not cert:
        return None
    cn = None
    for rdn in cert.get("subject", []):
        for k, v in rdn:
            if k == "commonName":
                cn = v
    sans = [v for typ, v in cert.get("subjectAltName", []) if typ == "DNS"]
    not_after = cert.get("notAfter")
    exp = None
    if not_after:
        try:
            exp = int(ssl.cert_time_to_seconds(not_after))
        except Exception:  # noqa: BLE001
            exp = None
    return {"cn": cn, "sans": sans[:40], "expires": exp}


def _parse_der(der: bytes) -> dict:
    """Tartalék CERT_NONE-hoz: a DER-tanúsítványt az ssl modullal dekódoljuk ideiglenes PEM-en át."""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        import tempfile, os
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            os.write(fd, pem.encode())
            os.close(fd)
            return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            os.unlink(path)
    except Exception:  # noqa: BLE001
        return {}


async def fingerprint(host: str, ip: str, port: int, timeout: float = 6.0) -> dict:
    """Portszintű ujjlenyomat: web-portnál HTTP(+TLS SAN), egyébként banner. -> mezők a result rekordhoz."""
    out: dict = {"port": port}
    t0 = time.perf_counter()
    if port in TLS_PORTS:
        tlsinfo = await probe_tls(host, ip, port, timeout)
        if tlsinfo:
            out["tls"] = tlsinfo
        if port in (443, 8443) or port in HTTP_PORTS:
            http = await probe_http(host, ip, port, tls=True, timeout=timeout)
            if http:
                out["http"] = http
    elif port in HTTP_PORTS:
        http = await probe_http(host, ip, port, tls=False, timeout=timeout)
        if http:
            out["http"] = http
    else:
        banner = await grab_banner(ip, port, timeout=min(timeout, 3.0))
        if banner:
            out["banner"] = banner
    out["rtt_ms"] = round((time.perf_counter() - t0) * 1000)
    # Létrejött a TCP-kapcsolat, de semmi nem válaszolt (nincs HTTP, TLS, banner): NEM megerősített.
    # Ilyet okozhat a gépen futó végponti védelem / proxy vagy egy köztes eszköz is (2026-11-29: a VPS-en
    # nem figyelő 25/8080/9000 nyitottnak látszott), de néhány valódi szolgáltatás is hallgat (pl. Redis).
    if not (out.get("http") or out.get("tls") or out.get("banner")):
        out["silent"] = True
    return out
