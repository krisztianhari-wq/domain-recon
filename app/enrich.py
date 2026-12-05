"""Passzív gazdagítás és jelzések: ASN/ország (Team Cymru), reverse DNS (PTR), domain-posture
(MX/NS/TXT/CAA/SPF/DMARC/DKIM), wildcard-DNS felismerés, subdomain-takeover heurisztika,
valamint (az aktív fázishoz) technológia-ujjlenyomatozás HTTP-válaszból.

Mind kulcs nélküli és kíméletes: a Cymru ASN-adat DNS-en jön, a posture az authoritatív DNS-ből.
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import re
import string

from . import domainmeta, mailposture
from . import netchecks as nc

# ---------------- ASN / ország (Team Cymru, DNS-en) ----------------
async def asn_lookup(ip: str) -> dict | None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version != 4:
        return None
    rev = ".".join(reversed(ip.split(".")))
    _, recs = await nc.dns_query(f"{rev}.origin.asn.cymru.com", "TXT")
    if not recs:
        return None
    parts = [p.strip() for p in recs[0].split("|")]
    if len(parts) < 3:
        return None
    asn, prefix, cc = parts[0], parts[1], parts[2]
    org = None
    _, arecs = await nc.dns_query(f"AS{asn}.asn.cymru.com", "TXT")
    if arecs:
        ap = [p.strip() for p in arecs[0].split("|")]
        org = ap[-1] if ap else None
    return {"asn": asn, "prefix": prefix, "cc": cc, "org": org}


async def reverse_dns(ip: str) -> str | None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version != 4:
        return None
    rev = ".".join(reversed(ip.split(".")))
    _, recs = await nc.dns_query(f"{rev}.in-addr.arpa", "PTR")
    return recs[0].rstrip(".") if recs else None


# ---------------- Domain-posture (apex) ----------------
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "k3", "dkim", "mail", "s1", "s2", "smtp",
                  "mandrill", "zoho", "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3", "mxvault"]


# DNSSEC-algoritmusok (IANA; ajánlás: RFC 8624). PQ-algoritmus még nincs szabványosítva → a legjobb is „classical”.
DNSSEC_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
               10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519",
               16: "ED448", 23: "ECC-GOST12"}
DNSSEC_DEPRECATED = {1, 3, 5, 6, 7, 12}
DNSSEC_RSA_MIN = 2048


def dnssec_crypto(ds: list[str], dnskey: list[str]) -> dict:
    """A DS („keytag alg digest”) és DNSKEY („flags alg bits”) rekordokból: algoritmusok és kulcsok állapota.
    status: deprecated (elavult, cserélendő) | weak (RSA <2048 bit) | classical (ma rendben, de nem PQ)."""
    algs, keys = {}, []
    for r in ds:
        p = r.split()
        if len(p) >= 2 and p[1].isdigit():
            algs.setdefault(int(p[1]), None)
    for r in dnskey:
        p = r.split()
        if len(p) < 3 or not all(x.isdigit() for x in p[:3]):
            continue
        flags, alg, bits = int(p[0]), int(p[1]), int(p[2])
        if not flags & 0x0100:                       # nem zónakulcs
            continue
        algs.setdefault(alg, None)
        st = "deprecated" if alg in DNSSEC_DEPRECATED else ("weak" if bits and bits < DNSSEC_RSA_MIN else "classical")
        keys.append({"role": "KSK" if flags & 1 else "ZSK", "alg": alg,
                     "name": DNSSEC_ALGS.get(alg, str(alg)), "bits": bits or None, "status": st})
    out = {}
    if algs:
        out["dnssec_algs"] = [{"alg": a, "name": DNSSEC_ALGS.get(a, str(a)),
                               "status": "deprecated" if a in DNSSEC_DEPRECATED else "classical"} for a in sorted(algs)]
    if keys:
        out["dnssec_keys"] = sorted(keys, key=lambda k: (k["role"], k["alg"], -(k["bits"] or 0)))
    return out


async def domain_posture(domain: str) -> dict:
    out: dict = {}
    async def q(name, qt):
        _, recs = await nc.dns_query(name, qt)
        return recs
    mx, ns, txt, caa, dmarc, sts, tlsrpt, bimi, ds, dnskey = await asyncio.gather(
        q(domain, "MX"), q(domain, "NS"), q(domain, "TXT"), q(domain, "CAA"), q(f"_dmarc.{domain}", "TXT"),
        q(f"_mta-sts.{domain}", "TXT"), q(f"_smtp._tls.{domain}", "TXT"), q(f"default._bimi.{domain}", "TXT"),
        q(domain, "DS"), q(domain, "DNSKEY"))
    if mx:
        out["mx"] = mx
    if ns:
        out["ns"] = ns
    if caa:
        out["caa"] = caa
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    out["spf"] = spf[0] if spf else None
    dm = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    out["dmarc"] = dm[0] if dm else None
    # DKIM: néhány gyakori selector best-effort
    found = {}
    async def dk(sel):
        _, recs = await nc.dns_query(f"{sel}._domainkey.{domain}", "TXT")
        keyrec = next((r for r in recs if "dkim1" in r.lower() or "p=" in r), None)
        if keyrec:
            found[sel] = keyrec
    await asyncio.gather(*(dk(s) for s in DKIM_SELECTORS))
    out["dkim"] = sorted(found)
    # levéltovábbítás védelme és DNSSEC (csak DNS; a MTA-STS policy-fájlt nem kérjük le)
    out["mta_sts"] = next((t for t in sts if t.lower().startswith("v=stsv1")), None)
    out["tls_rpt"] = next((t for t in tlsrpt if t.lower().startswith("v=tlsrptv1")), None)
    out["bimi"] = next((t for t in bimi if t.lower().startswith("v=bimi1")), None)
    out["dnssec"] = bool(ds)
    out.update(dnssec_crypto(ds, dnskey))
    out["dnskey_present"] = any(len(r.split()) >= 3 and r.split()[0].isdigit() and int(r.split()[0]) & 0x0100 for r in dnskey)
    # tartalmi elemzés (SPF-lánc, DMARC, DKIM-kulcs, MTA-STS policy, TLS-RPT, DNSSEC-lánc); hibánál a régi mezők megmaradnak
    try:
        async def qq(name, qt):
            return await q(name, qt)
        out["mail"] = await mailposture.analyze(
            domain, qq, mx=mx, spf_recs=spf, dmarc_recs=dm, sts_recs=sts, tlsrpt_recs=tlsrpt, dkim_keys=found,
            dkim_tried=len(DKIM_SELECTORS), ds=ds, dnskey=dnskey, crypto=out)
    except Exception:  # noqa: BLE001
        pass
    # domain-szintű metaadatok (security.txt, RDAP, CAA/DANE, SaaS-jelek) – külön kulcs: posture["meta"]; hibánál kimarad
    try:
        out["meta"] = await domainmeta.analyze(domain, q, mx=mx, caa=caa, dnssec=out.get("dnssec"))
    except Exception:  # noqa: BLE001
        pass
    # egyszerű értékelés a UI-hoz
    out["spf_ok"] = bool(out["spf"])
    out["dmarc_ok"] = bool(out["dmarc"])
    return out


# ---------------- Wildcard-DNS felismerés ----------------
async def detect_wildcard(domain: str) -> set:
    """Pár véletlen aldomén feloldása; a kapott IP-k a wildcard-címek (üres halmaz = nincs wildcard)."""
    ips: set[str] = set()
    labels = ["".join(random.choice(string.ascii_lowercase) for _ in range(12)) for _ in range(3)]
    for lbl in labels:
        _, a = await nc.dns_query(f"{lbl}.{domain}", "A")
        ips.update(a)
    return ips


# ---------------- Subdomain-takeover ----------------
# (CNAME-részlet, szolgáltatás, opcionális HTTP-ujjlenyomat az aktív megerősítéshez)
TAKEOVER = [
    ("github.io", "GitHub Pages", "There isn't a GitHub Pages site here"),
    ("herokuapp.com", "Heroku", "No such app"),
    ("herokudns.com", "Heroku", "No such app"),
    ("s3.amazonaws.com", "AWS S3", "NoSuchBucket"),
    ("s3-website", "AWS S3", "NoSuchBucket"),
    ("cloudfront.net", "CloudFront", None),
    ("azurewebsites.net", "Azure App Service", "404 Web Site not found"),
    ("cloudapp.net", "Azure", None),
    ("trafficmanager.net", "Azure Traffic Manager", None),
    ("blob.core.windows.net", "Azure Blob", None),
    ("fastly.net", "Fastly", "Fastly error: unknown domain"),
    ("ghost.io", "Ghost", "Domain error"),
    ("wordpress.com", "WordPress", "Do you want to register"),
    ("myshopify.com", "Shopify", "Sorry, this shop is currently unavailable"),
    ("surge.sh", "Surge", "project not found"),
    ("bitbucket.io", "Bitbucket", "Repository not found"),
    ("readthedocs.io", "Read the Docs", "unknown to Read the Docs"),
    ("netlify.app", "Netlify", "Not Found"),
    ("netlify.com", "Netlify", "Not Found"),
    ("pantheonsite.io", "Pantheon", "The gods are wise"),
    ("zendesk.com", "Zendesk", "Help Center Closed"),
    ("wpengine.com", "WP Engine", None),
    ("pages.dev", "Cloudflare Pages", None),
    ("fly.dev", "Fly.io", None),
]


def takeover_candidate(cname: str | None) -> tuple[str, str] | None:
    """A CNAME egy ismert, takeover-érzékeny szolgáltatásra mutat-e. -> (szolgáltatás, cname) vagy None."""
    if not cname:
        return None
    c = cname.lower().rstrip(".")
    for sub, svc, _fp in TAKEOVER:
        if _takeover_match(c, sub):
            return svc, c
    return None


def _takeover_match(c: str, sub: str) -> bool:
    """Utótag-illesztés címkehatáron: a `github.io.attacker.example` NEM GitHub Pages (régen `sub in c` volt).
    A pont nélküli minta (`s3-website`) egy címke eleje, és csak `*.amazonaws.com` alatt számít."""
    if "." in sub:
        return c == sub or c.endswith("." + sub)
    return c.endswith(".amazonaws.com") and any(lbl.startswith(sub) for lbl in c.split(".")[:-2])


def takeover_fingerprint(service: str) -> str | None:
    for _sub, svc, fp in TAKEOVER:
        if svc == service:
            return fp
    return None


# ---------------- Technológia-ujjlenyomat (aktív, HTTP-válaszból) ----------------
_TECH_HEADER = [
    ("x-powered-by", r"(.+)", "{0}"),
    ("server", r"(cloudflare)", "Cloudflare"),
    ("server", r"(nginx)", "nginx"),
    ("server", r"(apache)", "Apache"),
    ("server", r"(microsoft-iis)", "IIS"),
    ("server", r"(litespeed)", "LiteSpeed"),
    ("server", r"(caddy)", "Caddy"),
    ("x-aspnet-version", r"(.+)", "ASP.NET {0}"),
    ("x-drupal-cache", r".*", "Drupal"),
    ("x-generator", r"(.+)", "{0}"),
]
_TECH_BODY = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"Drupal.settings|sites/default/files", "Drupal"),
    (r"/media/jui/|Joomla!", "Joomla"),
    (r"__NEXT_DATA__", "Next.js"),
    (r"ng-version=", "Angular"),
    (r"data-reactroot|react-dom", "React"),
    (r"window\.__NUXT__", "Nuxt.js"),
    (r"csrfmiddlewaretoken", "Django"),
    (r"Laravel|laravel_session", "Laravel"),
    (r"X-Shopify|cdn\.shopify\.com", "Shopify"),
    (r"wix\.com|_wixCIDX", "Wix"),
    (r"gatsby", "Gatsby"),
]


def detect_tech(headers: dict, body: str) -> list[str]:
    tech: list[str] = []
    h = {k.lower(): str(v) for k, v in (headers or {}).items()}
    for key, pat, label in _TECH_HEADER:
        if key in h:
            m = re.search(pat, h[key], re.I)
            if m:
                tech.append(label.format(*(m.groups() or ("",))).strip())
    b = body or ""
    for pat, label in _TECH_BODY:
        if re.search(pat, b, re.I):
            tech.append(label)
    # egyedi, sorrendtartó
    seen, out = set(), []
    for t in tech:
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out[:12]
