"""Subdomain-takeover ellenőrzés szolgáltatónkénti szabályokkal (csak DNS és GET, semmit nem foglalunk le).

A CNAME-utótag azonosítja a szolgáltatót; a szabály megmondja, mi a szolgáltató jellemző hibaoldala, és hogy a
gazdátlan erőforrás (NXDOMAIN-célpont vagy hibaoldal) általában lefoglalható-e. Állapotok (`status`):

- `dangling`           – a CNAME célja nem létezik (NXDOMAIN), de a szolgáltatónál ez nem jelent lefoglalható erőforrást
- `likely_claimable`   – a cél nem létezik, vagy a szolgáltató „nincs ilyen erőforrás” oldala jött, és az a szolgáltatónál
                         általában lefoglalható (a név szabadon regisztrálható)
- `provider_error_page`– a szolgáltató hibaoldala jön, de a szolgáltatónál nem foglalható le csak úgy (pl. verifikáció kell)
- `not_claimable`      – a cél kiszolgál (nincs hibaoldal): a név nem gazdátlan
- `inconclusive`       – nincs elég bizonyíték (nincs HTTP-válasz, DNS-hiba) – NEM jelent biztonságot

Az NS- és MX-takeover (`delegation_check`): a delegált névszerver vagy a levélszerver neve nem oldódik fel; ha a
regisztrálható domainje sem létezik (NXDOMAIN), lejárt/regisztrálható domainre mutat (`likely_claimable`).
A szabályok karbantartandók (a szolgáltatók hibaoldalai változnak; a can-i-take-over-xyz projekt a mérvadó forrás).
"""
from __future__ import annotations

import asyncio

from app import netchecks as nc
from app.psl import registrable

STATUSES = ("dangling", "provider_error_page", "likely_claimable", "not_claimable", "inconclusive")
_RANK = {"likely_claimable": 0, "provider_error_page": 1, "dangling": 2, "inconclusive": 3, "not_claimable": 4}

# (CNAME-utótag, szolgáltatás, hibaoldal-minták, claim, nx_claim)
#   claim: "yes" = a hibaoldal a szabad névre utal, és az regisztrálható; "no" = hibaoldal, de nem foglalható szabadon
#   nx_claim: a cél NXDOMAIN-ja önmagában is foglalható erőforrást jelent (pl. *.azurewebsites.net)
RULES: list[dict] = [
    {"suffix": "github.io", "service": "GitHub Pages", "fp": ["There isn't a GitHub Pages site here"], "claim": "yes", "nx": False},
    {"suffix": "herokuapp.com", "service": "Heroku", "fp": ["No such app", "herokucdn.com/error-pages/no-such-app"], "claim": "yes", "nx": False},
    {"suffix": "herokudns.com", "service": "Heroku", "fp": ["No such app"], "claim": "yes", "nx": False},
    {"suffix": "s3.amazonaws.com", "service": "AWS S3", "fp": ["NoSuchBucket", "The specified bucket does not exist"], "claim": "yes", "nx": False},
    {"suffix": "s3-website", "service": "AWS S3", "fp": ["NoSuchBucket", "The specified bucket does not exist"], "claim": "yes", "nx": False},
    {"suffix": "elasticbeanstalk.com", "service": "AWS Elastic Beanstalk", "fp": [], "claim": "yes", "nx": True},
    {"suffix": "cloudfront.net", "service": "CloudFront", "fp": ["The request could not be satisfied", "Bad request"], "claim": "no", "nx": False},
    {"suffix": "azurewebsites.net", "service": "Azure App Service", "fp": ["404 Web Site not found", "Error 404 - Web app not found"], "claim": "yes", "nx": True},
    {"suffix": "cloudapp.net", "service": "Azure", "fp": [], "claim": "yes", "nx": True},
    {"suffix": "cloudapp.azure.com", "service": "Azure", "fp": [], "claim": "yes", "nx": True},
    {"suffix": "trafficmanager.net", "service": "Azure Traffic Manager", "fp": [], "claim": "yes", "nx": True},
    {"suffix": "blob.core.windows.net", "service": "Azure Blob", "fp": ["The requested URI does not represent any resource"], "claim": "yes", "nx": True},
    {"suffix": "azureedge.net", "service": "Azure CDN", "fp": [], "claim": "yes", "nx": True},
    {"suffix": "fastly.net", "service": "Fastly", "fp": ["Fastly error: unknown domain"], "claim": "yes", "nx": False},
    {"suffix": "ghost.io", "service": "Ghost", "fp": ["The thing you were looking for is no longer here", "Domain error"], "claim": "yes", "nx": False},
    {"suffix": "wordpress.com", "service": "WordPress", "fp": ["Do you want to register"], "claim": "yes", "nx": False},
    {"suffix": "myshopify.com", "service": "Shopify", "fp": ["Sorry, this shop is currently unavailable"], "claim": "yes", "nx": False},
    {"suffix": "surge.sh", "service": "Surge", "fp": ["project not found"], "claim": "yes", "nx": False},
    {"suffix": "bitbucket.io", "service": "Bitbucket", "fp": ["Repository not found"], "claim": "yes", "nx": False},
    {"suffix": "readthedocs.io", "service": "Read the Docs", "fp": ["unknown to Read the Docs"], "claim": "yes", "nx": False},
    {"suffix": "netlify.app", "service": "Netlify", "fp": ["Not Found - Request ID"], "claim": "yes", "nx": False},
    {"suffix": "netlify.com", "service": "Netlify", "fp": ["Not Found - Request ID"], "claim": "yes", "nx": False},
    {"suffix": "pantheonsite.io", "service": "Pantheon", "fp": ["The gods are wise", "404 error unknown site"], "claim": "yes", "nx": False},
    {"suffix": "zendesk.com", "service": "Zendesk", "fp": ["Help Center Closed", "this help center no longer exists"], "claim": "no", "nx": False},
    {"suffix": "wpengine.com", "service": "WP Engine", "fp": ["The site you were looking for couldn't be found"], "claim": "no", "nx": False},
    {"suffix": "pages.dev", "service": "Cloudflare Pages", "fp": ["There is nothing here yet"], "claim": "no", "nx": False},
    {"suffix": "fly.dev", "service": "Fly.io", "fp": ["404 Not Found"], "claim": "no", "nx": False},
    {"suffix": "vercel.app", "service": "Vercel", "fp": ["DEPLOYMENT_NOT_FOUND", "The deployment could not be found"], "claim": "no", "nx": False},
    {"suffix": "statuspage.io", "service": "Statuspage", "fp": ["You are being redirected", "Status page pushed a new version"], "claim": "no", "nx": False},
    {"suffix": "helpscoutdocs.com", "service": "Help Scout", "fp": ["No settings were found for this company"], "claim": "yes", "nx": False},
    {"suffix": "cargocollective.com", "service": "Cargo", "fp": ["404 Not Found"], "claim": "no", "nx": False},
    {"suffix": "webflow.io", "service": "Webflow", "fp": ["The page you are looking for doesn't exist or has been moved"], "claim": "no", "nx": False},
]


def _match(c: str, sub: str) -> bool:
    """Utótag-illesztés címkehatáron (a `github.io.attacker.example` NEM GitHub Pages). A pont nélküli minta
    (`s3-website`) egy címke eleje, és csak `*.amazonaws.com` alatt számít."""
    if "." in sub:
        return c == sub or c.endswith("." + sub)
    return c.endswith(".amazonaws.com") and any(lbl.startswith(sub) for lbl in c.split(".")[:-2])


def rule_for(cname: str | None) -> dict | None:
    if not cname:
        return None
    c = cname.lower().rstrip(".")
    for r in RULES:
        if _match(c, r["suffix"]):
            return r
    return None


def candidate(cname: str | None) -> tuple[str, str] | None:
    """A CNAME takeover-érzékeny szolgáltatásra mutat-e. -> (szolgáltatás, cname) vagy None."""
    r = rule_for(cname)
    return (r["service"], cname.lower().rstrip(".")) if r else None


def classify(rule: dict, target_nx: bool | None, http: dict | None) -> tuple[str, str]:
    """Tiszta döntés. `target_nx`: a CNAME célja NXDOMAIN-e (True/False; None = nem tudjuk, DNS-hiba).
    `http`: None (nem kértük / nem jött válasz) vagy {"status": int, "body": str}. -> (status, evidence)."""
    svc = rule["service"]
    if http is not None:
        body = (http.get("body") or "").lower()
        hit = next((p for p in rule["fp"] if p.lower() in body), None)
        if hit:
            if rule["claim"] == "yes":
                return "likely_claimable", f"{svc} error page ({hit!r}); the resource name looks unclaimed and is registrable"
            return "provider_error_page", f"{svc} error page ({hit!r}); not freely claimable at this provider (verification needed)"
    if target_nx:
        if rule["nx"]:
            return "likely_claimable", f"CNAME target does not exist (NXDOMAIN) and {svc} lets anyone register that name"
        return "dangling", f"CNAME target does not exist (NXDOMAIN); {svc} does not normally let it be claimed freely"
    if http is not None:
        if http.get("status"):
            return "not_claimable", f"{svc} target resolves and serves HTTP {http['status']} without an error page"
    if target_nx is None:
        return "inconclusive", "DNS lookup of the CNAME target failed; no evidence either way"
    return "inconclusive", f"{svc} target resolves; no HTTP evidence yet (active phase confirms)"


async def target_nxdomain(cname: str) -> bool | None:
    """True = a név biztosan nem létezik (NXDOMAIN), False = létezik, None = nem eldönthető (resolver-hiba)."""
    rcode, recs = await nc.dns_query(cname.rstrip("."), "A")
    if rcode is None:
        return None
    if rcode == 3:
        return True
    if recs:
        return False
    _, aaaa = await nc.dns_query(cname.rstrip("."), "AAAA")
    return False if aaaa else (False if rcode == 0 else None)


def verdict_dict(rule: dict, cname: str, status: str, evidence: str, *, dangling: bool) -> dict:
    """A host `takeover` rekordja. A régi mezők (service, cname, dangling, confirmed) megmaradnak."""
    return {"service": rule["service"], "cname": cname.lower().rstrip("."), "dangling": dangling,
            "confirmed": True if status in ("likely_claimable", "provider_error_page") else None,
            "status": status, "evidence": evidence, "kind": "cname", "claim": rule["claim"]}


async def assess_cname(cname: str, info: dict | None = None, http: dict | None = None) -> dict | None:
    """Passzív (http=None) vagy HTTP-bizonyítékkal bővített értékelés. None, ha nem ismert szolgáltató."""
    rule = rule_for(cname)
    if not rule:
        return None
    nx = await target_nxdomain(cname)
    status, ev = classify(rule, nx, http)
    dangling = bool(nx) or (bool(info) and not info.get("ips"))
    return verdict_dict(rule, cname, status, ev, dangling=dangling)


# ------------------------------------------------------------------ NS / MX takeover
async def _exists(name: str) -> bool | None:
    """Van-e a névnek bármilyen (A/AAAA) válasza. None = nem eldönthető."""
    rc, a = await nc.dns_query(name, "A")
    if rc is None:
        return None
    if a:
        return True
    rc6, aaaa = await nc.dns_query(name, "AAAA")
    if aaaa:
        return True
    return False if rc == 3 else (None if rc6 is None else False)


async def _check_target(kind: str, name: str) -> dict | None:
    name = name.rstrip(".").lower()
    ex = await _exists(name)
    if ex is None:
        return {"kind": kind, "target": name, "status": "inconclusive", "evidence": "DNS lookup failed"}
    if ex:
        return None
    reg = registrable(name)
    rcode, _ = await nc.dns_query(reg, "NS")
    if rcode == 3:
        return {"kind": kind, "target": name, "status": "likely_claimable", "registrable": reg,
                "evidence": f"{kind.upper()} target does not resolve and its registrable domain {reg} does not exist "
                            "(unregistered or expired): whoever registers it can serve this record"}
    if rcode is None:
        return {"kind": kind, "target": name, "status": "inconclusive", "evidence": "DNS lookup failed"}
    return {"kind": kind, "target": name, "status": "dangling", "registrable": reg,
            "evidence": f"{kind.upper()} target does not resolve, but its domain {reg} is registered "
                        "(a dangling record, not claimable by registration)"}


async def delegation_check(domain: str, posture: dict | None = None) -> list[dict]:
    """A domain (apex) NS- és MX-rekordjainak célpontjai: nem feloldható / lejárt domainre mutatók. Csak DNS.
    A `posture` a már lekért `domain_posture` (ns / mx listák); ha nincs, lekérjük."""
    ns = list((posture or {}).get("ns") or [])
    mx = list((posture or {}).get("mx") or [])
    if posture is None:
        (_, ns), (_, mx) = await asyncio.gather(nc.dns_query(domain, "NS"), nc.dns_query(domain, "MX"))
    targets: list[tuple[str, str]] = [("ns", n) for n in ns]
    for m in mx:
        p = m.split()
        host = p[-1] if p else ""
        if host and host != ".":
            targets.append(("mx", host))
    seen, uniq = set(), []
    for k, n in targets:
        if (k, n.lower().rstrip(".")) not in seen:
            seen.add((k, n.lower().rstrip(".")))
            uniq.append((k, n))
    res = await asyncio.gather(*(_check_target(k, n) for k, n in uniq[:20]))
    out = [r for r in res if r]
    out.sort(key=lambda r: (_RANK.get(r["status"], 9), r["target"]))
    return out
