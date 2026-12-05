"""CDN/WAF-felismerés és a lehetséges eredeti (origin) szerverek jelzése – csak a leltár meglévő adatából.

Új kérés nincs: az edge-szolgáltatót a CNAME, az IP ASN-je/szervezete és a már lekért válaszfejlécek (`edge_hdr`)
alapján ismerjük fel; az eredeti szerver *jelölt* egy másik, nem edge mögötti leltár-host, amely vagy ugyanazt a TLS-
nevet mutatja (a tanúsítványa az edge-mögötti nevet is lefedi), vagy azonos favicon-hash-t, névben utal (origin/direct/…)
vagy azonos címet ad. Ez gyanú, nem bizonyíték (`review: True`, ⚑): a jelölt NEM kerül automatikusan a leltárba és nem
kap aktív hatókört – a meglévő hatókör-kapu (`scope`) döntése marad rajta, a jelölt csak a már leltárban lévő hostok közül való.
"""
from __future__ import annotations

import re

from app.airecon import scope as _scope
from app.psl import registrable

# (CNAME-utótag, szolgáltató)
CNAME_EDGE = [
    ("cloudfront.net", "CloudFront"), ("edgekey.net", "Akamai"), ("edgesuite.net", "Akamai"), ("akamaiedge.net", "Akamai"),
    ("akamai.net", "Akamai"), ("akadns.net", "Akamai"), ("fastly.net", "Fastly"), ("fastlylb.net", "Fastly"),
    ("azureedge.net", "Azure CDN/Front Door"), ("azurefd.net", "Azure CDN/Front Door"), ("trafficmanager.net", "Azure Traffic Manager"),
    ("incapdns.net", "Imperva"), ("impervadns.net", "Imperva"), ("sucuri.net", "Sucuri"), ("b-cdn.net", "Bunny"),
    ("cdn77.org", "CDN77"), ("stackpathdns.com", "StackPath"), ("edgecastcdn.net", "Edgio/Edgecast"),
    ("cloudflare.net", "Cloudflare"), ("cdn.cloudflare.net", "Cloudflare"), ("netlify.app", "Netlify"),
    ("vercel-dns.com", "Vercel"), ("lldns.net", "Limelight"),
]

_ORIGIN_NAME = re.compile(r"(^|[-.])(origin|direct|backend|real|orig|raw|source)([-.\d]|$)", re.I)


def _hdr(d: dict) -> dict:
    out: dict[str, str] = {}
    for p in d.get("ports") or []:
        h = (p.get("http") or {})
        for k, v in (h.get("edge_hdr") or {}).items():
            out.setdefault(k, str(v))
        if h.get("server"):
            out.setdefault("server", h["server"])
    return {k.lower(): v for k, v in out.items()}


def _from_headers(h: dict) -> str | None:
    s = h.get("server", "").lower()
    via = h.get("via", "").lower()
    if "cf-ray" in h or s.startswith("cloudflare"):
        return "Cloudflare"
    if "x-amz-cf-id" in h or "cloudfront" in via or "x-amz-cf-pop" in h:
        return "CloudFront"
    if any(k.startswith("x-akamai") for k in h) or "akamaighost" in s or "akamainetstorage" in s:
        return "Akamai"
    if "x-fastly-request-id" in h or ("x-served-by" in h and "cache-" in h["x-served-by"].lower()):
        return "Fastly"
    if "x-sucuri-id" in h or "sucuri" in s:
        return "Sucuri"
    if "x-iinfo" in h or "imperva" in h.get("x-cdn", "").lower() or "incapsula" in h.get("x-cdn", "").lower():
        return "Imperva"
    if "x-azure-ref" in h:
        return "Azure CDN/Front Door"
    if "bunnycdn" in s:
        return "Bunny"
    return None


def detect_edge(d: dict) -> dict | None:
    """Egy host edge-szolgáltatója: {provider, signals[], confidence} vagy None. A `signals` a bizonyíték fajtái:
    `header`, `cname`, `asn` – több egyező jel = magas bizonyosság."""
    votes: dict[str, list[str]] = {}
    hp = _from_headers(_hdr(d))
    if hp:
        votes.setdefault(hp, []).append("header")
    cn = (d.get("cname") or "").lower().rstrip(".")
    for suf, prov in CNAME_EDGE:
        if cn == suf or cn.endswith("." + suf):
            votes.setdefault(prov, []).append("cname")
            break
    kinds = set()
    for info in d.get("ips_info") or []:
        c = _scope.classify(info or {})
        if c and c[0] == "cdn":
            kinds.add(c[1])
    for k in kinds:
        votes.setdefault(_norm(k), []).append("asn")
    if not votes:
        return None
    prov, sig = max(votes.items(), key=lambda kv: len(kv[1]))
    return {"provider": prov, "signals": sorted(set(sig)),
            "confidence": "high" if len(set(sig)) >= 2 or "header" in sig else "medium"}


def _norm(name: str) -> str:
    n = name.lower()
    for key, out in (("cloudflare", "Cloudflare"), ("akamai", "Akamai"), ("fastly", "Fastly"), ("imperva", "Imperva"),
                     ("incapsula", "Imperva"), ("edgio", "Edgio/Edgecast"), ("edgecast", "Edgio/Edgecast"),
                     ("limelight", "Limelight"), ("cdn77", "CDN77"), ("sucuri", "Sucuri")):
        if key in n:
            return out
    return name


def _sans(d: dict) -> set[str]:
    out: set[str] = set()
    for p in d.get("ports") or []:
        for s in ((p.get("tls") or {}).get("sans") or []):
            out.add(s.lower())
    return out


def _covers(sans: set[str], name: str) -> bool:
    name = name.lower()
    for s in sans:
        if s == name:
            return True
        if s.startswith("*.") and name.endswith(s[1:]) and name.count(".") == s.count("."):
            return True
    return False


def _titles(d: dict) -> set[str]:
    return {t for p in d.get("ports") or [] for t in [((p.get("http") or {}).get("title") or "").strip().lower()] if len(t) >= 8}


def _fav(d: dict) -> int | str | None:
    f = d.get("favicon")
    return f.get("hash") if isinstance(f, dict) else None


def analyze(hosts: list[dict], domain: str | None = None) -> dict:
    """A leltár edge-térképe és az eredeti-szerver jelöltek. `domain` = csak az alá tartozó (regisztrált domain) hostok."""
    base = registrable(domain) if domain else None
    pool = [h for h in hosts if h.get("alive") and (not base or registrable(h["host"]) == base)]
    edge = {h["host"]: e for h in pool if (e := detect_edge(h))}
    providers: dict[str, int] = {}
    for e in edge.values():
        providers[e["provider"]] = providers.get(e["provider"], 0) + 1
    plain = [h for h in pool if h["host"] not in edge and h.get("ips")]
    cands = []
    for eh in pool:
        e = edge.get(eh["host"])
        if not e:
            continue
        e_title, e_fav = _titles(eh), _fav(eh)
        for c in plain:
            sig = []
            if _covers(_sans(c), eh["host"]):
                sig.append("tls_san")
            if e_fav is not None and _fav(c) == e_fav:
                sig.append("favicon")
            if _ORIGIN_NAME.search(c["host"].split(".")[0]) and registrable(c["host"]) == registrable(eh["host"]):
                sig.append("name_hint")
            if e_title and e_title & _titles(c):
                sig.append("title")
            if not sig:
                continue
            strong = "tls_san" in sig or "favicon" in sig
            cands.append({"edge_host": eh["host"], "provider": e["provider"], "candidate": c["host"],
                          "ips": (c.get("ips") or [])[:3], "signals": sig,
                          "confidence": "medium" if strong else "low",
                          "scope": c.get("scope"), "review": True})
    cands.sort(key=lambda x: (-len(x["signals"]), x["edge_host"], x["candidate"]))
    return {"edge_hosts": len(edge), "providers": dict(sorted(providers.items(), key=lambda kv: -kv[1])),
            "hosts": [{"host": h, **e} for h, e in sorted(edge.items())][:200],
            "origin_candidates": cands[:100],
            "note": ("Origin candidates are leads from inventory data only (⚑ review): the candidate is not added to the "
                     "inventory and gets no active scope from this. A shared certificate name or favicon is a hint, "
                     "not proof of the origin; confirm ownership before any active check.")}
