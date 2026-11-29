"""Bővített felderítés: felhő-tárhelyek, nyilvános kódkeresés (GitHub), kapcsolódó domainek.

Mindhárom védelmi célú, olvasó művelet:
- Felhő-tárhelyek: a szervezet nevéből képzett tárhelynevekre egy-egy GET a tárhely gyökerére (S3, GCS) ill. DNS
  (Azure tárfiók) + gyakori konténernevek listázása. Objektumot NEM töltünk le; a listából csak a darabszám marad.
  A név egyezése nem bizonyít tulajdont – a találatot ellenőrizni kell.
- Kódkeresés: a GitHub kódkeresője (token kell: GITHUB_TOKEN, RECON_GITHUB_TOKEN_FILE vagy a `gh` CLI bejelentkezése).
  A találatokból hostneveket és (maszkolt) titok-mintákat emelünk ki; kulcsot soha nem próbálunk ki.
- Kapcsolódó domainek: (1) a szervezet SAJÁT névszervereit használó más domainek (HackerTarget findshareddns, ingyenes,
  napi kb. 20 lekérdezés), (2) a seed tanúsítványaiban (CT) együtt szereplő más domainek, (3) a leltár TLS-tanúsítványainak
  más domainjei. Nagy szolgáltatói névszervert (Cloudflare, AWS, …) nem kérdezünk le: az több millió idegen domain.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess

import httpx

from app import netchecks as nc
from app.vulncheck import _SECRET_RES, _mask

UA = {"User-Agent": "domain-recon-extdisc"}

# ------------------------------------------------------------------ felhő-tárhelyek
SUFFIXES = ["", "-dev", "-test", "-staging", "-stage", "-prod", "-production", "-backup", "-backups", "-data",
            "-assets", "-static", "-media", "-files", "-public", "-uploads", "-logs", "-images", "-www", "-web",
            "-cdn", "-docs", "-archive", "-export", "-reports"]
AZURE_CONTAINERS = ["public", "data", "backup", "backups", "files", "assets", "images", "uploads", "static", "media",
                    "web", "$web", "documents"]
MAX_NAMES = 80


def bucket_names(keywords: list[str]) -> list[str]:
    out: list[str] = []
    for k in keywords:
        k = re.sub(r"[^a-z0-9.-]", "", (k or "").lower()).strip(".-")
        if len(k) < 3:
            continue
        for suf in SUFFIXES:
            n = f"{k}{suf}"
            if 3 <= len(n) <= 63 and n not in out:
                out.append(n)
    return out[:MAX_NAMES]


async def _s3(client, name: str) -> dict | None:
    url = f"https://s3.amazonaws.com/{name}/" if "." in name else f"https://{name}.s3.amazonaws.com/"
    try:
        r = await client.get(url, timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if r.status_code == 404:
        return None
    body = r.text[:200000] if r.status_code == 200 else ""
    if r.status_code == 200 and "<ListBucketResult" in body:
        return {"provider": "aws-s3", "name": name, "state": "public-listable", "objects_listed": body.count("<Key>"), "url": url}
    if r.status_code in (301, 307, 400, 403):
        return {"provider": "aws-s3", "name": name, "state": "exists-private", "url": url}
    return None


async def _gcs(client, name: str) -> dict | None:
    url = f"https://storage.googleapis.com/{name}/"
    try:
        r = await client.get(url, timeout=10)
    except Exception:  # noqa: BLE001
        return None
    if r.status_code == 404:
        return None
    body = r.text[:200000] if r.status_code == 200 else ""
    if r.status_code == 200 and "<ListBucketResult" in body:
        return {"provider": "gcs", "name": name, "state": "public-listable", "objects_listed": body.count("<Key>"), "url": url}
    if r.status_code in (401, 403):
        return {"provider": "gcs", "name": name, "state": "exists-private", "url": url}
    return None


async def _azure(client, name: str) -> list[dict]:
    acct = re.sub(r"[^a-z0-9]", "", name)[:24]
    if len(acct) < 3:
        return []
    host = f"{acct}.blob.core.windows.net"
    _, cn = await nc.dns_query(host, "CNAME")
    _, a = await nc.dns_query(host, "A") if not cn else (0, [])
    if not cn and not a:
        return []
    out = [{"provider": "azure-blob", "name": acct, "state": "exists", "url": f"https://{host}/"}]
    for c in AZURE_CONTAINERS:
        url = f"https://{host}/{c}?restype=container&comp=list&maxresults=50"
        try:
            r = await client.get(url, timeout=10)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code == 200 and "<EnumerationResults" in r.text:
            out.append({"provider": "azure-blob", "name": f"{acct}/{c}", "state": "public-listable",
                        "objects_listed": r.text.count("<Blob>"), "url": url.split("?")[0]})
    return out


async def cloud_buckets(keywords: list[str]) -> dict:
    names = bucket_names(keywords)
    sem = asyncio.Semaphore(8)
    found: list[dict] = []
    async with httpx.AsyncClient(headers=UA, follow_redirects=False) as client:
        async def one(n: str):
            async with sem:
                for res in await asyncio.gather(_s3(client, n), _gcs(client, n)):
                    if res:
                        found.append(res)
                if "." not in n:
                    found.extend(await _azure(client, n))
        await asyncio.gather(*(one(n) for n in names))
    rank = {"public-listable": 0, "exists-private": 1, "exists": 2}
    found.sort(key=lambda x: (rank.get(x["state"], 9), x["provider"], x["name"]))
    return {"keywords": keywords, "tried": len(names), "found": found,
            "note": "A name match does not prove ownership; verify before reporting. No object was downloaded."}


# ------------------------------------------------------------------ kódkeresés (GitHub)
def github_token() -> str | None:
    """GITHUB_TOKEN → RECON_GITHUB_TOKEN_FILE → a `gh` CLI bejelentkezése (csak ha telepítve). Sehol nem naplózzuk."""
    t = os.environ.get("GITHUB_TOKEN")
    if t:
        return t.strip()
    f = os.environ.get("RECON_GITHUB_TOKEN_FILE")
    if f:
        try:
            v = open(f, encoding="utf-8").read().strip()
            if v:
                return v
        except OSError:
            pass
    gh = shutil.which("gh")
    if gh and os.environ.get("RECON_GITHUB_USE_GH", "1") == "1":
        try:
            r = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, timeout=5)  # nosec B603
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except Exception:  # noqa: BLE001
            pass
    return None


_GENERIC_SECRET = re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|token)\b\s*[:=]\s*['\"]?([^'\"\s,;]{6,})")


def _scan_fragment(text: str, domain: str) -> tuple[set, list]:
    hosts = {h.lower() for h in re.findall(r"[a-z0-9][a-z0-9.-]*\." + re.escape(domain), text, re.I)}
    secrets = []
    for name, rx in _SECRET_RES:
        for m in rx.finditer(text):
            secrets.append(f"{name}: {_mask(m.group(0))}")
    for m in _GENERIC_SECRET.finditer(text):
        secrets.append(f"{m.group(1)}=: {_mask(m.group(2))}")
    return hosts, secrets


async def code_search(domain: str, brand: str | None = None) -> dict:
    token = github_token()
    if not token:
        return {"error": "no GitHub token configured (GITHUB_TOKEN / RECON_GITHUB_TOKEN_FILE)"}
    queries = [f'"{domain}"', f'"{domain}" password', f'"{domain}" secret', f'"{domain}" token']
    items: dict[str, dict] = {}
    total = 0
    headers = {**UA, "Authorization": f"Bearer {token}", "Accept": "application/vnd.github.text-match+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    async with httpx.AsyncClient(headers=headers, timeout=20) as client:
        for i, q in enumerate(queries):
            if i:
                await asyncio.sleep(7)                  # a kódkereső kb. 10 kérés/perc
            try:
                r = await client.get("https://api.github.com/search/code", params={"q": q, "per_page": 30})
            except Exception as e:  # noqa: BLE001
                return {"error": f"GitHub request failed: {e.__class__.__name__}"}
            if r.status_code in (401, 403, 422, 429):
                if items:
                    break
                return {"error": f"GitHub code search HTTP {r.status_code}"}
            data = r.json()
            total = max(total, int(data.get("total_count") or 0))
            for it in data.get("items") or []:
                key = it.get("html_url")
                repo = (it.get("repository") or {}).get("full_name", "")
                owner = repo.split("/")[0].lower()
                e = items.setdefault(key, {"repo": repo, "path": it.get("path"), "url": key, "hosts": set(), "secrets": [],
                                           "own_org": bool(brand) and brand.lower() in owner})
                for tm in it.get("text_matches") or []:
                    h, s = _scan_fragment(tm.get("fragment") or "", domain)
                    e["hosts"] |= h
                    e["secrets"] += [x for x in s if x not in e["secrets"]]
    out = []
    all_hosts: set = set()
    for e in items.values():
        all_hosts |= e["hosts"]
        out.append({**e, "hosts": sorted(e["hosts"])[:20], "secrets": e["secrets"][:5]})
    out.sort(key=lambda x: (not x["secrets"], not x["own_org"], x["repo"]))
    return {"domain": domain, "total_count": total, "items": out[:60], "hosts_found": sorted(all_hosts)[:200],
            "note": "Public code only. Secrets are masked and were never tested."}


# ------------------------------------------------------------------ kapcsolódó domainek
_PROVIDER_NS = re.compile(r"cloudflare|awsdns|azure-dns|googledomains|google\.com|domaincontrol|nsone|ultradns|dnsmadeeasy|"
                          r"akam|ovh|hetzner|digitalocean|linode|gandi|namecheap|registrar|wixdns|squarespace|dynect|"
                          r"rackspace|hostinger|name-services|dnsimple|he\.net|afternic|parking|sedo|bodis", re.I)


SHARED_NS_MAX = 250   # efölött a „saját” névszerver valójában szolgáltatói (pl. regisztrátoré)


def _base(name: str) -> str:
    parts = name.lower().strip(".").lstrip("*.").split(".")
    if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def related_domains(domain: str, inventory: list[dict] | None = None) -> dict:
    domain = _base(domain)
    _, ns = await nc.dns_query(domain, "NS")
    ns = [n.rstrip(".").lower() for n in ns]
    own_ns = [n for n in ns if not _PROVIDER_NS.search(n)]
    shared: dict[str, list[str]] = {}
    notes = []
    async with httpx.AsyncClient(headers=UA, timeout=40) as client:
        for n in own_ns[:1]:                 # a HackerTarget napi kerete kicsi; a 2. NS ugyanazt adná
            try:
                r = await client.get("https://api.hackertarget.com/findshareddns/", params={"q": n})
                txt = r.text.strip()
                if r.status_code != 200 or "API count exceeded" in txt or txt.startswith("error"):
                    notes.append(f"shared-NS lookup for {n}: {txt[:80]}")
                    continue
                doms = sorted({_base(x) for x in txt.split() if "." in x and _base(x) != domain})
                brand = domain.split(".")[0]
                if len(doms) > SHARED_NS_MAX and brand not in _base(n):
                    # túl sok domain → valójában szolgáltatói / regisztrátori névszerver (más ügyfelek domainjei)
                    notes.append(f"{n} serves {len(doms)}+ domains: treated as a provider name server, skipped")
                    continue
                shared[n] = doms[:300]
            except Exception as e:  # noqa: BLE001
                notes.append(f"shared-NS lookup for {n} failed: {e.__class__.__name__}")
        cert: dict[str, int] = {}
        try:
            r = await client.get("https://crt.sh/", params={"q": domain, "output": "json"})
            for row in r.json():
                for nm in (row.get("name_value") or "").lower().split():
                    nm = nm.lstrip("*.")
                    if "@" in nm or nm == domain or nm.endswith("." + domain):
                        continue
                    b = _base(nm)
                    cert[b] = cert.get(b, 0) + 1
        except Exception as e:  # noqa: BLE001
            notes.append(f"crt.sh co-occurrence failed: {e.__class__.__name__}")
    tls: dict[str, int] = {}
    for h in inventory or []:
        for p in h.get("ports") or []:
            for s in ((p.get("tls") or {}).get("sans") or []):
                s = s.lower().lstrip("*.")
                if s and not (s == domain or s.endswith("." + domain)):
                    b = _base(s)
                    tls[b] = tls.get(b, 0) + 1
    if ns and not own_ns:
        notes.append("the domain uses provider name servers (" + ", ".join(ns[:2]) + "): shared-NS lookup skipped")
    cands: dict[str, set] = {}
    for n, doms in shared.items():
        for d in doms:
            cands.setdefault(d, set()).add(f"shared-ns:{n}")
    for d in cert:
        cands.setdefault(d, set()).add("certificate")
    for d in tls:
        cands.setdefault(d, set()).add("tls-san")
    rows = sorted(({"domain": d, "sources": sorted(s)} for d, s in cands.items()),
                  key=lambda x: (-len(x["sources"]), x["domain"]))
    return {"domain": domain, "name_servers": ns, "own_name_servers": own_ns, "candidates": rows[:400],
            "notes": notes + ["Related ≠ owned: verify ownership before scanning a candidate."]}
