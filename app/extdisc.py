"""Bővített felderítés: felhő-tárhelyek, nyilvános kódkeresés (GitHub), kapcsolódó domainek.

Mindhárom védelmi célú, olvasó művelet:
- Felhő-tárhelyek: a szervezet nevéből képzett tárhelynevekre egy-egy GET a tárhely gyökerére (S3, GCS) ill. DNS
  (Azure tárfiók) + gyakori konténernevek listázása. Objektumot NEM töltünk le; a listából csak a darabszám marad.
  A név egyezése nem bizonyít tulajdont – a találatot ellenőrizni kell.
- Kódkeresés: több szolgáltató – GitHub (token kell: GITHUB_TOKEN, RECON_GITHUB_TOKEN_FILE vagy a `gh` CLI), GitLab (kulcs
  nélkül a nyilvános projektek névkeresése; GITLAB_TOKEN / RECON_GITLAB_TOKEN_FILE mellett kódkeresés), Codeberg (névkeresés).
  A kulcs nélküli forrás csendben kimarad, az állapot a `sources`-ban látszik. A találatokból hostneveket és (maszkolt) titok-mintákat emelünk ki; kulcsot soha nem próbálunk ki.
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


def _own(owner: str, brand: str | None) -> bool:
    """A tulajdonos-névtér tartalmazza a márkanevet (gyenge, de olcsó tulajdon-jelzés; NEM bizonyíték)."""
    return bool(brand) and len(brand) >= 3 and brand.lower() in (owner or "").lower()


def _item(provider: str, repo: str, path: str, url: str, brand: str | None, **kw) -> dict:
    own = _own(repo.split("/")[0], brand)
    return {"provider": provider, "repo": repo, "path": path, "url": url, "hosts": set(), "secrets": [],
            "own_org": own, "ownership": "namespace-match" if own else "unverified", **kw}


async def _github_code(domain: str, brand: str | None) -> tuple[list[dict], int, dict]:
    """GitHub-kódkeresés (token kell). -> (találatok, összes, forrás-állapot)."""
    token = github_token()
    if not token:
        return [], 0, {"provider": "github", "status": "skipped", "error": "no token (GITHUB_TOKEN / RECON_GITHUB_TOKEN_FILE)"}
    queries = [f'"{domain}"', f'"{domain}" password', f'"{domain}" secret', f'"{domain}" token']
    items: dict[str, dict] = {}
    total = 0
    err = None
    headers = {**UA, "Authorization": f"Bearer {token}", "Accept": "application/vnd.github.text-match+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    async with httpx.AsyncClient(headers=headers, timeout=20) as client:
        for i, q in enumerate(queries):
            if i:
                await asyncio.sleep(7)                  # a kódkereső kb. 10 kérés/perc
            try:
                r = await client.get("https://api.github.com/search/code", params={"q": q, "per_page": 30})
            except Exception as e:  # noqa: BLE001
                err = f"request failed: {e.__class__.__name__}"
                break
            if r.status_code in (401, 403, 422, 429):
                err = f"HTTP {r.status_code}"
                break
            data = r.json()
            total = max(total, int(data.get("total_count") or 0))
            for it in data.get("items") or []:
                key = it.get("html_url")
                repo = (it.get("repository") or {}).get("full_name", "")
                e = items.setdefault(key, _item("github", repo, it.get("path"), key, brand))
                for tm in it.get("text_matches") or []:
                    h, sc = _scan_fragment(tm.get("fragment") or "", domain)
                    e["hosts"] |= h
                    e["secrets"] += [x for x in sc if x not in e["secrets"]]
    st = {"provider": "github", "status": "error" if err and not items else "ok", "n": len(items)}
    if err:
        st["error"] = err + (" (partial result)" if items else "")
    return list(items.values()), total, st


def gitlab_token() -> str | None:
    """GITLAB_TOKEN → RECON_GITLAB_TOKEN_FILE. Opcionális: nélküle a GitLab kódkeresés (blobs) kimarad. Sehol nem naplózzuk."""
    t = os.environ.get("GITLAB_TOKEN")
    if t and t.strip():
        return t.strip()
    f = os.environ.get("RECON_GITLAB_TOKEN_FILE")
    if f:
        try:
            v = open(f, encoding="utf-8").read().strip()
            if v:
                return v
        except OSError:
            pass
    return None


REPO_NAME_MAX = 15   # providerenként; csak névegyezés, ezért nem sok


async def _gitlab(domain: str, brand: str | None) -> tuple[list[dict], int, dict]:
    """GitLab: (1) kulcs nélkül a nyilvános projektek névkeresése a márkára; (2) token esetén kódkeresés (blobs) a domainre
    (a gitlab.com globális kódkeresése bejelentkezést kér). A hiányzó token csendben kihagyja a (2)-t, de az állapotban látszik."""
    base = os.environ.get("RECON_GITLAB_URL", "https://gitlab.com").rstrip("/")
    token = gitlab_token()
    headers = {**UA, **({"PRIVATE-TOKEN": token} if token else {})}
    items: dict[str, dict] = {}
    total, notes = 0, []
    async with httpx.AsyncClient(headers=headers, timeout=20) as client:
        if brand and len(brand) >= 3:
            try:
                r = await client.get(f"{base}/api/v4/projects", params={
                    "search": brand, "simple": "true", "per_page": 30, "order_by": "last_activity_at", "visibility": "public"})
                if r.status_code == 200:
                    for p in (r.json() or [])[:30]:
                        path = p.get("path_with_namespace") or ""
                        text = f"{path} {p.get('description') or ''}".lower()
                        if brand.lower() in text and p.get("web_url"):
                            items[p["web_url"]] = _item("gitlab", path, "", p["web_url"], brand, match="repo-name")
                else:
                    notes.append(f"project search HTTP {r.status_code}")
            except Exception as e:  # noqa: BLE001
                notes.append(f"project search failed: {e.__class__.__name__}")
        if token:
            try:
                r = await client.get(f"{base}/api/v4/search", params={"scope": "blobs", "search": domain, "per_page": 30})
                if r.status_code == 200:
                    hits = r.json() or []
                    total = len(hits)
                    projects: dict[int, dict] = {}
                    for h in hits:
                        pid = h.get("project_id")
                        if pid not in projects:
                            pr = await client.get(f"{base}/api/v4/projects/{pid}", params={"simple": "true"})
                            projects[pid] = pr.json() if pr.status_code == 200 else {}
                        pj = projects[pid]
                        path = pj.get("path_with_namespace") or f"project-{pid}"
                        url = f"{pj.get('web_url') or base + '/' + path}/-/blob/{h.get('ref') or 'HEAD'}/{h.get('path') or ''}"
                        e = items.setdefault(url, _item("gitlab", path, h.get("path") or "", url, brand))
                        e.pop("match", None)
                        hs, sc = _scan_fragment(h.get("data") or "", domain)
                        e["hosts"] |= hs
                        e["secrets"] += [x for x in sc if x not in e["secrets"]]
                else:
                    notes.append(f"code search HTTP {r.status_code}")
            except Exception as e:  # noqa: BLE001
                notes.append(f"code search failed: {e.__class__.__name__}")
        else:
            notes.append("code search skipped (no GITLAB_TOKEN / RECON_GITLAB_TOKEN_FILE); project names only")
    out = list(items.values())
    names = [i for i in out if i.get("match") == "repo-name"]
    out = [i for i in out if i.get("match") != "repo-name"] + sorted(names, key=lambda i: not i["own_org"])[:REPO_NAME_MAX]
    st = {"provider": "gitlab", "status": "ok", "n": len(out), "code_search": bool(token)}
    if notes:
        st["error"] = "; ".join(notes)
        if not out and all("failed" in n or "HTTP" in n for n in notes):
            st["status"] = "error"
    return out, total, st


async def _codeberg(domain: str, brand: str | None) -> tuple[list[dict], int, dict]:
    """Codeberg (Gitea): kulcs nélkül a nyilvános tárolók névkeresése a márkára (a Gitea nem ad nyilvános kódkeresést)."""
    if not brand or len(brand) < 3:
        return [], 0, {"provider": "codeberg", "status": "skipped", "error": "no brand name"}
    try:
        async with httpx.AsyncClient(headers=UA, timeout=20) as client:
            r = await client.get("https://codeberg.org/api/v1/repos/search", params={"q": brand, "limit": 30, "sort": "updated"})
    except Exception as e:  # noqa: BLE001
        return [], 0, {"provider": "codeberg", "status": "error", "error": f"request failed: {e.__class__.__name__}"}
    if r.status_code != 200:
        return [], 0, {"provider": "codeberg", "status": "error", "error": f"HTTP {r.status_code}"}
    items = []
    for p in (r.json().get("data") or []):
        full = p.get("full_name") or ""
        if brand.lower() in f"{full} {p.get('description') or ''}".lower() and p.get("html_url"):
            items.append(_item("codeberg", full, "", p["html_url"], brand, match="repo-name"))
    items.sort(key=lambda i: not i["own_org"])
    return items[:REPO_NAME_MAX], 0, {"provider": "codeberg", "status": "ok", "n": len(items[:REPO_NAME_MAX])}


async def code_search(domain: str, brand: str | None = None) -> dict:
    """Több szolgáltatós nyilvános kódkeresés (GitHub, GitLab, Codeberg). Mindenhol ugyanaz: hostnevek + maszkolt titok-minták,
    kulcsot soha nem próbálunk ki, a tulajdon csak névtér-egyezés (`ownership`), nem bizonyíték. A kulcsot igénylő forrás
    (GitHub, a GitLab kódkeresése) kulcs nélkül kimarad, az állapot a `sources` listában látszik."""
    brand = brand or (domain.split(".")[0] if domain else None)
    results = await asyncio.gather(_github_code(domain, brand), _gitlab(domain, brand), _codeberg(domain, brand))
    sources = [r[2] for r in results]
    items = [i for r in results for i in r[0]]
    total = sum(r[1] for r in results)
    if not items and all(s["status"] in ("error", "skipped") for s in sources):
        gh = sources[0]
        return {"error": "; ".join(f"{s['provider']}: {s.get('error', s['status'])}" for s in sources), "sources": sources,
                **({"hint": "set GITHUB_TOKEN / RECON_GITHUB_TOKEN_FILE"} if gh["status"] == "skipped" else {})}
    out = []
    all_hosts: set = set()
    for e in items:
        all_hosts |= e["hosts"]
        out.append({**e, "hosts": sorted(e["hosts"])[:20], "secrets": e["secrets"][:5]})
    out.sort(key=lambda x: (not x["secrets"], not x["own_org"], x.get("match") == "repo-name", x["provider"], x["repo"]))
    return {"domain": domain, "total_count": total, "items": out[:80], "hosts_found": sorted(all_hosts)[:200], "sources": sources,
            "note": "Public code only. Secrets are masked and were never tested. Ownership is a namespace-name match, "
                    "not proof; 'repo-name' rows only match the brand name in the repository name."}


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
