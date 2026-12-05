"""Passzív aldomén-források (kulcs nélküli, nyilvános). Mind a célpont MEGÉRINTÉSE nélkül dolgozik:
tanúsítvány-naplók, passzív DNS-aggregátorok és webarchívum nevekből gyűjt.

Minden forrás hibatűrő (egy forrás kiesése nem állítja meg a többit), és saját időkorláttal fut.
"""
from __future__ import annotations

import asyncio
import re

import httpx

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,62})(\.[a-z0-9]([a-z0-9\-]{0,62}))+$")


class SourceError(Exception):
    """A forrás nem adott használható választ (HTTP-hiba, korlát, értelmezhetetlen tartalom)."""


def _ok(r) -> None:
    if r.status_code != 200:
        raise SourceError(f"HTTP {r.status_code}")


def _clean(name: str, domain: str) -> str | None:
    n = (name or "").strip().lower().lstrip("*.").rstrip(".")
    if not n or " " in n:
        return None
    if not (n == domain or n.endswith("." + domain)):
        return None
    if not _HOST_RE.match(n):
        return None
    return n


async def _certspotter(client, domain, out):
    after = None
    for _ in range(6):
        url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
        if after:
            url += f"&after={after}"
        r = await client.get(url, timeout=30)
        if r.status_code != 200:
            if after is None:
                raise SourceError(f"HTTP {r.status_code}")
            raise SourceError(f"HTTP {r.status_code} a(z) {_ + 1}. oldalon (részleges)")
        data = r.json()
        if not data:
            break
        for rec in data:
            for n in rec.get("dns_names", []):
                c = _clean(n, domain)
                if c:
                    out.add(c)
        after = data[-1].get("id")
        await asyncio.sleep(0.5)


async def _crtsh(client, domain, out):
    r = await client.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=40)
    _ok(r)
    for rec in r.json():
        for n in str(rec.get("name_value", "")).splitlines():
            c = _clean(n, domain)
            if c:
                out.add(c)


async def _hackertarget(client, domain, out, ip_hint):
    r = await client.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=30)
    _ok(r)
    if "API count exceeded" in r.text:
        raise SourceError("napi korlát (API count exceeded)")
    if "error" in r.text.lower():
        raise SourceError("hibaüzenet a válaszban")
    for line in r.text.splitlines():
        host, _, ip = line.partition(",")
        c = _clean(host, domain)
        if c:
            out.add(c)
            if ip.strip():
                ip_hint.setdefault(c, set()).add(ip.strip())


async def _anubis(client, domain, out):
    r = await client.get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=30)
    _ok(r)
    for n in r.json():
        c = _clean(n, domain)
        if c:
            out.add(c)


async def _wayback(client, domain, out):
    url = (f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json"
           "&fl=original&collapse=urlkey&limit=20000")
    r = await client.get(url, timeout=40)
    _ok(r)
    rows = r.json()
    for row in rows[1:] if rows and isinstance(rows[0], list) else []:
        m = re.search(r"https?://([^/:]+)", row[0])
        if m:
            c = _clean(m.group(1), domain)
            if c:
                out.add(c)


SOURCES = {
    "certspotter": _certspotter,
    "crt.sh": _crtsh,
    "anubis": _anubis,
    "wayback": _wayback,
}


def _why(e: Exception) -> str:
    if isinstance(e, (asyncio.TimeoutError, httpx.TimeoutException)):
        return "időtúllépés"
    if isinstance(e, SourceError):
        return str(e)
    if isinstance(e, ValueError):
        return "értelmezhetetlen válasz"
    return f"{e.__class__.__name__}"[:60]


def summarize(report: dict[str, dict]) -> str:
    """Rövid, emberi összefoglaló a hibás forrásokról (üres, ha mind rendben volt)."""
    bad = [f"{n}: {r.get('error')}" for n, r in report.items() if r.get("status") != "ok"]
    return "Nem válaszolt: " + "; ".join(bad) if bad else ""


async def gather(domain: str, client: httpx.AsyncClient, use_hackertarget: bool = True,
                 report: dict | None = None) -> tuple[set, dict]:
    """(hostok, ip_tippek). Minden forrást párhuzamosan futtat, hibatűrően. A `report` dict-be forrásonként
    {status: ok|error, n: talált nevek, error: ok} kerül – a „nem válaszolt” így nem azonos a „nincs találat”-tal."""
    out: set[str] = {domain}
    ip_hint: dict[str, set] = {}
    rep = report if report is not None else {}

    async def run(name, fn):
        own: set[str] = set()
        try:
            if name == "hackertarget":
                await fn(client, domain, own, ip_hint)
            else:
                await fn(client, domain, own)
            rep[name] = {"status": "ok", "n": len(own)}
        except Exception as e:  # noqa: BLE001
            rep[name] = {"status": "error", "n": len(own), "error": _why(e)}   # a részleges találat megmarad
        out.update(own)

    tasks = [run(n, f) for n, f in SOURCES.items()]
    if use_hackertarget:
        tasks.append(run("hackertarget", _hackertarget))
    await asyncio.gather(*tasks)
    return out, ip_hint
