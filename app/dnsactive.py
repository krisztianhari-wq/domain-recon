"""Aktív DNS-ellenőrzések (opt-in, jogilag érzékeny): AXFR-próba, DNSSEC-tagadás típusa, nyílt rekurzió.

CSAK akkor fut, ha a felhasználó kifejezetten bekapcsolta (`dns_udp_probes` opció, alapból KI), és csak olyan célon, amelyre
írásos engedélye van. A hívó (Engine / AI Recon eszköz) kényszeríti az opt-int és a hatókört; ez a modul csak a próbákat végzi.

Névszerverenként legfeljebb 3 próba:
1. AXFR (TCP): egyetlen kísérlet; csak azt jegyezzük, engedi-e, hány rekord jött, és néhány minta nevet (a zónát NEM tároljuk:
   `AXFR_MAX_RECORDS` után abbahagyjuk az olvasást, a mintából legfeljebb `AXFR_SAMPLE` név marad).
2. DNSSEC-tagadás: egy véletlen, nem létező névre DO-bites kérdés → NSEC (a zóna végigjárható) vagy NSEC3. A zónát NEM járjuk végig.
3. Nyílt rekurzió: egy idegen névre RD=1 kérdés; RA-bit + válasz + nem autoritatív (AA nincs) → nyílt resolver.
Harmadik fél (megosztott szolgáltató) névszerverét nem érintjük: csak a saját zóna alatti (in-bailiwick) vagy a hatókörben lévő NS jöhet.
Minden próba bekerül a `log` listába (és a `recon.probe` loggerbe): időpont, cél, port, mit küldtünk, mi lett az eredmény.
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import socket
import struct
import time

from . import netchecks as nc
from .psl import registrable
from .vulncheck import _xf

plog = logging.getLogger("recon.probe")

T_A, T_SOA, T_RRSIG, T_NSEC, T_NSEC3, T_AXFR = 1, 6, 46, 47, 50, 252
AXFR_MAX_RECORDS = 5000      # ennél többet nem olvasunk be egy zónából
AXFR_SAMPLE = 5              # eltárolt minta-nevek száma
AXFR_MAX_SEC = 20            # a teljes átvitel időkerete
MAX_NS = 6                   # domainenként vizsgált névszerverek
MAX_IPS_PER_NS = 2
PAUSE = 0.2                  # kis szünet a próbák között (kíméletes)
RECURSION_NAME = os.getenv("RECON_RECURSION_NAME", "example.com")   # idegen, mindig feloldódó név


class ProbeLog:
    """A próbák nyilvántartása (bizonyíték): minden elküldött kérés egy sor."""

    def __init__(self):
        self.rows: list[dict] = []

    def add(self, probe: str, target: str, port: int, sent: str, result: str, **extra) -> None:
        row = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "probe": probe, "target": target, "port": port,
               "sent": sent, "result": result, **extra}
        self.rows.append(row)
        plog.info("probe %s %s:%s sent=%s result=%s", probe, target, port, sent, result)


# ---------------- DNS-üzenet ----------------
def _packet(name: str, qtype: int, rd: bool, do: bool = False) -> tuple[bytes, int]:
    tid = random.randint(0, 0xFFFF)
    use_opt = do                      # EDNS0 OPT csak a DNSSEC-kérdésnél
    hdr = struct.pack(">HHHHHH", tid, 0x0100 if rd else 0, 1, 0, 0, 1 if use_opt else 0)
    q = (b"\x00" if name == "." else nc._encode_qname(name)) + struct.pack(">HH", qtype, 1)
    opt = (b"\x00" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)) if use_opt else b""   # DO-bit a TTL felső bitje
    return hdr + q + opt, tid


def _parse(data: bytes, tid: int) -> dict | None:
    try:
        if len(data) < 12:
            return None
        rid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", data[:12])
        if rid != tid or not flags & 0x8000:
            return None
        off = 12
        for _ in range(qd):
            _, off = nc._read_name(data, off)
            off += 4

        def rrs(n: int, o: int):
            out = []
            for _ in range(n):
                name, o = nc._read_name(data, o)
                typ, _c, _t, rdl = struct.unpack(">HHIH", data[o:o + 10])
                o += 10
                out.append((name, typ, data[o:o + rdl]))
                o += rdl
            return out, o
        answers, off = rrs(an, off)
        auth, off = rrs(ns, off)
        return {"rcode": flags & 0x0F, "aa": bool(flags & 0x0400), "tc": bool(flags & 0x0200), "ra": bool(flags & 0x0080),
                "an": answers, "ns": auth}
    except Exception:  # noqa: BLE001
        return None


def _read_frame(s: socket.socket) -> bytes | None:
    hdr = b""
    while len(hdr) < 2:
        c = s.recv(2 - len(hdr))
        if not c:
            return None
        hdr += c
    n = struct.unpack(">H", hdr)[0]
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            return None
        buf += c
    return buf


def query(server: str, port: int, name: str, qtype: int, rd: bool, do: bool = False, timeout: float = 4.0) -> dict | None:
    """Egy kérdés UDP-n (TC esetén TCP-n újra). None = nincs (érvényes) válasz. Idegen forrású / hibás csomagot eldob."""
    pkt, tid = _packet(name, qtype, rd, do)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    res = None
    try:
        s.sendto(pkt, (server, port))
        for _ in range(4):
            d, addr = s.recvfrom(4096)
            if addr and addr[0] != server:
                continue
            res = _parse(d, tid)
            if res:
                break
    except OSError:
        return None
    finally:
        s.close()
    if res and res["tc"]:
        try:
            with socket.create_connection((server, port), timeout=timeout) as t:
                t.settimeout(timeout)
                t.sendall(struct.pack(">H", len(pkt)) + pkt)
                d = _read_frame(t)
            res = _parse(d, tid) if d else res
        except OSError:
            pass
    return res


# ---------------- a három próba ----------------
def axfr(server: str, port: int, domain: str, timeout: float = 5.0) -> dict:
    """Egyetlen AXFR-kísérlet TCP-n. status: allowed | refused | no-response | error."""
    pkt, tid = _packet(domain, T_AXFR, rd=False)
    total, soa, sample, rcode, first, truncated = 0, 0, [], None, None, False
    try:
        with socket.create_connection((server, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(struct.pack(">H", len(pkt)) + pkt)
            deadline = time.monotonic() + AXFR_MAX_SEC
            while time.monotonic() < deadline:
                d = _read_frame(s)
                if d is None:
                    break
                m = _parse(d, tid)
                if not m:
                    break
                if rcode is None:
                    rcode = m["rcode"]
                    if rcode != 0 or not m["an"]:
                        break
                    first = m["an"][0][1]
                    if first != T_SOA:
                        break
                for name, typ, _ in m["an"]:
                    total += 1
                    if typ == T_SOA:
                        soa += 1
                    elif len(sample) < AXFR_SAMPLE and name not in sample:
                        sample.append(name)
                if soa >= 2:
                    break
                if total >= AXFR_MAX_RECORDS:
                    truncated = True
                    break
    except (OSError, socket.timeout):
        return {"status": "error" if rcode is None else "allowed" if first == T_SOA and total else "error", "rcode": rcode,
                "records": total, "sample": sample, "truncated": truncated}
    if rcode is None:
        return {"status": "no-response", "rcode": None, "records": 0, "sample": [], "truncated": False}
    allowed = rcode == 0 and first == T_SOA and total > 0
    return {"status": "allowed" if allowed else "refused", "rcode": rcode, "records": total, "sample": sample if allowed else [],
            "truncated": truncated}


def denial(server: str, port: int, domain: str, timeout: float = 4.0) -> dict:
    """DNSSEC-tagadás típusa egy véletlen, nem létező névre (DO=1). type: nsec | nsec3 | unsigned | unknown.
    A zónát nem járjuk végig, csak megnézzük, milyen bizonyítékot ad a szerver."""
    r = query(server, port, f"rc-{os.urandom(5).hex()}.{domain}", T_A, rd=False, do=True, timeout=timeout)
    if not r:
        return {"type": "unknown", "why": "no response"}
    types = {t for _, t, _ in r["ns"]}
    if T_NSEC in types:
        return {"type": "nsec"}
    if T_NSEC3 in types:
        rd = next(x for _, t, x in r["ns"] if t == T_NSEC3)
        out = {"type": "nsec3"}
        if len(rd) >= 5:
            out["iterations"] = struct.unpack(">H", rd[2:4])[0]
            out["opt_out"] = bool(rd[1] & 1)
        return out
    if r["rcode"] not in (0, 3) or r["an"]:
        return {"type": "unknown", "why": f"rcode {r['rcode']}" + (", wildcard answer" if r["an"] else "")}
    return {"type": "signed-no-proof" if T_RRSIG in types else "unsigned"}


def recursion(server: str, port: int, qname: str = RECURSION_NAME, timeout: float = 4.0) -> dict:
    """Nyílt rekurzió: idegen névre RD=1 kérdés. open = RA + nem autoritatív (AA nélküli) A-válasz."""
    r = query(server, port, qname, T_A, rd=True, timeout=timeout)
    if not r:
        return {"answered": False, "open": False}
    has_a = any(t == T_A for _, t, _ in r["an"])
    return {"answered": True, "ra": r["ra"], "aa": r["aa"], "rcode": r["rcode"], "open": bool(r["ra"] and has_a and not r["aa"] and r["rcode"] == 0)}


# ---------------- vezénylés ----------------
def ns_allowed(ns: str, domain: str, in_scope: set[str]) -> bool:
    """Csak a vizsgált domain alatti (in-bailiwick) vagy a hatókörben lévő névszervert érintjük."""
    ns, domain = ns.lower().rstrip("."), domain.lower().rstrip(".")
    return ns == domain or ns.endswith("." + domain) or registrable(ns) == registrable(domain) or ns in in_scope


def _findings(domains: list[dict], resolvers: list[dict]) -> list[dict]:
    out = []
    seen = set()
    for d in domains:
        for n in d["nameservers"]:
            ax, dn = n.get("axfr") or {}, n.get("denial") or {}
            tgt = f"{n['ns']} ({n['ip']})"
            if ax.get("status") == "allowed" and ("axfr", n["ip"], d["domain"]) not in seen:
                seen.add(("axfr", n["ip"], d["domain"]))
                f = _xf("dns-axfr-open", "high", f"Nyitott zónaátvitel (AXFR): {d['domain']}", f"Open zone transfer (AXFR): {d['domain']}",
                        f"{tgt} kiadta a zónát ({ax['records']}{'+' if ax.get('truncated') else ''} rekord); minta: {', '.join(ax['sample'])}",
                        f"{tgt} served the zone ({ax['records']}{'+' if ax.get('truncated') else ''} records); sample: {', '.join(ax['sample'])}")
                out.append({**f, "target": n["ns"], "ip": n["ip"], "domain": d["domain"]})
            if dn.get("type") == "nsec" and ("nsec", d["domain"]) not in seen:
                seen.add(("nsec", d["domain"]))
                f = _xf("dns-nsec-walkable", "low", f"DNSSEC NSEC: a zóna végigjárható ({d['domain']})", f"DNSSEC NSEC: zone is walkable ({d['domain']})",
                        f"{tgt} NSEC-et ad a nem létező névre, így az összes név felsorolható (a zónát nem jártuk végig); NSEC3 javasolt",
                        f"{tgt} answers a non-existent name with NSEC, so every name can be enumerated (the zone was not walked); NSEC3 is advisable")
                out.append({**f, "target": n["ns"], "ip": n["ip"], "domain": d["domain"]})
    for r in [x for d in domains for x in d["nameservers"]] + resolvers:
        rec = r.get("recursion") or {}
        key = ("rec", r["ip"])
        if rec.get("open") and key not in seen:
            seen.add(key)
            label = r.get("ns") or r.get("host") or r["ip"]
            f = _xf("dns-open-resolver", "medium", f"Nyílt DNS-resolver: {label}", f"Open DNS resolver: {label}",
                    f"{r['ip']} RD=1 kérdésre rekurzívan megoldott egy idegen nevet (RA be, válasz van): visszaverés-erősítéses DDoS-ra használható",
                    f"{r['ip']} recursively resolved an unrelated name for an RD=1 query (RA set, answer returned): usable for reflection/amplification DDoS")
            out.append({**f, "target": label, "ip": r["ip"]})
    return out


async def collect(domains: list[str], in_scope: set[str], extra: list[tuple[str, str]], *, ip_ok=lambda ip: True,
                  port: int = 53, timeout: float = 4.0, qname: str = RECURSION_NAME) -> dict:
    """domains: a vizsgálandó (jogosult) regisztrált domainek; in_scope: hatókörben lévő hostnevek (megengedett NS);
    extra: (hostnév, IP) párok, ahol a 53-as port nyitott (csak a rekurzió-próba megy rájuk)."""
    plogs = ProbeLog()
    sem = asyncio.Semaphore(4)
    skipped: list[dict] = []
    done_ips: set[str] = set()

    async def probe_ns(dom: str, ns: str, ip: str) -> dict:
        async with sem:
            row = {"ns": ns, "ip": ip}
            ax = await asyncio.to_thread(axfr, ip, port, dom, timeout)
            plogs.add("dns-axfr", ip, port, f"AXFR {dom} (TCP)", ax["status"] + (f", {ax['records']} records" if ax["records"] else ""), domain=dom)
            await asyncio.sleep(PAUSE)
            dn = await asyncio.to_thread(denial, ip, port, dom, timeout)
            plogs.add("dns-denial", ip, port, f"A <random>.{dom} DO=1 (UDP)", dn["type"], domain=dom)
            await asyncio.sleep(PAUSE)
            rc = await asyncio.to_thread(recursion, ip, port, qname, timeout)
            plogs.add("dns-recursion", ip, port, f"A {qname} RD=1 (UDP)", "open" if rc["open"] else "answered" if rc["answered"] else "no response")
            return {**row, "axfr": ax, "denial": dn, "recursion": rc}

    out_domains = []
    for dom in domains:
        _rc, names = await nc.dns_query(dom, "NS")
        tasks, entry = [], {"domain": dom, "nameservers": []}
        for ns in sorted({n.lower().rstrip(".") for n in names or []})[:MAX_NS]:
            if not ns_allowed(ns, dom, in_scope):
                skipped.append({"target": ns, "domain": dom, "reason": "third-party / shared DNS provider nameserver, not in scope"})
                continue
            ips = []
            for qt in ("A", "AAAA"):
                _r, recs = await nc.dns_query(ns, qt)
                ips += [ip for ip in recs or [] if ip_ok(ip)]
            for ip in ips[:MAX_IPS_PER_NS]:
                if ip in done_ips:
                    continue
                done_ips.add(ip)
                tasks.append(probe_ns(dom, ns, ip))
        entry["nameservers"] = list(await asyncio.gather(*tasks))
        out_domains.append(entry)

    async def probe_resolver(host: str, ip: str) -> dict:
        async with sem:
            rc = await asyncio.to_thread(recursion, ip, port, qname, timeout)
            plogs.add("dns-recursion", ip, port, f"A {qname} RD=1 (UDP)", "open" if rc["open"] else "answered" if rc["answered"] else "no response")
            return {"host": host, "ip": ip, "recursion": rc}

    res = []
    seen_extra = set()
    for host, ip in extra:
        if ip in done_ips or ip in seen_extra or not ip_ok(ip):
            continue
        seen_extra.add(ip)
        res.append(probe_resolver(host, ip))
    resolvers = list(await asyncio.gather(*res))
    findings = _findings(out_domains, resolvers)
    return {"domains": out_domains, "resolvers": resolvers, "findings": findings, "skipped": skipped, "log": plogs.rows,
            "probes": len(plogs.rows),
            "note": "Active DNS checks (opt-in, written authorization required): one AXFR attempt per nameserver, a DNSSEC denial-type query "
                    "for a random non-existent name (the zone is not walked) and one recursion query. Only in-zone / in-scope nameservers."}
