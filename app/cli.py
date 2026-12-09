"""Parancssori felület: egy domain feltérképezése webszerver nélkül.

  python -m app.cli scan example.com                      # csak passzív (alap)
  python -m app.cli scan example.com --active             # passzív + aktív (portscan, ujjlenyomat)
  python -m app.cli scan example.com --active --ports full --intensity normal --brute --json
  python -m app.cli vulndb update                         # a CVE-illesztés helyi adatbázisa (sadrobot vuln-feed)
  python -m app.cli airecon example.com --authorized --budget 10 --minutes 120   # AI Recon (ANTHROPIC_API_KEY kell)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

from .engine import Engine


class _MemDB:
    """Memóriabeli ál-DB a CLI-hez (nem ír lemezre)."""
    def __init__(self):
        self._h: dict[str, dict] = {}
        self.meta: dict = {"n_hosts": 0, "n_live": 0, "n_ports": 0, "wildcard": [], "posture": None,
                           "opts": {}, "domain": ""}

    def set_status(self, *_a, **_k): pass
    def set_note(self, _id, note): print(f"  note: {note}", file=sys.stderr)
    def set_progress(self, _id, stage, done, total):
        print(f"\r  [passzív] {stage}: {done}/{total}   ", end="", file=sys.stderr, flush=True)
    def set_active_progress(self, _id, stage, done, total):
        print(f"\r  [aktív] {stage}: {done}/{total}   ", end="", file=sys.stderr, flush=True)
    def set_counts(self, _id, nh, nl, npq): self.meta.update(n_hosts=nh, n_live=nl, n_ports=npq)
    def set_posture(self, _id, p): self.meta["posture"] = p
    def set_wildcard(self, _id, ips): self.meta["wildcard"] = ips
    def upsert_host(self, _id, host, data): self._h[host] = {k: v for k, v in data.items() if k != "host"}
    def hosts(self, _id): return [{**d, "host": h} for h, d in sorted(self._h.items())]
    def update_host_fields(self, _id, host, fields): self._h.setdefault(host, {}).update({k: v for k, v in fields.items() if k != "host"})
    def get_scan(self, _id): return {**self.meta, "wildcard": self.meta["wildcard"]}


async def _run(args):
    db = _MemDB()
    opts = {"ports": args.ports, "custom_ports": args.custom or "", "intensity": args.intensity,
            "scan_ports": not args.no_ports, "brute": args.brute, "allow_private": args.private}
    db.meta["opts"] = opts
    db.meta["domain"] = args.domain
    eng = Engine(db, "cli", args.domain, opts)
    await eng.run_passive()
    print("", file=sys.stderr)
    if args.active:
        await eng.run_active()
        print("", file=sys.stderr)

    rows = db.hosts("cli")
    if args.json:
        print(json.dumps({"domain": eng.domain, **db.meta, "hosts": rows}, ensure_ascii=False, indent=2))
        return
    for h in rows:
        live = "LIVE" if h.get("alive") else "dead"
        ips = ",".join(h.get("ips", [])) or "-"
        extra = []
        if h.get("cname"):
            extra.append(f"CNAME={h['cname']}")
        if h.get("takeover"):
            extra.append(f"TAKEOVER?={h['takeover']['service']}")
        ports = " ".join(f"{p['port']}/{p.get('name','?')}" for p in h.get("ports", [])) or ""
        if ports:
            extra.append(ports)
        print(f"{h['host']:<45} {live:<5} {ips:<40} {' '.join(extra)}")
    po = db.meta.get("posture") or {}
    print(f"\n# {db.meta['n_hosts']} host · {db.meta['n_live']} élő · {db.meta['n_ports']} port"
          f" · SPF:{'ok' if po.get('spf_ok') else 'nincs'} DMARC:{'ok' if po.get('dmarc_ok') else 'nincs'}"
          f" · wildcard:{len(db.meta.get('wildcard') or [])}", file=sys.stderr)


async def _airecon(args):
    import os
    import time as _t

    from .airecon.run import start
    from .db import DB
    data = os.getenv("RECON_DATA", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"))
    db = DB(os.path.join(data, "recon.db"))
    t0 = _t.time()

    def log(line):
        print(f"[{(_t.time() - t0) / 60:5.1f}m] {line}", flush=True)
    run_id, res = await start(db, args.seeds, budget_usd=args.budget, minutes=args.minutes, model=args.model,
                              effort=args.effort, max_depth=args.max_depth,
                              allow_full=args.allow_full, anon=args.anon, log=log, dns_udp=args.dns_udp_probes, clean=args.clean)
    print(f"\nrun {run_id}: {res['status']} ({res['reason']}), ${res['spent_usd']:.2f}, critical: {res['critical']}\n")
    print(res["summary"])
    print(f"\n(graph: python -m app.cli airecon-show {run_id} --graph)")


def _airecon_show(args):
    import os

    from .airecon import graph
    from .airecon.store import Store
    from .db import DB
    data = os.getenv("RECON_DATA", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"))
    st = Store(DB(os.path.join(data, "recon.db")))
    run = st.get_run(args.run_id)
    if not run:
        sys.exit(f"no such run: {args.run_id}")
    if args.graph:
        out = graph.build(st, args.run_id)
    elif args.events:
        out = st.events(args.run_id)
    else:
        out = {k: run[k] for k in ("id", "seeds", "status", "model", "spent_usd", "critical", "prev_run", "diff", "opts")}
    print(json.dumps(out, ensure_ascii=False, indent=2, default=str))


def _vulndb(args):
    from . import cvedb
    try:
        st = cvedb.update() if args.action == "update" else cvedb.status()
    except OSError as e:
        sys.exit(f"vulndb: {e}")
    print(json.dumps(st, ensure_ascii=False, indent=2))


def main():
    ap = argparse.ArgumentParser(prog="domain-recon")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="domain feltérképezése")
    s.add_argument("domain")
    s.add_argument("--active", action="store_true", help="aktív fázis is (portscan, ujjlenyomat)")
    s.add_argument("--ports", default="service", choices=["service", "common", "full", "custom"])
    s.add_argument("--custom", default="")
    s.add_argument("--intensity", default="polite", choices=["polite", "normal", "aggressive"])
    s.add_argument("--brute", action="store_true", help="DNS-brute a gyakori prefixekkel (aktív)")
    s.add_argument("--no-ports", action="store_true", help="aktívban portscan nélkül")
    s.add_argument("--private", action="store_true", help="privát IP-ket is szkennel")
    s.add_argument("--json", action="store_true")
    a = sub.add_parser("airecon", help="AI Recon: önjáró, LLM-vezérelt felderítés (ANTHROPIC_API_KEY)")
    a.add_argument("seeds", nargs="+", help="domain(ek) / IP(k)")
    a.add_argument("--authorized", action="store_true", required=True,
                   help="kötelező: írásos engedélyed van a célpontok és a hozzájuk tartozó infrastruktúra vizsgálatára")
    a.add_argument("--budget", type=float, default=10.0, help="USD-keret (alap 10)")
    a.add_argument("--minutes", type=float, default=120, help="időkeret percben (alap 120)")
    a.add_argument("--model", default="claude-opus-5-5")
    a.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    a.add_argument("--max-depth", type=int, default=3)
    a.add_argument("--allow-full", action="store_true", help="a teljes (1-65535) portscan engedélyezése (lassú)")
    a.add_argument("--dns-udp-probes", action="store_true",
                   help="OPT-IN: aktív DNS (AXFR/NSEC/nyílt rekurzió) és UDP (IKEv2/NTP) próbák az active_allowed hostokon – írásos engedély kell")
    a.add_argument("--clean", action="store_true",
                   help="tiszta futás: nincs átvétel / korábbi következtetés / diff-alap az előző futásokból")
    an = a.add_mutually_exclusive_group()
    an.add_argument("--anon", dest="anon", action="store_true", default=None,
                    help="anonimizálás az LLM felé (alap, kivéve a RECON_OWN_DOMAINS-ben felsorolt saját domaineket)")
    an.add_argument("--no-anon", dest="anon", action="store_false", help="anonimizálás kikapcsolása")
    sh = sub.add_parser("airecon-show", help="AI Recon futás: adatok, diff, gráf vagy eseménynapló (JSON)")
    sh.add_argument("run_id")
    g = sh.add_mutually_exclusive_group()
    g.add_argument("--graph", action="store_true")
    g.add_argument("--events", action="store_true")
    v = sub.add_parser("vulndb", help="CVE-illesztés helyi adatbázisa: letöltés (update) vagy állapot (status)")
    v.add_argument("action", choices=["update", "status"])
    args = ap.parse_args()
    if args.cmd == "vulndb":
        _vulndb(args)
        return
    if args.cmd == "airecon-show":
        _airecon_show(args)
        return
    asyncio.run(_airecon(args) if args.cmd == "airecon" else _run(args))


if __name__ == "__main__":
    main()
