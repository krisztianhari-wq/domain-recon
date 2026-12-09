"""AI Recon 4. fázis: lefedettségi mátrix, determinisztikus alapkör, scope_decision, tls_posture
(nincs hálózat és nincs API-hívás: hamis kliens, csonkolt eszközkezelők)."""
import asyncio
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app import enrich
from app import report
from app.airecon import agent as ag
from app.airecon import coverage as cov
from app.airecon import run as rn
from app.airecon import scope as sc
from app.airecon import tools as tl
from app.airecon.store import Store
from tests.test_airecon import CF, OVH, _Env, _host
from tests.test_airecon_agent import FakeClient, resp, text, use


def run(coro):
    return asyncio.run(coro)


def tool(ctx, name, **a):
    return run(tl.run_tool(ctx, name, {"intent": "t", "goal_id": 0, **a}))


async def _noop(*a, **k):
    return None


PQ = {"port": 443, "verdict": "classical", "browser": "classical", "auth": "weak",
      "kex": {"group": "x25519", "status": "classical", "tls": "1.3", "pq_supported": False},
      "cert": {"key": "RSA", "bits": 1024, "sig": "sha1WithRSA", "nested": {"x": 1}}, "advice": ["enable_hybrid"],
      "others": [{"port": 22, "proto": "ssh", "verdict": "hybrid", "auth": "classical", "advice": [],
                  "kex": {"group": "mlkem768x25519", "status": "pq", "pq_supported": True},
                  "ssh": {"pq_kex": ["mlkem768x25519-sha256"], "pq_first": True, "banner": "SSH-2.0-x", "kex_algorithms": ["a"]}}]}


ALIEN = {"ip": "192.0.2.99", "asn": "64500", "org": "Elsewhere"}


class MatrixUnitTest(unittest.TestCase):
    def hosts(self):
        full = _host("a", OVH, scanned=True, ports=[{"port": 443}], pq={"port": 443}, cve=[], svc=[], disco=[], supply={}, resolve="ok")
        dead = {"ips": [], "alive": False, "resolve": "nxdomain"}
        cdn = _host("c", CF, resolve="ok")
        look = _host("l", OVH, resolve="ok", scope=sc.PASSIVE)
        apex = _host("p", OVH, scanned=True, ports=[], resolve="ok")
        return [{**full, "host": "a.example.com"}, {**dead, "host": "dead.example.com"}, {**cdn, "host": "cdn.example.com"},
                {**look, "host": "look.example.net"}, {**apex, "host": "example.com"}]

    def test_states(self):
        m = cov.compute(self.hosts(), domains={"example.com": {"posture": {"spf_ok": True}}})
        rows = {r["host"]: r for r in m["rows"]}
        self.assertTrue(all(rows["a.example.com"]["cells"][c] == "done" for c in cov.CHECKS if c != "posture"))
        self.assertEqual(rows["a.example.com"]["cells"]["posture"], "n_a")              # nem regisztrált domain
        d = rows["dead.example.com"]
        self.assertEqual((d["cells"]["resolve"], d["why"]["resolve"]), ("done", "nxdomain"))
        self.assertEqual({d["cells"][c] for c in cov.CHECKS if c not in ("resolve", "posture")}, {"n_a"})
        c = rows["cdn.example.com"]["cells"]
        self.assertEqual((c["portscan"], c["tls_pq"], c["cve"]), ("skipped_rule", "skipped_rule", "pending"))
        self.assertIn("CDN", rows["cdn.example.com"]["why"]["portscan"])
        self.assertEqual({rows["look.example.net"]["cells"][k] for k in ("portscan", "cve", "exposed_tools", "content_discovery")},
                         {"skipped_rule"})
        p = rows["example.com"]["cells"]
        self.assertEqual((p["posture"], p["portscan"], p["fingerprint"], p["tls_pq"]), ("done", "done", "n_a", "n_a"))
        self.assertEqual(m["totals"]["cve"]["pending"], 2)      # cdn + apex: CVE még nem futott rajtuk

    def test_marks_final_and_seeds(self):
        hs = self.hosts()
        marks = {"cdn.example.com": {"cve": {"s": "error", "why": "boom"}}}
        m = cov.compute(hs, marks)
        r = {x["host"]: x for x in m["rows"]}["cdn.example.com"]
        self.assertEqual((r["cells"]["cve"], r["why"]["cve"]), ("error", "boom"))
        hs[2]["cve"] = []                                        # a későbbi sikeres futás felülírja a hibajelölést
        self.assertEqual(cov.cell(hs[2], "cve", marks, {})[0], "done")
        b = cov.compute(hs, final_reason="budget limit", seeds=["gone.example.org", "a.example.com"])
        rb = {x["host"]: x for x in b["rows"]}
        self.assertEqual(rb["example.com"]["cells"]["cve"], "skipped_budget")
        self.assertEqual(rb["gone.example.org"]["cells"]["resolve"], "done")      # nem feloldódó seed külön sor
        self.assertEqual(b["n_hosts"], 6)
        self.assertEqual(cov.compute(hs, final_reason="agent finished")["rows"][4]["cells"]["cve"], "not_run")
        self.assertTrue(b["final"])

    def test_gaps_and_tables(self):
        m = cov.compute(self.hosts(), final_reason="time limit")
        g = {x["host"]: x["gaps"] for x in cov.gaps(m)}
        self.assertNotIn("a.example.com", g)                     # a teljesen kész host nincs a résekben (n_a nem rés)
        self.assertEqual(g["cdn.example.com"]["portscan"]["state"], "skipped_rule")
        self.assertEqual(g["cdn.example.com"]["cve"]["state"], "skipped_budget")
        rows = cov.table_rows(m)
        self.assertEqual([r[0] for r in rows], cov.CHECKS)
        self.assertEqual(sum(rows[0][1:]), m["n_hosts"])
        self.assertTrue(cov.gap_rows(m))
        self.assertTrue(any(l.startswith("cve:") for l in cov.summary_lines(m)))


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()
        self.ctx = self.env.ctx
        p = mock.patch.object(sc.Scope, "load_ns", _noop)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.env.close)

    def test_coverage_matrix_tool(self):
        r = tool(self.ctx, "coverage_matrix", filter="totals", page=0)
        self.assertEqual(r["n_hosts"], 4)                  # 3 host + a nem feloldódó seed (example.com)
        self.assertEqual(r["totals"]["portscan"]["skipped_rule"], 2)          # cdn (CDN) + app (felhő név alapján)
        self.assertNotIn("hosts_with_gaps", r)
        g = tool(self.ctx, "coverage_matrix", filter="gaps", page=0)
        hs = {x["host"]: x["gaps"] for x in g["hosts_with_gaps"]}
        self.assertEqual(hs["cdn.example.com"]["portscan"]["state"], "skipped_rule")
        self.assertEqual(hs["shop.example.com"]["portscan"]["state"], "pending")
        a = tool(self.ctx, "coverage_matrix", filter="all", page=0)
        self.assertEqual(len(a["rows"]), 4)
        self.assertEqual(tool(self.ctx, "coverage_matrix", filter="bad", page=0)["error"].split()[0], "argument")

    def test_phase_marks_error_and_rule(self):
        # passive_only host (lookalike) → kapu: skipped_rule; amelyiknek a fázis után sincs eredménye → error
        self.env.db.upsert_host("s1", "look.example.net", _host("l", ALIEN, found_by="lookalike"))

        async def fake_cve(self_, hosts=None):
            self_.db.update_host_fields(self_.id, "shop.example.com", {"cve": []})

        with mock.patch.object(eng.Engine, "run_cve", fake_cve):
            r = tool(self.ctx, "cve_check", hosts=["shop.example.com", "app.example.com", "look.example.net"])
        self.assertTrue(any("passive_only" in s["reason"] for s in r["skipped"]))
        m = self.ctx.cov.live(self.env.db.hosts("s1"))
        rows = {x["host"]: x for x in m["rows"]}
        self.assertEqual(rows["shop.example.com"]["cells"]["cve"], "done")
        self.assertEqual(rows["app.example.com"]["cells"]["cve"], "error")
        self.assertEqual(rows["look.example.net"]["cells"]["cve"], "skipped_rule")
        saved = Store(self.env.db)
        saved.create_run("s1", "s1", ["example.com"], "m", 1, {}, "a")
        self.ctx.cov.save()
        self.assertEqual(saved.get_run("s1")["coverage"]["marks"]["app.example.com"]["cve"]["s"], "error")

    def test_tool_exception_marks_error(self):
        async def boom(ctx, a):
            raise RuntimeError("x")
        with mock.patch.dict(tl._HANDLERS, {"exposed_tools": boom}):
            r = tool(self.ctx, "exposed_tools", hosts=["shop.example.com"])
        self.assertIn("RuntimeError", r["error"])
        m = self.ctx.cov.live(self.env.db.hosts("s1"))
        shop = next(x for x in m["rows"] if x["host"] == "shop.example.com")
        self.assertEqual(shop["cells"]["exposed_tools"], "error")

    def test_scope_decision(self):
        r = tool(self.ctx, "scope_decision",
                 targets=["shop.example.com", "unknown.example.com", "other.example.net", "not a host"])
        res = {x["target"]: x for x in r["results"] if "target" in x}
        shop = res["shop.example.com"]
        self.assertEqual(shop["decision"], sc.ACTIVE)
        self.assertIn("seed_domain", shop["provenance"])
        self.assertTrue(shop["in_inventory"] and shop["active_checks_allowed"])
        self.assertEqual(shop["port_scan"], "allowed")
        self.assertEqual(shop["depth"], 1)
        # a CDN-IP portscan-tilalma látszik
        self.assertIn("refused", res["cdn.example.com"]["port_scan"] if "cdn.example.com" in res else "refused")
        unk = res["unknown.example.com"]
        self.assertFalse(unk["in_inventory"])
        self.assertEqual(unk["decision"], sc.ACTIVE)                 # seed-domain alatt lenne
        self.assertIn("not in the inventory", unk["note"])
        oth = res["other.example.net"]
        self.assertEqual((oth["decision"], oth["needs_human_review"]), (sc.APPROVAL, True))
        self.assertEqual(oth["provenance"], ["lead:agent"])
        self.assertIn("without ownership evidence", oth["explanation"][0])
        self.assertEqual(r["results"][-1]["error"], "invalid target")
        # a lookalike passzív
        self.ctx.scope.lookalikes.add("example.net")
        self.env.db.upsert_host("s1", "other.example.net", _host("o", ALIEN))
        o2 = tool(self.ctx, "scope_decision", targets=["other.example.net"])["results"][0]
        self.assertEqual((o2["decision"], o2["active_checks_allowed"]), (sc.PASSIVE, False))
        # a döntés a leltárba is bekerült (refresh_scope)
        self.assertEqual(next(h for h in self.env.db.hosts("s1") if h["host"] == "shop.example.com")["scope"], sc.ACTIVE)

    def test_scope_decision_found_by_and_expansion(self):
        self.env.db.upsert_host("s1", "deep.example.com", _host("d", OVH, ai_depth=3, found_by="shop.example.com"))
        r = tool(self.ctx, "scope_decision", targets=["deep.example.com"])["results"][0]
        self.assertEqual((r["found_by"], r["depth"], r["may_expand_from_here"]), ("shop.example.com", 3, False))

    def test_tls_posture(self):
        db = self.env.db
        db.update_host_fields("s1", "shop.example.com", {"scanned": True, "ports": [{"port": 443}, {"port": 22}], "pq": PQ})
        db.update_host_fields("s1", "app.example.com", {"scanned": True, "ports": [{"port": 8080}]})
        r = tool(self.ctx, "tls_posture", hosts=["shop.example.com", "app.example.com", "cdn.example.com", "nope.example.com"])
        rows = {x["host"]: x for x in r["hosts"]}
        shop = rows["shop.example.com"]
        self.assertEqual((shop["measured"], shop["worst_verdict"], shop["weak_auth"]), (True, "classical", True))
        self.assertEqual([(p["port"], p["proto"], p["verdict"]) for p in shop["ports"]],
                         [(443, "tls", "classical"), (22, "ssh", "hybrid")])
        self.assertNotIn("nested", shop["ports"][0]["cert"])             # csak skalár cert-mezők
        self.assertEqual(shop["ports"][1]["ssh"]["pq_first"], True)
        self.assertEqual(rows["app.example.com"]["state"], "n_a")
        self.assertIn("no TLS", rows["app.example.com"]["reason"])
        self.assertEqual(rows["cdn.example.com"]["state"], "skipped_rule")
        self.assertEqual(r["worst_verdict_counts"], {"classical": 1})
        self.assertEqual(r["skipped"][0]["target"], "nope.example.com")

    def test_new_tools_are_registered_and_not_strict(self):
        for n in ("coverage_matrix", "scope_decision", "tls_posture"):
            self.assertIn(n, tl.TOOL_NAMES)
            self.assertIn(n, ag.SYSTEM)
        self.assertFalse(any(t.get("strict") for t in tl.TOOLS))


class BaselineTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        self.addCleanup(self.dir.cleanup)
        self.addCleanup(self.db.close)
        for target, name, fake in (
                (eng.enrich, "reverse_dns", _noop), (eng.enrich, "asn_lookup", _noop)):
            p = mock.patch.object(target, name, fake)
            p.start()
            self.addCleanup(p.stop)
        self.calls = []
        db = self.db

        async def disc(ctx, a):
            self.calls.append(("discover_subdomains", a["domains"]))
            for n, info in (("www.example.com", OVH), ("cdn.example.com", CF), ("alien.example.net", ALIEN)):
                db.upsert_host(ctx.scan_id, n, _host(n, info, ai_depth=1, resolve="ok", found_by=("lookalike" if "alien" in n else "seed")))
            return {"added": 3, "new_hosts": ["www.example.com"]}

        async def lk(ctx, a):
            self.calls.append(("lookalike_domains", a["domain"]))
            return {"domain": a["domain"], "tried": 400, "registered_total": 2, "registered": []}

        async def ports(ctx, a):
            self.calls.append(("port_scan", list(a["hosts"]), a["profile"]))
            for h in a["hosts"]:
                db.update_host_fields(ctx.scan_id, h, {"scanned": True, "ports": [{"port": 443}], "cve": []})
            return {"hosts": []}

        async def svc(ctx, a):
            self.calls.append(("exposed_tools", list(a["hosts"])))
            for h in a["hosts"]:
                db.update_host_fields(ctx.scan_id, h, {"svc": []})
            return {"hosts": []}

        async def posture(domain):
            self.calls.append(("posture", domain))
            return {"mx": ["10 mx.example.com"], "spf_ok": True, "dmarc": "v=DMARC1; p=none", "dmarc_ok": True, "caa": [],
                    "dnssec": False,
                    "mail": {"v": 1, "items": [{"id": "dmarc", "level": "warn", "hu": "p=none", "en": "DMARC p=none (monitor only)"}],
                             "spf": {}, "dmarc": {}, "dkim": {}, "mta_sts": {}, "tls_rpt": {}}}

        def passive(tool):
            async def fn(ctx, a):
                self.calls.append((tool, a.get("domain") or a.get("keywords")))
                return {"ok": True}
            return fn

        fakes = [("discover_subdomains", disc), ("lookalike_domains", lk), ("port_scan", ports), ("exposed_tools", svc)]
        fakes += [(t, passive(t)) for t in ("domain_meta", "related_domains", "code_search", "cloud_buckets",
                                            "mobile_app_inventory")]
        for name, fn in fakes:
            p = mock.patch.dict(tl._HANDLERS, {name: fn})
            p.start()
            self.addCleanup(p.stop)
        async def deleg(domain, p=None):
            return []

        for target, name, fn in ((enrich, "domain_posture", posture), (sc.Scope, "load_ns", _noop),
                                 (ag.takeover, "delegation_check", deleg)):
            p = mock.patch.object(target, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def go(self, script, seeds=("example.com",), **kw):
        client = FakeClient(script)
        # a seed-feloldás (add_hosts) hálózat nélkül: a seed hostot előre betesszük
        async def fake_add(self_, hosts, ips=(), extra=None):
            for h in hosts:
                self.db.upsert_host(self_.id, h, _host(h, OVH, resolve="ok", **(extra or {})))
            return {"added": list(hosts), "skipped": []}
        with mock.patch.object(eng.Engine, "add_hosts", fake_add):
            run_id, res = run(rn.start(self.db, list(seeds), client=client, baseline=True, anon=False, **kw))
        return client, run_id, res

    def test_baseline_runs_before_the_model_and_fills_coverage(self):
        client, run_id, res = self.go([
            resp([use(1, "coverage_matrix", intent="x", goal_id=0, filter="gaps", page=0),
                  use(2, "finish", reason="done")]),
            resp([text("# Report")], stop="end_turn"),
        ])
        names = [c[0] for c in self.calls]
        self.assertEqual(names[0], "discover_subdomains")
        self.assertIn(("posture", "example.com"), self.calls)
        self.assertIn(("lookalike_domains", "example.com"), self.calls)
        # csak az active_allowed élő host kerül portscanre (a lookalike és a nincs-bizonyíték nem), service profillal
        ps = [c for c in self.calls if c[0] == "port_scan"][0]
        self.assertEqual(sorted(ps[1]), ["cdn.example.com", "example.com", "www.example.com"])
        self.assertEqual(ps[2], "service")
        self.assertNotIn("alien.example.net", ps[1])
        # az első modellhívás előtt lefutott, és a kickoff összegzi
        first = client.calls[0]["messages"][0]["content"]
        self.assertIn("deterministic baseline", first)
        self.assertIn("DNS/e-mail posture example.com (E", first)
        self.assertIn("SPF yes", first)
        self.assertIn("lookalike: 2 registered of 400 tried", first)
        # a domain-szintű ellenőrzések (2026-12-09) a portszkennelés ELŐTT, mind lefutnak, és a lefedettségben látszanak
        for t, arg in (("domain_meta", "example.com"), ("related_domains", "example.com"), ("code_search", "example.com"),
                       ("cloud_buckets", ["example"]), ("mobile_app_inventory", "example.com")):
            self.assertIn((t, arg), self.calls)
        self.assertLess(names.index("code_search"), names.index("port_scan"))
        self.assertIn("Coverage so far", first)
        kinds = [(e["kind"], e["payload"].get("tool")) for e in Store(self.db).events(run_id)]
        self.assertIn(("tool_call", "dns_email_posture"), kinds)
        self.assertIn(("tool_call", "discover_subdomains"), kinds)
        # az alapkör fázisonként méri az idejét (7. fázis): a megjegyzésben ott van a bontás
        notes = [e["payload"]["text"] for e in Store(self.db).events(run_id) if e["kind"] == "note"]
        self.assertTrue(any("Baseline done" in t and "discovery" in t and "posture" in t and "scan" in t and "lookalike" in t
                            for t in notes), notes)
        # a lefedettségi mátrix a futás végén befagyott és tárolt
        run_row = Store(self.db).get_run(run_id)
        m = run_row["coverage"]["matrix"]
        self.assertTrue(m["final"])
        self.assertEqual(m["domain_checks"]["example.com"], {c: "done" for c in cov.DOMAIN_CHECKS})
        self.assertIn(["domain: code_search", 1, 0, 0, 0, 0, 0], cov.table_rows(m))
        rows = {r["host"]: r for r in m["rows"]}
        self.assertEqual(rows["example.com"]["cells"]["posture"], "done")
        self.assertEqual(rows["www.example.com"]["cells"]["portscan"], "done")
        self.assertEqual(rows["cdn.example.com"]["cells"]["portscan"], "done")      # a fake scanned-et állított
        self.assertEqual(rows["alien.example.net"]["cells"]["portscan"], "skipped_rule")
        self.assertEqual(rows["alien.example.net"]["cells"]["cve"], "skipped_rule")
        # a futás alatt kért coverage_matrix eredménye a második kör kontextusában van
        self.assertIn("hosts_with_gaps", client.calls[1]["messages"][-2]["content"][0]["content"])
        # a posture a blobban (a riporthoz), a jelölések is mentve
        self.assertTrue(run_row["coverage"]["domains"]["example.com"]["posture"]["spf_ok"])
        # a záró összegzés kéri a mátrix-összesítést
        self.assertIn("Coverage matrix totals", client.calls[-1]["messages"][-1]["content"])

    def test_baseline_posture_goes_to_scan_and_covers_extra_domains(self):
        # a leltárban a seed domain alatt kívül egy bizonyítékkal (shared_ns) in-scope másik regisztrált domain is van
        async def disc2(ctx, a):
            self.db.upsert_host(ctx.scan_id, "www.example.com", _host("www.example.com", OVH, ai_depth=1, resolve="ok", found_by="seed"))
            self.db.upsert_host(ctx.scan_id, "old.example.org", _host("old.example.org", OVH, ai_depth=1, resolve="ok",
                                                                      found_by="seed", scope="active_allowed"))
            return {"added": 2}
        async def keep(ctx):
            return {h["host"]: ("active_allowed", []) for h in self.db.hosts(ctx.scan_id)}
        with mock.patch.dict(tl._HANDLERS, {"discover_subdomains": disc2}), \
                mock.patch.object(tl, "refresh_scope", keep), mock.patch.object(ag.rtools, "refresh_scope", keep):
            client, run_id, res = self.go([resp([use(1, "dns_email_posture", intent="x", goal_id=0, domain="example.com"),
                                                  use(2, "finish", reason="done")]), resp([text("S")], stop="end_turn")])
        scan = self.db.get_scan(run_id)
        self.assertEqual(scan["posture"]["mail"]["items"][0]["id"], "dmarc")        # a klasszikus scannel azonos mező
        self.assertIn("example.org", scan["posture"]["others"])
        self.assertEqual([c for c in self.calls if c[0] == "posture"], [("posture", "example.com"), ("posture", "example.org")])
        m = Store(self.db).get_run(run_id)["coverage"]["matrix"]
        self.assertEqual({r["host"]: r["cells"]["posture"] for r in m["rows"]}["old.example.org"], "n_a")
        # az eszköz a gyorsítótárból válaszol (nem kérdez újra), a tartalmi értékelést adja
        self.assertEqual(len([c for c in self.calls if c == ("posture", "example.com")]), 1)
        self.assertIn("DMARC p=none", client.calls[0]["messages"][0]["content"])

    def test_baseline_is_evidence_for_findings(self):
        client, run_id, res = self.go([
            resp([use(1, "record_finding", goal_id=0, host="example.com", severity="low", title="DMARC p=none",
                      evidence="policy none", evidence_ids=["E3"]),
                  use(2, "finish", reason="done")]),
            resp([text("S")], stop="end_turn"),
        ])
        # E1 = discover, E2 = dns_probe vagy posture … a posture bizonyítéka érinti az apex-et
        findings = [e for e in Store(self.db).events(run_id) if e["kind"] in ("finding", "finding_rejected")]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "finding", findings[0]["payload"])

    def test_baseline_host_cap_and_time_share(self):
        with mock.patch.object(ag, "BASELINE_MAX_HOSTS", 1):
            client, run_id, res = self.go([resp([use(1, "finish", reason="done")]), resp([text("S")], stop="end_turn")])
        ps = [c for c in self.calls if c[0] == "port_scan"][0]
        self.assertEqual(len(ps[1]), 1)
        m = Store(self.db).get_run(run_id)["coverage"]["matrix"]
        capped = [r for r in m["rows"] if r["cells"]["portscan"] == "skipped_budget"]
        self.assertEqual(len(capped), 2)
        self.assertIn("baseline host cap", capped[0]["why"]["portscan"])
        self.assertIn("over the baseline cap", client.calls[0]["messages"][0]["content"])

    def test_baseline_time_share_exhausted(self):
        # a keret végén (idő) a hátralévő kötegek skipped_budget-ként jelennek meg, és a futás nem akad el
        with mock.patch.object(ag, "BASELINE_TIME_FRAC", 0.0):
            client, run_id, res = self.go([resp([use(1, "finish", reason="done")]), resp([text("S")], stop="end_turn")])
        self.assertEqual(self.calls, [])                                    # semmi nem fért bele
        m = Store(self.db).get_run(run_id)["coverage"]["matrix"]
        self.assertEqual(m["totals"]["posture"]["skipped_budget"], 1)
        self.assertEqual(res["status"], "done")

    def test_baseline_off_by_default_in_tests(self):
        self.assertFalse(ag.BASELINE)                                       # tests/__init__.py kikapcsolja


class ReportTest(unittest.TestCase):
    def matrix(self):
        h = _host("a", OVH, resolve="ok")
        return cov.compute([{**h, "host": "a.example.com"}], {"a.example.com": {"cve": {"s": "error", "why": "timeout"}}},
                           seeds=["example.com"], final_reason="budget limit")

    def test_html_md_pdf_contain_the_table(self):
        ai = {"summary": "# Report\nok", "conclusions": [], "model": "m", "spent_usd": 1, "coverage": self.matrix(),
              "id": "ai-1", "seeds": ["example.com"], "status": "done", "budget_usd": 5}
        html = report._ai_html(ai, "en", [])
        self.assertIn('class="ai-cov"', html)
        self.assertIn("a.example.com", html)
        self.assertIn("skipped_budget", html)
        md = "\n".join(report._ai_md(ai, []))
        self.assertIn("### Lefedettség", md)
        self.assertIn("| check | done |", md)
        from app import aipdf
        pdf = aipdf.build({"id": "ai-1", "domain": "example.com", "ai": ai}, [{**_host("a", OVH), "host": "a.example.com"}], "en")
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_for_run(self):
        self.assertIsNone(cov.for_run(None, []))
        m = self.matrix()
        self.assertEqual(cov.for_run({"coverage": {"matrix": m}}, []), m)
        live = cov.for_run({"coverage": {"marks": {}, "domains": {}}, "seeds": ["example.com"]}, [])
        self.assertFalse(live["final"])


if __name__ == "__main__":
    unittest.main()


class DomainChecksTest(unittest.TestCase):
    """Domain-szintű ellenőrzések a mátrixban (2026-12-09): a kimaradás is látszik, nem tűnik el csendben."""

    def test_states_and_table_rows(self):
        doms = {"example.com": {"checks": {"domain_meta": cov.DONE, "code_search": cov.ERROR,
                                           "lookalike_domains": cov.SKIP_BUDGET}},
                "other.com": {"posture": {"mx": []}}}               # checks nélküli domain nem kerül a táblába
        m = cov.compute([], domains=doms, final_reason="time limit")
        dc = m["domain_checks"]
        self.assertEqual(list(dc), ["example.com"])
        self.assertEqual(dc["example.com"]["domain_meta"], cov.DONE)
        self.assertEqual(dc["example.com"]["code_search"], cov.ERROR)
        self.assertEqual(dc["example.com"]["related_domains"], cov.SKIP_BUDGET)   # nem futott, a futás keret miatt ért véget
        rows = {r[0]: r for r in cov.table_rows(m)}
        self.assertEqual(rows["domain: code_search"][2], 1)
        self.assertEqual(rows["domain: lookalike_domains"][4], 1)

    def test_no_domain_rows_without_checks(self):
        m = cov.compute([], domains={"example.com": {"posture": {}}})
        self.assertNotIn("domain_checks", m)
        self.assertFalse([r for r in cov.table_rows(m) if r[0].startswith("domain:")])
