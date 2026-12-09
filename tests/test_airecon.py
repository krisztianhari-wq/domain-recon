"""AI Recon M1: hatókör-szabályok, hostlistás motorfázisok, eszközréteg (nincs hálózat: a hálózati
függvények csonkolva; dokumentációs IP-k + allow_private, example.* nevek)."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app.airecon import scope as sc
from app.airecon import tools as tl

CF = {"ip": "192.0.2.10", "asn": "13335", "org": "CLOUDFLARENET"}
OVH = {"ip": "192.0.2.20", "asn": "16276", "org": "OVH SAS"}
AWS_BY_NAME = {"ip": "192.0.2.30", "asn": "64512", "org": "Amazon.com, Inc."}


def _host(name, info, **kw):
    return {"ips": [info["ip"]], "public_ips": [], "cname": None, "ips_info": [info], "alive": True,
            "wildcard": False, "ports": [], "scanned": False, **kw}


class _Env:
    """Ideiglenes DB egy scan-nel és három hosttal (CDN, tárhely, felhő név alapján)."""

    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        self.db.create_scan("s1", "example.com", {"allow_private": True})
        self.db.upsert_host("s1", "cdn.example.com", _host("cdn", CF))
        self.db.upsert_host("s1", "shop.example.com", _host("shop", OVH, ai_depth=1))
        self.db.upsert_host("s1", "app.example.com", _host("app", AWS_BY_NAME, ai_depth=3))
        self.ctx = tl.ToolContext(self.db, "s1", sc.Scope(["example.com"]), {"allow_private": True})

    def close(self):
        self.db.close()
        self.dir.cleanup()


def run(coro):
    return asyncio.run(coro)


class ScopeTest(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(sc.classify(CF), ("cdn", "Cloudflare"))
        self.assertIsNone(sc.classify(OVH))                     # tárhely: szkennelhető
        self.assertEqual(sc.classify(AWS_BY_NAME)[0], "cloud")  # névből
        self.assertEqual(sc.classify({"asn": "AS16509"})[0], "cloud")
        self.assertIsNone(sc.classify(None))

    def test_normalize(self):
        self.assertEqual(sc.normalize_target("https://Api.Example.com:8443/x?y"), ("host", "api.example.com"))
        self.assertEqual(sc.normalize_target("192.0.2.1"), ("ip", "192.0.2.1"))
        self.assertEqual(sc.normalize_target("[2001:db8::1]:443"), ("ip", "2001:db8::1"))
        self.assertIsNone(sc.normalize_target("not a host"))
        self.assertIsNone(sc.normalize_target("1.2.3"))

    def test_depth(self):
        s = sc.Scope(["example.com"], max_depth=2)
        self.assertTrue(s.may_expand({"ai_depth": 1})[0])
        self.assertFalse(s.may_expand({"ai_depth": 2})[0])


class EnginePhaseTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()

    def tearDown(self):
        self.env.close()

    def test_cve_only_given_hosts(self):
        seen = []

        async def fake(self_, client, host, d=None):
            seen.append(host)
            return []
        with mock.patch.object(eng.Engine, "_cve_host", fake):
            run(self.env.ctx.engine().run_cve(hosts=["shop.example.com"]))
        self.assertEqual(seen, ["shop.example.com"])

    def test_cve_all_when_no_hosts(self):
        seen = []

        async def fake(self_, client, host, d=None):
            seen.append(host)
            return []
        with mock.patch.object(eng.Engine, "_cve_host", fake):
            run(self.env.ctx.engine().run_cve())
        self.assertEqual(len(seen), 3)

    def test_active_skips_cdn_and_cloud_ips(self):
        scanned = []

        async def fake_scan(self_, host, ips, only_ports=None):
            scanned.append((host, len(ips), only_ports))
            return []
        with mock.patch.object(eng.Engine, "_scan_host", fake_scan):
            run(self.env.ctx.engine().run_active(
                hosts=["cdn.example.com", "shop.example.com", "app.example.com"], ip_allowed=sc.may_portscan))
        # CDN/felhő-IP: nincs portszken, csak a webportok (EDGE_PORTS) a host nevére, egy IP-n
        got = {h: (n, p) for h, n, p in scanned}
        self.assertEqual(got["shop.example.com"], (1, None))
        self.assertEqual(got["cdn.example.com"], (1, eng.EDGE_PORTS))
        self.assertEqual(got["app.example.com"], (1, eng.EDGE_PORTS))
        self.assertTrue(self.env.ctx.host("cdn.example.com")["edge_scan"])
        self.assertFalse(self.env.ctx.host("shop.example.com")["edge_scan"])

    def test_edge_ports_only_web_and_once_per_ip(self):
        e = self.env.ctx.engine()
        probed = []

        async def tcp(ip, port, timeout):
            probed.append((ip, port))
            return port == 443, None
        with mock.patch.object(eng.nc, "tcp_check", tcp):
            async def both():
                return await asyncio.gather(e._edge_ports_of("198.51.100.7", eng.EDGE_PORTS),
                                            e._edge_ports_of("198.51.100.7", eng.EDGE_PORTS))
            a, b = run(both())
        self.assertEqual(a, [443])
        self.assertEqual(b, [443])
        self.assertEqual(sorted(probed), [("198.51.100.7", 80), ("198.51.100.7", 443)])   # IP-nként egyszer

    def test_add_hosts_ips_and_duplicates(self):
        async def none(*a, **k):
            return None
        with mock.patch.object(eng.enrich, "reverse_dns", none), mock.patch.object(eng.enrich, "asn_lookup", none):
            res = run(self.env.ctx.engine().add_hosts([], ["192.0.2.99", "192.0.2.20"], extra={"ai_depth": 2}))
        self.assertEqual(res["added"], ["192.0.2.99"])
        h = self.env.ctx.host("192.0.2.99")
        self.assertEqual(h["ai_depth"], 2)

    def test_subdomains_phase_still_works(self):
        async def gather(base, client, **kw):
            return ["a.example.com", "b.other.net"], {}

        async def wc(base):
            return []

        async def resolve(self_, host):
            return {"ips": ["192.0.2.50"], "public_ips": [], "cname": None, "v4": ["192.0.2.50"], "v6": [],
                    "ips_info": []}
        self.env.db.create_scan("s2", "example.com", {"target_kind": "hostlist", "target_hosts": ["example.com"]})
        e = eng.Engine(self.env.db, "s2", "example.com", self.env.db.get_scan("s2")["opts"])
        with mock.patch.object(eng.sources, "gather", gather), mock.patch.object(eng.enrich, "detect_wildcard", wc), \
                mock.patch.object(eng.Engine, "_resolve", resolve):
            run(e.run_subdomains())
        names = {h["host"] for h in self.env.db.hosts("s2")}
        self.assertIn("a.example.com", names)
        self.assertNotIn("b.other.net", names)                  # más domain nem kerül be
        self.assertEqual(self.env.db.get_scan("s2")["sub_status"], "done")


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()

    def tearDown(self):
        self.env.close()

    def tool(self, name, **args):
        return run(tl.run_tool(self.env.ctx, name, {"intent": "test", "goal_id": 0, **args}))

    def test_schemas_are_closed_and_not_strict(self):
        # a recon-eszközök nem strict-ek (az API túl nagynak találta a nyelvtant 21 strict eszköznél)
        self.assertFalse(any(t.get("strict") for t in tl.TOOLS))
        for t in tl.TOOLS:
            s = t["input_schema"]
            self.assertFalse(s["additionalProperties"])
            self.assertEqual(sorted(s["required"]), sorted(s["properties"]))
            self.assertIn("intent", s["required"])
            self.assertIn("goal_id", s["required"])

    def test_inventory_filter(self):
        r = self.tool("inventory", filter="cdn_cloud", page=0)
        self.assertEqual({x["host"] for x in r["rows"]}, {"cdn.example.com", "app.example.com"})

    def test_depth_limit(self):
        r = self.tool("add_targets", targets=["new.example.org"], from_host="app.example.com")
        self.assertIn("depth limit", r["error"])
        r = self.tool("add_targets", targets=["x.example.org"], from_host="nope.example.com")
        self.assertIn("not in the inventory", r["error"])

    def test_add_targets_cidr_rules(self):
        async def none(*a, **k):
            return None
        with mock.patch.object(eng.enrich, "reverse_dns", none), mock.patch.object(eng.enrich, "asn_lookup", none):
            r = self.tool("add_targets", targets=["192.0.2.0/30", "198.51.100.0/16", "127.0.0.1", "bad host"],
                          from_host="")
        self.assertEqual(sorted(r["added"]), ["192.0.2.1", "192.0.2.2"])
        reasons = {s["target"]: s["reason"] for s in r["skipped"]}
        self.assertIn("CIDR larger", reasons["198.51.100.0/16"])
        self.assertIn("not a public", reasons["127.0.0.1"])
        self.assertIn("invalid", reasons["bad host"])
        self.assertEqual(r["depth"], 1)

    def test_port_scan_policy_and_limits(self):
        called = {}

        async def fake_active(self_, hosts=None, ip_allowed=None):
            called["hosts"] = hosts
            called["profile"] = self_.profile_name
        async def fake_cve(self_, hosts=None):
            called["cve"] = hosts
        with mock.patch.object(eng.Engine, "run_active", fake_active), mock.patch.object(eng.Engine, "run_cve", fake_cve):
            r = self.tool("port_scan", hosts=["cdn.example.com", "shop.example.com", "ghost.example.com"],
                          profile="common")
        # a verzió-alapú CVE-ellenőrzés automatikusan lefut minden kiválasztott hoston (a CDN-esen is: csak GET)
        self.assertEqual(called["cve"], ["cdn.example.com", "shop.example.com"])
        self.assertEqual(called["profile"], "common")
        reasons = {s["target"]: s["reason"] for s in r["skipped"]}
        # CDN/felhő-IP: nincs kihagyva, csak webport-próba a host nevére (edge_only)
        self.assertNotIn("cdn.example.com", reasons)
        self.assertEqual(r["edge_only"]["hosts"], ["cdn.example.com"])
        self.assertIn("ghost.example.com", reasons)
        self.assertIn("not in inventory", reasons["ghost.example.com"])
        self.assertEqual(r["no_open_ports"], ["cdn.example.com", "shop.example.com"])   # port nélkül: csak név szerint

    def test_errors(self):
        self.assertIn("unknown tool", run(tl.run_tool(self.env.ctx, "shell", {}))["error"])
        self.assertIn("missing", run(tl.run_tool(self.env.ctx, "inventory", {"intent": "x"}))["error"])
        self.assertIn("not in the inventory", self.tool("host_details", host="nope.example.com")["error"])

class DnsProbeTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()

    def tearDown(self):
        self.env.close()

    def test_probe_filters_wildcard_and_adds(self):
        async def resolve(self_, host):
            ip = {"app.example.org": "192.0.2.77", "www.example.org": "192.0.2.99"}.get(host)
            return {"ips": [ip], "public_ips": [], "cname": None, "v4": [ip], "v6": [], "ips_info": []} if ip else None

        async def wc(base):
            return {"192.0.2.99"}                     # a www a wildcard-IP-re old fel → kimarad

        async def none(*a, **k):
            return None
        with mock.patch.object(eng.Engine, "_resolve", resolve), mock.patch.object(eng.enrich, "detect_wildcard", wc), \
                mock.patch.object(eng.enrich, "reverse_dns", none), mock.patch.object(eng.enrich, "asn_lookup", none):
            r = run(tl.run_tool(self.env.ctx, "dns_probe", {"intent": "t", "goal_id": 0, "domains": ["example.org"],
                                                            "from_host": ""}))
        res = r["results"][0]
        self.assertTrue(res["wildcard"])
        self.assertEqual(res["added"], ["app.example.org"])
        self.assertEqual(self.env.ctx.host("app.example.org")["ai_depth"], 1)

    def test_discover_and_add_hosts_mark_takeover(self):
        async def gather(base, client, **kw):
            return ["stg.example.com"], {}

        async def wc(base):
            return []

        async def resolve(self_, host):
            return {"ips": ["192.0.2.60"], "public_ips": [], "cname": "d123.cloudfront.net", "v4": ["192.0.2.60"],
                    "v6": [], "ips_info": []}

        async def none(*a, **k):
            return None
        with mock.patch.object(eng.sources, "gather", gather), mock.patch.object(eng.enrich, "detect_wildcard", wc), \
                mock.patch.object(eng.Engine, "_resolve", resolve), \
                mock.patch.object(eng.takeover, "target_nxdomain", none), \
                mock.patch.object(eng.enrich, "reverse_dns", none), mock.patch.object(eng.enrich, "asn_lookup", none):
            run(self.env.ctx.engine()._discover(["example.com"], extra={"ai_depth": 1}))
            run(self.env.ctx.engine().add_hosts(["dev.example.com"], [], extra={"ai_depth": 1}))
        for h in ("stg.example.com", "dev.example.com"):
            t = self.env.ctx.host(h).get("takeover")
            self.assertEqual((t or {}).get("service"), "CloudFront", h)
            self.assertEqual(self.env.ctx.host(h)["ai_depth"], 1)

    def test_kickoff_mentions_unresolved_seed(self):
        from app.airecon import run as rn
        k = rn._kickoff(["example.org", "app.example.org"], ["app.example.org"], 3)
        self.assertIn("Not resolvable", k)
        self.assertIn("example.org", k.split("Not resolvable")[1])


class PhaseResultTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()

    def tearDown(self):
        self.env.close()

    def test_compact_groups_and_no_raw_cut(self):
        db = self.env.db
        names = []
        for i in range(60):
            n = f"h{i}.example.com"
            names.append(n)
            data = {"ips": [f"192.0.2.{i + 1}"], "alive": True, "ips_info": [{"ip": f"192.0.2.{i + 1}", "asn": "64500", "org": "X"}]}
            if i < 40:
                data["ports"] = [{"port": 443}]                                   # csak web
            else:
                data["ports"] = [{"port": 22, "banner": "SSH"}, {"port": 443}]
                data["vuln"] = [{"id": f"v{j}", "severity": "medium", "title": "t" * 120} for j in range(6)]
            db.upsert_host("s1", n, data)
        r = tl._phase_result(self.env.ctx, names, [])
        self.assertEqual(len(r["web_only_80_443"]), 40)
        self.assertEqual(len(r["hosts"]) + len(r.get("more_detailed", [])), 20)
        self.assertLess(len(json.dumps(r)), 20000)                                 # befér az ügynök korlátjába
        if r.get("more_detailed"):
            self.assertIn("host_details", r["note"])


class ArgCoercionTest(unittest.TestCase):
    def setUp(self):
        self.env = _Env()

    def tearDown(self):
        self.env.close()

    def test_string_to_list_and_enum(self):
        r = run(tl.run_tool(self.env.ctx, "inventory", {"intent": "x", "goal_id": "0", "filter": "bogus", "page": "0"}))
        self.assertIn("must be one of", r["error"])
        r = run(tl.run_tool(self.env.ctx, "inventory", {"intent": "x", "goal_id": "0", "filter": "all", "page": "0"}))
        self.assertEqual(r["total"], 3)


if __name__ == "__main__":
    unittest.main()
