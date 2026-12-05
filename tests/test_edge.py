"""CDN/WAF-felismerés és eredeti-szerver jelöltek (hálózat nélkül, example.* nevekkel, dokumentációs IP-kkel)."""
import asyncio
import unittest

from app import edge


def H(name, ips=("192.0.2.1",), **kw):
    return {"host": name, "alive": True, "ips": list(ips), "ips_info": [], "ports": [], "cname": None, **kw}


def port(sans=(), title=None, hdr=None, server=None):
    return {"port": 443, "tls": {"sans": list(sans)}, "http": {"title": title, "edge_hdr": hdr, "server": server}}


class DetectTest(unittest.TestCase):
    def test_signals(self):
        e = edge.detect_edge(H("www.example.com", cname="d1.cloudfront.net", ports=[port(hdr={"x-amz-cf-id": "x"})]))
        self.assertEqual(e["provider"], "CloudFront")
        self.assertEqual(e["signals"], ["cname", "header"])
        self.assertEqual(e["confidence"], "high")
        self.assertEqual(edge.detect_edge(H("a.example.com", ports=[port(hdr={"cf-ray": "1"})]))["provider"], "Cloudflare")
        self.assertEqual(edge.detect_edge(H("a.example.com", ips_info=[{"ip": "192.0.2.9", "asn": "13335", "org": "X"}]))["signals"], ["asn"])
        self.assertIsNone(edge.detect_edge(H("plain.example.com", ports=[port(server="nginx")])))
        # idegen név nem CDN-CNAME
        self.assertIsNone(edge.detect_edge(H("a.example.com", cname="cloudfront.net.attacker.example")))


class OriginTest(unittest.TestCase):
    def test_candidates(self):
        fronted = H("www.example.com", ips=["192.0.2.50"], cname="x.edgekey.net",
                    ports=[port(title="Example Shop Home")], favicon={"hash": 123})
        san = H("srv1.example.com", ips=["192.0.2.10"], ports=[port(sans=["www.example.com", "example.com"])])
        fav = H("legacy.example.com", ips=["192.0.2.11"], favicon={"hash": 123})
        named = H("origin-www.example.com", ips=["192.0.2.12"])
        other = H("mail.example.com", ips=["192.0.2.13"])           # semmi jel → nem jelölt
        foreign = H("srv.example.net", ips=["192.0.2.14"], ports=[port(sans=["www.example.com"])])   # más domain
        res = edge.analyze([fronted, san, fav, named, other, foreign], "example.com")
        self.assertEqual(res["providers"], {"Akamai": 1})
        by = {c["candidate"]: c for c in res["origin_candidates"]}
        self.assertEqual(set(by), {"srv1.example.com", "legacy.example.com", "origin-www.example.com"})
        self.assertEqual(by["srv1.example.com"]["signals"], ["tls_san"])
        self.assertEqual(by["legacy.example.com"]["signals"], ["favicon"])
        self.assertEqual(by["origin-www.example.com"]["signals"], ["name_hint"])
        self.assertEqual(by["origin-www.example.com"]["confidence"], "low")
        self.assertTrue(all(c["review"] for c in res["origin_candidates"]))
        self.assertIn("not added", res["note"])

    def test_wildcard_san(self):
        fronted = H("app.example.com", cname="a.cloudfront.net")
        origin = H("srv.example.com", ports=[port(sans=["*.example.com"])])
        res = edge.analyze([fronted, origin], "example.com")
        self.assertEqual(res["origin_candidates"][0]["signals"], ["tls_san"])


class ToolTest(unittest.TestCase):
    def test_tool_never_changes_inventory(self):
        from app.airecon import tools as tl
        from tests.test_airecon import _Env, _host, CF
        env = _Env()
        try:
            before = {h["host"] for h in env.db.hosts("s1")}
            r = asyncio.run(tl.run_tool(env.ctx, "waf_cdn_origin", {"intent": "t", "goal_id": 0, "domain": "example.com"}))
            self.assertEqual(r["edge_hosts"], 1)                      # a _Env cdn.example.com (Cloudflare ASN)
            self.assertEqual(r["providers"], {"Cloudflare": 1})
            self.assertEqual({h["host"] for h in env.db.hosts("s1")}, before)
            res = asyncio.run(env.ctx.engine().run_ext("edge"))     # a klasszikus felület / riport ext-kulcsa
            self.assertEqual(res["edge_hosts"], 1)
            self.assertEqual(env.db.get_scan("s1")["ext"]["edge"]["status"], "done")
            from app import report
            self.assertTrue(any(l.startswith("CDN/WAF") for l in report._ext_lines(env.db.get_scan("s1"))))
            self.assertIn("error", asyncio.run(tl.run_tool(env.ctx, "waf_cdn_origin", {"intent": "t", "goal_id": 0, "domain": "bad name"})))
        finally:
            env.close()


if __name__ == "__main__":
    unittest.main()
