"""Takeover-ellenőrzés: szolgáltatónkénti szabályok, állapotok, NS/MX-delegálás (hálózat nélkül, example.* nevekkel)."""
import asyncio
import unittest
from unittest import mock

from app import takeover as tk


def run(c):
    return asyncio.new_event_loop().run_until_complete(c)


class RuleTest(unittest.TestCase):
    def test_suffix_match_on_label_boundary(self):
        self.assertEqual(tk.rule_for("foo.github.io.")["service"], "GitHub Pages")
        self.assertIsNone(tk.rule_for("github.io.attacker.example"))
        self.assertIsNone(tk.rule_for("notgithub.io"))
        self.assertEqual(tk.rule_for("b.s3-website-eu-west-1.amazonaws.com")["service"], "AWS S3")
        self.assertIsNone(tk.rule_for(None))

    def test_classify_states(self):
        gh = tk.rule_for("x.github.io")
        self.assertEqual(tk.classify(gh, False, {"status": 404, "body": "There isn't a GitHub Pages site here."})[0],
                         "likely_claimable")
        cf = tk.rule_for("d1.cloudfront.net")
        self.assertEqual(tk.classify(cf, False, {"status": 403, "body": "The request could not be satisfied"})[0],
                         "provider_error_page")
        # NXDOMAIN: Azure-nál foglalható, CloudFrontnál csak lógó
        self.assertEqual(tk.classify(tk.rule_for("a.azurewebsites.net"), True, None)[0], "likely_claimable")
        self.assertEqual(tk.classify(cf, True, None)[0], "dangling")
        # kiszolgál, nincs hibaoldal
        self.assertEqual(tk.classify(gh, False, {"status": 200, "body": "<html>real site</html>"})[0], "not_claimable")
        # nincs bizonyíték
        self.assertEqual(tk.classify(gh, False, None)[0], "inconclusive")
        self.assertEqual(tk.classify(gh, None, None)[0], "inconclusive")

    def test_assess_cname_passive(self):
        async def nx(name):
            return True
        with mock.patch.object(tk, "target_nxdomain", nx):
            t = run(tk.assess_cname("x.herokuapp.com", {"ips": []}))
        self.assertEqual(t["status"], "dangling")          # Heroku: NXDOMAIN önmagában nem foglalható
        self.assertTrue(t["dangling"])
        self.assertEqual(t["service"], "Heroku")
        self.assertIsNone(t["confirmed"])
        self.assertIsNone(run(tk.assess_cname("example.com", {"ips": []})))


class DelegationTest(unittest.TestCase):
    def _dns(self, table):
        async def q(name, qt="A", timeout=5.0):
            return table.get((name.rstrip("."), qt), (0, []))
        return q

    def test_ns_mx_takeover(self):
        table = {("ns1.gone-example.net", "A"): (3, []),
                 ("gone-example.net", "NS"): (3, []),
                 ("mail.old-example.org", "A"): (3, []),
                 ("old-example.org", "NS"): (0, ["ns.registrar.example."]),
                 ("ns.ok-example.com", "A"): (0, ["192.0.2.1"])}
        posture = {"ns": ["ns1.gone-example.net.", "ns.ok-example.com."], "mx": ["10 mail.old-example.org."]}
        with mock.patch.object(tk.nc, "dns_query", self._dns(table)):
            res = run(tk.delegation_check("example.com", posture))
        by = {r["target"]: r for r in res}
        self.assertEqual(set(by), {"ns1.gone-example.net", "mail.old-example.org"})
        self.assertEqual(by["ns1.gone-example.net"]["status"], "likely_claimable")
        self.assertEqual(by["ns1.gone-example.net"]["kind"], "ns")
        self.assertEqual(by["mail.old-example.org"]["status"], "dangling")
        self.assertEqual(by["mail.old-example.org"]["kind"], "mx")
        self.assertEqual(res[0]["status"], "likely_claimable")   # a legsúlyosabb elöl

    def test_dns_failure_is_inconclusive(self):
        async def q(name, qt="A", timeout=5.0):
            return (None, [])
        with mock.patch.object(tk.nc, "dns_query", q):
            res = run(tk.delegation_check("example.com", {"ns": ["ns.example.net."]}))
        self.assertEqual(res[0]["status"], "inconclusive")


class ToolTest(unittest.TestCase):
    def test_takeover_verify_tool(self):
        import contextlib

        from app import engine as eng
        from app.airecon import tools as tl
        from tests.test_airecon import _Env, _host, CF

        class Resp:
            status_code = 404
            text = "<h1>There isn't a GitHub Pages site here.</h1>"

        class Client:
            async def get(self, url, timeout=8):
                return Resp()

        @contextlib.asynccontextmanager
        async def pinned(*a, **k):
            yield Client()

        async def nx(name):
            return False

        async def deleg(dom, posture=None):
            return [{"kind": "ns", "target": "ns1.gone-example.net", "status": "likely_claimable", "evidence": "x"}]

        env = _Env()
        try:
            env.db.upsert_host("s1", "docs.example.com", _host("docs", CF, cname="org.github.io"))
            with mock.patch.object(eng.pin, "pinned_client", pinned), mock.patch.object(tk, "target_nxdomain", nx), \
                    mock.patch.object(tk, "delegation_check", deleg):
                r = run(tl.run_tool(env.ctx, "takeover_verify",
                                    {"intent": "t", "goal_id": 0, "hosts": ["docs.example.com", "cdn.example.com"]}))
            by = {h["host"]: h for h in r["hosts"]}
            self.assertEqual(by["docs.example.com"]["status"], "likely_claimable")
            self.assertEqual(by["cdn.example.com"]["status"], "no_known_provider")
            self.assertEqual(r["delegation"][0]["domain"], "example.com")
            self.assertEqual(env.ctx.host("docs.example.com")["takeover"]["status"], "likely_claimable")
        finally:
            env.close()


if __name__ == "__main__":
    unittest.main()
