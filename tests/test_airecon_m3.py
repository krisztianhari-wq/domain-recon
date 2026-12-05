"""AI Recon M3: anonimizálás, felderítési gráf, pillanatkép + eltérés az előző futáshoz (álkliens, nincs hálózat)."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

from app import db as dbm
from app import engine as eng
from app.airecon import diff as rdiff
from app.airecon import graph
from app.airecon import run as rn
from app.airecon.anon import Anonymizer
from app.airecon.store import Store
from tests.test_airecon_agent import FakeClient, _none, resp, text, use


class AnonTest(unittest.TestCase):
    def test_round_trip(self):
        a = Anonymizer(["examplecorp.com"])
        src = 'api.Examplecorp.com at 8.8.8.8, org "ExampleCorp Ltd", cidr 8.8.4.0/24, private 10.0.0.1'
        out = a.out(src)
        self.assertNotIn("examplecorp", out.lower())
        self.assertNotIn("8.8.8.8", out)
        self.assertIn("api.org1.anon", out)
        self.assertIn("10.0.0.1", out)                       # nem nyilvános cím marad
        back = a.back(out)
        self.assertIn("api.examplecorp.com", back)
        self.assertIn("8.8.8.8", back)
        self.assertIn("8.8.4.0/24", back)
        self.assertEqual(a.back_obj({"hosts": [a.out("www.examplecorp.com")]}), {"hosts": ["www.examplecorp.com"]})

    def test_brand_placeholder_reversed_in_bucket_forms(self):
        # A felhő-tároló / kód / kapcsolódó-domain eredmény kötőjeles, kisbetűs márka-alakokat ad (org1-prod).
        a = Anonymizer(["examplecorp.com"])
        back = a.back("S3 org1, org1-prod, org1-public and GCS org1, org1-logs, org1-test")
        self.assertNotIn("org1", back)
        self.assertIn("examplecorp-prod", back)
        self.assertIn("examplecorp-logs", back)
        self.assertEqual(a.back("S3 ORG1-prod"), "S3 examplecorp-prod")   # nagybetűs alak is jó marad
        self.assertEqual(a.back("ORG10-x"), "ORG10-x")                    # ORG1 nem eszi meg az ORG10-et
        # eszköz-bemenet: a kisbetűs kulcsszó is valódi márkára fordul a keresés ELŐTT
        self.assertEqual(a.back_obj({"keywords": ["org1"]}), {"keywords": ["examplecorp"]})

    def test_disabled_is_identity(self):
        a = Anonymizer(["examplecorp.com"], enabled=False)
        self.assertEqual(a.out("examplecorp.com 8.8.8.8"), "examplecorp.com 8.8.8.8")

    def test_default_anon(self):
        with mock.patch.dict(os.environ, {"RECON_OWN_DOMAINS": "mine.example"}):
            self.assertFalse(rn.default_anon(["mine.example", "x.mine.example"]))
            self.assertTrue(rn.default_anon(["mine.example", "other.example"]))
        with mock.patch.dict(os.environ, {"RECON_OWN_DOMAINS": ""}):
            self.assertTrue(rn.default_anon(["mine.example"]))


class DiffTest(unittest.TestCase):
    def test_diff(self):
        prev = {"a": {"alive": True, "ports": [80, 443], "findings": ["vuln:x"]},
                "gone": {"alive": True, "ports": [], "findings": []}}
        cur = {"a": {"alive": True, "ports": [443, 8443], "findings": ["vuln:y"]},
               "new": {"alive": True, "ports": [], "findings": []}}
        d = rdiff.diff(prev, cur)
        self.assertEqual((d["new_hosts"], d["gone_hosts"]), (["new"], ["gone"]))
        self.assertEqual(d["changed"]["a"], {"ports_opened": [8443], "ports_closed": [80],
                                             "findings_new": ["vuln:y"], "findings_resolved": ["vuln:x"]})
        self.assertTrue(rdiff.diff(cur, cur)["empty"])

    def test_snapshot_ignores_silent_ports(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        db.create_scan("s", "x", {})
        db.upsert_host("s", "h.example.com", {"alive": True, "ports": [{"port": 443}, {"port": 9000, "silent": True}],
                                              "vuln": [{"id": "exposed-git", "severity": "high"}]})
        self.assertEqual(rdiff.snapshot(db, "s")["h.example.com"],
                         {"alive": True, "scanned": False, "ports": [443], "findings": ["vuln:exposed-git"]})

    def test_diff_only_compares_rescanned_hosts(self):
        prev = {"a": {"alive": True, "ports": [80, 22], "findings": ["vuln:x"]},          # régi pillanatkép: nincs „scanned”
                "b": {"alive": True, "scanned": False, "ports": [], "findings": []}}
        cur = {"a": {"alive": True, "scanned": False, "ports": [], "findings": []},
               "b": {"alive": True, "scanned": True, "ports": [443], "findings": []}}
        d = rdiff.diff(prev, cur)
        self.assertEqual(d["changed"], {})
        self.assertEqual(d["not_rescanned"], ["a"])
        self.assertTrue(d["empty"])


class AgentM3Test(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = dbm.DB(os.path.join(self.dir.name, "t.db"))
        for x in (mock.patch.object(eng.enrich, "reverse_dns", _none), mock.patch.object(eng.enrich, "asn_lookup", _none)):
            x.start()
            self.addCleanup(x.stop)

        async def resolve(self_, host):
            return {"ips": ["8.8.8.8"], "public_ips": ["8.8.8.8"], "cname": None, "v4": ["8.8.8.8"], "v6": [],
                    "ips_info": []}
        p = mock.patch.object(eng.Engine, "_resolve", resolve)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        self.db.close()
        self.dir.cleanup()

    def run_once(self, final_text="# Report"):
        script = [
            resp([use(1, "add_goal", text="Look at org1.anon", parent_goal_id=0)]),
            resp([use(2, "host_details", intent="x", goal_id=1, host="examplecorp.com"),
                  use(3, "host_details", intent="x", goal_id=1, host="org1.anon"),
                  use(4, "record_finding", goal_id=1, host="org1.anon", severity="high", title="t", evidence="e",
                      evidence_ids=["E1"]),
                  use(5, "finish", reason="done")]),
            resp([text(final_text)], stop="end_turn"),
        ]
        client = FakeClient(script)
        with mock.patch.dict(os.environ, {"RECON_OWN_DOMAINS": ""}):
            run_id, res = asyncio.run(rn.start(self.db, ["examplecorp.com"], client=client))
        return client, run_id, res

    def test_anonymized_requests_and_real_storage(self):
        client, run_id, res = self.run_once("Risk on org1.anon")
        sent = json.dumps([c["messages"] for c in client.calls], default=lambda o: getattr(o, "__dict__", str(o)))
        # a valódi név csak ott fordulhat elő, ahol a modell maga írta (a szkriptelt tool_use bemenet)
        self.assertNotIn("8.8.8.8", sent)
        tr = client.calls[2]["messages"][-2]["content"]
        details = [c for c in tr if isinstance(c, dict) and c.get("type") == "tool_result"][:2]
        self.assertNotIn("examplecorp", details[1]["content"].lower())
        self.assertNotIn("is_error", details[1])                # a helyőrzős host visszafejtve megtalálható
        self.assertEqual(res["summary"], "Risk on examplecorp.com")
        st = Store(self.db)
        f = next(e for e in st.events(run_id) if e["kind"] == "finding")
        self.assertEqual(f["payload"]["host"], "examplecorp.com")
        g = graph.build(st, run_id)
        kinds = {n["kind"] for n in g["nodes"]}
        self.assertEqual(kinds, {"goal", "tool_call", "finding"})
        self.assertTrue(any(e["to"] == f["id"] for e in g["edges"]))
        self.assertEqual(next(n for n in g["nodes"] if n["kind"] == "goal" and "examplecorp.com" in n["label"])["status"], "open")

    def test_second_run_gets_diff(self):
        _, r1, _ = self.run_once()
        client, r2, _ = self.run_once()
        run = Store(self.db).get_run(r2)
        self.assertEqual(run["prev_run"], r1)
        self.assertTrue(run["diff"]["empty"])
        self.assertIn("Changes since the previous run", client.calls[-1]["messages"][-1]["content"])


if __name__ == "__main__":
    unittest.main()
