"""AI Recon: az AI-elemzés a klasszikus riportban, és a szkenner kritikus leletei az összefoglaló kérésében."""
import os
import tempfile
import unittest

from app import db as dbm
from app import report
from app.airecon import agent as ag


class AiReportTest(unittest.TestCase):
    AI = {"summary": "# Report\n## Critical and high risks\n- **mod_proxy SSRF** on `a.example.com`\n\nText.",
          "model": "claude-opus-5-5", "spent_usd": 1.2,
          "conclusions": [{"severity": "high", "host": "b.example.com", "title": "Old Apache", "evidence": "<x>"}]}

    def scan(self):
        return {"id": "ai-0000000003", "domain": "example.com", "ai": self.AI}

    def test_html_md_json_pdf(self):
        h = report.build_html(self.scan(), [], lang="en")
        self.assertIn("AI Recon assessment", h)
        self.assertIn("<b>mod_proxy SSRF</b>", h)
        self.assertIn("&lt;x&gt;", h)                       # escape-elve
        self.assertIn("AI Recon elemzés", report.build_markdown(self.scan(), []))
        self.assertEqual(report.build_json(self.scan(), [])["ai_recon"]["model"], "claude-opus-5-5")
        self.assertTrue(report.build_pdf(self.scan(), [], lang="en").startswith(b"%PDF"))
        self.assertNotIn("AI Recon", report.build_html({"id": "x", "domain": "example.com"}, []))

    def test_finding_refs_in_report(self):
        ai = {**self.AI, "conclusions": [{**self.AI["conclusions"][0], "evidence_ids": ["E3", "E5"]}]}
        self.assertIn("ref: E3, E5", report.build_html({**self.scan(), "ai": ai}, [], lang="en"))

    def test_ai_only_preset(self):
        sc = {**self.scan(), "posture": {"spf_ok": True}}
        hosts = [{"host": "a.example.com", "alive": True, "ports": [{"port": 443}]}]
        h = report.build_html(sc, hosts, lang="en", focus="ai")
        self.assertIn("AI Recon assessment", h)
        self.assertNotIn("SPF", h)
        self.assertNotIn("a.example.com</", h.split("AI Recon assessment")[0])
        self.assertIn("AI assessment only", h)
        self.assertTrue(report.build_pdf(sc, hosts, lang="en", focus="ai").startswith(b"%PDF"))
        plain = {"id": "x", "domain": "example.com", "posture": {"spf_ok": True}}
        self.assertIn("SPF", report.build_html(plain, hosts, focus="ai"))      # AI nélkül a teljes riport
        self.assertNotIn("Csak AI", report.build_html(plain, hosts))

    def test_scanner_criticals_reach_the_summary_prompt(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        db = dbm.DB(os.path.join(d.name, "t.db"))
        self.addCleanup(db.close)
        db.create_scan("s", "x", {})
        db.upsert_host("s", "a.example.com", {"alive": True, "cve": [{"id": "apache-mod-proxy-ssrf", "severity": "critical",
                                                                      "cve": "CVE-2021-40438", "kev": True}]})
        db.upsert_host("s", "b.example.com", {"alive": True, "vuln": [{"id": "x", "severity": "low"}]})
        items = ag.scanner_highlights(db, "s")
        self.assertEqual([(i["host"], i["cve"], i["kev"]) for i in items], [("a.example.com", "CVE-2021-40438", True)])
        self.assertIn("Every CRITICAL item", ag.scanner_note(items))
        self.assertEqual(ag.scanner_note([]), "")


if __name__ == "__main__":
    unittest.main()
