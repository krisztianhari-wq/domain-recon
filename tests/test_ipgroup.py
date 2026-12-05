"""Leletek IP-szintű összevonása: kritikus-számláló, AI-PDF, klasszikus riport."""
import unittest

from app import aipdf, ipgroup, report
from app.airecon import agent as ag
from app.airecon import tools as rtools

CVE = {"id": "apache-mod-proxy-ssrf", "severity": "critical", "cve": "CVE-2021-40438", "kev": True,
       "title": "Apache mod_proxy SSRF", "title_en": "Apache mod_proxy SSRF"}


def portal_hosts(n=150):
    """n hostnév egyetlen captive-portal IP-n, ugyanazzal a CVE-vel; plusz egy külön IP-s host ugyanazzal."""
    hs = [{"host": f"h{i:03d}.example.com", "alive": True, "ips": ["192.0.2.10"], "cve": [dict(CVE)]} for i in range(n)]
    hs.append({"host": "other.example.com", "alive": True, "ips": ["192.0.2.20"], "cve": [dict(CVE)]})
    hs.append({"host": "clean.example.com", "alive": True, "ips": ["192.0.2.10"]})
    return hs


class IpGroupTest(unittest.TestCase):
    def test_rollup_one_row_per_finding(self):
        hs = portal_hosts()
        rows = ipgroup.rollup(ipgroup.scanner_items(hs, rtools._findings), hs)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["ips"], ["192.0.2.10", "192.0.2.20"])
        self.assertEqual(len(r["names"]), 151)
        self.assertEqual(r["units"], 2)
        self.assertEqual(ipgroup.label(r), "2 IP · 151 név")
        self.assertEqual(ipgroup.label(r, "en"), "2 IP · 151 names")
        self.assertEqual(ipgroup.sample(r), "h000.example.com, h001.example.com, h002.example.com +148")

    def test_single_name_keeps_hostname(self):
        hs = [{"host": "a.example.com", "ips": ["192.0.2.1"], "cve": [dict(CVE)]}]
        r = ipgroup.rollup(ipgroup.scanner_items(hs, rtools._findings), hs)[0]
        self.assertEqual(ipgroup.label(r), "a.example.com")
        cdn = [{"host": "cdn.example.com", "ips": ["192.0.2.1", "192.0.2.2"], "cve": [dict(CVE)]}]
        r = ipgroup.rollup(ipgroup.scanner_items(cdn, rtools._findings), cdn)[0]
        self.assertEqual(ipgroup.label(r), "cdn.example.com")          # egy név több IP-vel: a név látszik

    def test_critical_counts_unique_ip_finding_pairs(self):
        hs = portal_hosts()
        events = [  # az ügynök ugyanarra a CVE-re a portálon: nem új pár; egy IP-literálra külön lelet: új pár
            {"kind": "finding", "payload": {"host": "h005.example.com", "severity": "critical",
                                            "title": "Apache 2.4.48 vulnerable to CVE-2021-40438"}},
            {"kind": "finding", "payload": {"host": "198.51.100.7", "severity": "critical", "title": "Open Docker API"}},
            {"kind": "finding", "payload": {"host": "198.51.100.7", "severity": "high", "title": "Old nginx"}},
            {"kind": "tool_call", "payload": {}},
        ]
        self.assertEqual(ag.run_critical(hs, events), 3)        # portál-IP + other IP + a Docker API
        self.assertEqual(ag.run_critical(hs, []), 2)

    def test_severity_counts_merge_scanner_and_agent(self):
        """A Találatok mérő: a szkenner és az ügynök ugyanarra a CVE-re tett lelete egy (az ügynök a bizonyítékban
        idézi a CVE-t). CVE nélkül a szkenner-lelet kulcsa fajta:id, az ügynöké a cím, ezek külön számítanak."""
        svc = {"id": "ollama-open", "severity": "critical", "cve": "CVE-2024-37032", "title_en": "Ollama API open"}
        hs = [{"host": "gpu.example.com", "ips": ["192.0.2.40"], "svc": [svc]},
              {"host": "api.example.com", "ips": ["192.0.2.41"],
               "vuln": [{"id": "exposed-openapi", "severity": "high", "title_en": "Public OpenAPI spec"}]}]
        agent = [{"host": "gpu.example.com", "severity": "critical", "title": "Ollama model server open to the internet",
                  "evidence": "GET /api/tags lists 6 models; version 0.1.33 (CVE-2024-37032)"},
                 {"host": "api.example.com", "severity": "high", "title": "Public OpenAPI spec"}]
        c = ipgroup.severity_counts(hs, agent, rtools._findings)
        self.assertEqual((c["critical"], c["high"], c["medium"]), (1, 2, 0))
        self.assertEqual(ipgroup.severity_counts(hs, [], rtools._findings)["critical"], 1)

    def test_hostname_in_title_is_normalised(self):
        hs = [{"host": "a.example.com", "ips": ["192.0.2.1"]}, {"host": "b.example.com", "ips": ["192.0.2.1"]}]
        items = [{"host": "a.example.com", "severity": "critical", "title": "Admin panel open on a.example.com"},
                 {"host": "b.example.com", "severity": "critical", "title": "Admin panel open on b.example.com"}]
        self.assertEqual(len(ipgroup.pairs(items, hs)), 1)

    def test_unresolved_names_stay_separate(self):
        items = [{"host": "x.example.com", "severity": "critical", "title": "T"},
                 {"host": "y.example.com", "severity": "critical", "title": "T"}]
        self.assertEqual(len(ipgroup.pairs(items, [])), 2)

    def test_agent_findings_on_different_ips_stay_separate(self):
        hs = [{"host": "portal.example.com", "ips": ["192.0.2.10"]}, {"host": "old.example.com", "ips": ["192.0.2.30"]}]
        concl = [{"severity": "high", "host": "portal.example.com", "title": "Apache 2.4.41 (CVE-2021-40438) on the portal"},
                 {"severity": "high", "host": "old.example.com", "title": "End-of-life CentOS (CVE-2021-40438)"}]
        self.assertEqual(len(ipgroup.rollup(concl, hs, per_ip=True)), 2)
        self.assertEqual(len(ipgroup.rollup(concl, hs)), 1)
        h = report.build_html({"id": "ai-0000000010", "domain": "example.com",
                               "ai": {"summary": "x", "conclusions": concl}}, hs, lang="en")
        self.assertIn("Conclusions (2)", h)
        self.assertIn("End-of-life CentOS", h)

    def test_agent_findings_same_ip_different_text_stay_separate(self):
        hs = [{"host": "a.example.com", "ips": ["192.0.2.5"]}, {"host": "b.example.com", "ips": ["192.0.2.5"]}]
        concl = [{"severity": "critical", "host": "a.example.com", "title": "Apache mod_proxy SSRF (CVE-2021-40438)"},
                 {"severity": "high", "host": "b.example.com", "title": "Shared host exposes FTP and CVE-2021-40438"},
                 {"severity": "high", "host": "a.example.com", "title": "Shared host exposes FTP and CVE-2021-40438"}]
        self.assertEqual(len(ipgroup.rollup(concl, hs, per_ip=True)), 2)
        self.assertEqual(len(ipgroup.pairs(concl, hs)), 1)          # a számlálóban egy (IP, CVE) pár

    def test_reports_show_grouped_row(self):
        hs = portal_hosts()
        scan = {"id": "s1", "domain": "example.com"}
        h = report.build_html(scan, hs, lang="en")
        self.assertIn("Findings grouped by IP (1)", h)
        self.assertIn("2 IP · 151 names", h)
        md = report.build_markdown(scan, hs)
        self.assertIn("Leletek IP szerint összevonva (1)", md)
        self.assertIn("2 IP · 151 név", md)
        self.assertTrue(report.build_pdf(scan, hs, lang="en").startswith(b"%PDF"))

    def test_ai_conclusions_grouped(self):
        hs = portal_hosts(5)
        ai = {"summary": "x", "model": "m", "conclusions": [
            {"severity": "critical", "host": f"h{i:03d}.example.com", "title": "CVE-2021-40438 on the portal"} for i in range(5)]}
        scan = {"id": "ai-0000000009", "domain": "example.com", "ai": ai}
        h = report.build_html(scan, hs, lang="en")
        self.assertIn("Conclusions (1)", h)
        self.assertIn("1 IP · 5 names", h)
        self.assertTrue(aipdf.build(scan, hs, "en").startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
