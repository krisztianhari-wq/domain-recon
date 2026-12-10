"""2026-12-10 kör: NemesIIS (CVE-2026-142748), F5 BIG-IP APM, Cisco Secure Email Gateway, nyílt FortiManager/FortiAnalyzer.
Szintetikus bemenetek, nincs hálózat. A fejlécek a valóban látott válasz-alakokat követik (hostnév nélkül)."""
import unittest

from app import cvescan as c
from tests.test_cvescan_kev1207 import H, R, ids, probe


def d10(body="", headers=None, location=""):
    o = []
    c._dec10(body, H(headers or {}), o, location)
    return o


class NemesIISTest(unittest.TestCase):
    def test_mvc_app(self):
        o = d10(headers={"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319", "X-AspNetMvc-Version": "5.3",
                         "X-Powered-By": "ASP.NET"})
        self.assertEqual(ids(o), {"nemesiis-142748"})
        self.assertEqual(o[0]["severity"], "medium")

    def test_webforms_redirect_and_powered_by(self):
        self.assertEqual(ids(d10(headers={"Server": "Microsoft-IIS/10.0"}, location="https://x/App/Login.aspx ")),
                         {"nemesiis-142748"})
        self.assertEqual(ids(d10(headers={"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET"})), {"nemesiis-142748"})
        self.assertEqual(ids(d10('<input type="hidden" name="__VIEWSTATE" value="x">')), {"nemesiis-142748"})

    def test_exchange_front_end(self):
        o = d10(headers={"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ARR/3.0", "X-FEServer": "EX01"},
                location="https://mail.example/owa/ ")
        self.assertEqual(ids(o), {"nemesiis-142748"})

    def test_old_iis_is_high(self):
        o = d10(headers={"Server": "Microsoft-IIS/7.0"}, location="https://x/Page/login.aspx ")
        self.assertEqual(o[0]["severity"], "high")
        self.assertIn("2008", o[0]["evidence_en"])
        self.assertIn("ESU", d10(headers={"Server": "Microsoft-IIS/8.5", "X-Powered-By": "ASP.NET"})[0]["evidence_en"])

    def test_not_affected(self):
        self.assertEqual(d10(headers={"Server": "Kestrel", "X-Powered-By": "ASP.NET"}), [])
        self.assertEqual(d10(headers={"Server": "Microsoft-IIS/10.0"}), [])          # csak IIS, ASP.NET-jel nélkül
        self.assertEqual(d10(headers={"Set-Cookie": ".AspNetCore.Antiforgery.x=1"}), [])
        self.assertEqual(d10(headers={"Server": "nginx"}, location="https://x/home "), [])

    def test_microsoft_saas_excluded(self):
        # Exchange Online autodiscover (http-n 301, csak X-FEServer, IIS-fejléc nélkül)
        self.assertEqual(d10(headers={"X-FEServer": "VI6PEPF00000207"}, location="https://autodiscover.example/ "), [])
        # Power Apps / Dynamics 365 portál: __VIEWSTATE van, de a Microsoft üzemelteti
        self.assertEqual(d10('<input name="__VIEWSTATE">', {"Set-Cookie": "Dynamics365PortalAnalytics=x; ARRAffinity=y"}), [])


class ApmEsaFortiTest(unittest.TestCase):
    def test_f5_apm(self):
        self.assertEqual(ids(d10(headers={"Set-Cookie": "LastMRH_Session=ab; MRHSession=cd"})), {"f5-apm-145717"})
        self.assertEqual(ids(d10(location="https://vpn.example/my.policy ")), {"f5-apm-145717"})
        self.assertEqual(d10(headers={"Set-Cookie": "BIGipServerpool=123.0000"}), [])   # sima LTM nem APM

    def test_cisco_esa_web_and_banner(self):
        self.assertEqual(ids(d10("<title>Cisco Secure Email Gateway Virtual Appliance</title>")), {"cisco-esa-131530"})
        out = []
        c._banner_findings_one("220 mx.example ESMTP IronPort", 25, out)
        self.assertEqual(ids(out), {"cisco-esa-131530"})
        out = []
        c._banner_findings_one("220 mx.example ESMTP Postfix", 25, out)
        self.assertEqual(out, [])

    def test_forti_mgmt_root_and_ui(self):
        o = d10("<title>FortiManager-VM64</title>")
        self.assertEqual(ids(o), {"forti-mgmt-exposed"})
        self.assertIn("FortiManager", o[0]["title_en"])
        self.assertEqual(ids(probe({"/ui/": R(200, "<title>FortiAnalyzer</title>")})), {"forti-mgmt-exposed"})
        self.assertEqual(d10("<title>FortiGate</title>"), [])

    def test_no_duplicates(self):
        o = d10("<title>FortiManager</title>")
        c._forti_mgmt("<title>FortiManager</title>", o)
        self.assertEqual(len(o), 1)

    def test_presence_ids_registered(self):
        for i in ("nemesiis-142748", "f5-apm-145717", "cisco-esa-131530", "forti-mgmt-exposed"):
            self.assertIn(i, c.PRESENCE_IDS)


if __name__ == "__main__":
    unittest.main()
