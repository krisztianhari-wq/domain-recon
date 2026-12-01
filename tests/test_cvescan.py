"""A cvescan.py ujjlenyomat-alapú detektorainak egységtesztjei (szintetikus bemenetek, nincs hálózat).
WordPress / SharePoint / Confluence a root HTML-ből vagy fejlécből; ownCloud / Jira álkliens ellen."""
import asyncio
import unittest

from app import cvescan as c


def _ids(out):
    return {x["id"] for x in out}


class _Resp:
    def __init__(self, code, payload):
        self.status_code = code
        self._p = payload

    def json(self):
        return self._p


class _Client:
    def __init__(self, routes):
        self.routes = routes

    async def get(self, url, timeout=8):
        for suffix, resp in self.routes.items():
            if url.endswith(suffix):
                return resp
        return _Resp(404, {})


class WordPressTest(unittest.TestCase):
    def _wp(self, body):
        out = []
        c._wordpress(body, out)
        return out

    def test_full_chain_critical(self):
        for v in ("6.9.0", "6.9.4", "7.0.0", "7.0.1"):
            out = self._wp(f'<meta name="generator" content="WordPress {v}">')
            self.assertIn("wp2shell", _ids(out))
            self.assertEqual(out[0]["severity"], "critical")

    def test_68_branch_sqli_only(self):
        out = self._wp('<meta name="generator" content="WordPress 6.8.2">')
        self.assertIn("wp-sqli-60137", _ids(out))
        self.assertNotIn("wp2shell", _ids(out))

    def test_patched_clean(self):
        # A wp2shell / 6.8-SQLi szempontjából tiszta verziók, amelyek a CVE-2026-119977 (4.7.0–7.1.3) alól is kiesnek.
        for v in ("6.9.11", "7.0.8", "6.8.12", "7.1.4", "7.2.0"):
            self.assertEqual(self._wp(f'<meta name="generator" content="WordPress {v}">'), [])

    def test_upgrade_rce_119977(self):
        # 4.7.0–7.1.3 érintett, ágankénti javítással; a 119977 független a wp2shell-lánctól.
        out = self._wp('<meta name="generator" content="WordPress 6.7.0">')
        self.assertIn("wp-upgrade-rce-119977", _ids(out))
        self.assertIn("wp-upgrade-rce-119977", _ids(self._wp('<meta name="generator" content="WordPress 7.1.3">')))
        self.assertIn("wp-upgrade-rce-119977", _ids(self._wp('<meta name="generator" content="WordPress 5.2.0">')))  # régi ág
        self.assertNotIn("wp-upgrade-rce-119977", _ids(self._wp('<meta name="generator" content="WordPress 6.7.11">')))  # ágjavítás
        self.assertNotIn("wp-upgrade-rce-119977", _ids(self._wp('<meta name="generator" content="WordPress 7.1.4">')))
        self.assertNotIn("wp-upgrade-rce-119977", _ids(self._wp('<meta name="generator" content="WordPress 4.6.0">')))  # tartomány alatt

    def test_asset_ver_fallback(self):
        out = self._wp('<link href="/wp-includes/js/x.js?ver=7.0.0">')
        self.assertIn("wp2shell", _ids(out))

    def test_present_no_version_info(self):
        out = self._wp("<div>wp-content</div>")
        self.assertEqual([o["severity"] for o in out], ["info"])


class _Hdr(dict):
    def get(self, k, d=""):
        return {kk.lower(): vv for kk, vv in self.items()}.get(k.lower(), d)


class SharePointTest(unittest.TestCase):
    def _sp(self, build):
        out = []
        c._sharepoint(_Hdr({"MicrosoftSharePointTeamServices": f"16.0.0.{build}"}), out)
        return out

    def test_vulnerable_lines(self):
        for build in (5000, 10200, 18000):            # 2016 / 2019 / SE, mind a javítás alatt
            self.assertIn("sharepoint-missing-auth", _ids(self._sp(build)))

    def test_patched_lines(self):
        # SE javított buildje 20190 (CVE-2026-70193), a 2016/2019 fix a saját vonalán.
        for build in (5561, 10417, 20190, 20300):
            self.assertEqual(self._sp(build), [])

    def test_path_traversal_70193_se_only(self):
        # SE (build >= 14000) & 56164-re javított, de 70193-ra még nem: csak a 70193 fut.
        ids = _ids(self._sp(20000))
        self.assertIn("sharepoint-path-traversal-70193", ids)
        self.assertNotIn("sharepoint-missing-auth", ids)       # 20000 >= 19725 → 56164 tiszta
        # 2019 vonal (build < 14000): a 70193-at NEM jelezzük (nincs megerősített fix-build)
        self.assertNotIn("sharepoint-path-traversal-70193", _ids(self._sp(13000)))

    def test_sp2013_info(self):
        out = []
        c._sharepoint(_Hdr({"MicrosoftSharePointTeamServices": "15.0.0.4420"}), out)
        self.assertEqual([o["severity"] for o in out], ["info"])


class ConfluenceFileReadTest(unittest.TestCase):
    def _conf(self, ver):
        out = []
        c._confluence(f'<meta name="ajs-version-number" content="{ver}">', out)
        return _ids(out)

    def test_21589_flagged(self):
        self.assertIn("confluence-file-read", self._conf("9.1.0"))
        self.assertIn("confluence-file-read", self._conf("10.2.10"))

    def test_21589_patched(self):
        self.assertNotIn("confluence-file-read", self._conf("9.2.26"))
        self.assertNotIn("confluence-file-read", self._conf("10.2.19"))


class AsyncProbeTest(unittest.TestCase):
    def test_owncloud(self):
        async def run(payload):
            out = []
            await c._owncloud(_Client({"/status.php": _Resp(200, payload)}), "https://h", out)
            return _ids(out)
        self.assertIn("owncloud-webdav-bypass", asyncio.run(run({"productname": "ownCloud", "versionstring": "10.13.0"})))
        self.assertEqual(asyncio.run(run({"productname": "ownCloud", "versionstring": "10.13.1"})), set())
        self.assertEqual(asyncio.run(run({"productname": "Nextcloud", "versionstring": "10.10.0"})), set())

    def test_jira(self):
        async def run(payload):
            out = []
            await c._jira(_Client({"/rest/api/2/serverInfo": _Resp(200, payload)}), "https://h", out)
            return _ids(out)
        self.assertIn("jira-file-read", asyncio.run(run({"version": "9.12.0", "deploymentType": "DataCenter"})))
        self.assertIn("jira-file-read", asyncio.run(run({"version": "11.3.11"})))
        self.assertEqual(asyncio.run(run({"version": "10.3.26"})), set())


class BannerTest(unittest.TestCase):
    """C) nem-webes, banner-alapú CVE-k (OpenSSH / Erlang SSH / Exim)."""

    def _ids(self, *banners):
        return _ids(c.banner_cves([{"port": 22, "banner": b} for b in banners]))

    def test_openssh_regresshion_in_range(self):
        self.assertIn("openssh-regresshion", self._ids("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"))
        self.assertIn("openssh-regresshion", self._ids("SSH-2.0-OpenSSH_8.5p1"))   # alsó határ
        self.assertIn("openssh-regresshion", self._ids("SSH-2.0-OpenSSH_9.7p1"))   # felső határ (bezárólag)

    def test_openssh_regresshion_out_of_range(self):
        # a regreSSHion tartományon kívül (de a sshole még fírozhat – azt külön nézzük)
        self.assertNotIn("openssh-regresshion", self._ids("SSH-2.0-OpenSSH_8.4p1"))
        self.assertNotIn("openssh-regresshion", self._ids("SSH-2.0-OpenSSH_9.8p1"))
        self.assertNotIn("openssh-regresshion", self._ids("SSH-2.0-OpenSSH_10.0p1"))

    def test_openssh_sshole_verify(self):
        # CVE-2026-123158: minden < 10.6p2 verzióra „ellenőrizendő" jelzés (javítva 10.6p2)
        self.assertIn("openssh-sshole", self._ids("SSH-2.0-OpenSSH_10.6p1"))
        self.assertIn("openssh-sshole", self._ids("SSH-2.0-OpenSSH_9.8p1"))
        self.assertIn("openssh-sshole", self._ids("SSH-2.0-OpenSSH_8.4p1"))
        # javított / újabb → nincs sshole
        self.assertNotIn("openssh-sshole", self._ids("SSH-2.0-OpenSSH_10.6p2"))
        self.assertNotIn("openssh-sshole", self._ids("SSH-2.0-OpenSSH_11.0p1"))
        self.assertEqual(self._ids("SSH-2.0-OpenSSH_10.6p2"), set())                # teljesen tiszta

    def test_erlang_ssh_presence(self):
        self.assertIn("erlang-ssh-rce", self._ids("SSH-2.0-Erlang/5.2.9"))

    def test_exim_banner(self):
        out = c.banner_cves([{"port": 25, "banner": "220 mail.example.com ESMTP Exim 4.94 Mon, 01 Jan 2024"}])
        self.assertIn("exim-ext-oob", _ids(out))
        self.assertEqual(_ids(c.banner_cves([{"port": 25, "banner": "220 ESMTP Exim 4.96.1"}])), set())
        self.assertEqual(_ids(c.banner_cves([{"port": 25, "banner": "220 ESMTP Exim 4.98"}])), set())

    def test_no_banner_or_http_port(self):
        self.assertEqual(_ids(c.banner_cves([{"port": 443}, {"port": 80, "banner": ""}])), set())


class GitLabTest(unittest.TestCase):
    """GitLab self-managed ujjlenyomat (presence + verzió-alapú CVE, ha kiolvasható)."""
    _TITLE = "<title>Sign in · GitLab</title>"

    def _gl(self, body):
        out = []
        c._gitlab(body, out)
        return _ids(out)

    def test_present_no_version_info(self):
        self.assertEqual(self._gl(self._TITLE), {"gitlab"})

    def test_not_gitlab_or_bare_mention(self):
        self.assertEqual(self._gl("<h1>Welcome</h1>"), set())
        self.assertEqual(self._gl("<p>We host code on GitLab somewhere.</p>"), set())  # nincs erős jel

    def test_all_three_on_old_19_3(self):
        ids = self._gl(self._TITLE + " GitLab Enterprise Edition 19.3.0")
        self.assertEqual(ids, {"gitlab-rce-110264", "gitlab-ci-regex-97229", "gitlab-file-read-85706"})

    def test_partial_patch_19_3_2(self):
        # 19.3.2: 85706-ra javított, de 110264 (<19.3.6) és 97229 (<19.3.5) még nyitott
        ids = self._gl(self._TITLE + " GitLab Community Edition 19.3.2")
        self.assertIn("gitlab-rce-110264", ids)
        self.assertIn("gitlab-ci-regex-97229", ids)
        self.assertNotIn("gitlab-file-read-85706", ids)

    def test_19_5_only_110264(self):
        ids = self._gl(self._TITLE + " GitLab Enterprise Edition 19.5.0")
        self.assertEqual(ids, {"gitlab-rce-110264"})

    def test_legacy_no_patch_branch(self):
        # 18.9: a 85706 (18.7–18.10) és a 110264 (≤18.10) „nincs javítás" ága, a 97229 nem érinti
        ids = self._gl(self._TITLE + " GitLab Community Edition 18.9.1")
        self.assertIn("gitlab-file-read-85706", ids)
        self.assertIn("gitlab-rce-110264", ids)
        self.assertNotIn("gitlab-ci-regex-97229", ids)

    def test_fully_patched_clean(self):
        for v in ("19.5.1", "19.3.6", "20.0.0"):
            self.assertEqual(self._gl(self._TITLE + f" GitLab Enterprise Edition {v}"), set())

class ApplianceTest(unittest.TestCase):
    def _a(self, body="", headers=None, loc=""):
        out = []
        c._appliances(body, _Hdr(headers or {}), out, loc)
        return out

    def test_ivanti_by_location_and_body(self):
        o = self._a(loc="https://vpn.example.test/dana-na/auth/url_default/welcome.cgi")
        self.assertEqual(_ids(o), {"ivanti-ics-104935"})
        self.assertEqual(o[0]["cve"], "CVE-2026-104935")
        self.assertIn("22.8R2.5", o[0]["evidence"])
        self.assertIn("22.8R2.5", o[0]["evidence_en"])
        self.assertEqual(_ids(self._a(body="<a href='/dana-na/css/x.css'>")), {"ivanti-ics-104935"})

    def test_netscaler(self):
        o = self._a(headers={"Set-Cookie": "NSC_AAAC=abc; path=/"})
        self.assertEqual(_ids(o), {"netscaler-88771"})
        self.assertIn("14.1-73.37", o[0]["evidence_en"])
        self.assertEqual(o[0]["method"], "fingerprint")
        self.assertEqual(_ids(self._a(headers={"Via": "NS-CACHE-10.0: 1"})), {"netscaler-88771"})

    def test_fortimail_title_only(self):
        o = self._a(body="<html><title>FortiMail</title>")
        self.assertEqual(_ids(o), {"fortimail-104286"})
        self.assertIn("7.4.9", o[0]["title_en"] + o[0]["evidence_en"])

    def test_negative(self):
        self.assertEqual(self._a(body="<html><title>Welcome</title> forti mail dana", headers={"Server": "nginx"}), [])
        self.assertEqual(self._a(body="<p>We mention FortiMail in a blog</p>"), [])


if __name__ == "__main__":
    unittest.main()
