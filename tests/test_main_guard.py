"""main.py indítási védelmek: proxy-titok kötelező szerver-módban, RECON_ALLOW_PRIVATE alapértelmezések."""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="recon-guard-")


def _import(env: dict, code="import app.main as m; print(m.SERVER_MODE, m.ALLOW_PRIVATE)"):
    e = {k: v for k, v in os.environ.items() if not k.startswith("RECON_")}
    e.update(env, RECON_DATA=TMP)
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=e, capture_output=True, text=True)


class GuardTest(unittest.TestCase):
    def test_local_mode_ok_private_allowed(self):
        r = _import({})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["False", "True"])

    def test_server_mode_requires_secret(self):
        for env in ({"RECON_ALLOWED_HOSTS": "x.example"},
                    {"RECON_ALLOWED_HOSTS": "x.example", "RECON_PROXY_SECRET": "short"},
                    {"RECON_PROXY_SECRET": "a" * 31}):
            r = _import(env)
            self.assertNotEqual(r.returncode, 0, env)
            self.assertIn("RECON_PROXY_SECRET", r.stderr)

    def test_docker_image_requires_secret(self):
        # a Dockerfile RECON_SERVER_MODE=1-et állít: env nélkül (kiadott porttal) nem indulhat el védtelenül
        with open(os.path.join(ROOT, "Dockerfile"), encoding="utf-8") as f:
            df = f.read()
        self.assertIn("RECON_SERVER_MODE=1", df)
        # a pip install hibája nem nyelhető el (csak a takarítás `|| true`-ja megengedett, zárójelben)
        pip = next(l for l in df.splitlines() if l.startswith("RUN pip install"))
        self.assertNotRegex(pip, r"\|\| true\s*$")
        r = _import({"RECON_SERVER_MODE": "1"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("RECON_PROXY_SECRET", r.stderr)
        r = _import({"RECON_SERVER_MODE": "1", "RECON_PROXY_SECRET": "a" * 32})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["True", "False"])
        r = _import({"RECON_SERVER_MODE": "0"})
        self.assertEqual(r.stdout.split(), ["False", "True"])

    def test_server_mode_private_off_by_default(self):
        env = {"RECON_ALLOWED_HOSTS": "x.example", "RECON_PROXY_SECRET": "a" * 32}
        r = _import(env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["True", "False"])
        r = _import({**env, "RECON_ALLOW_PRIVATE": "1"})
        self.assertEqual(r.stdout.split(), ["True", "True"])


if __name__ == "__main__":
    unittest.main()
