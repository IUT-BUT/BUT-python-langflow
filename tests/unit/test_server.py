import json
import os
import sys
import threading
import unittest
import urllib.error
from unittest import mock
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from labapp import server  # noqa: E402


class TestServeur(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.creer_serveur(0, "127.0.0.1")
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def get(self, chemin):
        try:
            with urllib.request.urlopen(self.base + chemin, timeout=20) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8")

    def test_page(self):
        code, corps = self.get("/")
        self.assertEqual(code, 200)
        self.assertIn("CVE-2025-3248", corps)

    def test_health_sans_langflow(self):
        with mock.patch.object(server, "backend_sain", return_value=False):
            code, _ = self.get("/health")
        self.assertEqual(code, 503)

    def test_health_avec_langflow(self):
        with mock.patch.object(server, "backend_sain", return_value=True):
            code, corps = self.get("/health")
        self.assertEqual((code, corps.strip()), (200, "ok"))

    def test_version(self):
        with mock.patch.object(server, "version_json", return_value={"etat": "vulnérable", "backend_actif": False}):
            code, corps = self.get("/version")
        self.assertEqual(code, 200)
        doc = json.loads(corps)
        self.assertEqual(doc["backend_actif"], False)
        self.assertIn(doc["etat"], ("vulnérable", "corrigé"))

    def test_404(self):
        self.assertEqual(self.get("/nope")[0], 404)


if __name__ == "__main__":
    unittest.main()
