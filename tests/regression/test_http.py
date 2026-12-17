"""Tests HTTP d'intégration et de non-régression sur le service en cours d'exécution.

Usage : BASE_URL=http://localhost:8080 python -m unittest discover -s tests/regression -v
"""
import json
import os
import re
import time
import unittest
import urllib.error
import urllib.request

BASE = os.environ.get("BASE_URL", "http://localhost:8080")


def get(chemin, delai=30):
    try:
        with urllib.request.urlopen(BASE + chemin, timeout=delai) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, "", e.read().decode("utf-8")


def attendre_langflow(max_s=240):
    debut = time.time()
    while time.time() - debut < max_s:
        try:
            if get("/health", 5)[0] == 200:
                return
        except OSError:
            pass
        time.sleep(3)
    raise AssertionError("Langflow n'est pas devenu disponible")


class TestHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        attendre_langflow()

    def test_health(self):
        code, _, corps = get("/health")
        self.assertEqual(code, 200)
        self.assertEqual(corps.strip(), "ok")

    def test_version_coherente(self):
        code, _, corps = get("/version")
        self.assertEqual(code, 200)
        v = json.loads(corps)
        self.assertRegex(v["langflow"], r"^\d+\.\d+\.\d+")
        self.assertTrue(v["backend_actif"])
        # La version rapportée par le Langflow réellement démarré doit être celle du paquet installé.
        self.assertEqual(v["backend_version"], v["langflow"])
        html = get("/")[2]
        self.assertIn(f'id="langflow-version">{v["langflow"]}<', html)

    def test_page(self):
        code, type_, html = get("/")
        self.assertEqual(code, 200)
        self.assertIn("text/html", type_)
        self.assertGreater(len(html), 500)
        for attendu in ('<title>Langflow', 'id="titre"', "CVE-2025-3248", 'id="langflow-version">', 'id="fastapi-version">', 'id="etat">', "1.3.0"):
            self.assertIn(attendu, html)
        for interdit in (r"undefined", r"\[object Object\]", r"Traceback", r"Internal Server Error", r">None<", r">null<"):
            self.assertIsNone(re.search(interdit, html, re.IGNORECASE), interdit)

    def test_langflow_reel_uniquement_en_boucle_locale(self):
        # Le port 8080 ne doit pas relayer l'API de Langflow.
        self.assertEqual(get("/api/v1/validate/code")[0], 404)
        self.assertEqual(get("/openapi.json")[0], 404)

    def test_url_inconnue(self):
        self.assertEqual(get("/inexistant")[0], 404)


if __name__ == "__main__":
    unittest.main()
