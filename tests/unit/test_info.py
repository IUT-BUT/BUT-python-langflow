import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from labapp import info, page  # noqa: E402

RACINE = os.path.join(os.path.dirname(__file__), "..", "..")


class TestStatut(unittest.TestCase):
    def test_vulnerable(self):
        for v in ("1.2.0", "1.0.0", "0.6.19", "1.2.9"):
            self.assertEqual(info.statut(v), "vulnérable", v)

    def test_corrige(self):
        for v in ("1.3.0", "1.3.1", "1.4.0", "1.13.5", "2.0.0"):
            self.assertEqual(info.statut(v), "corrigé", v)

    def test_inconnu(self):
        for v in (None, "inconnue", "abc"):
            self.assertEqual(info.statut(v), "inconnu", v)

    def test_decouper(self):
        self.assertEqual(info.decouper("1.3.0"), (1, 3, 0))
        self.assertEqual(info.decouper("1.3.0.post1"), (1, 3, 0))


class TestPage(unittest.TestCase):
    def test_echappement(self):
        self.assertEqual(page.echapper("<b>"), "&lt;b&gt;")
        self.assertEqual(page.echapper(None), "")

    def test_contenu(self):
        html = page.page({"langflow": "1.2.0", "fastapi": "0.1", "starlette": "0.2", "pydantic": "2.0", "python": "3.11.0"})
        self.assertIn("<title>Langflow", html)
        self.assertIn("CVE-2025-3248", html)
        self.assertIn('id="langflow-version">1.2.0<', html)
        self.assertIn('id="etat">vulnérable<', html)
        for interdit in ("undefined", "None", "[object Object]"):
            self.assertNotIn(interdit, html)


class TestCoherenceVerrouillage(unittest.TestCase):
    """Le fichier de verrouillage doit refléter les dépendances déclarées ET l'installation réelle."""

    @staticmethod
    def _pin(chemin, nom):
        with open(os.path.join(RACINE, chemin), encoding="utf-8") as f:
            for ligne in f:
                m = re.match(rf"^{nom}==([^\s;#]+)", ligne.strip(), re.IGNORECASE)
                if m:
                    return m.group(1)
        return None

    def test_requirements_in_et_lock_alignes(self):
        self.assertIsNotNone(self._pin("requirements.in", "langflow"))
        self.assertEqual(self._pin("requirements.in", "langflow"), self._pin("requirements.txt", "langflow"))

    def test_installation_conforme_au_lock(self):
        # Détecte une installation qui contournerait le fichier de verrouillage.
        self.assertEqual(info.version_paquet("langflow"), self._pin("requirements.txt", "langflow"))
        for dep in ("fastapi", "starlette", "pydantic"):
            self.assertEqual(info.version_paquet(dep), self._pin("requirements.txt", dep), dep)


if __name__ == "__main__":
    unittest.main()
