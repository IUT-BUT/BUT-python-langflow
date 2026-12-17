"""Versions installées et état de la vulnérabilité (CVE-2025-3248)."""
import json
import platform
import re
import urllib.request
from importlib import metadata

PREMIERE_VERSION_CORRIGEE = (1, 3, 0)
LANGFLOW_URL = "http://127.0.0.1:7860"


def decouper(version):
    """'1.2.0' -> (1, 2, 0). None si le format est invalide."""
    m = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?", str(version))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def statut(version):
    """'vulnérable' avant la 1.3.0, 'corrigé' ensuite, 'inconnu' si la version est illisible."""
    v = decouper(version)
    if not v or version in (None, "inconnue"):
        return "inconnu"
    return "corrigé" if v >= PREMIERE_VERSION_CORRIGEE else "vulnérable"


def version_paquet(nom):
    try:
        return metadata.version(nom)
    except metadata.PackageNotFoundError:
        return "inconnue"


def version_backend(url=LANGFLOW_URL, delai=3):
    """Version rapportée par le serveur Langflow en cours d'exécution, ou None s'il ne répond pas."""
    try:
        with urllib.request.urlopen(f"{url}/api/v1/version", timeout=delai) as r:
            return json.loads(r.read().decode("utf-8")).get("version")
    except Exception:  # noqa: BLE001 - le backend peut être indisponible, sans autre détail utile
        return None


def backend_sain(url=LANGFLOW_URL, delai=3):
    try:
        with urllib.request.urlopen(f"{url}/health", timeout=delai) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001
        return False


def etat_route_validate(url=LANGFLOW_URL, delai=15):
    """Lit la description OpenAPI du Langflow en cours d'exécution (lecture seule, aucune exploitation).

    Retourne 'ouverte' si /api/v1/validate/code ne déclare aucune sécurité (cas de CVE-2025-3248),
    'protegee' si elle exige une authentification, 'absente' si la route n'est plus publiée,
    None si l'information est indisponible.
    """
    try:
        with urllib.request.urlopen(f"{url}/openapi.json", timeout=delai) as r:
            doc = json.loads(r.read().decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    op = doc.get("paths", {}).get("/api/v1/validate/code", {}).get("post")
    if op is None:
        return "absente"
    return "protegee" if op.get("security") else "ouverte"


def versions():
    return {
        "langflow": version_paquet("langflow"),
        "fastapi": version_paquet("fastapi"),
        "starlette": version_paquet("starlette"),
        "pydantic": version_paquet("pydantic"),
        "python": platform.python_version(),
    }


def version_json(avec_backend=True):
    v = versions()
    doc = {"app": "0.1.0", **v, "etat": statut(v["langflow"])}
    if avec_backend:
        doc["backend_actif"] = backend_sain()
        doc["backend_version"] = version_backend() or "inconnue"
        doc["validate_code"] = etat_route_validate() if doc["backend_actif"] else None
    return doc
