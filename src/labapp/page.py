"""Page pédagogique."""
from html import escape

from .info import statut, versions


def echapper(valeur):
    return escape("" if valeur is None else str(valeur), quote=True)


def page(v=None):
    v = v or versions()
    etat = statut(v["langflow"])
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Langflow – laboratoire SBOM Sentinel</title>
<style>body{{font-family:sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:.25rem .6rem;text-align:left}}</style>
</head>
<body>
<h1 id="titre">Langflow : exécution de code sans authentification</h1>
<p id="intro">Cette image contient une vraie installation de Langflow. Elle sert de cible de test à SBOM Sentinel et ne doit jamais être exposée sur Internet. Langflow n'écoute que sur la boucle locale du conteneur.</p>
<h2>CVE-2025-3248</h2>
<p>Dans les versions de Langflow antérieures à 1.3.0, le point d'accès <code>/api/v1/validate/code</code> exécute du code Python fourni par l'appelant, sans authentification. Score CVSS 3.1 : 9.8. Correctif : Langflow 1.3.0 ou plus récent.</p>
<h2>Versions installées</h2>
<table id="versions">
<tr><th>Langflow</th><td id="langflow-version">{echapper(v['langflow'])}</td></tr>
<tr><th>FastAPI</th><td id="fastapi-version">{echapper(v['fastapi'])}</td></tr>
<tr><th>Starlette</th><td id="starlette-version">{echapper(v['starlette'])}</td></tr>
<tr><th>Pydantic</th><td id="pydantic-version">{echapper(v['pydantic'])}</td></tr>
<tr><th>Python</th><td id="python-version">{echapper(v['python'])}</td></tr>
<tr><th>État</th><td id="etat">{echapper(etat)}</td></tr>
</table>
<h2>Que faut-il corriger ?</h2>
<p>Mettre à jour Langflow, puis ses dépendances transitives, et régénérer le fichier de verrouillage <code>requirements.txt</code>.</p>
</body>
</html>
"""
