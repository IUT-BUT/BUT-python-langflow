"""Vérifie l'état du service en cours d'exécution.

Usage : BASE_URL=http://localhost:8080 python scripts/verify-state.py <vulnerable|remediated>
  vulnerable : réussit uniquement si Langflow < 1.3.0 ET si /api/v1/validate/code est publiée sans authentification.
  remediated : réussit uniquement si Langflow >= 1.3.0 ET si cette route exige une authentification ou n'est plus publiée.
"""
import json
import os
import sys
import time
import urllib.request

BASE = os.environ.get("BASE_URL", "http://localhost:8080")
MODE = sys.argv[1] if len(sys.argv) > 1 else ""
if MODE not in ("vulnerable", "remediated"):
    print("Usage : verify-state.py <vulnerable|remediated>")
    sys.exit(2)

v = None
for _ in range(80):
    try:
        with urllib.request.urlopen(BASE + "/health", timeout=5):
            pass
        with urllib.request.urlopen(BASE + "/version", timeout=30) as r:
            v = json.loads(r.read().decode("utf-8"))
        break
    except OSError:
        time.sleep(3)
if v is None:
    print("Service indisponible")
    sys.exit(1)

print("runtime :", json.dumps(v, ensure_ascii=False))
echecs = 0


def ok(m):
    print("ok  ", m)


def ko(m):
    global echecs
    print("FAIL", m)
    echecs += 1


voulu = "vulnérable" if MODE == "vulnerable" else "corrigé"
if v["etat"] == voulu:
    ok(f"Langflow {v['langflow']} : {v['etat']}")
else:
    ko(f"Langflow {v['langflow']} : {v['etat']} (attendu : {voulu})")
if v["backend_version"] == v["langflow"]:
    ok(f"le Langflow démarré rapporte la même version ({v['backend_version']})")
else:
    ko(f"version du backend ({v['backend_version']}) != paquet ({v['langflow']})")

route = v.get("validate_code")
if MODE == "vulnerable":
    ok("/api/v1/validate/code publiée sans authentification (condition de CVE-2025-3248)") if route == "ouverte" else ko(f"/api/v1/validate/code : {route} (attendu : ouverte)")
else:
    ok(f"/api/v1/validate/code : {route} (n'est plus ouverte sans authentification)") if route in ("protegee", "absente") else ko(f"/api/v1/validate/code : {route} (attendu : protegee ou absente)")
sys.exit(1 if echecs else 0)
