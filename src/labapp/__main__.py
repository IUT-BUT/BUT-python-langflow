"""Démarre le vrai Langflow (boucle locale) puis la page pédagogique."""
import os
import subprocess
import sys

from .server import creer_serveur


def main():
    port = int(os.environ.get("PORT", "8080"))
    langflow = subprocess.Popen(
        ["langflow", "run", "--host", "127.0.0.1", "--port", "7860", "--backend-only"],
        stdout=sys.stdout, stderr=sys.stderr,
    )
    print(f"Langflow démarré (pid {langflow.pid}), page sur le port {port}", flush=True)
    try:
        creer_serveur(port).serve_forever()
    finally:
        langflow.terminate()


if __name__ == "__main__":
    main()
