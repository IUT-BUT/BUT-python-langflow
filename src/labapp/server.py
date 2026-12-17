"""Serveur de la page pédagogique : /, /health, /version."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .info import backend_sain, version_json
from .page import page


class Handler(BaseHTTPRequestHandler):
    server_version = "labapp"

    def _repondre(self, code, type_, corps):
        octets = corps.encode("utf-8") if isinstance(corps, str) else corps
        self.send_response(code)
        self.send_header("Content-Type", type_)
        self.send_header("Content-Length", str(len(octets)))
        self.end_headers()
        self.wfile.write(octets)

    def do_GET(self):  # noqa: N802
        chemin = self.path.split("?")[0]
        if chemin == "/":
            self._repondre(200, "text/html; charset=utf-8", page())
        elif chemin == "/health":
            # Sain seulement si le vrai Langflow répond sur la boucle locale.
            if backend_sain():
                self._repondre(200, "text/plain; charset=utf-8", "ok\n")
            else:
                self._repondre(503, "text/plain; charset=utf-8", "langflow indisponible\n")
        elif chemin == "/version":
            self._repondre(200, "application/json; charset=utf-8", json.dumps(version_json(), ensure_ascii=False) + "\n")
        else:
            self._repondre(404, "text/plain; charset=utf-8", "introuvable\n")

    def log_message(self, format, *args):  # noqa: A002
        print("%s - %s" % (self.address_string(), format % args), flush=True)


def creer_serveur(port=8080, hote="0.0.0.0"):  # noqa: S104 - exposé uniquement dans le laboratoire
    return ThreadingHTTPServer((hote, port), Handler)
