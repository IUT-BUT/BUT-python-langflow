#!/usr/bin/env bash
# Vérifie le SBOM CycloneDX : version de Langflow et de ses dépendances principales, état attendu.
# Usage : scripts/verify-sbom.sh <sbom.cdx.json> <vulnerable|remediated>
set -uo pipefail
sbom="${1:?SBOM requis}"; attendu="${2:?vulnerable|remediated}"
[ -s "$sbom" ] || { echo "FAIL SBOM absent ou vide : $sbom"; exit 1; }
grep -q '"bomFormat": *"CycloneDX"' "$sbom" && echo "ok   format CycloneDX" || { echo "FAIL format CycloneDX"; exit 1; }
for p in langflow fastapi starlette pydantic; do
  v="$(grep -o "pkg:pypi/$p@[0-9][0-9A-Za-z.]*" "$sbom" | head -1 | sed 's/.*@//')"
  [ -n "$v" ] && echo "ok   $p dans le SBOM : $v" || { echo "FAIL $p absent du SBOM"; exit 1; }
  [ "$p" = langflow ] && lf="$v"
done
n="$(grep -o 'pkg:pypi/' "$sbom" | wc -l)"
[ "$n" -gt 100 ] && echo "ok   $n paquets Python dans le SBOM" || { echo "FAIL seulement $n paquets Python"; exit 1; }
ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$2" ]; }
case "$attendu" in
  vulnerable) ! ge "$lf" 1.3.0 && echo "ok   état vulnérable (Langflow $lf)" || { echo "FAIL Langflow $lf est déjà corrigé"; exit 1; } ;;
  remediated) ge "$lf" 1.3.0 && echo "ok   Langflow corrigé ($lf)" || { echo "FAIL Langflow $lf < 1.3.0"; exit 1; } ;;
  *) echo "mode inconnu : $attendu"; exit 2 ;;
esac
