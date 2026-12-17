# Laboratoire SBOM Sentinel - projet Langflow (état vulnérable initial)
# CVE-2025-3248 : exécution de code sans authentification dans /api/v1/validate/code (Langflow < 1.3.0).
# Ne jamais publier cette image sur un registre public.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LANGFLOW_CONFIG_DIR=/app/data LANGFLOW_DATABASE_URL=sqlite:////app/data/langflow.db \
    LANGFLOW_AUTO_LOGIN=true LANGFLOW_DO_NOT_TRACK=true DO_NOT_TRACK=true

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY src ./src
# Langflow écrit un journal Alembic dans son propre dossier : on le rend accessible à l'utilisateur non root.
RUN useradd --create-home lab && mkdir -p /app/data && chown -R lab /app/data  && chown -R lab "$(python -c 'import importlib.util as u; print(u.find_spec("langflow").submodule_search_locations[0])')"
USER lab
ENV PYTHONPATH=/app/src
EXPOSE 8080
CMD ["python", "-m", "labapp"]
