# syntax=docker/dockerfile:1.7
# Optional build secret "extra_ca": a CA bundle for builds behind a TLS-intercepting proxy.
# It is mounted only for the RUN steps that download packages and is not stored in any layer.
# Pin base images by digest in production (see docs/DEPLOYMENT.md); tags are kept here for readability.
FROM python:3.13-slim AS build
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca PIP_CERT=/run/secrets/extra_ca; fi; pip install --no-cache-dir uv==0.11.32
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca PIP_CERT=/run/secrets/extra_ca; fi; uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY alembic.ini ./
COPY alembic ./alembic
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca PIP_CERT=/run/secrets/extra_ca; fi; uv sync --frozen --no-dev
# Train inside the build so the image carries a model whose manifest matches its bytes.
RUN mkdir -p /app/models /app/data && \
    /app/.venv/bin/python -m qazaqshield.ml.train --out /app/models --data /app/data/corpus.jsonl --evaluation /app/models/evaluation.json > /app/models/train.log

FROM python:3.13-slim AS runtime
RUN python -m pip uninstall --yes pip && groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app
WORKDIR /app
COPY --from=build --chown=root:root /app /app
ENV PATH=/app/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    QS_MODEL_DIR=/app/models QS_ENV=production
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --start-interval=2s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health/live',timeout=2).status==200 else 1)"
CMD ["uvicorn", "qazaqshield.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--no-server-header"]
