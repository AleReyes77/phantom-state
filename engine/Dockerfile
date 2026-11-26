# syntax=docker/dockerfile:1
# Build context: the repository root (see docker-compose.yml).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY engine/pyproject.toml engine/README.md ./engine/
COPY engine/phantom_state ./engine/phantom_state
RUN pip install "./engine[api]"
COPY examples ./examples

RUN useradd --create-home --uid 10001 phantom \
 && mkdir -p /data \
 && chown phantom:phantom /data
USER phantom

ENV PHANTOM_EXAMPLES_DIR=/app/examples \
    PHANTOM_DATABASE_URL=sqlite:////data/phantom.db

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=4s --retries=6 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "--factory", "phantom_state.api.app:create_app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
