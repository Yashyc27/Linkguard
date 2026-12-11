FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    LINKGUARD_HOST=0.0.0.0 \
    LINKGUARD_PORT=8000 \
    LINKGUARD_SANDBOX_NO_SANDBOX=true

COPY pyproject.toml README.md CHANGELOG.md MODEL_CARD.md ./
COPY src ./src
COPY data ./data
COPY models ./models

RUN apt-get update && \
    apt-get install -y --no-install-recommends libatomic1 && \
    rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir . && \
    python -m playwright install --with-deps chromium && \
    chmod -R a+rX /ms-playwright && \
    /usr/sbin/groupadd -r linkguard && /usr/sbin/useradd -r -g linkguard -m linkguard && \
    chown -R linkguard:linkguard /app

USER linkguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["python", "-m", "linkguard", "serve"]
