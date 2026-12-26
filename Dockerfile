# Fully pinned base image: exact Python and Alpine versions plus the
# multi-arch manifest-list digest so the tag cannot move under the build.
FROM python:3.15.1-alpine3.24@sha256:54448f67d7c31c39e5cdd3ea2d6382395ce142806c284425f8e897d78a0465b3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    EXA_RELAY_CONFIG=/data/exa-proxy.config.json \
    EXA_RELAY_LISTEN=0.0.0.0:8947

RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 1000 app \
    && adduser -S -D -H -u 1000 -G app app \
    && python -m pip install --no-cache-dir \
        "httpx[socks]==0.29.0" \
        "cryptography==50.0.2" \
    && mkdir -p /app /data \
    && chown -R app:app /app /data

WORKDIR /app
COPY --chmod=0644 exa-search-limits-bypass.py /app/exa-search-limits-bypass.py

USER app
EXPOSE 8947
VOLUME ["/data"]
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, socket; port = int(os.environ.get('EXA_RELAY_LISTEN', '127.0.0.1:8947').rsplit(':', 1)[1]); s = socket.create_connection(('127.0.0.1', port), 3); s.close()"]

ENTRYPOINT ["python", "-u", "/app/exa-search-limits-bypass.py"]
CMD ["--no-tui"]
