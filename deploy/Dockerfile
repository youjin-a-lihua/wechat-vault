# WeChat Vault v2.0 - Lightweight Self-Contained Core Image (~180MB, ~50MB RAM idle)
ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="WeChat Vault v2" \
      org.opencontainers.image.description="Self-hosted WeChat chat history archive & viewer" \
      org.opencontainers.image.version="2.0.0"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    WV_DATA_DIR=/data

ARG PIP_INDEX_URL=""

# Install runtime tools (ffmpeg for WxAM HEVC decoding, curl for healthcheck),
# build pilk (SILK voice decoder) with temporary build-essential, then purge gcc.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ffmpeg curl ca-certificates gcc libc6-dev; \
    python3 -m venv /opt/wv-venv; \
    /opt/wv-venv/bin/pip install --no-cache-dir ${PIP_INDEX_URL:+-i "$PIP_INDEX_URL"} --upgrade pip; \
    /opt/wv-venv/bin/pip install --no-cache-dir ${PIP_INDEX_URL:+-i "$PIP_INDEX_URL"} pilk==0.2.4; \
    apt-get purge -y --auto-remove gcc libc6-dev; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md /app/
COPY src/ /app/src/
COPY deploy/wechat-runtime.sh /app/deploy/wechat-runtime.sh
RUN chmod 755 /app/deploy/wechat-runtime.sh

RUN /opt/wv-venv/bin/pip install --no-cache-dir ${PIP_INDEX_URL:+-i "$PIP_INDEX_URL"} -e /app

ARG APP_UID=1000
ARG APP_GID=1001
RUN groupadd -g "${APP_GID}" app 2>/dev/null || true \
 && useradd -u "${APP_UID}" -g "${APP_GID}" -M -s /bin/sh app 2>/dev/null || true \
 && mkdir -p /data /data-cold /config \
 && chown -R "${APP_UID}:${APP_GID}" /app /data /data-cold /config

USER ${APP_UID}:${APP_GID}
EXPOSE 8790

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=15s \
  CMD curl -fsS http://127.0.0.1:8790/healthz >/dev/null || exit 1

ENTRYPOINT ["/opt/wv-venv/bin/wv", "serve"]
