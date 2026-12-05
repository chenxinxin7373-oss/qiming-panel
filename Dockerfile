# syntax=docker/dockerfile:1
# Stage 1: build the web UI (optional but recommended for a real bundle).
FROM node:20-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm install --no-audit --no-fund || npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: build Go binaries (CGO on: mattn/go-sqlite3 needs it).
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=1 go build -trimpath -o /out/qiming ./cmd/master && \
    CGO_ENABLED=1 go build -trimpath -o /out/qiming-agent ./cmd/agent

# Stage 3: runtime — Debian slim has the libc the CGO binary needs.
# Xray-core v26.11.9 (XTLS/Xray-core, 2026-11-09, commit 676eaf6) is
# downloaded from the official GitHub release and verified against the
# SHA-256 in the release's .dgst file. Keep XRAY_VERSION in sync with
# .tools/xray/install.sh and .tools/xray/README.md.
FROM debian:bookworm-slim
ARG XRAY_VERSION=26.11.9
ARG XRAY_SHA256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /out/qiming /out/qiming-agent /usr/local/bin/
RUN curl -sfLO "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip" \
    && curl -sfLO "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip.dgst" \
    && echo "${XRAY_SHA256}  Xray-linux-64.zip" | sha256sum -c - \
    && grep -q "${XRAY_SHA256}" Xray-linux-64.zip.dgst \
    && unzip -o -q Xray-linux-64.zip xray \
    && mv xray /usr/local/bin/xray && chmod +x /usr/local/bin/xray \
    && rm -f Xray-linux-64.zip Xray-linux-64.zip.dgst \
    && /usr/local/bin/xray version
VOLUME ["/app/data"]
ENV QIMING_ADDR=:12889 QIMING_DATA_DIR=/app/data QIMING_XRAY_BIN=/usr/local/bin/xray
EXPOSE 12889
CMD ["qiming", "-addr", ":12889", "-data-dir", "/app/data"]
