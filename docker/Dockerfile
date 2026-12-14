# syntax=docker/dockerfile:1
# Builds the gyre service with the web app baked in. Build context: repo root.
#   docker build -f docker/Dockerfile .

# ---- Web app (apps/web) ----
FROM node:22-alpine AS web
WORKDIR /repo/apps/web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY apps/web/ ./
RUN npm run build

# ---- Rust workspace ----
FROM rust:1-slim-bookworm AS rust
WORKDIR /repo
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/repo/target \
    cargo build --release --locked --bin gyre \
    && cp target/release/gyre /usr/local/bin/gyre

# ---- Runtime ----
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home gyre

WORKDIR /app
COPY --from=rust /usr/local/bin/gyre /usr/local/bin/gyre
COPY --from=web /repo/apps/web/dist ./web

USER gyre
ENV HOST=0.0.0.0 \
    PORT=3000 \
    STATIC_DIR=/app/web \
    RUST_LOG=info
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT}/api/health" || exit 1

CMD ["gyre"]
