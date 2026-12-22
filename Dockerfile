# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 PrintForge Contributors

# ---------------------------------------------------------------------------
# Stage 1a: Build the admin web application
# ---------------------------------------------------------------------------
FROM node:24-bookworm-slim AS web

WORKDIR /web
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci
COPY web/admin/ ./
# The gateway sends the .gz files as they are.
RUN npm run build \
    && find dist -name '*.map' -delete \
    && find dist -type f \( -name '*.html' -o -name '*.js' -o -name '*.css' \) -exec gzip -9kn {} +

# ---------------------------------------------------------------------------
# Stage 1b: Build the services
# ---------------------------------------------------------------------------
FROM rust:1.95-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
# Compiled into the database code.
COPY migrations/ migrations/
RUN cargo build --release --locked -p pf-api-gateway -p pf-cache-node

# ---------------------------------------------------------------------------
# Stage 2: Minimal runtime image
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12 AS runtime

LABEL org.opencontainers.image.source="https://github.com/printforge/printforge" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="PrintForge"

COPY --from=builder /src/target/release/pf-api-gateway /usr/local/bin/pf-api-gateway
COPY --from=builder /src/target/release/pf-cache-node  /usr/local/bin/pf-cache-node
# The gateway serves this when PF_GW_WEB_DIR names it.
COPY --from=web /web/dist /usr/share/printforge/web

# Run as non-root (distroless nonroot user uid=65534).
USER 65534:65534

ENTRYPOINT ["pf-api-gateway"]
