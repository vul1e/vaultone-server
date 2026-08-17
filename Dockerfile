# VaultOne server, multi-stage build.
#
# Stage 1: build the web client (React + Web Crypto).
FROM node:20-alpine AS web
WORKDIR /build
COPY web/package*.json ./
RUN npm install
COPY web/ ./
RUN npm run build

# Stage 2: build the server (Rust, static binary).
FROM rust:1.82-alpine AS server
RUN apk add --no-cache musl-dev sqlite
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src/ src/
COPY tests/ tests/
RUN cargo build --release

# Stage 3: runtime.
FROM alpine:3.20
RUN apk add --no-cache ca-certificates sqlite tzdata
WORKDIR /app
COPY --from=server /build/target/release/vaultone-server /usr/local/bin/vaultone-server
COPY --from=web /build/dist ./web/dist
ENV VAULT_DB=/data/vault.db
ENV VAULT_WEB_DIR=/app/web/dist
EXPOSE 8787
VOLUME ["/data"]
CMD ["vaultone-server", "--db", "/data/vault.db", "--port", "8787"]
