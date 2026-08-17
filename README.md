# vaultone-server

**VaultOne for teams.** A zero-knowledge, self-hostable enterprise vault API
(Rust/axum + SQLite) with a React + Web Crypto client. Built on the
[vaultone-core](https://github.com/vulone/vaultone-core) security engine.

All encryption happens **in the browser**. The server stores only ciphertext,
a strong verifier, and wrapped keys, a server compromise cannot reveal
passwords, master keys, or vault contents.

## Quick start

```bash
# Dev: two terminals
cd web && npm install && npm run dev     # UI on :3000, proxies to API
cargo run -- --port 8787                  # API + serves built UI at /

# Prod (single binary)
cd web && npm run build
cargo build --release
VAULT_WEB_DIR=web/dist ./target/release/vaultone-server --db /data/vault.db
```

> The binary refuses to start without a `VAULT_JWT_SECRET` of at least 32
> characters, generate one with `openssl rand -hex 32`.

## Security model

```
Browser (Web Crypto)                      Server
master password ──PBKDF2(600k)──▶ keys in memory only
   ├─ auth_verifier ────────────────────▶ stored (strong hash)
   └─ RSA-OAEP-4096 keypair
       └─ private key AES-GCM-wrapped ──▶ stored (ciphertext)
org key = AES-256 random → wraps to each member's RSA key ─▶ stored (wrapped)
item = AES-256-GCM(org key) ────────────▶ stored (ciphertext)
```

- Strict CSP (`default-src 'none'; script-src 'self'; frame-ancestors 'none'`)
- No wildcard CORS; auth rate-limited (10/min/IP); keys never persisted
- Append-only audit log with IPs, streamable to a SIEM webhook
- Stable, documented API; Docker-ready

## Features

- **Provisioning**: self-registration off by default. Users arrive via admin
  invites, OIDC SSO (auto-provision), or SCIM 2.0, with a "grant access"
  step for org keys.
- **Access control**: RBAC (owner/admin/editor/viewer) enforced per endpoint.
- **Identity**: OIDC authorization-code SSO (Entra/Okta/Keycloak); SCIM 2.0
  Users with a provisioning webhook.
- **Operations**: session/device management + revoke, org password policy,
  trash/restore, search, favorites, auto-lock.
- **Auditability**: append-only audit feed + JSONL export (SIEM-ready).
- **Account self-service**: change master password (re-wraps, revokes other
  devices), GDPR export, account erasure.

## Configuration (env)

| Env | Purpose |
| --- | --- |
| `VAULT_JWT_SECRET` | Session signing key, **required** (refuses to start without ≥32 chars) |
| `VAULT_DB` | SQLite path |
| `VAULT_PORT` / `--port` | Listen port (default 8787) |
| `VAULT_BASE_URL` | Public base URL (OIDC redirects) |
| `VAULT_WEB_DIR` | Where the built React client lives |
| `VAULT_OIDC_ISSUER/_CLIENT_ID/_CLIENT_SECRET` | OIDC SSO |
| `VAULT_SCIM_TOKEN` / `VAULT_SCIM_WEBHOOK` | SCIM bearer + provisioning webhook |
| `VAULT_SIEM_WEBHOOK` | Audit streaming |
| `VAULT_REGISTRATION_OPEN` | Enable self-service signup (`true` for small/personal) |

## API

Core endpoints:

```
POST /api/register | POST /api/login | POST /api/logout
GET  /api/orgs | POST /api/orgs
GET|POST /api/orgs/:id/members | DELETE /api/orgs/:id/members/:uid
GET|POST /api/orgs/:id/items | PUT|DELETE /api/orgs/:id/items/:item
POST /api/orgs/:id/invites | GET /api/invites/:token | POST /api/invites/:token/accept
GET|PUT /api/orgs/:id/settings | GET|DELETE /api/sessions | GET /api/audit(,/export)
POST /api/me/password | GET /api/me/export | DELETE /api/me
/oauth/authorize | /oauth/callback | /scim/v2/Users
```

## Security

All encryption happens in the browser on the
[vaultone-core](https://github.com/vulone/vaultone-core) engine; the server
stores only ciphertext and hashes.

## License

Apache-2.0. See [LICENSE](LICENSE).
