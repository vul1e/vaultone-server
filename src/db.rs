//! Database layer: SQLite via sqlx. All storage is **ciphertext or
//! server-side derived hashes only**, never plaintext credentials or vault
//! item contents. The schema is created idempotently at startup.

use anyhow::Result;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use std::str::FromStr;

pub type Db = SqlitePool;

pub async fn connect(path: &str) -> Result<Db> {
    let opts = SqliteConnectOptions::from_str(path)?.create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;
    migrate(&pool).await?;
    Ok(pool)
}

pub async fn migrate(pool: &Db) -> Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id           TEXT PRIMARY KEY,
            email        TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL DEFAULT '',
            auth_salt    TEXT NOT NULL,
            auth_verifier TEXT NOT NULL,
            pubkey       TEXT NOT NULL,            -- RSA-4096 public key (SPKI, base64)
            enc_privkey  TEXT NOT NULL,            -- encrypted private key (base64)
            enc_privkey_nonce TEXT NOT NULL,
            created_at   INTEGER NOT NULL,
            is_scim      INTEGER NOT NULL DEFAULT 0,
            needs_setup  INTEGER NOT NULL DEFAULT 0   -- provisioned but no keypair yet
        );

        CREATE TABLE IF NOT EXISTS invites (
            token      TEXT PRIMARY KEY,
            email      TEXT NOT NULL,
            org_id     TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
            role       TEXT NOT NULL DEFAULT 'viewer',
            created_by TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used       INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token       TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL,
            user_agent  TEXT DEFAULT '',
            ip          TEXT DEFAULT '',
            last_seen   INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS orgs (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            created_at  INTEGER NOT NULL,
            settings    TEXT DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS org_members (
            org_id  TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role    TEXT NOT NULL,                 -- owner | admin | editor | viewer
            created_at INTEGER NOT NULL,
            PRIMARY KEY (org_id, user_id)
        );

        -- The org vault key, wrapped per member with that member's RSA
        -- public key. The server only ever sees the wrapped ciphertext.
        CREATE TABLE IF NOT EXISTS org_keys (
            org_id   TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
            user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            wrapped  TEXT NOT NULL,                -- base64 RSA-OAEP ciphertext
            created_at INTEGER NOT NULL,
            PRIMARY KEY (org_id, user_id)
        );

        -- Vault items: ciphertext only. `cipher` names the AEAD used; the
        -- client holds the org key, so the server stores an opaque blob.
        CREATE TABLE IF NOT EXISTS items (
            id         TEXT PRIMARY KEY,
            org_id     TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
            title_enc  TEXT NOT NULL,              -- base64 ciphertext of the title
            title_nonce TEXT NOT NULL,
            payload_enc TEXT NOT NULL,             -- base64 ciphertext of the item
            payload_nonce TEXT NOT NULL,
            cipher     TEXT NOT NULL DEFAULT 'AES-256-GCM',
            created_by TEXT REFERENCES users(id),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            deleted    INTEGER NOT NULL DEFAULT 0, -- soft delete (trash)
            deleted_at INTEGER DEFAULT 0,
            favorite   INTEGER NOT NULL DEFAULT 0  -- starred by the creator
        );

        -- Append-only audit log (also streamed to a SIEM webhook if set).
        CREATE TABLE IF NOT EXISTS audit (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ts         TEXT NOT NULL,
            actor      TEXT NOT NULL,
            action     TEXT NOT NULL,
            resource   TEXT NOT NULL,
            detail     TEXT NOT NULL,
            ip         TEXT DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_items_org ON items(org_id);
        CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        "#,
    )
    .execute(pool)
    .await?;

    // Conditional column migrations for older DBs (SQLite lacks
    // `ADD COLUMN IF NOT EXISTS`).
    migrate_add_column(pool, "sessions", "ip", "TEXT DEFAULT ''").await?;
    migrate_add_column(pool, "sessions", "last_seen", "INTEGER DEFAULT 0").await?;
    migrate_add_column(pool, "items", "deleted", "INTEGER NOT NULL DEFAULT 0").await?;
    migrate_add_column(pool, "items", "deleted_at", "INTEGER DEFAULT 0").await?;
    migrate_add_column(pool, "items", "favorite", "INTEGER NOT NULL DEFAULT 0").await?;
    Ok(())
}

/// Add a column to a table only if it doesn't already exist.
async fn migrate_add_column(pool: &Db, table: &str, column: &str, ddl: &str) -> Result<()> {
    let exists = sqlx::query_scalar::<_, i64>(&format!(
        "SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{column}'"
    ))
    .fetch_one(pool)
    .await?;
    if exists == 0 {
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
            .execute(pool)
            .await?;
    }
    Ok(())
}
