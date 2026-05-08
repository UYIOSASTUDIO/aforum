//! Database pool construction and schema migrations.
//!
//! Both binaries (web server and `forum-admin`) use the same pool
//! builder and the same migration set, so a CLI invocation against a
//! fresh-from-backup DB is guaranteed to see the same schema the
//! server would build.
//!
//! The original migrations from `main.rs` are reproduced verbatim
//! (so existing databases keep working).  Several **new** migrations
//! at the end of [`migrate()`] add the schema needed by the admin
//! security spec:
//!
//! * `users.totp_secret_enc` / `users.totp_enrolled_at` — admin TOTP.
//! * `sessions.last_seen_at` / `sessions.session_role` — role-aware
//!   session expiry and idle timeout.
//! * `audit_log.actor_kind` / `actor_label` / `prev_hash` / `row_hash` —
//!   multi-actor audit log + tamper-evident hash chain.
//! * `user_bans` table — moderation (ban/mute) records.
//! * `forum_state` table — single-row config (maintenance mode flag).
//! * `admin_login_attempts` table — separate, stricter rate-limit
//!   counter for admin-account brute-force.

use anyhow::Context;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

use crate::crypto::random_token;

/// Open the SQLite pool with the same settings the web server uses.
/// `database_url` follows the `sqlite://path` convention used in the
/// existing `.env`.
pub async fn build_pool(database_url: &str) -> anyhow::Result<SqlitePool> {
    let connect_options = database_url
        .parse::<SqliteConnectOptions>()
        .with_context(|| format!("invalid DATABASE_URL {database_url}"))?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5))
        // `secure_delete=ON` zeroes the bytes of deleted rows before
        // the page is reclaimed.  Combined with body-at-rest
        // encryption, this means content that hits the cleanup
        // pruner is gone in both ciphertext and plaintext form.
        .pragma("secure_delete", "ON");

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(connect_options)
        .await
        .with_context(|| format!("failed to connect to {database_url}"))?;
    Ok(pool)
}

/// Run every migration step.  Idempotent — safe to call repeatedly
/// against the same DB.  Boot-time migration is the only place schema
/// changes happen; there's no separate migration tool.
pub async fn migrate(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            is_deleted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen_at TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT PRIMARY KEY,
            failed_count INTEGER NOT NULL DEFAULT 0,
            first_failed_at TEXT NOT NULL DEFAULT (datetime('now')),
            locked_until TEXT
        );

        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            slug TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS threads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category_id INTEGER NOT NULL REFERENCES categories(id),
            board_id INTEGER NOT NULL REFERENCES categories(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            title TEXT NOT NULL,
            slug TEXT NOT NULL,
            body TEXT NOT NULL,
            image_path TEXT,
            is_pinned INTEGER NOT NULL DEFAULT 0,
            is_locked INTEGER NOT NULL DEFAULT 0,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            last_reply_at TEXT NOT NULL DEFAULT (datetime('now')),
            last_bump_at TEXT NOT NULL DEFAULT (datetime('now')),
            post_count INTEGER NOT NULL DEFAULT 1,
            bump_locked INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            thread_id INTEGER NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id),
            body TEXT NOT NULL,
            content TEXT NOT NULL DEFAULT '',
            image_path TEXT,
            image_size_total INTEGER NOT NULL DEFAULT 0,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS post_attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            storage_path TEXT NOT NULL,
            original_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            is_image INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS thread_attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            thread_id INTEGER NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
            storage_path TEXT NOT NULL,
            original_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            is_image INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS captcha_challenges (
            token TEXT PRIMARY KEY,
            answer TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_threads_category ON threads(category_id, is_deleted, is_pinned, last_reply_at);
        CREATE INDEX IF NOT EXISTS idx_threads_user_active ON threads(user_id, is_deleted, last_reply_at);
        CREATE INDEX IF NOT EXISTS idx_threads_board_bump ON threads(board_id, is_deleted, last_bump_at DESC);
        CREATE INDEX IF NOT EXISTS idx_threads_board_bump_lock ON threads(board_id, bump_locked, last_bump_at DESC);
        CREATE INDEX IF NOT EXISTS idx_posts_thread ON posts(thread_id, is_deleted, created_at);
        CREATE INDEX IF NOT EXISTS idx_posts_thread_created ON posts(thread_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, expires_at);
        CREATE INDEX IF NOT EXISTS idx_post_attachments_post ON post_attachments(post_id);
        CREATE INDEX IF NOT EXISTS idx_thread_attachments_thread ON thread_attachments(thread_id);
        CREATE INDEX IF NOT EXISTS idx_captcha_expires ON captcha_challenges(expires_at);
        CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC);
        "#,
    )
    .execute(db)
    .await?;

    // ===== Legacy in-place migrations (verbatim from main.rs) =====
    ensure_session_csrf_column(db).await?;
    ensure_thread_image_column(db).await?;
    ensure_post_image_column(db).await?;
    ensure_thread_body_pinned_column(db).await?;
    ensure_post_pin_columns(db).await?;
    ensure_post_file_columns(db).await?;
    ensure_users_is_deleted_column(db).await?;
    ensure_categories_created_at_column(db).await?;
    ensure_default_category_public_ids(db).await?;
    ensure_board_lifecycle_columns(db).await?;
    ensure_post_content_columns(db).await?;
    ensure_post_rate_limits_table(db).await?;
    ensure_post_rate_events_table(db).await?;
    ensure_revoked_session_notices_table(db).await?;
    drop_legacy_category_messages_table(db).await?;
    sqlx::query("UPDATE sessions SET csrf_token = ? WHERE csrf_token IS NULL OR csrf_token = ''")
        .bind(random_token())
        .execute(db)
        .await?;

    // ===== New admin-security migrations =====
    ensure_users_totp_columns(db).await?;
    ensure_users_operator_secret_column(db).await?;
    ensure_sessions_admin_columns(db).await?;
    ensure_audit_log_admin_columns(db).await?;
    ensure_user_bans_table(db).await?;
    ensure_forum_state_table(db).await?;
    ensure_admin_login_attempts_table(db).await?;
    ensure_audit_log_actor_user_id_nullable(db).await?;
    ensure_ban_appeals_table(db).await?;
    ensure_broadcasts_table(db).await?;

    Ok(())
}

async fn ensure_board_lifecycle_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "threads").await?;
    if !cols.iter().any(|n| n == "board_id") {
        sqlx::query("ALTER TABLE threads ADD COLUMN board_id INTEGER")
            .execute(db)
            .await?;
        sqlx::query("UPDATE threads SET board_id = category_id WHERE board_id IS NULL")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "last_bump_at") {
        sqlx::query("ALTER TABLE threads ADD COLUMN last_bump_at TEXT")
            .execute(db)
            .await?;
        sqlx::query(
            "UPDATE threads SET last_bump_at = COALESCE(last_reply_at, created_at, datetime('now')) WHERE last_bump_at IS NULL OR last_bump_at = ''",
        )
        .execute(db)
        .await?;
    }
    if !cols.iter().any(|n| n == "post_count") {
        sqlx::query("ALTER TABLE threads ADD COLUMN post_count INTEGER NOT NULL DEFAULT 1")
            .execute(db)
            .await?;
        sqlx::query(
            r#"
            UPDATE threads
            SET post_count = (
                SELECT COUNT(*)
                FROM posts p
                WHERE p.thread_id = threads.id AND p.is_deleted = 0
            ) + CASE WHEN body = '' THEN 0 ELSE 1 END
            "#,
        )
        .execute(db)
        .await?;
    }
    if !cols.iter().any(|n| n == "bump_locked") {
        sqlx::query("ALTER TABLE threads ADD COLUMN bump_locked INTEGER NOT NULL DEFAULT 0")
            .execute(db)
            .await?;
    }
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_threads_board_bump ON threads(board_id, is_deleted, last_bump_at DESC)",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_threads_board_bump_lock ON threads(board_id, bump_locked, last_bump_at DESC)",
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn ensure_post_content_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "posts").await?;
    if !cols.iter().any(|n| n == "content") {
        sqlx::query("ALTER TABLE posts ADD COLUMN content TEXT NOT NULL DEFAULT ''")
            .execute(db)
            .await?;
        sqlx::query("UPDATE posts SET content = body WHERE content = ''")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "image_size_total") {
        sqlx::query("ALTER TABLE posts ADD COLUMN image_size_total INTEGER NOT NULL DEFAULT 0")
            .execute(db)
            .await?;
        sqlx::query(
            r#"
            UPDATE posts
            SET image_size_total = COALESCE((
                SELECT SUM(pa.size)
                FROM post_attachments pa
                WHERE pa.post_id = posts.id
            ), 0)
            "#,
        )
        .execute(db)
        .await?;
    }
    Ok(())
}

async fn ensure_post_rate_limits_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS post_rate_limits (
            key TEXT PRIMARY KEY,
            last_post_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn ensure_post_rate_events_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS post_rate_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL,
            scope TEXT NOT NULL,
            body_hash TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_post_rate_events_key_scope_created
            ON post_rate_events(key, scope, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_post_rate_events_body
            ON post_rate_events(key, body_hash, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_posts_thread_created
            ON posts(thread_id, created_at);
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn ensure_revoked_session_notices_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS revoked_session_notices (
            token TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_revoked_session_notices_created
            ON revoked_session_notices(created_at);
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn drop_legacy_category_messages_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query("DROP TABLE IF EXISTS category_messages")
        .execute(db)
        .await?;
    Ok(())
}

async fn ensure_broadcasts_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS broadcasts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_broadcasts_created
            ON broadcasts(created_at DESC);
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Read every existing column name on `table` so a migration step can
/// be skipped if its column has already been added.
async fn table_columns(db: &SqlitePool, table: &str) -> anyhow::Result<Vec<String>> {
    let sql = format!("SELECT name FROM pragma_table_info('{table}')");
    let rows: Vec<(String,)> = sqlx::query_as(&sql).fetch_all(db).await?;
    Ok(rows.into_iter().map(|(n,)| n).collect())
}

async fn ensure_session_csrf_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "sessions").await?;
    if !cols.iter().any(|n| n == "csrf_token") {
        sqlx::query("ALTER TABLE sessions ADD COLUMN csrf_token TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_thread_image_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "threads").await?;
    if !cols.iter().any(|n| n == "image_path") {
        sqlx::query("ALTER TABLE threads ADD COLUMN image_path TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_post_image_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "posts").await?;
    if !cols.iter().any(|n| n == "image_path") {
        sqlx::query("ALTER TABLE posts ADD COLUMN image_path TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_thread_body_pinned_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "threads").await?;
    if !cols.iter().any(|n| n == "is_body_pinned") {
        sqlx::query("ALTER TABLE threads ADD COLUMN is_body_pinned INTEGER NOT NULL DEFAULT 0")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_post_pin_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "posts").await?;
    if !cols.iter().any(|n| n == "is_pinned") {
        sqlx::query("ALTER TABLE posts ADD COLUMN is_pinned INTEGER NOT NULL DEFAULT 0")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "pinned_at") {
        sqlx::query("ALTER TABLE posts ADD COLUMN pinned_at TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_post_file_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "posts").await?;
    for col in [
        ("file_path", "TEXT"),
        ("file_name", "TEXT"),
        ("file_size", "INTEGER"),
        ("file_hash", "TEXT"),
    ] {
        if !cols.iter().any(|n| n == col.0) {
            let sql = format!("ALTER TABLE posts ADD COLUMN {} {}", col.0, col.1);
            sqlx::query(&sql).execute(db).await?;
        }
    }
    Ok(())
}

async fn ensure_users_is_deleted_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "users").await?;
    if !cols.iter().any(|n| n == "is_deleted") {
        sqlx::query("ALTER TABLE users ADD COLUMN is_deleted INTEGER NOT NULL DEFAULT 0")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_categories_created_at_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "categories").await?;
    if !cols.iter().any(|n| n == "created_at") {
        // SQLite refuses ADD COLUMN with a non-constant default, so we
        // add nullable first and then backfill.
        sqlx::query("ALTER TABLE categories ADD COLUMN created_at TEXT")
            .execute(db)
            .await?;
        sqlx::query("UPDATE categories SET created_at = datetime('now') WHERE created_at IS NULL")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_default_category_public_ids(db: &SqlitePool) -> anyhow::Result<()> {
    let default_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM categories
        WHERE (slug = 'announcements' AND sort_order = 10)
           OR (slug = 'general' AND sort_order = 20)
           OR (slug = 'support' AND sort_order = 30)
        "#,
    )
    .fetch_one(db)
    .await?;
    let total_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM categories")
        .fetch_one(db)
        .await?;
    if default_count == 3 && total_count == 3 {
        sqlx::query("UPDATE categories SET sort_order = 1 WHERE slug = 'announcements'")
            .execute(db)
            .await?;
        sqlx::query("UPDATE categories SET sort_order = 2 WHERE slug = 'general'")
            .execute(db)
            .await?;
        sqlx::query("UPDATE categories SET sort_order = 3 WHERE slug = 'support'")
            .execute(db)
            .await?;
    }
    Ok(())
}

// ===== New admin-security migrations =====================================

async fn ensure_users_totp_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "users").await?;
    if !cols.iter().any(|n| n == "totp_secret_enc") {
        sqlx::query("ALTER TABLE users ADD COLUMN totp_secret_enc BLOB")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "totp_enrolled_at") {
        sqlx::query("ALTER TABLE users ADD COLUMN totp_enrolled_at TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_users_operator_secret_column(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "users").await?;
    if !cols.iter().any(|n| n == "operator_secret_hash") {
        sqlx::query("ALTER TABLE users ADD COLUMN operator_secret_hash TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_sessions_admin_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "sessions").await?;
    if !cols.iter().any(|n| n == "last_seen_at") {
        sqlx::query("ALTER TABLE sessions ADD COLUMN last_seen_at TEXT")
            .execute(db)
            .await?;
        // Backfill so the idle-check has a baseline for existing
        // sessions.  A live session that just survived a deploy
        // shouldn't get yanked at the first request.
        sqlx::query(
            "UPDATE sessions SET last_seen_at = datetime('now') WHERE last_seen_at IS NULL",
        )
        .execute(db)
        .await?;
    }
    if !cols.iter().any(|n| n == "session_role") {
        // Captures the role at session-creation time so a
        // demote-while-logged-in invalidates the cached "I'm an
        // admin" assumption immediately on the next request.
        sqlx::query("ALTER TABLE sessions ADD COLUMN session_role TEXT NOT NULL DEFAULT 'member'")
            .execute(db)
            .await?;
    }
    Ok(())
}

async fn ensure_audit_log_admin_columns(db: &SqlitePool) -> anyhow::Result<()> {
    let cols = table_columns(db, "audit_log").await?;
    if !cols.iter().any(|n| n == "actor_kind") {
        sqlx::query("ALTER TABLE audit_log ADD COLUMN actor_kind TEXT NOT NULL DEFAULT 'web'")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "actor_label") {
        sqlx::query("ALTER TABLE audit_log ADD COLUMN actor_label TEXT NOT NULL DEFAULT ''")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "step_up") {
        // 0/1 flag for whether the action passed step-up auth.  Phase
        // 3 starts populating this; the column exists now so the
        // hash-chain row format stays stable.
        sqlx::query("ALTER TABLE audit_log ADD COLUMN step_up INTEGER NOT NULL DEFAULT 0")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "prev_hash") {
        sqlx::query("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT")
            .execute(db)
            .await?;
    }
    if !cols.iter().any(|n| n == "row_hash") {
        sqlx::query("ALTER TABLE audit_log ADD COLUMN row_hash TEXT")
            .execute(db)
            .await?;
    }
    Ok(())
}

/// The original `audit_log.actor_user_id` was `NOT NULL`.  CLI rows
/// don't have a forum user, so we relax that constraint by rebuilding
/// the table.  Only runs once — after the rebuild the column is
/// nullable and the function short-circuits on the next boot.
async fn ensure_audit_log_actor_user_id_nullable(db: &SqlitePool) -> anyhow::Result<()> {
    // sqlite_master.sql carries the original CREATE TABLE statement;
    // a NOT NULL constraint shows up there as the literal text.  If
    // it's already absent we're done.
    let row: Option<(String,)> =
        sqlx::query_as("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_log'")
            .fetch_optional(db)
            .await?;
    let Some((sql,)) = row else {
        return Ok(());
    };
    if !sql.contains("actor_user_id INTEGER NOT NULL") {
        return Ok(());
    }

    // Rebuild via a temporary table.  All-in-one transaction so a
    // crash mid-migration leaves the original table intact.
    let mut tx = db.begin().await?;
    sqlx::query(
        r#"
        CREATE TABLE audit_log_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            actor_kind TEXT NOT NULL DEFAULT 'web',
            actor_label TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id INTEGER,
            step_up INTEGER NOT NULL DEFAULT 0,
            prev_hash TEXT,
            row_hash TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        "#,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"
        INSERT INTO audit_log_new
            (id, actor_user_id, actor_kind, actor_label, action, target_type, target_id, step_up, prev_hash, row_hash, created_at)
        SELECT
            id, actor_user_id, actor_kind, actor_label, action, target_type, target_id, step_up, prev_hash, row_hash, created_at
        FROM audit_log
        "#,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("DROP TABLE audit_log")
        .execute(&mut *tx)
        .await?;
    sqlx::query("ALTER TABLE audit_log_new RENAME TO audit_log")
        .execute(&mut *tx)
        .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC)")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn ensure_user_bans_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS user_bans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            -- Username captured at ban time.  Survives even if the
            -- user_id row is later renamed (account-delete tombstone)
            -- so registration can refuse re-use of the name.
            banned_username TEXT NOT NULL DEFAULT '',
            -- NULL when the actor is the CLI; FK otherwise.
            banned_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            banned_by_label TEXT NOT NULL DEFAULT '',
            reason TEXT NOT NULL DEFAULT '',
            -- Mute = posting blocked but read access intact.
            -- Ban  = login blocked + sessions wiped.
            is_mute INTEGER NOT NULL DEFAULT 0,
            -- NULL until the ban is lifted; otherwise the ISO
            -- timestamp at which it ceased to apply.  We never
            -- DELETE rows here so the audit trail survives.
            expires_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_user_bans_user
            ON user_bans(user_id, is_mute, expires_at);
        CREATE INDEX IF NOT EXISTS idx_user_bans_username
            ON user_bans(banned_username, expires_at);
        "#,
    )
    .execute(db)
    .await?;

    // Backfill `banned_username` for any pre-existing rows by
    // joining back to the user.  Idempotent — only fills empty
    // values, so rows the new INSERTs populated stay untouched.
    let cols = table_columns(db, "user_bans").await?;
    if !cols.iter().any(|n| n == "banned_username") {
        sqlx::query("ALTER TABLE user_bans ADD COLUMN banned_username TEXT NOT NULL DEFAULT ''")
            .execute(db)
            .await?;
    }
    sqlx::query(
        r#"
        UPDATE user_bans
        SET banned_username = (
            SELECT username FROM users WHERE users.id = user_bans.user_id
        )
        WHERE banned_username = ''
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn ensure_forum_state_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS forum_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn ensure_admin_login_attempts_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS admin_login_attempts (
            -- Tracked per username (lowercased) rather than per
            -- account, so attempts against a known-admin username
            -- still trip the lockout even if no row in `users`
            -- matches (the attacker is just probing names).
            username TEXT PRIMARY KEY,
            failed_count INTEGER NOT NULL DEFAULT 0,
            first_failed_at TEXT NOT NULL DEFAULT (datetime('now')),
            -- Sliding tier 1: 3 fails / 15min → 1h lock.
            tier1_locked_until TEXT,
            -- Sliding tier 2: 6 fails / 1h → 24h lock (overrides
            -- tier 1 if both are active).
            tier2_locked_until TEXT
        );
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Ban-appeal submissions: a banned user's only outbound channel back
/// to operators.  Ties one or more appeal rows to the specific
/// `user_bans` entry that put them on the isolation page.  We never
/// DELETE rows — historical appeals stay so an operator reviewing a
/// repeat offender can see what they pleaded last time.
///
/// `status` enum (string-typed for cheap filtering): `pending`
/// (default), `acknowledged` (operator has read it), `accepted` (ban
/// lifted), `rejected` (ban stands).  The web UI only writes
/// `pending`; transitions are operator-driven (CLI or, later, an
/// admin action).
async fn ensure_ban_appeals_table(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS ban_appeals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            -- The specific ban row this appeal contests.  CASCADE so a
            -- ban that's been physically removed can't leave dangling
            -- appeal rows; in practice we never delete user_bans, only
            -- expire them, so cascade rarely fires.
            ban_id INTEGER NOT NULL REFERENCES user_bans(id) ON DELETE CASCADE,
            -- Author of the appeal.  Always the banned user — admins
            -- never write into this table on a user's behalf.
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            subject TEXT NOT NULL DEFAULT '',
            message TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            -- Filled in when an operator transitions status away from
            -- 'pending'.  reviewer_user_id is nullable so the row
            -- survives an admin account being later removed.
            reviewed_at TEXT,
            reviewer_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ban_appeals_user
            ON ban_appeals(user_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ban_appeals_ban
            ON ban_appeals(ban_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ban_appeals_status
            ON ban_appeals(status, created_at DESC);
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Seed the default boards on first boot only.
pub async fn seed_categories(db: &SqlitePool) -> anyhow::Result<()> {
    let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM categories")
        .fetch_one(db)
        .await?;
    if existing > 0 {
        return Ok(());
    }

    // Same seed list the original main.rs used.  Once any board
    // exists, admin-managed state wins and boot will not recreate
    // deleted or renamed defaults.
    let seeds = [
        (
            "Announcements",
            "announcements",
            "Official updates and rules.",
            1_i64,
        ),
        (
            "General",
            "general",
            "Open conversation for the community.",
            2,
        ),
        (
            "Support",
            "support",
            "Questions, help, and operational feedback.",
            3,
        ),
    ];
    for (name, slug, description, sort_order) in seeds {
        sqlx::query(
            r#"
            INSERT INTO categories (name, slug, description, sort_order)
            VALUES (?, ?, ?, ?)
            "#,
        )
        .bind(name)
        .bind(slug)
        .bind(description)
        .bind(sort_order)
        .execute(db)
        .await?;
    }
    Ok(())
}
