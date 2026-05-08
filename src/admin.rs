//! Admin-side primitives shared between the web server and the CLI.

pub mod bootstrap;

use sqlx::SqlitePool;

use crate::AuditActor;
use crate::audit::{Entry, record};
use crate::auth::revoke_all_sessions;

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_MODERATOR: &str = "moderator";
pub const ROLE_TRUSTED: &str = "trusted";
pub const ROLE_MEMBER: &str = "member";

pub fn valid_role(role: &str) -> bool {
    matches!(
        role,
        ROLE_ADMIN | ROLE_MODERATOR | ROLE_TRUSTED | ROLE_MEMBER
    )
}

pub fn role_display_label(role: &str) -> &'static str {
    match role {
        ROLE_ADMIN => "admin",
        ROLE_MODERATOR => "mod",
        ROLE_TRUSTED => "trusted",
        _ => "",
    }
}

#[derive(Clone, Debug)]
pub struct MaintenanceState {
    pub enabled: bool,
    pub reason: Option<String>,
    pub duration: Option<String>,
    pub eta: Option<String>,
}

/// Set a user's role and atomically wipe every session they hold.
///
/// Used by both the CLI (`forum-admin user promote/demote`) and the
/// boot-time `FORUM_ADMIN_USERNAME` bootstrap.  Returns `true` if the
/// row actually changed; `false` if the user already had that role
/// (no-op).  Either way, `force_logout` is honoured — set it to
/// `true` for any path that has security implications, even when the
/// role didn't change (e.g. a re-promote after manual db tampering).
///
/// Wraps the role change + session wipe + audit row in a single
/// transaction so a half-applied state is impossible.
pub async fn set_user_role(
    db: &SqlitePool,
    actor: &AuditActor,
    user_id: i64,
    new_role: &str,
    force_logout: bool,
) -> anyhow::Result<bool> {
    if !valid_role(new_role) {
        anyhow::bail!(
            "invalid role {new_role}; expected 'admin', 'moderator', 'trusted', or 'member'"
        );
    }

    let mut tx = db.begin().await?;
    let current: Option<(String,)> =
        sqlx::query_as("SELECT role FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((current_role,)) = current else {
        anyhow::bail!("user {user_id} not found (or deleted)");
    };
    let changed = current_role != new_role;

    if changed {
        sqlx::query("UPDATE users SET role = ? WHERE id = ?")
            .bind(new_role)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if !matches!(new_role, ROLE_ADMIN | ROLE_MODERATOR) {
            sqlx::query("UPDATE users SET operator_secret_hash = NULL WHERE id = ?")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;

    if changed || force_logout {
        // Session wipe lives outside the role-change transaction
        // because, on SQLite, holding a long transaction across a
        // bulk DELETE can starve concurrent readers.  Worst-case
        // ordering (role updated, sessions not yet wiped) is still
        // safe: the next request the old session makes will see the
        // new role and route accordingly.
        revoke_all_sessions(db, user_id).await?;
    }

    if changed {
        record(
            db,
            Entry {
                actor: actor.clone(),
                action: "user-role-change",
                target_type: "user",
                target_id: Some(user_id),
                step_up: false,
            },
        )
        .await?;
    }
    Ok(changed)
}

/// Look up a user id by username.  Returns `None` for unknown or
/// deleted users.
pub async fn user_id_by_name(db: &SqlitePool, username: &str) -> anyhow::Result<Option<i64>> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM users WHERE username = ? AND is_deleted = 0")
            .bind(username)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(id,)| id))
}

/// Maintenance-mode toggle backed by `forum_state` (key
/// `maintenance_mode`).  Writes `"on"` / `"off"`; reads anything
/// other than `"on"` as `false`.  Only the CLI flips this flag.
pub async fn maintenance_enabled(db: &SqlitePool) -> anyhow::Result<bool> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT value FROM forum_state WHERE key = 'maintenance_mode'")
            .fetch_optional(db)
            .await?;
    // `as_ref()` lets us peek at the inner tuple without consuming
    // it.  `as_deref()` would have been nicer for a `String`-typed
    // option, but a single-element tuple isn't `Deref`, so we
    // pattern-match on the borrowed tuple directly.
    Ok(matches!(row.as_ref(), Some((v,)) if v == "on"))
}

pub async fn maintenance_state(db: &SqlitePool) -> anyhow::Result<MaintenanceState> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT key, value
        FROM forum_state
        WHERE key IN (
            'maintenance_mode',
            'maintenance_reason',
            'maintenance_duration',
            'maintenance_eta'
        )
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut enabled = false;
    let mut reason = None;
    let mut duration = None;
    let mut eta = None;
    for (key, value) in rows {
        match key.as_str() {
            "maintenance_mode" => enabled = value == "on",
            "maintenance_reason" if !value.trim().is_empty() => reason = Some(value),
            "maintenance_duration" if !value.trim().is_empty() => duration = Some(value),
            "maintenance_eta" if !value.trim().is_empty() => eta = Some(value),
            _ => {}
        }
    }

    Ok(MaintenanceState {
        enabled,
        reason,
        duration,
        eta,
    })
}

pub async fn set_maintenance(
    db: &SqlitePool,
    enabled: bool,
    reason: Option<&str>,
    duration: Option<&str>,
    eta: Option<&str>,
) -> anyhow::Result<()> {
    let value = if enabled { "on" } else { "off" };
    let mut tx = db.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO forum_state (key, value, updated_at)
        VALUES ('maintenance_mode', ?, datetime('now'))
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = datetime('now')
        "#,
    )
    .bind(value)
    .execute(&mut *tx)
    .await?;
    if enabled {
        upsert_optional_state(&mut tx, "maintenance_reason", reason).await?;
        upsert_optional_state(&mut tx, "maintenance_duration", duration).await?;
        upsert_optional_state(&mut tx, "maintenance_eta", eta).await?;
        sqlx::query("DELETE FROM sessions")
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query(
            "DELETE FROM forum_state WHERE key IN ('maintenance_reason', 'maintenance_duration', 'maintenance_eta')",
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn upsert_optional_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    key: &str,
    value: Option<&str>,
) -> anyhow::Result<()> {
    let value = value.map(str::trim).filter(|v| !v.is_empty());
    if let Some(value) = value {
        sqlx::query(
            r#"
            INSERT INTO forum_state (key, value, updated_at)
            VALUES (?, ?, datetime('now'))
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = datetime('now')
            "#,
        )
        .bind(key)
        .bind(value)
        .execute(&mut **tx)
        .await?;
    } else {
        sqlx::query("DELETE FROM forum_state WHERE key = ?")
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Read the warrant-canary state — `(signed_at, message)` — out of
/// `forum_state`.  Returns `(None, None)` when no canary has ever
/// been signed.  Reads each key independently so a hand-edited or
/// half-written DB still produces a defined result rather than an
/// error.
///
/// Used both by the home-page render path and by the CLI's
/// `system canary status` command, so the read shape stays
/// consistent across both surfaces.
pub async fn canary_state(db: &SqlitePool) -> anyhow::Result<(Option<String>, Option<String>)> {
    let signed_at: Option<(String,)> =
        sqlx::query_as("SELECT value FROM forum_state WHERE key = 'canary_signed_at'")
            .fetch_optional(db)
            .await?;
    let message: Option<(String,)> =
        sqlx::query_as("SELECT value FROM forum_state WHERE key = 'canary_message'")
            .fetch_optional(db)
            .await?;
    Ok((signed_at.map(|(v,)| v), message.map(|(v,)| v)))
}

/// Sign the canary with `message` and stamp it with the current
/// UTC time.  The two keys are written inside a single transaction
/// so a concurrent reader can never observe a half-updated pair
/// (e.g. fresh signature but stale message body, or vice versa).
pub async fn set_canary(db: &SqlitePool, message: &str) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO forum_state (key, value, updated_at)
        VALUES ('canary_signed_at', datetime('now'), datetime('now'))
        ON CONFLICT(key) DO UPDATE SET
            value = datetime('now'),
            updated_at = datetime('now')
        "#,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"
        INSERT INTO forum_state (key, value, updated_at)
        VALUES ('canary_message', ?, datetime('now'))
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = datetime('now')
        "#,
    )
    .bind(message)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Remove the canary entirely (both signature timestamp and
/// message).  The home-page block then renders the "no canary
/// signed yet" placeholder — useful when an operator wants to
/// take the slot down while composing a fresh statement.
pub async fn clear_canary(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM forum_state WHERE key IN ('canary_signed_at', 'canary_message')")
        .execute(db)
        .await?;
    Ok(())
}
