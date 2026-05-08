//! Boot-time admin bootstrap.
//!
//! Replaces the legacy "first registered user becomes admin" behaviour.
//! On every server start:
//!
//!   * If `FORUM_ADMIN_USERNAME` is unset, log a warning and continue.
//!     A fresh DB will then have *no* admin until the operator either
//!     sets the env var or runs `forum-admin user promote <name>`.
//!   * If the variable names a user that exists, set their role to
//!     `admin` (idempotent — no-op if they're already admin), wipe
//!     their sessions defensively, and write a `bootstrap-promote`
//!     audit row so the change is traceable.
//!   * If the variable names a user that does *not* exist, log a
//!     warning telling the operator how to register the account or
//!     fix the typo.  We never auto-create users on bootstrap; that
//!     would be a CLI command's job, gated on operator intent.

use std::env;

use sqlx::SqlitePool;

use crate::AuditActor;
use crate::admin::{set_user_role, user_id_by_name};

/// Run the bootstrap once.  Called from `main()` after migrations
/// have completed.
pub async fn run(db: &SqlitePool) -> anyhow::Result<()> {
    let Ok(name) = env::var("FORUM_ADMIN_USERNAME") else {
        warn_no_admin(db).await;
        return Ok(());
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        warn_no_admin(db).await;
        return Ok(());
    }

    match user_id_by_name(db, &name).await? {
        Some(uid) => {
            // `force_logout=false` so an existing admin's live sessions
            // survive a routine restart.  set_user_role only logs an
            // audit row when the role actually changes, so an
            // already-admin restart is silent in the audit log.
            let changed = set_user_role(db, &AuditActor::System, uid, "admin", false).await?;
            if changed {
                tracing::info!(
                    user = %name,
                    user_id = uid,
                    "FORUM_ADMIN_USERNAME promoted to admin"
                );
            } else {
                tracing::info!(
                    user = %name,
                    user_id = uid,
                    "FORUM_ADMIN_USERNAME already admin"
                );
            }
            // Staff login + step-up both require an operator secret.
            // The CLI generates one automatically when an operator
            // runs `user promote`, but the boot-time bootstrap can
            // only write to logs — printing a fresh secret there
            // would leak it into log retention or syslog.  So we
            // only flag the missing secret and tell the operator
            // exactly which command to run; the admin account stays
            // unable to perform staff actions until they do.
            if !operator_secret_set(db, uid).await {
                tracing::warn!(
                    user = %name,
                    user_id = uid,
                    "FORUM_ADMIN_USERNAME promoted but operator secret is unset — \
                     run `forum-admin user operator-secret {name}` before staff login \
                     will work"
                );
            }
        }
        None => {
            tracing::warn!(
                user = %name,
                "FORUM_ADMIN_USERNAME does not match any user yet — register the account on the web UI, then restart, or run `forum-admin user promote {name}`"
            );
        }
    }
    Ok(())
}

/// Read-only check: does the user already have an operator secret
/// hash on file?  Errors here are intentionally swallowed and
/// rendered as `false` — the caller is a startup hook whose job is
/// to *warn*, not gate the boot, so a transient DB hiccup must not
/// crash the server.
async fn operator_secret_set(db: &SqlitePool, uid: i64) -> bool {
    let result: Result<Option<Option<String>>, _> = sqlx::query_scalar(
        "SELECT operator_secret_hash FROM users WHERE id = ? AND is_deleted = 0",
    )
    .bind(uid)
    .fetch_optional(db)
    .await;
    matches!(result, Ok(Some(Some(value))) if !value.is_empty())
}

/// Helper: nag if there's no admin in the DB *and* no env var set.
/// Quiet if at least one admin exists, since that means an operator
/// intentionally promoted someone via the CLI.
async fn warn_no_admin(db: &SqlitePool) {
    let admin_count: Result<(i64,), _> =
        sqlx::query_as("SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_deleted = 0")
            .fetch_one(db)
            .await;
    if let Ok((count,)) = admin_count
        && count == 0
    {
        tracing::warn!(
            "no admins exist and FORUM_ADMIN_USERNAME is not set — \
             use `forum-admin user promote <name>` to designate one"
        );
    }
}
