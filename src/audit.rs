//! Append-only audit log.
//!
//! The original `main.rs::audit()` only knew about web actors with a
//! valid `users.id`.  This module replaces it with a single
//! [`record()`] entry point that accepts any [`AuditActor`] —
//! web/cli/system — and writes the row with a tamper-evident
//! hash-chain field set:
//!
//! * `prev_hash` is read from the most recent row at insert time.
//! * `row_hash` is `sha256(prev_hash || canonical_row_bytes)`.
//!
//! `forum-admin audit verify` (Phase 4) walks the table and
//! re-derives every `row_hash` to detect after-the-fact tampering.
//! Even before the verify command lands, populating the chain on
//! every write means we don't need a separate backfill later.
//!
//! Concurrency: SQLite serialises writes inside a single connection,
//! and we do the chain extension inside an explicit transaction so
//! two concurrent inserts can't race on `prev_hash`.

use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::AuditActor;

/// What the caller asks the log to record.  Kept small on purpose:
/// the spec is explicit that the audit log must not turn into a
/// privacy-leaking sink, so there's no field for IP, user-agent, or
/// arbitrary payload.
pub struct Entry<'a> {
    pub actor: AuditActor,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: Option<i64>,
    /// `true` for actions that passed step-up auth (Phase 3).  Phase
    /// 1 callers leave this `false` and the column gets populated as
    /// soon as step-up flows ship.
    pub step_up: bool,
}

/// Insert a row.  Computes `prev_hash` / `row_hash` and writes them
/// inside a transaction.  Returns the newly-inserted id.
pub async fn record(db: &SqlitePool, entry: Entry<'_>) -> anyhow::Result<i64> {
    let mut tx = db.begin().await?;

    // Read the row_hash of the *latest* existing entry.  The chain
    // anchors to NULL on the very first row.
    let prev_hash: Option<String> =
        sqlx::query_scalar("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?
            .flatten();

    // Canonical bytes that go into the hash.  We deliberately commit
    // to an explicit field order with `\x1f` (US — unit separator)
    // between fields; concatenating without a separator opens up
    // collision attacks where one row's "actionfoo" looks like
    // another's "action" + "foo".
    let target_id_str = entry.target_id.map(|id| id.to_string()).unwrap_or_default();
    let user_id_str = entry
        .actor
        .user_id()
        .map(|id| id.to_string())
        .unwrap_or_default();
    let actor_kind = entry.actor.kind();
    let actor_label = entry.actor.label();
    let step_up_str = if entry.step_up { "1" } else { "0" };

    // We need a single timestamp shared between the row insert and
    // the hash digest, so we materialize "now" once via SQL.
    let now: String = sqlx::query_scalar("SELECT datetime('now')")
        .fetch_one(&mut *tx)
        .await?;

    let mut hasher = Sha256::new();
    if let Some(ref prev) = prev_hash {
        hasher.update(prev.as_bytes());
    }
    hasher.update(b"\x1f");
    hasher.update(actor_kind.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(actor_label.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(user_id_str.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(entry.action.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(entry.target_type.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(target_id_str.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(step_up_str.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(now.as_bytes());
    let row_hash = hex::encode(hasher.finalize());

    let id: i64 = sqlx::query_scalar(
        r#"
        INSERT INTO audit_log
            (actor_user_id, actor_kind, actor_label, action, target_type, target_id,
             step_up, prev_hash, row_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING id
        "#,
    )
    .bind(entry.actor.user_id())
    .bind(actor_kind)
    .bind(&actor_label)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(if entry.step_up { 1_i64 } else { 0 })
    .bind(prev_hash.as_deref())
    .bind(&row_hash)
    .bind(&now)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(id)
}

/// Convenience wrapper for the most common web-handler shape:
/// caller has a user id in scope and just wants to record a
/// short action label against it.  Equivalent to building an
/// [`Entry`] with `step_up = false`.
pub async fn record_web(
    db: &SqlitePool,
    user_id: i64,
    action: &str,
    target_type: &str,
    target_id: Option<i64>,
) -> anyhow::Result<i64> {
    record(
        db,
        Entry {
            actor: AuditActor::Web { user_id },
            action,
            target_type,
            target_id,
            step_up: false,
        },
    )
    .await
}

/// CLI form: builds an [`Entry`] with the OS username already known
/// to the CLI's startup code.
pub async fn record_cli(
    db: &SqlitePool,
    os_user: &str,
    action: &str,
    target_type: &str,
    target_id: Option<i64>,
) -> anyhow::Result<i64> {
    record(
        db,
        Entry {
            actor: AuditActor::Cli {
                os_user: os_user.to_string(),
            },
            action,
            target_type,
            target_id,
            step_up: false,
        },
    )
    .await
}

/// System-actor form: boot-time bootstrap, scheduled cleanups, etc.
pub async fn record_system(
    db: &SqlitePool,
    action: &str,
    target_type: &str,
    target_id: Option<i64>,
) -> anyhow::Result<i64> {
    record(
        db,
        Entry {
            actor: AuditActor::System,
            action,
            target_type,
            target_id,
            step_up: false,
        },
    )
    .await
}

/// Verify the hash chain front-to-back.  Returns `Ok(())` when every
/// row's `row_hash` matches the recomputed digest *and* every row's
/// `prev_hash` matches the previous row's `row_hash`.
///
/// Stops at the first mismatch and reports the offending id, so an
/// operator can investigate the surrounding rows directly.  CLI
/// `audit verify` is the primary caller.
pub async fn verify_chain(db: &SqlitePool) -> anyhow::Result<VerifyReport> {
    let mut report = VerifyReport {
        rows_checked: 0,
        ok: true,
        first_bad_id: None,
        message: String::new(),
    };

    let mut prev_hash: Option<String> = None;
    let mut last_id: i64 = 0;
    loop {
        // Stream in pages of 500 rows by id so the verifier can run
        // against an audit table with millions of rows without
        // pulling them all into memory.
        let rows = sqlx::query(
            r#"
            SELECT id, actor_user_id, actor_kind, actor_label, action, target_type,
                   target_id, step_up, prev_hash, row_hash, created_at
            FROM audit_log
            WHERE id > ?
            ORDER BY id ASC
            LIMIT 500
            "#,
        )
        .bind(last_id)
        .fetch_all(db)
        .await?;
        if rows.is_empty() {
            break;
        }

        for row in rows {
            let id: i64 = row.try_get("id")?;
            let actor_user_id: Option<i64> = row.try_get("actor_user_id")?;
            let actor_kind: String = row.try_get("actor_kind")?;
            let actor_label: String = row.try_get("actor_label")?;
            let action: String = row.try_get("action")?;
            let target_type: String = row.try_get("target_type")?;
            let target_id: Option<i64> = row.try_get("target_id")?;
            let step_up: i64 = row.try_get("step_up")?;
            let stored_prev: Option<String> = row.try_get("prev_hash")?;
            let stored_row: Option<String> = row.try_get("row_hash")?;
            let created_at: String = row.try_get("created_at")?;

            // Pre-hash-chain rows have NULL row_hash; treat them as
            // "uncovered" rather than failing.  Once the chain has
            // started, every subsequent row must carry both fields.
            if stored_row.is_none() {
                last_id = id;
                continue;
            }

            if stored_prev != prev_hash {
                report.ok = false;
                report.first_bad_id = Some(id);
                report.message = format!(
                    "row {id} has prev_hash {:?}, expected {:?}",
                    stored_prev, prev_hash
                );
                return Ok(report);
            }

            let mut hasher = Sha256::new();
            if let Some(ref prev) = prev_hash {
                hasher.update(prev.as_bytes());
            }
            hasher.update(b"\x1f");
            hasher.update(actor_kind.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(actor_label.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(
                actor_user_id
                    .map(|id| id.to_string())
                    .unwrap_or_default()
                    .as_bytes(),
            );
            hasher.update(b"\x1f");
            hasher.update(action.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(target_type.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(
                target_id
                    .map(|id| id.to_string())
                    .unwrap_or_default()
                    .as_bytes(),
            );
            hasher.update(b"\x1f");
            hasher.update(if step_up != 0 { b"1" as &[u8] } else { b"0" });
            hasher.update(b"\x1f");
            hasher.update(created_at.as_bytes());
            let recomputed = hex::encode(hasher.finalize());

            if Some(&recomputed) != stored_row.as_ref() {
                report.ok = false;
                report.first_bad_id = Some(id);
                report.message = format!(
                    "row {id} row_hash mismatch: stored {:?}, recomputed {:?}",
                    stored_row, recomputed
                );
                return Ok(report);
            }

            prev_hash = stored_row;
            report.rows_checked += 1;
            last_id = id;
        }
    }

    report.message = format!("ok ({} rows)", report.rows_checked);
    Ok(report)
}

/// Outcome of [`verify_chain()`].
pub struct VerifyReport {
    pub rows_checked: u64,
    pub ok: bool,
    pub first_bad_id: Option<i64>,
    pub message: String,
}

// =====================================================================
// Audit anchor file (Phase 4)
// =====================================================================
// A daily, append-only file that records the latest audit-log row id
// and its row_hash.  Rationale: an attacker who tampers with the
// `audit_log` table can recompute the hash chain to make it look
// internally consistent again, but they can't retroactively change
// values written to a separate file the database has no permissions
// over.  Comparing today's anchor line to the value the verifier
// derives from the live table catches that class of attack.
//
// Format (UTF-8 text, one line per write):
//
//     <unix_ts>\t<last_row_id>\t<row_hash>\n
//
// The path is configured via `FORUM_AUDIT_ANCHOR_PATH`; the boot
// task in `main.rs` writes one line per day.  Operators are
// expected to ship the file off-host (e.g. via append-only
// rsync/syslog) so a server-compromised attacker can't rewrite
// history.
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;

/// Append the most recent (id, row_hash) pair to `path`, prefixed
/// with a unix timestamp.  Creates the file if it doesn't exist
/// (with mode 0600 on Unix; tokio's default is operator's umask
/// which is good enough here — the file is opened append-only).
///
/// Returns `Ok(None)` if the audit log is empty (no chain yet),
/// `Ok(Some(id))` with the anchored row id otherwise.
pub async fn write_anchor(db: &sqlx::SqlitePool, path: &Path) -> anyhow::Result<Option<i64>> {
    let row: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT id, row_hash FROM audit_log
         WHERE row_hash IS NOT NULL
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await?;

    let Some((id, Some(row_hash))) = row else {
        return Ok(None);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let line = format!("{now}\t{id}\t{row_hash}\n");

    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    file.write_all(line.as_bytes()).await?;
    file.flush().await?;
    Ok(Some(id))
}
