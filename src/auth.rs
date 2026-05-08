//! Session lifecycle, login lockouts, role-aware expiry.
//!
//! The web server's request handlers in `main.rs` are still where
//! HTTP plumbing lives — login form parsing, cookie jars, redirects.
//! This module owns the rules those handlers must obey:
//!
//! * How long an admin session may live (absolute + idle timeouts).
//! * How "regular" login lockouts work (existing 10-fail/30-min/5-min
//!   policy, kept for backwards-compat with the original schema).
//! * The stricter admin-only lockout tier introduced by the spec
//!   (3-fail/15-min → 1h, 6-fail/1h → 24h).
//! * Wiping sessions when an account changes role.

use std::env;

use sqlx::SqlitePool;

/// Default admin session caps (overridable via env).  Web server's
/// handler code reads these via [`admin_session_policy()`].
const DEFAULT_ADMIN_SESSION_HOURS: i64 = 2;
const DEFAULT_ADMIN_IDLE_MINUTES: i64 = 30;
/// Member sessions are intentionally short-lived; account recovery is
/// not available, so stale browser cookies should expire quickly.
pub const MEMBER_SESSION_HOURS: i64 = 6;

/// Snapshot of admin-session timing rules derived from the env at
/// process start.  Both fields are seconds.
#[derive(Clone, Copy)]
pub struct AdminSessionPolicy {
    pub absolute_secs: i64,
    pub idle_secs: i64,
}

/// Read `FORUM_ADMIN_SESSION_HOURS` and `FORUM_ADMIN_IDLE_MINUTES`
/// from the env, falling back to the spec defaults (2h / 30min).
/// Logs a warning for any unparseable value.
pub fn admin_session_policy() -> AdminSessionPolicy {
    let hours = env::var("FORUM_ADMIN_SESSION_HOURS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|h| *h > 0)
        .unwrap_or(DEFAULT_ADMIN_SESSION_HOURS);
    let mins = env::var("FORUM_ADMIN_IDLE_MINUTES")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|m| *m > 0)
        .unwrap_or(DEFAULT_ADMIN_IDLE_MINUTES);
    AdminSessionPolicy {
        absolute_secs: hours * 3600,
        idle_secs: mins * 60,
    }
}

/// Insert a fresh session row with role-aware expiry.  Returns the
/// generated session token (caller decides how to surface it — usually
/// via a `Set-Cookie`).  CSRF token is also generated and stored on
/// the row so the request handlers can verify form submissions.
pub async fn create_session(
    db: &SqlitePool,
    user_id: i64,
    role: &str,
) -> anyhow::Result<NewSession> {
    let token = crate::crypto::random_token();
    let csrf_token = crate::crypto::random_token();

    let expires_clause = if matches!(role, "admin" | "moderator") {
        let policy = admin_session_policy();
        format!("datetime('now', '+{} seconds')", policy.absolute_secs)
    } else {
        format!("datetime('now', '+{MEMBER_SESSION_HOURS} hours')")
    };

    // Sweep expired sessions opportunistically — a write was already
    // happening so the extra DELETE is essentially free, and it keeps
    // the table from accumulating an unbounded backlog.
    sqlx::query("DELETE FROM sessions WHERE expires_at <= datetime('now')")
        .execute(db)
        .await?;
    let sql = format!(
        r#"
        INSERT INTO sessions (token, user_id, csrf_token, session_role, last_seen_at, expires_at)
        VALUES (?, ?, ?, ?, datetime('now'), {expires_clause})
        "#,
    );
    sqlx::query(&sql)
        .bind(&token)
        .bind(user_id)
        .bind(&csrf_token)
        .bind(role)
        .execute(db)
        .await?;
    Ok(NewSession { token, csrf_token })
}

/// What [`create_session()`] hands back.  The caller turns these into
/// a session cookie and a CSRF token embedded in the next form.
pub struct NewSession {
    pub token: String,
    pub csrf_token: String,
}

pub const ADMIN_LOGOUT_NOTICE: &str = "You were logged out by admin.";

pub async fn mark_session_admin_revoked(db: &SqlitePool, token: &str) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT OR REPLACE INTO revoked_session_notices (token, reason, created_at)
        VALUES (?, ?, datetime('now'))
        "#,
    )
    .bind(token)
    .bind(ADMIN_LOGOUT_NOTICE)
    .execute(db)
    .await?;
    Ok(())
}

/// Drop every session for a user.  Called on role change, ban, force-
/// logout, or "log out everywhere".  Returns the number of sessions
/// removed (so audit messages can quote a real number).
pub async fn revoke_all_sessions(db: &SqlitePool, user_id: i64) -> anyhow::Result<u64> {
    let mut tx = db.begin().await?;
    sqlx::query(
        r#"
        INSERT OR REPLACE INTO revoked_session_notices (token, reason, created_at)
        SELECT token, ?, datetime('now')
        FROM sessions
        WHERE user_id = ?
        "#,
    )
    .bind(ADMIN_LOGOUT_NOTICE)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let result = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(result.rows_affected())
}

pub async fn take_revoked_session_notice(
    db: &SqlitePool,
    token: &str,
) -> anyhow::Result<Option<String>> {
    let mut tx = db.begin().await?;
    let notice: Option<String> = sqlx::query_scalar(
        r#"
        SELECT reason
        FROM revoked_session_notices
        WHERE token = ?
          AND created_at > datetime('now', '-1 day')
        "#,
    )
    .bind(token)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM revoked_session_notices WHERE token = ?")
        .bind(token)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM revoked_session_notices WHERE created_at <= datetime('now', '-1 day')",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(notice)
}

/// Update `last_seen_at` after the session passed every other check
/// for this request.  Web server's `current_user()` calls this on
/// every authenticated hit so the idle-timeout window is always based
/// on the most recent activity, never on the original creation time.
pub async fn touch_session(db: &SqlitePool, token: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE sessions SET last_seen_at = datetime('now') WHERE token = ?")
        .bind(token)
        .execute(db)
        .await?;
    Ok(())
}

/// Test the idle-timeout for an admin session.  Returns `true` if the
/// session is still within the idle budget (or if the session isn't
/// admin-scoped, in which case there's no idle timeout to enforce).
///
/// `last_seen` is the ISO timestamp pulled out of the sessions row.
/// We compute the cutoff in SQL because mixing local time math with
/// the DB's naïve `datetime('now')` is the kind of bug that turns
/// into a security issue down the line.
pub async fn admin_session_idle_ok(db: &SqlitePool, token: &str) -> anyhow::Result<bool> {
    let policy = admin_session_policy();
    let row: Option<(i64,)> = sqlx::query_as(
        r#"
        SELECT CASE
            WHEN session_role NOT IN ('admin', 'moderator') THEN 1
            WHEN last_seen_at IS NULL THEN 1
            WHEN datetime(last_seen_at, ?) >= datetime('now') THEN 1
            ELSE 0
        END
        FROM sessions
        WHERE token = ?
        "#,
    )
    .bind(format!("+{} seconds", policy.idle_secs))
    .bind(token)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(ok,)| ok != 0).unwrap_or(false))
}

// ===== Generic (non-admin) login lockout ================================

/// Existing policy preserved unchanged: 10 fails inside a 30-minute
/// window → 5-minute lock.  Applied to **every** login attempt
/// regardless of the target account's role.
pub async fn login_locked(db: &SqlitePool, username: &str) -> anyhow::Result<bool> {
    let locked: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*)
        FROM login_attempts
        WHERE username = ?
          AND locked_until IS NOT NULL
          AND locked_until > datetime('now')
        "#,
    )
    .bind(username)
    .fetch_one(db)
    .await?;
    Ok(locked.0 > 0)
}

pub async fn record_login_failure(db: &SqlitePool, username: &str) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO login_attempts (username, failed_count, first_failed_at, locked_until)
        VALUES (?, 1, datetime('now'), NULL)
        ON CONFLICT(username) DO UPDATE SET
            failed_count = CASE
                WHEN first_failed_at < datetime('now', '-30 minutes') THEN 1
                ELSE failed_count + 1
            END,
            first_failed_at = CASE
                WHEN first_failed_at < datetime('now', '-30 minutes') THEN datetime('now')
                ELSE first_failed_at
            END,
            locked_until = CASE
                WHEN first_failed_at >= datetime('now', '-30 minutes') AND failed_count + 1 >= 10
                THEN datetime('now', '+5 minutes')
                ELSE locked_until
            END
        "#,
    )
    .bind(username)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn clear_login_failures(db: &SqlitePool, username: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM login_attempts WHERE username = ?")
        .bind(username)
        .execute(db)
        .await?;
    Ok(())
}

// ===== Stricter admin-only login lockout ================================
// Spec policy:
//   * 3 failures inside 15min → 1h lock (tier 1).
//   * 6 failures inside  1h   → 24h lock (tier 2).
//
// Decision is gated on the *DB role* of the username, not on
// password-success — we don't want a successful guess to reset the
// counter, and we don't want to leak via timing whether the username
// belongs to an admin.  Callers should call
// [`is_admin_username`] *before* any password verification to decide
// whether to apply the strict tier.

/// Is the username on file as an admin?  Used by the login handler to
/// decide whether the strict admin lockout applies.  Lookup is by the
/// already-normalised username string and ignores deleted rows.
pub async fn is_admin_username(db: &SqlitePool, username: &str) -> anyhow::Result<bool> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT role FROM users WHERE username = ? AND is_deleted = 0")
            .bind(username)
            .fetch_optional(db)
            .await?;
    // `as_ref()` borrows the inner tuple — single-element tuples
    // don't implement `Deref`, so `as_deref()` won't reach the
    // `String`.  Match on the &(String,) and compare the field.
    Ok(matches!(row.as_ref(), Some((role,)) if role == "admin"))
}

/// Is an admin lockout active for `username`?  Returns the later of
/// the two lockout expiries if either is currently in force.  Web
/// handlers and the CLI both call this; CLI uses it to display a
/// human-readable status during `user unban`.
pub async fn admin_login_locked_until(
    db: &SqlitePool,
    username: &str,
) -> anyhow::Result<Option<String>> {
    let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        r#"
        SELECT tier1_locked_until, tier2_locked_until
        FROM admin_login_attempts
        WHERE username = ?
        "#,
    )
    .bind(username)
    .fetch_optional(db)
    .await?;
    let Some((t1, t2)) = row else {
        return Ok(None);
    };
    // Pick the latest still-future expiry.
    let mut latest: Option<String> = None;
    for cand in [t1, t2].into_iter().flatten() {
        if is_future(db, &cand).await? {
            latest = match latest {
                Some(prev) if prev >= cand => Some(prev),
                _ => Some(cand),
            };
        }
    }
    Ok(latest)
}

async fn is_future(db: &SqlitePool, ts: &str) -> anyhow::Result<bool> {
    let row: (i64,) = sqlx::query_as("SELECT CASE WHEN ? > datetime('now') THEN 1 ELSE 0 END")
        .bind(ts)
        .fetch_one(db)
        .await?;
    Ok(row.0 != 0)
}

/// Quick true/false form of [`admin_login_locked_until`] for the hot
/// path inside the login handler.
pub async fn admin_login_locked(db: &SqlitePool, username: &str) -> anyhow::Result<bool> {
    Ok(admin_login_locked_until(db, username).await?.is_some())
}

/// Record an admin-login failure and (re)compute lock tiers.  We
/// count by absolute time windows: tier 1 considers the last 15
/// minutes, tier 2 considers the last hour.  Keeping the column-level
/// invariants in SQL (instead of fetching, branching in Rust, then
/// writing back) avoids a TOCTOU race when two failed attempts hit
/// the DB at once.
pub async fn record_admin_login_failure(db: &SqlitePool, username: &str) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO admin_login_attempts (username, failed_count, first_failed_at)
        VALUES (?, 1, datetime('now'))
        ON CONFLICT(username) DO UPDATE SET
            failed_count = CASE
                -- Past the 1h tier-2 window: full reset.
                WHEN first_failed_at < datetime('now', '-1 hour') THEN 1
                ELSE failed_count + 1
            END,
            first_failed_at = CASE
                WHEN first_failed_at < datetime('now', '-1 hour') THEN datetime('now')
                ELSE first_failed_at
            END,
            tier1_locked_until = CASE
                -- Reset tier-1 if the window has expired AND no fresh
                -- breach has happened.  Otherwise, raise the lock if
                -- we just crossed the 3-fail threshold inside 15min.
                WHEN failed_count + 1 >= 3
                     AND first_failed_at >= datetime('now', '-15 minutes')
                THEN datetime('now', '+1 hour')
                ELSE tier1_locked_until
            END,
            tier2_locked_until = CASE
                -- Tier-2 fires once the absolute count crosses 6 in
                -- an hour and stays in force for 24h.
                WHEN failed_count + 1 >= 6
                     AND first_failed_at >= datetime('now', '-1 hour')
                THEN datetime('now', '+24 hours')
                ELSE tier2_locked_until
            END
        "#,
    )
    .bind(username)
    .execute(db)
    .await?;
    Ok(())
}

/// Wipe admin-lockout counters on a successful admin login.  Note that
/// CLI `user unban` does the same thing so an operator can rescue an
/// admin that locked themselves out.
pub async fn clear_admin_login_failures(db: &SqlitePool, username: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM admin_login_attempts WHERE username = ?")
        .bind(username)
        .execute(db)
        .await?;
    Ok(())
}

// ===== Ban / mute helpers ==============================================

/// Is the user currently banned (login forbidden)?  Mutes don't
/// register here — they're checked separately at posting time.
pub async fn user_banned(db: &SqlitePool, user_id: i64) -> anyhow::Result<bool> {
    let row: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*) FROM user_bans
        WHERE user_id = ?
          AND is_mute = 0
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(row.0 > 0)
}

/// Is the user currently muted (cannot post)?  Banned users are also
/// effectively muted, since a banned user can't even log in.
pub async fn user_muted(db: &SqlitePool, user_id: i64) -> anyhow::Result<bool> {
    let row: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*) FROM user_bans
        WHERE user_id = ?
          AND is_mute = 1
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(row.0 > 0)
}

/// Snapshot of an active mute used to surface a friendly explanation
/// to the muted user when they try to post — and now also on their
/// /account page, where the muted user gets the full "why, who, until
/// when" breakdown.  We pick the most recent active mute on file —
/// the typical case is at most one anyway.
pub struct ActiveMute {
    /// `user_bans.id` of the active mute row.  Surfaced so callers
    /// (currently the account page; future CLI tooling) can correlate
    /// the explanation with the underlying audit trail without a
    /// second roundtrip.
    pub id: i64,
    pub reason: String,
    /// ISO timestamp at which the mute will lift.  `None` means the
    /// mute is permanent until manually cleared.
    pub expires_at: Option<String>,
    /// Free-form operator label captured at mute time.  Older rows may
    /// contain internal labels; callers must normalize this before
    /// rendering it to users.
    pub banned_by_label: String,
    /// When the mute was placed.  Useful as one half of "you can post
    /// again on <expires_at>" together with the duration shown above.
    pub created_at: String,
}

/// Snapshot of an active (login-blocking) ban, surfaced to the banned
/// user on the isolation page so they understand why they can't reach
/// the rest of the forum.  We deliberately don't expose this anywhere
/// else — the ban list is operator-only.
pub struct ActiveBan {
    /// `user_bans.id` — needed so the appeal form can attach a new
    /// `ban_appeals` row to the specific ban that's currently in
    /// force, even if the user has older expired bans on file.
    pub id: i64,
    pub reason: String,
    /// ISO timestamp at which the ban lifts.  `None` = permanent.
    pub expires_at: Option<String>,
    /// Free-form operator label captured at ban time.  Older rows may
    /// contain internal labels; callers must normalize this before
    /// rendering it to users.
    pub banned_by_label: String,
    /// When the ban was placed — useful context on the appeal page.
    pub created_at: String,
}

/// Fetch the active mute for `user_id`, if any.  Mirrors `user_muted`
/// but also returns the reason / expiry / issuer / created_at so
/// callers can render a real notice instead of a bare 403.
pub async fn active_mute_info(db: &SqlitePool, user_id: i64) -> anyhow::Result<Option<ActiveMute>> {
    let row: Option<(i64, String, Option<String>, String, String)> = sqlx::query_as(
        r#"
        SELECT id, reason, expires_at, banned_by_label, created_at
        FROM user_bans
        WHERE user_id = ?
          AND is_mute = 1
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        ORDER BY created_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(id, reason, expires_at, banned_by_label, created_at)| ActiveMute {
            id,
            reason,
            expires_at,
            banned_by_label,
            created_at,
        },
    ))
}

/// Fetch the active (login-blocking) ban for `user_id`, if any.
/// Mirrors `user_banned` but returns the reason / expiry / operator so
/// the ban-isolation page can render a real explanation instead of
/// silently locking the user out.
pub async fn active_ban_info(db: &SqlitePool, user_id: i64) -> anyhow::Result<Option<ActiveBan>> {
    let row: Option<(i64, String, Option<String>, String, String)> = sqlx::query_as(
        r#"
        SELECT id, reason, expires_at, banned_by_label, created_at
        FROM user_bans
        WHERE user_id = ?
          AND is_mute = 0
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        ORDER BY created_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(id, reason, expires_at, banned_by_label, created_at)| ActiveBan {
            id,
            reason,
            expires_at,
            banned_by_label,
            created_at,
        },
    ))
}

/// Does the user have any active ban or mute?  Cheaper one-shot for
/// the self-delete gate — if either is true, the user can't release
/// their username for re-registration.
pub async fn user_has_active_ban_or_mute(db: &SqlitePool, user_id: i64) -> anyhow::Result<bool> {
    let row: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*) FROM user_bans
        WHERE user_id = ?
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(row.0 > 0)
}

/// Is the *username* currently reserved by an active ban?
///
/// Two layers of defence:
///
///   * The `users.username` UNIQUE index already blocks re-use as
///     long as the original row exists and is named.  This handles
///     the common case where a banned user simply can't log in or
///     self-delete.
///   * `user_bans.banned_username` is the historical capture: even
///     if the original `users` row gets tombstoned (renamed to
///     `[deleted-N]`) somehow, an active ban entry on the original
///     name still blocks re-registration.
///
/// Comparison is case-insensitive to match the registration path.
pub async fn username_actively_banned(db: &SqlitePool, username: &str) -> anyhow::Result<bool> {
    let row: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*)
        FROM user_bans
        WHERE LOWER(banned_username) = LOWER(?)
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(username)
    .fetch_one(db)
    .await?;
    Ok(row.0 > 0)
}

// ===== Ban-appeal helpers ===============================================
//
// The /banned page exposes a one-channel form a banned user can use to
// petition an operator.  The submission policy is intentionally
// minimal: **exactly one appeal per ban, ever**.  Once the user has
// submitted one — accepted, rejected, acknowledged, or pending — the
// form disappears for the lifetime of that specific ban.  If a fresh
// ban is later placed on the same account, that's a new ban_id and
// gets its own one-shot.
//
// The single-attempt cap doubles as the spam guard: there is no way
// for a banned user to flood operators with submissions, no cooldown
// timer to game, no second chance after a rejection.  Operators who
// want to give a user another opportunity to plead can do that
// out-of-band (CLI access, contact channel they trust) without
// loosening the on-page form.
//
// Live on this module rather than in the request handler so the same
// rules can be reused by the CLI later (e.g. `forum-admin user
// appeals` to dump pending submissions).

/// Hard cap on subject + message length.  Subjects are tweet-sized;
/// messages are a few thousand characters — enough for a coherent
/// explanation without turning the table into a long-form mailbox.
pub const BAN_APPEAL_SUBJECT_MAX: usize = 120;
pub const BAN_APPEAL_MESSAGE_MAX: usize = 4_000;

/// Snapshot of the most recent appeal a user has submitted against
/// their currently-active ban.  Surfaced on the /banned page so the
/// user knows their submission was recorded and which status it's in.
pub struct BanAppealSummary {
    pub status: String,
    pub subject: String,
    pub message: String,
    pub created_at: String,
    pub reviewed_at: Option<String>,
}

/// Most recent appeal the user has filed against `ban_id`, if any.
/// We scope to the specific ban so once a previous ban expires and a
/// new one is placed, the user starts with a clean slate on the
/// /banned page rather than seeing the historical appeal.
pub async fn latest_ban_appeal(
    db: &SqlitePool,
    user_id: i64,
    ban_id: i64,
) -> anyhow::Result<Option<BanAppealSummary>> {
    let row: Option<(String, String, String, String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT status, subject, message, created_at, reviewed_at
        FROM ban_appeals
        WHERE user_id = ? AND ban_id = ?
        ORDER BY created_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(ban_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(status, subject, message, created_at, reviewed_at)| BanAppealSummary {
            status,
            subject,
            message,
            created_at,
            reviewed_at,
        },
    ))
}

/// Why a fresh appeal can't currently be submitted against this
/// specific ban.  Returned as a string so the caller can render it
/// directly to the user; `None` means "go ahead, submit".
///
/// The single rule we enforce: one appeal row per `(user_id, ban_id)`
/// pair, period.  Whether the previous attempt is still pending or
/// has already been rejected is irrelevant — the form is one-shot.
pub async fn ban_appeal_block_reason(
    db: &SqlitePool,
    user_id: i64,
    ban_id: i64,
) -> anyhow::Result<Option<String>> {
    let count: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*) FROM ban_appeals
        WHERE user_id = ? AND ban_id = ?
        "#,
    )
    .bind(user_id)
    .bind(ban_id)
    .fetch_one(db)
    .await?;
    if count.0 > 0 {
        return Ok(Some(
            "You have already submitted an appeal for this suspension. \
             Only one appeal is allowed per ban."
                .to_string(),
        ));
    }
    Ok(None)
}

/// Insert a new appeal row.  Caller is expected to have already
/// validated subject + message length and called
/// [`ban_appeal_block_reason`] to enforce the rate-limit policy.  The
/// helper still trims the inputs and clamps to the documented max,
/// belt-and-braces against a hand-crafted POST that bypasses the
/// HTML form's maxlength attribute.
pub async fn submit_ban_appeal(
    db: &SqlitePool,
    user_id: i64,
    ban_id: i64,
    subject: &str,
    message: &str,
) -> anyhow::Result<i64> {
    let subject: String = subject
        .trim()
        .chars()
        .take(BAN_APPEAL_SUBJECT_MAX)
        .collect();
    let message: String = message
        .trim()
        .chars()
        .take(BAN_APPEAL_MESSAGE_MAX)
        .collect();
    let id: (i64,) = sqlx::query_as(
        r#"
        INSERT INTO ban_appeals (ban_id, user_id, subject, message, status)
        VALUES (?, ?, ?, ?, 'pending')
        RETURNING id
        "#,
    )
    .bind(ban_id)
    .bind(user_id)
    .bind(&subject)
    .bind(&message)
    .fetch_one(db)
    .await?;
    Ok(id.0)
}
