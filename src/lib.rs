//! Shared library for the rust_forum web server **and** the
//! `forum-admin` CLI binary.
//!
//! The web server (`src/main.rs`) keeps the request handlers, askama
//! templates, and route table local — those are HTTP-shaped concerns
//! that the CLI has no business with.  Everything below is the
//! security-critical core that both binaries need to agree on:
//!
//! * Database pool + schema migrations (`db`).
//! * Body-at-rest encryption and the TOTP-secret cipher (`crypto`).
//! * Sessions, login lockout, role-aware session expiry (`auth`).
//! * The append-only audit log with hash-chain support (`audit`).
//! * RFC 6238 TOTP (`totp`).
//! * Admin bootstrap from `FORUM_ADMIN_USERNAME` (`admin::bootstrap`).
//!
//! Putting these in a library means the CLI cannot drift away from
//! the server's truth — both binaries compile against the same
//! migration code, the same `audit()` insertion, the same crypto
//! parameters.

pub mod admin;
pub mod audit;
pub mod auth;
pub mod boards;
pub mod crypto;
pub mod db;
pub mod totp;

/// Cookie name used by the web session.  Re-exported here because the
/// CLI's `force-logout` command deletes session rows and we want a
/// single source of truth for the cookie identifier.
pub const SESSION_COOKIE: &str = "forum_session";

/// Process-wide actor identifier embedded in audit rows.  The web
/// server fills this in with the authenticated user (`web:<uid>`); the
/// CLI is recorded as a generic operator so OS-level usernames are not
/// exposed through audit views or moderation notices.
#[derive(Debug, Clone)]
pub enum AuditActor {
    /// HTTP request, authenticated user with the given DB id.
    Web { user_id: i64 },
    /// CLI invocation; carries the OS-level username internally only
    /// so command code can still receive the process user without
    /// storing or displaying it.
    Cli { os_user: String },
    /// System-level event (boot-time bootstrap, scheduled cleanup).
    System,
}

impl AuditActor {
    /// Short kind tag stored in `audit_log.actor_kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Web { .. } => "web",
            Self::Cli { .. } => "cli",
            Self::System => "system",
        }
    }

    /// Human-readable label written into `audit_log.actor_label`.
    /// CLI actors intentionally use a generic label so the OS user
    /// never leaves the process boundary.
    pub fn label(&self) -> String {
        match self {
            Self::Web { user_id } => format!("uid:{user_id}"),
            Self::Cli { .. } => "admin".to_string(),
            Self::System => "system".to_string(),
        }
    }

    /// FK into `users.id` for web actors; `None` for CLI/system since
    /// neither has a forum account.  CLI rows still need to satisfy
    /// the FK constraint, so the migration relaxes `actor_user_id` to
    /// nullable.
    pub fn user_id(&self) -> Option<i64> {
        match self {
            Self::Web { user_id } => Some(*user_id),
            _ => None,
        }
    }
}
