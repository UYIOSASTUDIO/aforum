//! `forum-admin` — out-of-band administrative CLI.
//!
//! Operationally this is the **only** place certain destructive or
//! security-relevant actions can happen:
//!
//!   * Changing roles (`user promote` / `user moderator` /
//!     `user trusted` / `user demote`).
//!   * Resetting an admin's TOTP enrollment.
//!   * Verifying the audit log hash chain.
//!   * Toggling maintenance mode.
//!   * Permanent unbans.
//!
//! The web UI gives admins lightweight day-to-day moderation
//! (delete posts, ban a user, revoke a user's sessions), but
//! anything that could let an attacker escalate themselves to admin
//! — or hide their tracks — has to be done with shell access on the
//! host, by running this binary against the same SQLite file the
//! server uses.
//!
//! Every action records an audit row with `actor_kind='cli'` and a
//! generic `actor_label` of `admin`.

use std::{env, path::Path, process::ExitCode};

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use sqlx::SqlitePool;

use rust_forum::{
    AuditActor,
    admin::{
        canary_state, clear_canary, maintenance_state, set_canary, set_maintenance, set_user_role,
        user_id_by_name,
    },
    audit::{record_cli, verify_chain},
    auth::{
        admin_login_locked_until, clear_admin_login_failures, clear_login_failures,
        revoke_all_sessions,
    },
    boards::{
        create_board, delete_board, get_board_by_public_id, list_boards, next_board_public_id,
        normalize_board_input, update_board,
    },
    crypto::{hash_password, init_ciphers, random_token},
    db::{build_pool, migrate, seed_categories},
};

#[derive(Parser)]
#[command(
    name = "forum-admin",
    about = "Out-of-band admin CLI for the rust_forum server.",
    long_about = "Out-of-band admin CLI.  Reach the same SQLite the web server uses, \
                  but never speak HTTP.  Critical actions (role changes, totp-reset, \
                  audit verify, maintenance) only live here."
)]
struct Cli {
    /// Override `DATABASE_URL` from the environment / .env.
    #[arg(long, global = true)]
    database_url: Option<String>,

    /// Skip the audit-log entry for this invocation.  Reserved for
    /// dry-runs and read-only commands; mutating commands still
    /// audit themselves regardless of this flag.
    #[arg(long, global = true)]
    no_audit: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// User-account management.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Board/category management.
    Board {
        #[command(subcommand)]
        cmd: BoardCmd,
    },
    /// Audit-log operations.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Server-wide system actions.
    System {
        #[command(subcommand)]
        cmd: SystemCmd,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// List every user with role and lockout status.
    List,
    /// Promote a user to admin.
    Promote(NameArg),
    /// Set a user as moderator.
    Moderator(NameArg),
    /// Set a user as trusted.
    Trusted(NameArg),
    /// Demote an admin back to a regular member.
    Demote(NameArg),
    /// Reset a user's password — prints a fresh randomly-generated
    /// password to stdout exactly once.  Wipes their sessions.
    ResetPassword(NameArg),
    /// Clear a user's TOTP enrollment so they re-enroll on next
    /// login.  Wipes their sessions.
    TotpReset(NameArg),
    /// Set or rotate a moderator/admin operator secret. Prints the
    /// fresh secret exactly once and wipes their sessions.
    OperatorSecret(NameArg),
    /// Drop every active session for a user without changing
    /// anything else (account stays usable, just signed out
    /// everywhere).
    ForceLogout(NameArg),
    /// Lift any active ban *or* mute for this user, clear admin-
    /// login lockouts, and clear the regular login-attempts counter.
    /// This is the broad "let them back in" command — see `unmute`
    /// when you only want to remove a posting restriction without
    /// touching anything else.
    Unban(NameArg),
    /// Lift only the user's active mute(s) — leaves any full ban,
    /// admin-lockout counters, and login-attempt history alone.
    /// Useful when an operator wants to re-enable posting after a
    /// timeout without resetting the rest of the moderation state.
    Unmute(NameArg),
    /// Ban a user — block login + drop every session.  The
    /// username stays reserved (`user_bans.banned_username`) so
    /// nobody can re-register with the same name while the ban is
    /// active.  Pass `--days 0` (the default) for a permanent ban
    /// that has to be lifted with `user unban`.
    Ban(BanArgs),
    /// Mute a user — read access intact, posting blocked.  Login
    /// still works; the username stays reserved while the mute is
    /// active.
    Mute(BanArgs),
}

#[derive(Args)]
struct BanArgs {
    /// Username on the forum (case-insensitive).
    username: String,
    /// Reason recorded in `user_bans` and visible in the admin UI.
    #[arg(long, default_value = "")]
    reason: String,
    /// Duration in days; 0 = permanent until lifted.
    #[arg(long, default_value_t = 0)]
    days: i64,
}

#[derive(Subcommand)]
enum BoardCmd {
    /// List every board with slug, id, and thread counts.
    List,
    /// Create a board.
    Create(CreateBoardArgs),
    /// Update board fields by id.
    Update(UpdateBoardArgs),
    /// Delete a board and all its threads by id.
    Delete(BoardIdArg),
}

#[derive(Args)]
struct CreateBoardArgs {
    /// Display name.
    name: String,
    /// URL slug. Defaults to a generated slug from the name.
    #[arg(long)]
    slug: Option<String>,
    /// Short topic/description.
    #[arg(long)]
    description: String,
    /// Public board id. Defaults to the next id after the current max.
    #[arg(long)]
    id: Option<i64>,
}

#[derive(Args)]
struct UpdateBoardArgs {
    /// Board id.
    id: i64,
    /// New display name.
    #[arg(long)]
    name: Option<String>,
    /// New URL slug.
    #[arg(long)]
    slug: Option<String>,
    /// New topic/description.
    #[arg(long)]
    description: Option<String>,
    /// New public board id.
    #[arg(long)]
    new_id: Option<i64>,
}

#[derive(Args)]
struct BoardIdArg {
    /// Board id.
    id: i64,
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Print the most recent N audit entries.
    Dump {
        /// How many rows to show (newest first).
        #[arg(short, long, default_value_t = 50)]
        limit: i64,
    },
    /// Walk the hash chain front-to-back and report any mismatch.
    Verify,
}

#[derive(Subcommand)]
enum SystemCmd {
    /// Maintenance-mode flag (writes blocked, reads allowed).
    Maintenance {
        #[command(subcommand)]
        cmd: MaintenanceCmd,
    },
    /// Warrant-canary control — read, sign, or clear the canary
    /// statement printed on the public home page.
    Canary {
        #[command(subcommand)]
        cmd: CanaryCmd,
    },
    /// VACUUM the SQLite file (reclaim freed pages, rewrite zeroed
    /// rows out of the file).
    DbVacuum,
    /// Print row counts for the major tables.
    DbStats,
}

#[derive(Subcommand)]
enum MaintenanceCmd {
    /// Block writes and show the maintenance banner.
    Enable {
        /// Short operator-facing reason shown on the maintenance page.
        #[arg(long)]
        reason: Option<String>,
        /// Human-readable expected duration, e.g. "30 minutes".
        #[arg(long)]
        duration: Option<String>,
        /// Human-readable expected return time, e.g. "2026-05-06 22:00 UTC".
        #[arg(long)]
        eta: Option<String>,
    },
    /// Resume normal operation.
    Disable,
    /// Print the current maintenance flag.
    Status,
}

#[derive(Subcommand)]
enum CanaryCmd {
    /// Print the current canary signature time and message (or
    /// "(none)" if no canary has ever been signed).
    Status,
    /// Sign a fresh canary with `message`.  Stamps the signature
    /// with the current UTC time and replaces any previous one.
    Set {
        /// Free-form note that accompanies the signature (e.g. a
        /// recent block hash, a one-line statement).  Quote it on
        /// the shell so spaces survive argument splitting.
        message: String,
    },
    /// Remove the canary entirely.  The home-page block then
    /// renders a "no canary signed yet" placeholder.
    Clear,
}

#[derive(Args)]
struct NameArg {
    /// Username on the forum (case-insensitive).
    username: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = dotenvy::dotenv();

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err:#}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let database_url = cli
        .database_url
        .clone()
        .or_else(|| env::var("DATABASE_URL").ok())
        .unwrap_or_else(|| "sqlite://forum.db".to_string());

    init_ciphers().context("FORUM_DB_KEY missing or invalid")?;

    let db = build_pool(&database_url).await?;
    migrate(&db).await?;
    // Seed categories on a fresh DB so the CLI's first-time use
    // doesn't leave the forum in a half-bootstrapped state.
    seed_categories(&db).await?;

    let os_user = whoami_or_uid();

    match cli.command {
        Command::User { cmd } => run_user(&db, &os_user, cmd).await,
        Command::Board { cmd } => run_board(&db, &os_user, cmd).await,
        Command::Audit { cmd } => run_audit(&db, &os_user, cmd, cli.no_audit).await,
        Command::System { cmd } => run_system(&db, &os_user, cmd).await,
    }
}

fn whoami_or_uid() -> String {
    if let Ok(u) = env::var("USER")
        && !u.is_empty()
    {
        return u;
    }
    if let Ok(u) = env::var("LOGNAME")
        && !u.is_empty()
    {
        return u;
    }
    "<unknown>".to_string()
}

fn cli_actor(os_user: &str) -> AuditActor {
    AuditActor::Cli {
        os_user: os_user.to_string(),
    }
}

// ===== User commands ====================================================

async fn run_user(db: &SqlitePool, os_user: &str, cmd: UserCmd) -> anyhow::Result<()> {
    match cmd {
        UserCmd::List => list_users(db).await,
        UserCmd::Promote(NameArg { username }) => {
            change_role(db, os_user, &username, "admin").await
        }
        UserCmd::Moderator(NameArg { username }) => {
            change_role(db, os_user, &username, "moderator").await
        }
        UserCmd::Trusted(NameArg { username }) => {
            change_role(db, os_user, &username, "trusted").await
        }
        UserCmd::Demote(NameArg { username }) => {
            change_role(db, os_user, &username, "member").await
        }
        UserCmd::ResetPassword(NameArg { username }) => {
            reset_password(db, os_user, &username).await
        }
        UserCmd::TotpReset(NameArg { username }) => totp_reset(db, os_user, &username).await,
        UserCmd::OperatorSecret(NameArg { username }) => {
            operator_secret_reset(db, os_user, &username).await
        }
        UserCmd::ForceLogout(NameArg { username }) => force_logout(db, os_user, &username).await,
        UserCmd::Unban(NameArg { username }) => unban(db, os_user, &username).await,
        UserCmd::Unmute(NameArg { username }) => unmute(db, os_user, &username).await,
        UserCmd::Ban(args) => apply_ban(db, os_user, &args, false).await,
        UserCmd::Mute(args) => apply_ban(db, os_user, &args, true).await,
    }
}

async fn list_users(db: &SqlitePool) -> anyhow::Result<()> {
    let rows: Vec<(i64, String, String, i64, Option<String>)> = sqlx::query_as(
        r#"
        SELECT u.id, u.username, u.role, u.is_deleted, u.totp_enrolled_at
        FROM users u
        ORDER BY u.role DESC, u.username COLLATE NOCASE ASC
        "#,
    )
    .fetch_all(db)
    .await?;

    println!(
        "{:<6} {:<24} {:<10} {:<8} {:<22} {:<22}",
        "id", "username", "role", "deleted", "totp_enrolled", "admin_locked_until"
    );
    println!("{}", "-".repeat(100));

    for (id, username, role, is_deleted, totp) in rows {
        let totp_str = totp.unwrap_or_else(|| "-".to_string());
        let lock = admin_login_locked_until(db, &username)
            .await?
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<6} {:<24} {:<10} {:<8} {:<22} {:<22}",
            id,
            username,
            role,
            if is_deleted == 0 { "no" } else { "yes" },
            totp_str,
            lock,
        );
    }
    Ok(())
}

async fn change_role(
    db: &SqlitePool,
    os_user: &str,
    username: &str,
    new_role: &str,
) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;
    let changed = set_user_role(db, &cli_actor(os_user), user_id, new_role, true).await?;
    if changed {
        println!("user {username} (id {user_id}) is now {new_role}; sessions wiped.");
    } else {
        println!("user {username} (id {user_id}) was already {new_role}; sessions still wiped.");
    }
    // For admin / moderator promotions we must end the command in a
    // state where the user can actually perform staff actions.
    // Without an operator secret both staff login and step-up
    // confirm fail closed, which previously meant a fresh promotion
    // had to be followed by a second `user operator-secret` call
    // before the new admin could do anything.  We now provision the
    // secret in the same call so promotion is one-shot.  The
    // dedicated `user operator-secret` command is still useful for
    // rotating an existing secret without touching the role.
    if matches!(new_role, "admin" | "moderator") && !operator_secret_is_set(db, user_id).await? {
        provision_operator_secret(db, os_user, username, user_id, true).await?;
    }
    Ok(())
}

/// Generate a fresh operator secret, store its hash, wipe sessions,
/// clear staff lockout counters, write the audit row, and print the
/// secret exactly once on stdout.  Shared by the initial-provision
/// path inside `change_role` and the explicit `user operator-secret`
/// rotation command.  `is_initial` only changes the wording and the
/// audit `action` so the log distinguishes a first issue from a
/// later rotation.
async fn provision_operator_secret(
    db: &SqlitePool,
    os_user: &str,
    username: &str,
    user_id: i64,
    is_initial: bool,
) -> anyhow::Result<()> {
    let secret = random_token();
    let hash = hash_password(&secret)?;
    sqlx::query("UPDATE users SET operator_secret_hash = ? WHERE id = ?")
        .bind(&hash)
        .bind(user_id)
        .execute(db)
        .await?;
    revoke_all_sessions(db, user_id).await?;
    clear_admin_login_failures(db, username).await?;
    let action = if is_initial {
        "user-operator-secret-init"
    } else {
        "user-operator-secret-reset"
    };
    record_cli(db, os_user, action, "user", Some(user_id)).await?;

    let verb = if is_initial { "issued" } else { "reset" };
    println!("operator secret {verb} for {username} (id {user_id}).");
    println!("fresh operator secret (single-use display, write it down NOW):");
    println!("    {secret}");
    println!("sessions wiped, staff lockouts cleared.");
    Ok(())
}

async fn operator_secret_is_set(db: &SqlitePool, user_id: i64) -> anyhow::Result<bool> {
    // Decode the column as `Option<String>`: a fresh member or a
    // user who was just demoted has `operator_secret_hash` NULL,
    // and decoding that into a plain `String` would error rather
    // than reporting "not set".  The outer `Option` distinguishes
    // "no row" from "row with NULL column".
    let row: Option<Option<String>> = sqlx::query_scalar(
        "SELECT operator_secret_hash FROM users WHERE id = ? AND is_deleted = 0",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(matches!(row, Some(Some(value)) if !value.is_empty()))
}

async fn operator_secret_reset(
    db: &SqlitePool,
    os_user: &str,
    username: &str,
) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = ? AND is_deleted = 0")
        .bind(user_id)
        .fetch_one(db)
        .await?;
    if !matches!(role.as_str(), "admin" | "moderator") {
        anyhow::bail!("operator secrets are only valid for moderator/admin accounts");
    }
    let is_initial = !operator_secret_is_set(db, user_id).await?;
    provision_operator_secret(db, os_user, username, user_id, is_initial).await
}

async fn reset_password(db: &SqlitePool, os_user: &str, username: &str) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;
    // 24-character random token from our existing CSPRNG; user is
    // expected to immediately change it after first login.
    let new_password = random_token().chars().take(24).collect::<String>();
    let hash = hash_password(&new_password)?;
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(&hash)
        .bind(user_id)
        .execute(db)
        .await?;
    revoke_all_sessions(db, user_id).await?;
    clear_login_failures(db, username).await?;
    clear_admin_login_failures(db, username).await?;
    record_cli(db, os_user, "user-password-reset", "user", Some(user_id)).await?;

    println!("password reset for {username} (id {user_id}).");
    println!("temporary password (single-use, write it down NOW):");
    println!("    {new_password}");
    println!("sessions wiped, lockouts cleared.");
    Ok(())
}

async fn totp_reset(db: &SqlitePool, os_user: &str, username: &str) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;
    sqlx::query("UPDATE users SET totp_secret_enc = NULL, totp_enrolled_at = NULL WHERE id = ?")
        .bind(user_id)
        .execute(db)
        .await?;
    revoke_all_sessions(db, user_id).await?;
    record_cli(db, os_user, "user-totp-reset", "user", Some(user_id)).await?;
    println!(
        "TOTP enrollment cleared for {username} (id {user_id}); they'll be forced to re-enroll on next login."
    );
    Ok(())
}

async fn force_logout(db: &SqlitePool, os_user: &str, username: &str) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;
    let dropped = revoke_all_sessions(db, user_id).await?;
    record_cli(db, os_user, "user-force-logout", "user", Some(user_id)).await?;
    println!("dropped {dropped} sessions for {username} (id {user_id}).");
    Ok(())
}

async fn apply_ban(
    db: &SqlitePool,
    os_user: &str,
    args: &BanArgs,
    is_mute: bool,
) -> anyhow::Result<()> {
    let user_id = require_user(db, &args.username).await?;

    // Snapshot the username at ban time so the registration gate can
    // refuse re-use of the name even if the row gets tombstoned.
    let username_row: (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(db)
        .await?;

    let reason: String = args.reason.chars().take(200).collect();
    let days = args.days.clamp(0, 36_500);
    let expires_clause = if days > 0 {
        format!("datetime('now', '+{days} days')")
    } else {
        "NULL".to_string()
    };

    let sql = format!(
        r#"
        INSERT INTO user_bans
            (user_id, banned_username, banned_by_user_id, banned_by_label,
             reason, is_mute, expires_at)
        VALUES (?, ?, NULL, ?, ?, ?, {expires_clause})
        "#,
    );
    sqlx::query(&sql)
        .bind(user_id)
        .bind(&username_row.0)
        .bind("admin")
        .bind(&reason)
        .bind(if is_mute { 1_i64 } else { 0 })
        .execute(db)
        .await?;

    if !is_mute {
        // Full ban: drop sessions immediately so an authenticated
        // page can't keep working until the next idle tick.
        revoke_all_sessions(db, user_id).await?;
    }

    let action = if is_mute { "user-mute" } else { "user-ban" };
    record_cli(db, os_user, action, "user", Some(user_id)).await?;

    let scope = if is_mute { "muted" } else { "banned" };
    let duration = if days > 0 {
        format!("{days} day(s)")
    } else {
        "permanent (until manually lifted)".to_string()
    };
    println!(
        "user {} (id {}) {} for {}; username reserved while ban is active.",
        args.username, user_id, scope, duration,
    );
    if !reason.is_empty() {
        println!("reason: {reason}");
    }
    if !is_mute {
        println!("sessions dropped.");
    }
    Ok(())
}

async fn unban(db: &SqlitePool, os_user: &str, username: &str) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;

    let now = sqlx::query("UPDATE user_bans SET expires_at = datetime('now') WHERE user_id = ? AND (expires_at IS NULL OR expires_at > datetime('now'))")
        .bind(user_id)
        .execute(db)
        .await?
        .rows_affected();

    clear_login_failures(db, username).await?;
    clear_admin_login_failures(db, username).await?;
    record_cli(db, os_user, "user-unban", "user", Some(user_id)).await?;
    println!(
        "cleared {now} active ban(s) and reset lockout counters for {username} (id {user_id})."
    );
    Ok(())
}

/// Lift just the user's active mute(s).  We deliberately filter on
/// `is_mute = 1` so this command leaves login-blocking bans untouched
/// — an operator who wants to clear everything should run `user
/// unban` instead.  Login-attempts and admin-lockout counters are
/// also intentionally untouched: a mute never put them there.
async fn unmute(db: &SqlitePool, os_user: &str, username: &str) -> anyhow::Result<()> {
    let user_id = require_user(db, username).await?;

    let lifted = sqlx::query(
        r#"
        UPDATE user_bans
        SET expires_at = datetime('now')
        WHERE user_id = ?
          AND is_mute = 1
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .execute(db)
    .await?
    .rows_affected();

    record_cli(db, os_user, "user-unmute", "user", Some(user_id)).await?;
    if lifted == 0 {
        println!("{username} (id {user_id}) has no active mute; nothing changed.");
    } else {
        println!(
            "lifted {lifted} active mute(s) for {username} (id {user_id}); \
             any active ban remains in place."
        );
    }
    Ok(())
}

async fn require_user(db: &SqlitePool, username: &str) -> anyhow::Result<i64> {
    user_id_by_name(db, username)
        .await?
        .with_context(|| format!("no user named {username:?} (or deleted)"))
}

// ===== Board commands ===================================================

async fn run_board(db: &SqlitePool, os_user: &str, cmd: BoardCmd) -> anyhow::Result<()> {
    match cmd {
        BoardCmd::List => list_board_rows(db).await,
        BoardCmd::Create(args) => create_board_cli(db, os_user, args).await,
        BoardCmd::Update(args) => update_board_cli(db, os_user, args).await,
        BoardCmd::Delete(BoardIdArg { id }) => delete_board_cli(db, os_user, id).await,
    }
}

async fn list_board_rows(db: &SqlitePool) -> anyhow::Result<()> {
    let rows = list_boards(db).await?;
    println!(
        "{:<6} {:<24} {:<24} {:<8} {:<8} description",
        "id", "name", "slug", "active", "total"
    );
    println!("{}", "-".repeat(100));
    for board in rows {
        println!(
            "{:<6} {:<24} {:<24} {:<8} {:<8} {}",
            board.id,
            board.name,
            board.slug,
            board.active_thread_count,
            board.total_thread_count,
            board.description,
        );
    }
    Ok(())
}

async fn create_board_cli(
    db: &SqlitePool,
    os_user: &str,
    args: CreateBoardArgs,
) -> anyhow::Result<()> {
    let public_id = match args.id {
        Some(id) => id,
        None => next_board_public_id(db).await?,
    };
    let input = normalize_board_input(
        &args.name,
        args.slug.as_deref(),
        &args.description,
        public_id,
    )?;
    let board_id = create_board(db, input).await?;
    record_cli(db, os_user, "board-create", "board", Some(board_id)).await?;
    println!("created board id {public_id}.");
    Ok(())
}

async fn update_board_cli(
    db: &SqlitePool,
    os_user: &str,
    args: UpdateBoardArgs,
) -> anyhow::Result<()> {
    let current = get_board_by_public_id(db, args.id)
        .await?
        .with_context(|| format!("unknown board id {}", args.id))?;
    let name = args.name.unwrap_or(current.name);
    let slug = args.slug.unwrap_or(current.slug);
    let description = args.description.unwrap_or(current.description);
    let public_id = args.new_id.unwrap_or(current.id);
    let db_id = current.db_id;
    let input = normalize_board_input(&name, Some(&slug), &description, public_id)?;
    update_board(db, db_id, input).await?;
    record_cli(db, os_user, "board-update", "board", Some(db_id)).await?;
    println!("updated board id {public_id}.");
    Ok(())
}

async fn delete_board_cli(db: &SqlitePool, os_user: &str, public_id: i64) -> anyhow::Result<()> {
    let current = get_board_by_public_id(db, public_id)
        .await?
        .with_context(|| format!("unknown board id {public_id}"))?;
    let paths = delete_board(db, current.db_id).await?;
    cleanup_deleted_uploads(paths);
    record_cli(db, os_user, "board-delete", "board", Some(current.db_id)).await?;
    println!("deleted board id {public_id}.");
    Ok(())
}

fn cleanup_deleted_uploads(paths: Vec<String>) {
    let upload_dir = env::var("FORUM_UPLOAD_DIR").unwrap_or_else(|_| "uploads".to_string());
    for path in paths {
        let Some(filename) = upload_filename(&path) else {
            continue;
        };
        let _ = std::fs::remove_file(Path::new(&upload_dir).join(filename));
    }
}

fn upload_filename(path: &str) -> Option<&str> {
    let filename = path.strip_prefix("/uploads/")?;
    if filename.contains('/') || filename.contains('\\') || filename.starts_with('.') {
        return None;
    }
    Some(filename)
}

// ===== Audit commands ===================================================

type AuditDumpRow = (
    i64,
    Option<i64>,
    String,
    String,
    String,
    String,
    Option<i64>,
    i64,
    String,
);

async fn run_audit(
    db: &SqlitePool,
    os_user: &str,
    cmd: AuditCmd,
    no_audit: bool,
) -> anyhow::Result<()> {
    match cmd {
        AuditCmd::Dump { limit } => {
            let limit = limit.clamp(1, 5000);
            let rows: Vec<AuditDumpRow> = sqlx::query_as(
                r#"
                SELECT id, actor_user_id, actor_kind, actor_label, action, target_type,
                       target_id, step_up, created_at
                FROM audit_log
                ORDER BY id DESC
                LIMIT ?
                "#,
            )
            .bind(limit)
            .fetch_all(db)
            .await?;

            println!(
                "{:<6} {:<20} {:<8} {:<22} {:<24} {:<14} {:<10} {:<6}",
                "id", "when", "kind", "actor", "action", "target", "tid", "stepup"
            );
            println!("{}", "-".repeat(120));
            for (id, _uid, kind, label, action, ttype, tid, step_up, ts) in rows {
                let actor = if kind == "cli" {
                    "admin"
                } else {
                    label.as_str()
                };
                let target = if let Some(t) = tid {
                    format!("{ttype}#{t}")
                } else {
                    ttype.clone()
                };
                println!(
                    "{:<6} {:<20} {:<8} {:<22} {:<24} {:<14} {:<10} {:<6}",
                    id,
                    ts,
                    kind,
                    actor,
                    action,
                    target,
                    "",
                    if step_up != 0 { "yes" } else { "no" },
                );
            }
        }
        AuditCmd::Verify => {
            let report = verify_chain(db).await?;
            if report.ok {
                println!("audit verify: {}", report.message);
            } else {
                println!(
                    "audit verify: FAILED — first bad row id {:?}: {}",
                    report.first_bad_id, report.message
                );
                anyhow::bail!("audit chain mismatch");
            }
        }
    }
    if !no_audit {
        record_cli(db, os_user, "audit-cli-access", "audit_log", None).await?;
    }
    Ok(())
}

// ===== System commands ==================================================

async fn run_system(db: &SqlitePool, os_user: &str, cmd: SystemCmd) -> anyhow::Result<()> {
    match cmd {
        SystemCmd::Maintenance { cmd } => match cmd {
            MaintenanceCmd::Enable {
                reason,
                duration,
                eta,
            } => {
                set_maintenance(
                    db,
                    true,
                    reason.as_deref(),
                    duration.as_deref(),
                    eta.as_deref(),
                )
                .await?;
                record_cli(db, os_user, "maintenance-enable", "system", None).await?;
                println!("maintenance mode: ENABLED. All existing sessions were revoked.");
            }
            MaintenanceCmd::Disable => {
                set_maintenance(db, false, None, None, None).await?;
                record_cli(db, os_user, "maintenance-disable", "system", None).await?;
                println!("maintenance mode: disabled.");
            }
            MaintenanceCmd::Status => {
                let state = maintenance_state(db).await?;
                println!(
                    "maintenance mode: {}",
                    if state.enabled { "ENABLED" } else { "off" }
                );
                if let Some(reason) = state.reason {
                    println!("reason          : {reason}");
                }
                if let Some(duration) = state.duration {
                    println!("duration        : {duration}");
                }
                if let Some(eta) = state.eta {
                    println!("available again: {eta}");
                }
            }
        },
        SystemCmd::Canary { cmd } => match cmd {
            CanaryCmd::Status => {
                let (signed_at, message) = canary_state(db).await?;
                match (signed_at, message) {
                    (Some(ts), Some(msg)) => {
                        println!("canary signed at: {ts}");
                        println!("canary message : {msg}");
                    }
                    (Some(ts), None) => {
                        println!("canary signed at: {ts}");
                        println!("canary message : (none)");
                    }
                    _ => println!("canary: (none)"),
                }
            }
            CanaryCmd::Set { message } => {
                if message.trim().is_empty() {
                    anyhow::bail!("canary message must not be empty");
                }
                set_canary(db, &message).await?;
                record_cli(db, os_user, "canary-set", "system", None).await?;
                println!("canary signed.");
            }
            CanaryCmd::Clear => {
                clear_canary(db).await?;
                record_cli(db, os_user, "canary-clear", "system", None).await?;
                println!("canary cleared.");
            }
        },
        SystemCmd::DbVacuum => {
            sqlx::query("VACUUM").execute(db).await?;
            record_cli(db, os_user, "db-vacuum", "system", None).await?;
            println!("VACUUM complete.");
        }
        SystemCmd::DbStats => {
            for (label, sql) in [
                ("users", "SELECT COUNT(*) FROM users WHERE is_deleted = 0"),
                (
                    "admins",
                    "SELECT COUNT(*) FROM users WHERE role='admin' AND is_deleted = 0",
                ),
                ("sessions", "SELECT COUNT(*) FROM sessions"),
                (
                    "threads",
                    "SELECT COUNT(*) FROM threads WHERE is_deleted = 0",
                ),
                ("posts", "SELECT COUNT(*) FROM posts WHERE is_deleted = 0"),
                ("audit_rows", "SELECT COUNT(*) FROM audit_log"),
                (
                    "active_bans",
                    "SELECT COUNT(*) FROM user_bans WHERE (expires_at IS NULL OR expires_at > datetime('now'))",
                ),
            ] {
                let (count,): (i64,) = sqlx::query_as(sql).fetch_one(db).await?;
                println!("{label:<14} {count}");
            }
        }
    }
    Ok(())
}
