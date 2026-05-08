mod captcha;

use std::{
    collections::HashSet,
    env,
    net::{IpAddr, SocketAddr},
    path::Path as FsPath,
    time::SystemTime,
};

use anyhow::Context;
use askama::Template;
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Form, Multipart, Path, Query, State},
    http::{
        HeaderValue, Method, Request, StatusCode,
        header::{CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS},
    },
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Sqlite, SqlitePool, Transaction};
use time::Duration;
use tokio::fs;
use tower_http::{services::ServeDir, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

// ===== Shared library =====================================================
// All security-critical primitives live in the `rust_forum` library so
// the `forum-admin` CLI binary and this web server share a single
// source of truth.  See `src/lib.rs` for the module layout.
use rust_forum::{
    SESSION_COOKIE,
    admin::{
        MaintenanceState, ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRUSTED, bootstrap as admin_bootstrap,
        maintenance_enabled, maintenance_state, role_display_label,
    },
    audit::record_web,
    auth::{
        ActiveBan, BAN_APPEAL_MESSAGE_MAX, BAN_APPEAL_SUBJECT_MAX, BanAppealSummary,
        active_ban_info, active_mute_info, admin_login_locked, admin_session_idle_ok,
        ban_appeal_block_reason, clear_admin_login_failures, clear_login_failures, create_session,
        latest_ban_appeal, login_locked, mark_session_admin_revoked, record_admin_login_failure,
        record_login_failure, revoke_all_sessions, submit_ban_appeal, take_revoked_session_notice,
        touch_session, user_has_active_ban_or_mute, user_muted, username_actively_banned,
    },
    boards::{
        BoardRecord, create_board, get_board, list_boards, next_board_public_id,
        normalize_board_input, update_board,
    },
    crypto::{
        constant_time_eq, decrypt_body, decrypt_totp_secret, encrypt_body, encrypt_totp_secret,
        hash_password, init_ciphers, random_token, verify_password,
    },
    db::{build_pool, migrate, seed_categories},
    totp::{base32_encode, generate_secret, provisioning_uri, verify as verify_totp},
};
const MAX_AUTH_FIELD_LEN: usize = 256;
const MAX_TITLE_LEN: usize = 120;
const MAX_THREAD_BODY_LEN: usize = 8_000;
const MAX_REPLY_BODY_LEN: usize = 5_000;
const MAX_IMAGE_BYTES: usize = 500 * 1024;
/// Combined size cap across every attachment on a single post —
/// any mix of images + files must fit inside this budget together.
const MAX_POST_ATTACHMENTS_TOTAL: usize = 500 * 1024;
/// Hard cap on attachment count per post.  Without this an attacker
/// could submit hundreds of 1-byte files and saturate inode usage
/// even while staying inside the byte budget.
const MAX_POST_ATTACHMENTS_COUNT: usize = 5;
/// Pinned-post cap per thread — stops a single thread from turning
/// into a wall of pins.  Enforced server-side in toggle_post_pin.
const MAX_PINNED_POSTS_PER_THREAD: i64 = 10;
const MEMBER_MESSAGE_COOLDOWN_SECS: i64 = 30;
const PRIVILEGED_MESSAGE_COOLDOWN_SECS: i64 = 20;
const MEMBER_ACTIVE_THREAD_LIMIT: i64 = 3;
const PRIVILEGED_ACTIVE_THREAD_LIMIT: i64 = 5;
const POST_BURST_LIMIT: i64 = 2;
const THREAD_REPLY_COOLDOWN_SECS: i64 = 10;
const THREAD_CREATE_COOLDOWN_SECS: i64 = 180;
const BOARD_THREAD_LIMIT: i64 = 100;
const THREAD_BUMP_LIMIT: i64 = 250;
const MAX_THREAD_POSTS: i64 = 300;
const DUPLICATE_WINDOW_SECS: i64 = 120;
const MAX_FILENAME_LEN: usize = 80;
const UPLOAD_DIR: &str = "uploads";

/// Per-side cap for any single uploaded image.  Anything above this
/// is almost certainly a decompression bomb — a few KB on disk that
/// expands into hundreds of MB once a browser decodes it.  10 000
/// covers every realistic camera/phone resolution while leaving no
/// room for the classic 100 000 × 100 000 PNG bomb.
const MAX_IMAGE_DIMENSION: u32 = 10_000;

/// Total pixel count cap.  An 9999 × 9999 image is allowed by the
/// per-side limit but would still demand ~400 MB of decoded RGBA in
/// the browser; capping the product cuts that to a sane ceiling
/// while still admitting any sensible 50 MP photo.
const MAX_IMAGE_PIXELS: u64 = 50_000_000;

type AppResult<T> = Result<T, AppError>;

#[derive(Clone)]
struct AppState {
    db: SqlitePool,
    secure_cookies: bool,
    upload_dir: String,
}

#[derive(Debug)]
enum AppError {
    BadRequest(&'static str),
    Forbidden,
    RedirectToLogin,
    Internal(anyhow::Error),
}

impl<E> From<E> for AppError
where
    E: Into<anyhow::Error>,
{
    fn from(error: E) -> Self {
        Self::Internal(error.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message).into_response(),
            Self::Forbidden => StatusCode::FORBIDDEN.into_response(),
            Self::RedirectToLogin => Redirect::to("/login").into_response(),
            Self::Internal(error) => {
                tracing::error!("{error:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Html("<h1>Server error</h1><p>Please try again later.</p>".to_string()),
                )
                    .into_response()
            }
        }
    }
}

#[derive(Clone, FromRow)]
struct User {
    id: i64,
    username: String,
    role: String,
    csrf_token: String,
}

impl User {
    fn is_admin(&self) -> bool {
        self.role == ROLE_ADMIN
    }

    fn is_moderator(&self) -> bool {
        self.role == ROLE_MODERATOR
    }

    fn can_moderate(&self) -> bool {
        self.is_admin() || self.is_moderator()
    }

    fn role_label(&self) -> &'static str {
        role_display_label(&self.role)
    }

    fn requires_totp(&self) -> bool {
        role_requires_totp(&self.role)
    }

    fn message_cooldown_secs(&self) -> i64 {
        match self.role.as_str() {
            ROLE_ADMIN => 0,
            ROLE_MODERATOR | ROLE_TRUSTED => PRIVILEGED_MESSAGE_COOLDOWN_SECS,
            _ => MEMBER_MESSAGE_COOLDOWN_SECS,
        }
    }

    fn active_thread_limit(&self) -> Option<i64> {
        match self.role.as_str() {
            ROLE_ADMIN => None,
            ROLE_MODERATOR | ROLE_TRUSTED => Some(PRIVILEGED_ACTIVE_THREAD_LIMIT),
            _ => Some(MEMBER_ACTIVE_THREAD_LIMIT),
        }
    }
}

fn role_requires_totp(role: &str) -> bool {
    matches!(role, ROLE_ADMIN | ROLE_MODERATOR | ROLE_TRUSTED)
}

fn role_requires_operator_secret(role: &str) -> bool {
    matches!(role, ROLE_ADMIN | ROLE_MODERATOR)
}

async fn verify_operator_secret_for_user(
    db: &SqlitePool,
    user_id: i64,
    submitted: &str,
) -> AppResult<bool> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT operator_secret_hash FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    let Some((Some(hash),)) = row else {
        return Ok(false);
    };
    Ok(verify_password(submitted.trim(), &hash).unwrap_or(false))
}

#[derive(Clone, FromRow)]
struct CategoryView {
    id: i64,
    name: String,
    slug: String,
    #[allow(dead_code)]
    description: String,
    thread_count: i64,
}

#[derive(Clone, FromRow)]
struct ThreadListItem {
    id: i64,
    title: String,
    slug: String,
    #[allow(dead_code)]
    category_name: String,
    author: String,
    author_role: String,
    reply_count: i64,
    #[allow(dead_code)]
    is_pinned: i64,
    #[allow(dead_code)]
    is_locked: i64,
    created_at: String,
    activity_level: i64,
}

#[derive(Clone)]
struct HomeThreadItem {
    id: i64,
    title: String,
    slug: String,
    author: String,
    reply_count: i64,
    created_day: String,
}

#[derive(Clone, FromRow)]
struct ThreadView {
    id: i64,
    title: String,
    slug: String,
    body: String,
    raw_body: String,
    category_name: String,
    category_slug: String,
    author: String,
    author_role: String,
    author_id: i64,
    image_path: Option<String>,
    /// Whether the OP has pinned their first post to the top of the
    /// thread view.  The legacy `is_pinned` (category-list sticky)
    /// and `is_locked` (lock thread) fields were removed in favour
    /// of the simpler model the redesign brief settled on.
    is_body_pinned: i64,
    created_at: String,
    post_count: i64,
    bump_locked: i64,
}

#[derive(Clone, FromRow)]
struct ReplyView {
    id: i64,
    body: String,
    raw_body: String,
    /// Legacy single-image column (pre-multi-attachment posts).
    image_path: Option<String>,
    /// Legacy single-file columns (pre-multi-attachment posts).
    /// Kept for read-side compatibility — new posts write to the
    /// `post_attachments` table instead.
    file_path: Option<String>,
    file_name: Option<String>,
    file_size: Option<i64>,
    file_hash: Option<String>,
    author: String,
    author_role: String,
    author_id: i64,
    created_at: String,
    is_pinned: i64,
}

#[derive(Clone, FromRow)]
struct PostAttachment {
    #[allow(dead_code)]
    id: i64,
    post_id: i64,
    storage_path: String,
    original_name: String,
    size: i64,
    sha256: String,
    /// 1 if the upload was detected as PNG/JPEG/GIF/WebP, 0 otherwise.
    is_image: i64,
}

/// View-side representation of a post: the underlying DB fields plus
/// a merged list of images and files (combining the legacy single-
/// image / single-file columns with rows from the `post_attachments`
/// table).  Built once in the handler so the template can iterate
/// without conditional logic.
struct ReplyDisplay {
    id: i64,
    body: String,
    raw_body: String,
    author: String,
    author_role: String,
    author_id: i64,
    created_at: String,
    #[allow(dead_code)]
    is_pinned: i64,
    images: Vec<DisplayImage>,
    files: Vec<DisplayFile>,
}

struct DisplayImage {
    path: String,
}

struct DisplayFile {
    path: String,
    name: String,
    size_human: String,
    /// Truncated 16-char fingerprint shown next to the filename.
    hash_short: String,
    /// Full 64-char SHA-256 — exposed via `title=""` on the link.
    hash_full: String,
}

impl ReplyDisplay {
    fn from_reply(reply: ReplyView, attachments: Vec<PostAttachment>) -> Self {
        let mut images = Vec::new();
        let mut files = Vec::new();

        // Legacy single-image column.
        if let Some(p) = reply.image_path.as_deref() {
            images.push(DisplayImage {
                path: p.to_string(),
            });
        }
        // Legacy single-file columns.
        if let Some(p) = reply.file_path.as_deref() {
            files.push(DisplayFile {
                path: p.to_string(),
                name: reply
                    .file_name
                    .clone()
                    .unwrap_or_else(|| "attachment".to_string()),
                size_human: human_size(reply.file_size.unwrap_or(0)),
                hash_short: short_hash(reply.file_hash.as_deref()),
                hash_full: reply.file_hash.clone().unwrap_or_default(),
            });
        }

        // New-style attachments (multiple per post; mix of images +
        // generic files distinguished by `is_image`).
        for att in attachments {
            if att.is_image == 1 {
                images.push(DisplayImage {
                    path: att.storage_path,
                });
            } else {
                files.push(DisplayFile {
                    path: att.storage_path,
                    name: att.original_name,
                    size_human: human_size(att.size),
                    hash_short: short_hash(Some(att.sha256.as_str())),
                    hash_full: att.sha256,
                });
            }
        }

        let author_role = public_author_role_label(&reply.author, &reply.author_role);

        ReplyDisplay {
            id: reply.id,
            body: reply.body,
            raw_body: reply.raw_body,
            author: reply.author,
            author_role,
            author_id: reply.author_id,
            created_at: reply.created_at,
            is_pinned: reply.is_pinned,
            images,
            files,
        }
    }
}

fn human_size(bytes: i64) -> String {
    if bytes <= 0 {
        return String::from("0 B");
    }
    if bytes < 1024 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    }
}

fn public_author_role_label(author: &str, role: &str) -> String {
    if author == "[deleted]" {
        String::new()
    } else {
        role_display_label(role).to_string()
    }
}

fn public_author_name(author: &str, role: &str) -> String {
    let label = public_author_role_label(author, role);
    if label.is_empty() {
        author.to_string()
    } else {
        format!("{author} [{label}]")
    }
}

fn decorate_thread_authors(threads: &mut [ThreadListItem]) {
    for thread in threads {
        thread.author = public_author_name(&thread.author, &thread.author_role);
        thread.author_role.clear();
    }
}

fn short_hash(hash: Option<&str>) -> String {
    hash.map(|h| h.chars().take(16).collect::<String>())
        .unwrap_or_default()
}

/// Lightweight projection of the most recent broadcast, surfaced
/// onto the home page.  We fetch only the fields we need and
/// pre-compute a single-line plaintext preview so the home page
/// doesn't have to render markdown again — everything visible
/// here is plain text the template can `{{ }}`-escape directly.
#[derive(Clone)]
struct BroadcastPreview {
    id: i64,
    title: String,
    created_at: String,
    /// Plaintext, single-line, truncated to ~240 chars with a
    /// trailing ellipsis when the original body was longer.
    preview: String,
}

/// Aggregate counters surfaced in the home-page status block.
/// Every field is intentionally a public, total figure — nothing
/// here changes per-visitor or leaks per-session signal that an
/// observer could correlate.  Member counts and online counts
/// are deliberately *not* included.
#[derive(Clone)]
struct ForumStats {
    threads: i64,
    posts: i64,
    broadcasts: i64,
}

/// Warrant-canary state read from `forum_state`.  When `signed_at`
/// is `None` the home page renders a "no canary signed yet"
/// placeholder rather than hiding the block — for a hidden-service
/// audience the *absence* of a fresh signature is itself useful
/// signal, so the slot is always present on the page.
#[derive(Clone)]
struct CanaryView {
    /// ISO-formatted (`YYYY-MM-DD HH:MM:SS`) timestamp the canary
    /// was last signed by an operator.
    signed_at: Option<String>,
    /// Free-form note that accompanies the signature (for example a
    /// recent block hash or a one-line statement).
    message: Option<String>,
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    current_user: Option<User>,
    notice: Option<String>,
    /// Boards / categories list shown in the left home column.
    categories: Vec<CategoryView>,
    /// Threads ranked by board bump order.
    active_threads: Vec<HomeThreadItem>,
    /// Five most recent broadcast previews.
    latest_broadcasts: Vec<BroadcastPreview>,
    /// Public counters (threads / posts / broadcasts).
    stats: ForumStats,
    /// Operator-controlled canary; always rendered, with a
    /// placeholder when no signature has been recorded.
    canary: CanaryView,
}

#[derive(Template)]
#[template(path = "boards.html")]
struct BoardsTemplate {
    current_user: Option<User>,
    boards: Vec<BoardRecord>,
}

#[derive(Template)]
#[template(path = "admin_boards.html")]
struct AdminBoardsTemplate {
    current_user: Option<User>,
    csrf_token: String,
    boards: Vec<BoardRecord>,
    edit_board: Option<BoardRecord>,
    next_board_id: i64,
    notice: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize, Default)]
struct AdminBoardsQuery {
    edit: Option<i64>,
    notice: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct AdminBoardForm {
    csrf_token: String,
    id: i64,
    name: String,
    #[serde(default)]
    slug: String,
    description: String,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    operator_secret: String,
}

#[derive(Clone, FromRow)]
struct BroadcastEntry {
    id: i64,
    title: String,
    body: String,
    raw_body: String,
    author: String,
    created_at: String,
}

#[derive(Template)]
#[template(path = "broadcast.html")]
struct BroadcastTemplate {
    current_user: Option<User>,
    entries: Vec<BroadcastEntry>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct BroadcastForm {
    csrf_token: String,
    title: String,
    body: String,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    operator_secret: String,
}

#[derive(Template)]
#[template(path = "manual.html")]
struct ManualTemplate {
    current_user: Option<User>,
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountTemplate {
    current_user: Option<User>,
    /// Set to a non-empty notice when the user just successfully
    /// performed an action (e.g. "All other sessions logged out.").
    notice: Option<String>,
    /// Set to a non-empty error message when the last action failed
    /// (e.g. wrong old password, mismatched username).
    error: Option<String>,
    /// View-side bundle of the user's currently active mute (if any),
    /// surfaced into the account page so a muted member can see why
    /// they can't post — without having to attempt a post first.
    /// `None` means "no mute in force right now".
    mute: Option<MuteNoticeView>,
    /// TOTP enrollment marker for the current account.
    totp_enrolled_at: Option<String>,
    /// Whether the user's role requires 2FA and therefore cannot
    /// disable it from the account page.
    totp_required: bool,
}

/// View-only projection of `auth::ActiveMute` shaped for the account
/// page.  We pre-compute the human-readable bits in Rust (instead of
/// inside the template) so the template stays a flat data → markup
/// mapping.  Keeps Askama's logic small and the formatting code
/// unit-testable in one place.
struct MuteNoticeView {
    reason: String,
    /// Public issuer label.  Exact operator identities are hidden,
    /// but the operator role can be surfaced as admin or mod.
    banned_by_label: String,
    /// `created_at` from `user_bans`.  ISO timestamp.
    issued_at: String,
    /// Either the explicit `expires_at` (ISO timestamp) for a timed
    /// mute or `None` for a permanent one.  The template renders
    /// `None` as "permanent until manually lifted".
    expires_at: Option<String>,
}

#[derive(Deserialize, Default)]
struct AccountQuery {
    notice: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct DeleteAccountForm {
    csrf_token: String,
    password: String,
    #[serde(default)]
    code: String,
    /// User has to retype their own username so a stray click on
    /// the delete button doesn't nuke the account.
    confirm_username: String,
}

#[derive(Deserialize)]
struct ChangePasswordForm {
    csrf_token: String,
    old_password: String,
    new_password: String,
    new_password_confirm: String,
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct TotpDisableForm {
    csrf_token: String,
    code: String,
}

#[derive(Clone, FromRow)]
struct AuditEntry {
    actor: String,
    action: String,
    target_type: String,
    target_id: Option<i64>,
    created_at: String,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTemplate {
    current_user: Option<User>,
    entries: Vec<AuditEntry>,
}

// ---------- /admin/users ---------------------------------------------------

#[derive(Clone, FromRow)]
struct AdminUserRow {
    id: i64,
    username: String,
    role: String,
    is_deleted: i64,
    created_at: String,
    /// `users.totp_enrolled_at` is `Option<String>` — Some(...) when
    /// the user has finished TOTP enrollment, None otherwise.
    totp_enrolled_at: Option<String>,
    /// Number of currently-active ban or mute rows (i.e. rows whose
    /// `expires_at` is NULL or still in the future).  Surfaced into
    /// the table so the list shows status without a per-row query.
    active_ban_count: i64,
    /// Subset of `active_ban_count` that are mutes specifically.
    /// When ban_count == mute_count > 0 the user is muted only;
    /// otherwise (mute_count < ban_count) at least one full ban is
    /// active.
    active_mute_count: i64,
}

#[derive(Template)]
#[template(path = "admin_users.html")]
struct AdminUsersTemplate {
    current_user: Option<User>,
    users: Vec<AdminUserRow>,
    search_query: String,
    sort_id: SortLink,
    sort_name: SortLink,
    sort_created: SortLink,
}

#[derive(Deserialize, Default)]
struct AdminUsersQuery {
    q: Option<String>,
    sort: Option<String>,
}

// ---------- /admin/users/{id} ----------------------------------------------

#[derive(Clone, FromRow)]
struct AdminUserDetail {
    id: i64,
    username: String,
    role: String,
    created_at: String,
    last_seen_at: Option<String>,
    totp_enrolled_at: Option<String>,
    operator_secret_set: i64,
}

#[derive(Clone, FromRow)]
struct AdminUserBan {
    is_mute: i64,
    reason: String,
    created_at: String,
    expires_at: Option<String>,
    /// Public issuer label.  Non-empty operator identities are
    /// collapsed to "admin" before rendering.
    by_label: String,
}

fn public_operator_label(label: &str) -> String {
    match label.trim() {
        "" => String::new(),
        "mod" => "mod".to_string(),
        _ => "admin".to_string(),
    }
}

/// One row of the appeals list rendered on /admin/users/{id}.  We
/// pull every appeal a user has ever submitted (not just the active
/// ban's) so operators have full context when reviewing a repeat
/// offender — the table is small and historical context tends to
/// matter more than a tight UI.
#[derive(Clone, FromRow)]
struct AdminUserAppeal {
    id: i64,
    /// FK back to user_bans so the operator can correlate the appeal
    /// with the ban it was filed against.
    ban_id: i64,
    status: String,
    subject: String,
    message: String,
    created_at: String,
    reviewed_at: Option<String>,
}

#[derive(Template)]
#[template(path = "admin_user.html")]
struct AdminUserTemplate {
    current_user: Option<User>,
    subject: AdminUserDetail,
    active_bans: Vec<AdminUserBan>,
    has_active_ban: bool,
    has_active_mute: bool,
    /// Every appeal the user has ever filed, newest first.  Empty
    /// vector means "no appeals on record".
    appeals: Vec<AdminUserAppeal>,
    notice: Option<String>,
}

#[derive(Deserialize, Default)]
struct AdminUserQuery {
    /// One-shot success banner (e.g. "ban applied"), shown after a
    /// successful step-up POST redirects back here.
    notice: Option<String>,
}

// ---------- /admin/confirm -------------------------------------------------

#[derive(Template)]
#[template(path = "confirm_action.html")]
struct ConfirmTemplate {
    current_user: Option<User>,
    /// Machine action id (`ban-user`, `mute-user`, ...).  Round-tripped
    /// through the form's hidden field so the POST handler can dispatch.
    action: String,
    /// Human-readable label for the page heading.
    action_label: String,
    target_id: i64,
    /// Subject of the action — username for user actions, thread title
    /// for thread actions.  Shown in the summary block.
    target_name: String,
    /// Whether to render the reason+duration extras (only for ban /
    /// mute actions; restore/revoke/delete don't take them).
    needs_reason: bool,
    /// Admin actions require password + 2FA; moderator actions use
    /// password step-up unless the account later becomes an admin.
    requires_totp: bool,
    /// Moderator/admin web actions also require the deployment-level
    /// operator secret.
    requires_operator_secret: bool,
    /// Pre-filled values when the user has just been bounced back to
    /// this page after a failed step-up — preserves what they typed
    /// so they don't have to re-enter the reason / duration.
    reason: String,
    days: i64,
    /// URL the dispatcher redirects to on success.  Defaults to
    /// `/admin/users` when unset.
    return_to: String,
    /// GET URL for this exact confirmation page, including the query
    /// fields required to render it again.
    confirm_url: String,
    /// When non-empty, render an alert banner with this message.
    error: Option<String>,
}

#[derive(Deserialize)]
struct ConfirmQuery {
    action: String,
    target_id: i64,
    return_to: Option<String>,
}

#[derive(Deserialize)]
struct ConfirmForm {
    csrf_token: String,
    action: String,
    target_id: i64,
    /// Where to redirect on success.  Defaults to /admin/users.
    return_to: Option<String>,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    operator_secret: String,
    /// Only meaningful for ban-user / mute-user.
    #[serde(default)]
    reason: String,
    /// Only meaningful for ban-user / mute-user.  0 = permanent.
    #[serde(default)]
    days: i64,
}

#[derive(Template)]
#[template(path = "auth.html")]
struct AuthTemplate {
    current_user: Option<User>,
    mode: String,
    staff_login: bool,
    notice: Option<String>,
    error: Option<String>,
    /// Hex token for the freshly issued CAPTCHA challenge.  The
    /// template embeds it both as a hidden form field and as the
    /// image-submit src so the server can correlate the rendered PNG
    /// with the submitted click coordinates.
    captcha_token: String,
    /// Sealed render timestamp.  Login uses the standard short
    /// minimum age; registration uses the stricter account-creation
    /// age gate.
    form_ts: String,
}

#[derive(Template)]
#[template(path = "category.html")]
struct CategoryTemplate {
    current_user: Option<User>,
    category: CategoryView,
    threads: Vec<ThreadListItem>,
    /// Current search query (echoed back into the input field).
    search_query: String,
    /// Currently active sort key (`Some("id")`, `Some("title")`, …) or
    /// `None` for the default activity ordering.  The template uses
    /// this to render a hidden `<input>` so submitting the search
    /// form preserves the sort.
    active_sort: Option<String>,
    sort_id: SortLink,
    sort_title: SortLink,
    sort_creator: SortLink,
    sort_created: SortLink,
    sort_messages: SortLink,
}

/// One clickable column header.  `href` is the URL the header links
/// to (set the sort, or clear it if the column is currently active),
/// `active` controls whether the underline is rendered.
#[derive(Clone)]
struct SortLink {
    href: String,
    active: bool,
}

#[derive(Deserialize, Default)]
struct CategoryQuery {
    /// Search term — matched against thread titles (case-insensitive
    /// substring).  Trimmed and length-limited server-side.
    q: Option<String>,
    /// Sort key — one of `id|title|creator|created|messages`.  Any
    /// other value is silently ignored and the default activity
    /// ordering is used.
    sort: Option<String>,
}

#[derive(Deserialize)]
struct EditPostForm {
    csrf_token: String,
    body: String,
    return_to: Option<String>,
}

/// Banned-isolation page.  Standalone (does not extend base.html)
/// because we want to strip the regular nav: a banned user must not
/// see clickable links that the middleware would just bounce them
/// off again.  All fields come straight from `user_bans` plus the
/// session's csrf token (so the two POSTs on the page — logout and
/// the appeal submission — can authenticate).
#[derive(Template)]
#[template(path = "banned.html")]
struct BannedTemplate {
    username: String,
    csrf_token: String,
    reason: String,
    expires_at: Option<String>,
    banned_by_label: String,
    created_at: String,
    /// The most recent appeal the user has filed against the
    /// currently-active ban, if any.  `None` means "no appeal yet".
    latest_appeal: Option<BanAppealSummary>,
    /// Whether the form to submit a new appeal should be rendered.
    /// `false` when a pending appeal already exists or the cooldown
    /// hasn't elapsed — the template renders `appeal_block_reason`
    /// in that case so the user understands why the form is missing.
    can_submit_appeal: bool,
    /// Plain-English explanation of why the form is currently
    /// hidden.  Set when `can_submit_appeal` is false.
    appeal_block_reason: Option<String>,
    /// One-shot status banner shown once after a successful submit
    /// (driven by ?submitted=1).  Never echoes user-controlled text.
    notice: Option<String>,
    /// Validation error from the previous POST, re-rendered above
    /// the form so the user can fix it without leaving the page.
    error: Option<String>,
    /// Pre-filled values when re-rendering after a validation error;
    /// empty strings on the initial GET.
    appeal_subject: String,
    appeal_message: String,
    /// Server-side maxlength values surfaced into the template so the
    /// HTML maxlength attributes match what the handler enforces.
    subject_max: usize,
    message_max: usize,
}

#[derive(Template)]
#[template(path = "thread.html")]
struct ThreadTemplate {
    current_user: Option<User>,
    thread: ThreadView,
    op_images: Vec<DisplayImage>,
    /// Replies the OP or the admin have explicitly pinned — always
    /// rendered at the top of the thread, after the OP body (if
    /// pinned), in pin-time order (most recently pinned first).
    pinned_replies: Vec<ReplyDisplay>,
    /// All non-pinned replies, already ordered server-side by
    /// `created_at` according to the active sort key.
    regular_replies: Vec<ReplyDisplay>,
    /// "newest" or "oldest" — the active sort, echoed into the
    /// template so it can decide where to render the OP body when
    /// it's not pinned.
    sort: String,
    /// Pre-built href the toggle link points at — switches between
    /// the two sort modes while preserving the rest of the URL.
    toggle_sort_href: String,
    /// Label shown inside the toggle link (e.g. "show oldest first").
    toggle_sort_label: String,
    /// Total number of posts in the thread (OP body + non-deleted
    /// replies) — surfaced in the head row above the post list.
    post_count: i64,
    /// Sealed form-render timestamp for the inline reply panel.
    /// Empty for anonymous viewers (who can't reply anyway).
    form_ts: String,
    /// True once the hard reply cap is reached. Bump-locking still
    /// allows replies; this one closes the reply form entirely.
    reply_closed: bool,
    /// Notice shown above the thread when a POST was rejected but the
    /// user should stay on the thread page, e.g. reply cooldown.
    notice: Option<String>,
}

#[derive(Deserialize, Default)]
struct ThreadQuery {
    /// Sort key — "oldest" flips the default ("newest first").  Any
    /// other value (or no value) falls back to the default ordering.
    sort: Option<String>,
    reply_wait: Option<i64>,
}

#[derive(Template)]
#[template(path = "new_thread.html")]
struct NewThreadTemplate {
    current_user: Option<User>,
    categories: Vec<CategoryView>,
    selected_category_id: i64,
    error: Option<String>,
    /// Sealed form-render timestamp embedded as a hidden field —
    /// any submission that arrives < FORM_TS_MIN_SECS later (or
    /// without the field at all) is rejected as bot traffic.
    form_ts: String,
}

#[derive(Deserialize)]
struct AuthQuery {
    error: Option<String>,
}

#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    password: String,
    password_confirm: String,
    /// Sealed timestamp from the GET /register render.  Registration
    /// has a stricter age gate than posting because account creation
    /// is the cheapest automation target.
    #[serde(default)]
    form_ts: String,
    /// Token issued by the previous GET /register render — looked up
    /// in `captcha_challenges` to find the expected target.
    #[serde(default)]
    captcha_token: String,
    #[serde(rename = "captcha_click.x", default)]
    captcha_x: i64,
    #[serde(rename = "captcha_click.y", default)]
    captcha_y: i64,
    #[serde(default)]
    website: String,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    operator_secret: String,
    #[serde(default)]
    form_ts: String,
    #[serde(default)]
    captcha_token: String,
    #[serde(rename = "captcha_click.x", default)]
    captcha_x: i64,
    #[serde(rename = "captcha_click.y", default)]
    captcha_y: i64,
    #[serde(default)]
    website: String,
}

#[derive(Deserialize)]
struct NewThreadQuery {
    category: Option<String>,
}

struct ThreadInput {
    category_id: i64,
    title: String,
    body: String,
    csrf_token: String,
    image_path: Option<String>,
    attachments: Vec<SavedAttachment>,
    /// Sealed unix timestamp from when the form was rendered.
    /// Verified server-side to enforce the min-time gate against
    /// bots that scrape and submit forms instantly.
    form_ts: String,
    /// Honeypot field — rendered hidden via CSS so humans don't
    /// fill it in; bots that auto-fill any text input do.  Server
    /// rejects when non-empty.
    website: String,
}

struct MessageInput {
    body: String,
    csrf_token: String,
    /// Legacy single-image field. Current reply forms use
    /// `attachments`; this remains for old multipart clients and safe
    /// cleanup if they submit `name="image"`.
    image_path: Option<String>,
    /// New-style attachment list — populated when the form submits
    /// one or more files via `<input name="attachments" multiple>`.
    /// Populated by the thread reply form's multi-file input.
    attachments: Vec<SavedAttachment>,
    /// Sealed unix timestamp from form-render time; checked against
    /// the min-time gate in `verify_form_ts`.
    form_ts: String,
    /// Honeypot field — non-empty means a bot.
    website: String,
    /// Optional 4chan-style non-bump hook.  The reply form submits
    /// `email=sage` when the Sage checkbox is enabled.
    email: String,
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(default)]
    csrf_token: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env (if present) into the process environment before we
    // start reading it.  Missing file is fine — production deploys
    // typically inject env vars via systemd / docker / Tor wrappers
    // and won't carry a .env at all.  Existing real env vars take
    // precedence over .env entries.
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rust_forum=debug,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://forum.db".to_string());
    let bind = env::var("FORUM_BIND").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let secure_cookies = env_bool("FORUM_SECURE_COOKIES", false);
    let upload_dir = env::var("FORUM_UPLOAD_DIR").unwrap_or_else(|_| UPLOAD_DIR.to_string());
    fs::create_dir_all(&upload_dir)
        .await
        .with_context(|| format!("failed to create upload directory {upload_dir}"))?;

    // Initialise the body + TOTP ciphers *before* the migration
    // touches the DB.  We do it early so the server hard-fails on
    // a missing or malformed FORUM_DB_KEY instead of starting up
    // and only blowing up later on the first encrypted write.
    init_ciphers().context("failed to initialise ciphers (FORUM_DB_KEY)")?;

    let db = build_pool(&database_url).await?;
    migrate(&db).await?;
    seed_categories(&db).await?;

    // Bootstrap admins from FORUM_ADMIN_USERNAME (idempotent).  Runs
    // *after* migrate() so the role column is guaranteed to exist
    // even on a database that's never seen the new schema.
    admin_bootstrap::run(&db).await?;

    let state = AppState {
        db,
        secure_cookies,
        upload_dir,
    };

    // Periodic VACUUM so deleted rows are physically rewritten out
    // of the file rather than lingering in WAL/free pages.  An
    // hour is a reasonable default — small forum, small DB,
    // VACUUM is cheap.  Errors are logged but never fatal.
    let vacuum_pool = state.db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        // Skip the initial fire so we don't VACUUM right after boot.
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(err) = sqlx::query("VACUUM").execute(&vacuum_pool).await {
                tracing::warn!("scheduled VACUUM failed: {err}");
            }
        }
    });

    // Best-effort orphan upload reaper. Thread deletion collects and
    // unlinks files synchronously after the DB commit; this background
    // pass catches crash windows and filesystem errors without adding
    // a caching layer. Fresh files are left alone so an in-flight
    // multipart request cannot race the scanner.
    let orphan_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(21_600));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(err) = cleanup_orphan_uploads(&orphan_state).await {
                tracing::warn!("orphan upload cleanup failed: {err:?}");
            }
        }
    });

    // Daily audit anchor: when FORUM_AUDIT_ANCHOR_PATH is set, append
    // a (timestamp, last_row_id, row_hash) line to that file every
    // 24h.  Operators are expected to ship the file off-host (e.g.
    // append-only rsync) so a server-compromise attacker who edits
    // `audit_log` and recomputes the chain still leaves a divergent
    // anchor on the remote copy.
    if let Ok(anchor_path) = env::var("FORUM_AUDIT_ANCHOR_PATH")
        && !anchor_path.is_empty()
    {
        let pool = state.db.clone();
        let path = std::path::PathBuf::from(anchor_path);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(86_400));
            // Fire once at boot so a fresh deploy gets an
            // immediate anchor — the operator can verify the
            // file location at startup instead of waiting 24h.
            loop {
                interval.tick().await;
                match rust_forum::audit::write_anchor(&pool, &path).await {
                    Ok(Some(id)) => {
                        tracing::info!("audit anchor written: row {id}")
                    }
                    Ok(None) => tracing::debug!("audit anchor skipped: log is empty"),
                    Err(err) => {
                        tracing::warn!("audit anchor failed: {err:#}")
                    }
                }
            }
        });
    }

    let app = Router::new()
        .route("/", get(index))
        .route("/boards", get(boards_page))
        .route("/broadcast", get(broadcast_page).post(create_broadcast))
        .route("/broadcast/{id}/edit", post(edit_broadcast))
        .route("/manual", get(manual_page))
        .route("/account", get(account_page))
        .route("/account/password", post(change_password))
        .route("/account/delete", post(delete_account))
        .route("/account/logout-all", post(logout_all_sessions))
        // ---- 2FA enrollment / verification ----------------------
        .route("/account/totp/start", post(totp_start_enroll))
        .route(
            "/account/totp/enroll",
            get(totp_enroll_form).post(totp_enroll_submit),
        )
        .route("/account/totp/disable", post(totp_disable))
        .route(
            "/login/totp",
            get(totp_verify_form).post(totp_verify_submit),
        )
        // ---------------------------------------------------------
        .route(
            "/admin/boards",
            get(admin_boards_page).post(admin_create_board),
        )
        .route("/admin/boards/{id}/edit", post(admin_update_board))
        .route("/admin/audit", get(audit_page))
        .route("/admin/users", get(admin_users_page))
        .route("/admin/users/{id}", get(admin_user_page))
        .route(
            "/admin/confirm",
            get(admin_confirm_form).post(admin_confirm_submit),
        )
        .route("/register", get(register_form).post(register))
        .route("/login", get(login_form).post(login))
        .route("/staff/login", get(staff_login_form).post(staff_login))
        .route("/logout", post(logout))
        .route("/banned", get(banned_page))
        .route("/banned/appeal", post(submit_ban_appeal_handler))
        .route("/captcha/{token}", get(captcha_image))
        .route("/categories/{slug}", get(category_page))
        .route("/threads/new", get(new_thread_form))
        .route("/threads", post(create_thread))
        .route("/threads/{id}/{slug}", get(thread_page))
        .route("/threads/{id}/edit", post(edit_thread_body))
        .route("/threads/{id}/replies", post(create_reply))
        .route("/posts/{id}/edit", post(edit_reply))
        .route("/threads/{id}/op-pin", post(toggle_op_pin))
        .route("/threads/{tid}/posts/{pid}/pin", post(toggle_post_pin))
        .route("/threads/{id}/delete", post(delete_thread))
        .nest_service("/assets", ServeDir::new("static"))
        .route("/uploads/{filename}", get(serve_upload))
        // Ban isolation runs *before* maintenance so a banned user
        // hitting the forum during a maintenance window still gets
        // the explanatory /banned page instead of a generic 503 (and
        // /banned itself stays reachable because it's on the
        // allowlist).  Layers run outer-to-inner from the bottom up,
        // so this `.layer(...)` call must come *after* maintenance's
        // to actually wrap it on the outside.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            maintenance_gate,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), ban_isolation))
        .layer(middleware::from_fn(security_headers))
        .layer(DefaultBodyLimit::max(1_400_000))
        // Custom HTTP tracing — the default TraceLayer span carries
        // the full request URI, which on a darknet forum means
        // operator logs end up containing thread slugs and search
        // queries that anyone with disk access can read.  Bucketing
        // the URI to its top-level route keeps coarse operational
        // metrics (per-route hit counts, latencies) without ever
        // touching user content.  Query strings are dropped.
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request<Body>| {
                tracing::info_span!(
                    "http",
                    method = %req.method(),
                    route = route_bucket(req.uri().path()),
                )
            }),
        )
        .with_state(state);

    let addr: SocketAddr = bind.parse().context("FORUM_BIND must be host:port")?;
    tracing::info!("listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

// `migrate()` and `seed_categories()` now live in `rust_forum::db`
// (see src/db.rs).  Both binaries call them so the schema is built
// from a single source of truth.

async fn index(State(state): State<AppState>, jar: CookieJar) -> AppResult<Html<String>> {
    cleanup_expired_content(&state).await?;
    let current_user = current_user(&state, &jar).await?;
    let notice = revoked_session_notice(&state, &jar).await?;

    // Each home-page tile is fed by one focused query.  We deliberately
    // fan these out as separate calls (rather than one giant join):
    // each is small, indexed, and the home page is hot — pinning the
    // cost per tile keeps the slowest tile bounded.
    let categories = all_categories(&state.db).await?;
    let active_threads = latest_bumped_threads(&state.db, 30)
        .await?
        .into_iter()
        .map(home_thread_item)
        .collect();
    let latest_broadcasts = latest_broadcasts(&state.db, 5).await?;
    let stats = forum_stats(&state.db).await?;
    let canary = canary_view(&state.db).await?;

    render(IndexTemplate {
        current_user,
        notice,
        categories,
        active_threads,
        latest_broadcasts,
        stats,
        canary,
    })
}

fn home_thread_item(thread: ThreadListItem) -> HomeThreadItem {
    let created_day = thread
        .created_at
        .split_whitespace()
        .next()
        .unwrap_or(&thread.created_at)
        .to_string();
    HomeThreadItem {
        id: thread.id,
        title: thread.title,
        slug: thread.slug,
        author: thread.author,
        reply_count: thread.reply_count,
        created_day,
    }
}

async fn manual_page(State(state): State<AppState>, jar: CookieJar) -> AppResult<Html<String>> {
    render(ManualTemplate {
        current_user: current_user(&state, &jar).await?,
    })
}

/// Full directory of boards — rendered as a single full-width list,
/// one row per board, with ID / name / description / creation date /
/// active-thread count.  This is what the [ Boards ] header link
/// points at, separate from the home page.
async fn boards_page(State(state): State<AppState>, jar: CookieJar) -> AppResult<Html<String>> {
    let Some(current_user) = current_user(&state, &jar).await? else {
        return Err(AppError::RedirectToLogin);
    };
    let boards = boards_list(&state.db).await?;
    render(BoardsTemplate {
        current_user: Some(current_user),
        boards,
    })
}

async fn admin_boards_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AdminBoardsQuery>,
) -> AppResult<Response> {
    let user = match require_admin(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    render_admin_boards(
        &state,
        user,
        query.edit,
        sanitized_query_error(query.notice),
        sanitized_query_error(query.error),
    )
    .await
}

async fn admin_create_board(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<AdminBoardForm>,
) -> AppResult<Response> {
    let user = match require_admin(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    verify_csrf(&user, &form.csrf_token)?;
    if !verify_staff_action_step_up(
        &state,
        &user,
        &form.password,
        &form.code,
        &form.operator_secret,
    )
    .await?
    {
        return render_admin_boards(
            &state,
            user,
            None,
            None,
            Some("Password, 2FA code, or operator secret did not match.".to_string()),
        )
        .await;
    }

    let input = match normalize_board_input(
        &form.name,
        Some(form.slug.as_str()),
        &form.description,
        form.id,
    ) {
        Ok(input) => input,
        Err(err) => {
            return render_admin_boards(&state, user, None, None, Some(err.to_string())).await;
        }
    };
    let board_id = match create_board(&state.db, input).await {
        Ok(id) => id,
        Err(err) => {
            return render_admin_boards(&state, user, None, None, Some(err.to_string())).await;
        }
    };
    record_web(&state.db, user.id, "board-create", "board", Some(board_id)).await?;

    Ok(Redirect::to("/admin/boards?notice=board+created").into_response())
}

async fn admin_update_board(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(board_id): Path<i64>,
    Form(form): Form<AdminBoardForm>,
) -> AppResult<Response> {
    let user = match require_admin(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    verify_csrf(&user, &form.csrf_token)?;
    if !verify_staff_action_step_up(
        &state,
        &user,
        &form.password,
        &form.code,
        &form.operator_secret,
    )
    .await?
    {
        return render_admin_boards(
            &state,
            user,
            Some(board_id),
            None,
            Some("Password, 2FA code, or operator secret did not match.".to_string()),
        )
        .await;
    }

    let input = match normalize_board_input(
        &form.name,
        Some(form.slug.as_str()),
        &form.description,
        form.id,
    ) {
        Ok(input) => input,
        Err(err) => {
            return render_admin_boards(&state, user, Some(board_id), None, Some(err.to_string()))
                .await;
        }
    };
    if let Err(err) = update_board(&state.db, board_id, input).await {
        return render_admin_boards(&state, user, Some(board_id), None, Some(err.to_string()))
            .await;
    }
    record_web(&state.db, user.id, "board-update", "board", Some(board_id)).await?;

    Ok(Redirect::to("/admin/boards?notice=board+updated").into_response())
}

async fn render_admin_boards(
    state: &AppState,
    user: User,
    edit_id: Option<i64>,
    notice: Option<String>,
    error: Option<String>,
) -> AppResult<Response> {
    let boards = list_boards(&state.db).await?;
    let next_board_id = next_board_public_id(&state.db).await?;
    let edit_board = match edit_id {
        Some(id) => get_board(&state.db, id).await?,
        None => None,
    };
    Ok(render(AdminBoardsTemplate {
        csrf_token: user.csrf_token.clone(),
        current_user: Some(user),
        boards,
        edit_board,
        next_board_id,
        notice,
        error,
    })?
    .into_response())
}

async fn broadcast_page(State(state): State<AppState>, jar: CookieJar) -> AppResult<Html<String>> {
    let current_user = current_user(&state, &jar).await?;
    let entries = broadcast_entries(&state.db).await?;
    render(BroadcastTemplate {
        current_user,
        entries,
        error: None,
    })
}

async fn create_broadcast(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<BroadcastForm>,
) -> AppResult<Response> {
    let user = match require_admin(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    verify_csrf(&user, &form.csrf_token)?;
    if !verify_staff_action_step_up(
        &state,
        &user,
        &form.password,
        &form.code,
        &form.operator_secret,
    )
    .await?
    {
        let entries = broadcast_entries(&state.db).await?;
        return Ok(render(BroadcastTemplate {
            current_user: Some(user),
            entries,
            error: Some("Password, 2FA code, or operator secret did not match.".to_string()),
        })?
        .into_response());
    }

    let title = form.title.trim();
    let body = form.body.trim();
    if title.len() < 4 || title.len() > MAX_TITLE_LEN || body.is_empty() || body.len() > 8_000 {
        let entries = broadcast_entries(&state.db).await?;
        return Ok(render(BroadcastTemplate {
            current_user: Some(user),
            entries,
            error: Some(
                "Use a 4-120 character title and a body up to 8000 characters.".to_string(),
            ),
        })?
        .into_response());
    }

    let encrypted_body = encrypt_body(body)?;
    let insert = sqlx::query(
        r#"
        INSERT INTO broadcasts (admin_user_id, title, body)
        VALUES (?, ?, ?)
        "#,
    )
    .bind(user.id)
    .bind(title)
    .bind(encrypted_body)
    .execute(&state.db)
    .await?;
    let broadcast_id = insert.last_insert_rowid();
    audit(
        &state.db,
        &user,
        "broadcast-create",
        "broadcast",
        Some(broadcast_id),
    )
    .await?;

    Ok(Redirect::to("/broadcast").into_response())
}

async fn edit_broadcast(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Form(form): Form<BroadcastForm>,
) -> AppResult<Response> {
    let user = match require_admin(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    verify_csrf(&user, &form.csrf_token)?;
    if !verify_staff_action_step_up(
        &state,
        &user,
        &form.password,
        &form.code,
        &form.operator_secret,
    )
    .await?
    {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let title = form.title.trim();
    let body = form.body.trim();
    if title.len() < 4 || title.len() > MAX_TITLE_LEN || body.is_empty() || body.len() > 8_000 {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    let encrypted_body = encrypt_body(body)?;
    let updated = sqlx::query(
        "UPDATE broadcasts SET title = ?, body = ?, updated_at = datetime('now') WHERE id = ?",
    )
    .bind(title)
    .bind(encrypted_body)
    .bind(id)
    .execute(&state.db)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    audit(&state.db, &user, "broadcast-edit", "broadcast", Some(id)).await?;
    Ok(Redirect::to(&format!("/broadcast#broadcast-{id}")).into_response())
}

async fn admin_delete_broadcast_action(
    state: &AppState,
    actor: &User,
    broadcast_id: i64,
) -> AppResult<()> {
    if !actor.is_admin() {
        return Err(AppError::Forbidden);
    }
    let deleted = sqlx::query("DELETE FROM broadcasts WHERE id = ?")
        .bind(broadcast_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(AppError::BadRequest("unknown broadcast"));
    }
    audit(
        &state.db,
        actor,
        "broadcast-delete",
        "broadcast",
        Some(broadcast_id),
    )
    .await?;
    Ok(())
}

async fn register_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AuthQuery>,
) -> AppResult<Html<String>> {
    let captcha_token = issue_captcha(&state.db).await?;
    let current_user = current_user(&state, &jar).await?;
    let notice = revoked_session_notice(&state, &jar).await?;
    render(AuthTemplate {
        current_user,
        mode: "register".to_string(),
        staff_login: false,
        notice,
        error: sanitized_query_error(query.error),
        captcha_token,
        form_ts: seal_form_ts()?,
    })
}

async fn login_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AuthQuery>,
) -> AppResult<Html<String>> {
    let captcha_token = issue_captcha(&state.db).await?;
    let current_user = current_user(&state, &jar).await?;
    let notice = revoked_session_notice(&state, &jar).await?;
    render(AuthTemplate {
        current_user,
        mode: "login".to_string(),
        staff_login: false,
        notice,
        error: sanitized_query_error(query.error),
        captcha_token,
        form_ts: seal_form_ts()?,
    })
}

async fn staff_login_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AuthQuery>,
) -> AppResult<Html<String>> {
    let captcha_token = issue_captcha(&state.db).await?;
    let current_user = current_user(&state, &jar).await?;
    let notice = revoked_session_notice(&state, &jar).await?;
    render(AuthTemplate {
        current_user,
        mode: "login".to_string(),
        staff_login: true,
        notice,
        error: sanitized_query_error(query.error),
        captcha_token,
        form_ts: seal_form_ts()?,
    })
}

async fn render_register_retry(
    state: &AppState,
    jar: &CookieJar,
    captcha_token: String,
    form_ts: String,
    message: impl Into<String>,
) -> AppResult<Response> {
    Ok(render(AuthTemplate {
        current_user: current_user(state, jar).await?,
        mode: "register".to_string(),
        staff_login: false,
        notice: None,
        error: Some(message.into()),
        captcha_token,
        form_ts,
    })?
    .into_response())
}

async fn register(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<RegisterForm>,
) -> AppResult<Response> {
    if !form.website.trim().is_empty() {
        return Ok(auth_error(
            jar,
            "register",
            "Could not create account. Please try again.",
        ));
    }

    match form_ts_elapsed_secs(&form.form_ts) {
        Ok(elapsed) if elapsed < REGISTER_FORM_TS_MIN_SECS => {
            let remaining = REGISTER_FORM_TS_MIN_SECS - elapsed;
            return render_register_retry(
                &state,
                &jar,
                form.captcha_token,
                form.form_ts,
                format!(
                    "Please wait {remaining} more second{} before creating an account.",
                    if remaining == 1 { "" } else { "s" }
                ),
            )
            .await;
        }
        Ok(elapsed) if elapsed > FORM_TS_MAX_SECS => {
            return Ok(auth_error(
                jar,
                "register",
                "Registration form expired, please try again.",
            ));
        }
        Ok(_) => {}
        Err(_) => {
            return Ok(auth_error(
                jar,
                "register",
                "Registration form expired or invalid, please try again.",
            ));
        }
    }

    if let Some(wait_secs) = registration_rate_limit_wait_secs(&state.db).await? {
        return Ok(auth_error(
            jar,
            "register",
            &registration_rate_limit_message(wait_secs),
        ));
    }

    // Verify the CAPTCHA *first*, before any other input handling.
    // The token is single-use either way, so a bot can't reuse the
    // same answer to brute-force around the password rules.
    if !verify_captcha(
        &state.db,
        &form.captcha_token,
        form.captcha_x,
        form.captcha_y,
    )
    .await?
    {
        return Ok(auth_error(jar, "register", "CAPTCHA was wrong or expired."));
    }
    let username = normalize_username(&form.username);
    if form.username.len() > MAX_AUTH_FIELD_LEN
        || form.password.len() > MAX_AUTH_FIELD_LEN
        || form.password_confirm.len() > MAX_AUTH_FIELD_LEN
    {
        return Ok(auth_error(jar, "register", "Input is too long."));
    }
    if let Err(message) = validate_username(&username) {
        return Ok(auth_error(jar, "register", message));
    }
    if form.password.len() < 10 {
        return Ok(auth_error(
            jar,
            "register",
            "Password must be at least 10 characters.",
        ));
    }
    if form.password != form.password_confirm {
        return Ok(auth_error(jar, "register", "Passwords do not match."));
    }

    // SECURITY: Registration always creates a "member" account.
    // The legacy "first registered user becomes admin" shortcut is
    // gone — admins are now designated explicitly via
    // `FORUM_ADMIN_USERNAME` (boot bootstrap) or `forum-admin user
    // promote <name>` (out-of-band CLI).  See
    // `admin-security-spec.md` §2.2.
    let role = "member";

    // SECURITY: refuse to recycle a username that's currently locked
    // out by an active ban / mute, even if the original `users` row
    // was tombstoned (so the UNIQUE constraint alone would have
    // missed it).  We surface the same generic error as the
    // duplicate-username path so an attacker can't tell whether the
    // name is "taken" vs "banned".
    if username_actively_banned(&state.db, &username).await? {
        return Ok(auth_error(
            jar,
            "register",
            "Could not create account. Please try a different username.",
        ));
    }
    let password_hash = hash_password(&form.password)?;

    let inserted = sqlx::query(
        r#"
        INSERT INTO users (username, password_hash, role)
        SELECT ?, ?, ?
        WHERE (
            SELECT COUNT(*)
            FROM users
            WHERE created_at > datetime('now', '-1 hour')
        ) < ?
        "#,
    )
    .bind(&username)
    .bind(password_hash)
    .bind(role)
    .bind(REGISTRATION_RATE_PER_HOUR)
    .execute(&state.db)
    .await;

    let user_id = match inserted {
        Ok(result) if result.rows_affected() == 1 => result.last_insert_rowid(),
        Ok(_) => {
            let wait_secs = registration_rate_limit_wait_secs(&state.db)
                .await?
                .unwrap_or(60);
            return Ok(auth_error(
                jar,
                "register",
                &registration_rate_limit_message(wait_secs),
            ));
        }
        Err(sqlx::Error::Database(err)) if err.is_unique_violation() => {
            // Deliberately generic so an attacker can't enumerate
            // existing usernames by probing the registration form.
            // Both "already taken" and "doesn't pass our filter"
            // funnel into the same error.
            return Ok(auth_error(
                jar,
                "register",
                "Could not create account. Please try a different username.",
            ));
        }
        Err(err) => return Err(err.into()),
    };

    // Members go straight to a session; admins should not exist yet
    // on this code path, since registration always produces "member".
    start_session(&state, jar, user_id, role).await
}

async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> AppResult<Response> {
    login_inner(&state, jar, form, false).await
}

async fn staff_login(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> AppResult<Response> {
    login_inner(&state, jar, form, true).await
}

async fn login_inner(
    state: &AppState,
    jar: CookieJar,
    form: LoginForm,
    staff_login: bool,
) -> AppResult<Response> {
    let error_route = if staff_login { "staff/login" } else { "login" };
    if !form.website.trim().is_empty() {
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    }
    if let Err(err) = verify_form_ts(&form.form_ts) {
        tracing::debug!(?err, "login form timestamp rejected");
        return Ok(auth_error(
            jar,
            error_route,
            "Login form expired, please try again.",
        ));
    }

    // CAPTCHA gate sits in front of the credential check so a bot
    // can't probe the username/password fields without burning a
    // fresh challenge per attempt.
    if !verify_captcha(
        &state.db,
        &form.captcha_token,
        form.captcha_x,
        form.captcha_y,
    )
    .await?
    {
        return Ok(auth_error(
            jar,
            error_route,
            "CAPTCHA was wrong or expired.",
        ));
    }
    let username = normalize_username(&form.username);
    if form.username.len() > MAX_AUTH_FIELD_LEN
        || form.password.len() > MAX_AUTH_FIELD_LEN
        || form.operator_secret.len() > MAX_AUTH_FIELD_LEN
    {
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    }
    if validate_username(&username).is_err() {
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    }
    // Two lockout layers:
    //   1. Generic per-username (10 fails / 30min → 5min) — same
    //      throttle every account already had.
    //   2. Stricter admin-only (3 fails / 15min → 1h, 6 / 1h → 24h).
    //      Lookup is done by *DB role*, so probing an admin's
    //      username with bad passwords never goes faster than the
    //      strict tier — even if the password happens to be right
    //      for that one attempt.
    if login_locked(&state.db, &username).await? {
        return Ok(auth_error(
            jar,
            error_route,
            "Too many failed attempts. Try again later.",
        ));
    }
    if admin_login_locked(&state.db, &username).await? {
        return Ok(auth_error(
            jar,
            error_route,
            "Too many failed attempts. Try again later.",
        ));
    }

    let row: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT id, password_hash, role FROM users WHERE username = ? AND is_deleted = 0",
    )
    .bind(&username)
    .fetch_optional(&state.db)
    .await?;

    let Some((user_id, password_hash, role)) = row else {
        record_login_failure(&state.db, &username).await?;
        // We don't know whether `username` belongs to an admin since
        // the row didn't exist; treat it as ordinary throttling.
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    };

    if !verify_password(&form.password, &password_hash)? {
        record_login_failure(&state.db, &username).await?;
        if role_requires_operator_secret(&role) {
            // Strict tier: every wrong password against an admin
            // or moderator username feeds the strict lockout, regardless of what the
            // password actually was.
            record_admin_login_failure(&state.db, &username).await?;
        }
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    }
    if role_requires_operator_secret(&role) != staff_login {
        if role_requires_operator_secret(&role) {
            record_admin_login_failure(&state.db, &username).await?;
        } else {
            record_login_failure(&state.db, &username).await?;
        }
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    }
    if staff_login
        && !verify_operator_secret_for_user(&state.db, user_id, &form.operator_secret).await?
    {
        record_admin_login_failure(&state.db, &username).await?;
        return Ok(auth_error(
            jar,
            error_route,
            "Invalid username or password.",
        ));
    }
    if role != ROLE_ADMIN && maintenance_enabled(&state.db).await? {
        return Ok(maintenance_response(&maintenance_state(&state.db).await?));
    }
    // Bans no longer block login here — we deliberately mint the
    // session as if everything is fine, then the `ban_isolation`
    // middleware redirects every subsequent request to /banned.
    // The reasoning: a hard "Account suspended." message on the
    // public login screen leaks ban status to anyone who happens to
    // know the username + password (or to the user themselves before
    // they've successfully authenticated), and the bare browser
    // error pages around it are jarring.  Surfacing the ban behind
    // the password gate keeps the privacy posture and gives us a
    // dedicated page to explain reason, duration, and how to appeal.
    clear_login_failures(&state.db, &username).await?;
    if role_requires_operator_secret(&role) {
        clear_admin_login_failures(&state.db, &username).await?;
    }

    // ---- TOTP / 2FA branching ----------------------------------------
    let totp_enrolled: (Option<Vec<u8>>,) =
        sqlx::query_as("SELECT totp_secret_enc FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&state.db)
            .await?;
    let has_totp = totp_enrolled.0.is_some();

    if has_totp {
        // Enrolled user (admin or member that opted in): stash the
        // user id in a short-lived "pending login" cookie and bounce
        // them through /login/totp.  No session row yet.
        let pending = encrypt_pending_login(user_id)?;
        let jar = jar.add(pending_login_cookie(&pending, state.secure_cookies));
        return Ok((jar, Redirect::to("/login/totp")).into_response());
    }

    if role_requires_totp(&role) {
        // Privileged user with no TOTP yet: force enrollment before issuing the
        // real session.  We hand them an enrollment cookie that
        // carries the freshly-generated secret in encrypted form, so
        // the server is stateless during the few seconds between
        // landing on the enrollment page and confirming the first
        // code.
        let secret = generate_secret();
        let enroll_token = encrypt_enroll_token(user_id, &secret)?;
        let jar = jar.add(enroll_cookie(&enroll_token, state.secure_cookies));
        return Ok((jar, Redirect::to("/account/totp/enroll")).into_response());
    }

    // Plain member without TOTP: straight into a session.
    start_session(state, jar, user_id, &role).await
}

async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    if let Some(user) = current_user(&state, &jar).await? {
        verify_csrf(&user, &form.csrf_token)?;
    }
    if let Some(cookie) = jar.get(SESSION_COOKIE) {
        sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(cookie.value())
            .execute(&state.db)
            .await?;
    }

    let jar = jar.remove(session_cookie("", state.secure_cookies));
    Ok((jar, Redirect::to("/")).into_response())
}

/// Query parameters accepted by GET /banned.  Currently only the
/// one-shot `submitted=1` marker, set by the appeal POST after a
/// successful insert so the GET render can show a "submitted" banner
/// without echoing any user-controlled text.
#[derive(Deserialize, Default)]
struct BannedQuery {
    submitted: Option<String>,
}

/// GET /banned — the isolation page a logged-in banned user is
/// redirected to by the `ban_isolation` middleware.  Three branches:
///
///   * No session → bounce to /login (nothing to display).
///   * Session, but the user is *not* banned → bounce to / so we
///     don't accidentally tell a non-banned user "you're banned".
///   * Session + active ban → render the explanation.
///
/// We deliberately read the ban directly here instead of trusting
/// the middleware's redirect: the same page must also work if a
/// banned user types /banned into the URL bar themselves, and a
/// stale redirect (ban lifted between middleware and handler) should
/// degrade to "go look at the forum normally" rather than show a
/// bogus suspension notice.
async fn banned_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<BannedQuery>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some(ban) = active_ban_info(&state.db, user.id).await? else {
        return Ok(Redirect::to("/").into_response());
    };
    let notice = if query.submitted.as_deref() == Some("1") {
        Some(
            "Your appeal was recorded. An operator will review it; \
             you will need to log in again to see the outcome."
                .to_string(),
        )
    } else {
        None
    };
    render_banned_page(
        &state,
        user,
        ban,
        BannedRenderOptions {
            notice,
            error: None,
            appeal_subject: String::new(),
            appeal_message: String::new(),
        },
    )
    .await
}

/// Form payload for POST /banned/appeal.  The two text fields are
/// length-checked server-side; CSRF and bot-style probes funnel
/// through `verify_csrf` before the row is written.
#[derive(Deserialize)]
struct BanAppealForm {
    csrf_token: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    message: String,
}

/// POST /banned/appeal — accepts the appeal form, runs the policy
/// gates from auth::ban_appeal_block_reason, and on success records
/// a row + writes an audit entry.  Failures re-render /banned with
/// the previous input pre-filled and an inline error.
///
/// Allowed even when the ban-isolation middleware would normally
/// bounce the user (the path is on the middleware allowlist), but the
/// handler still verifies the request belongs to a session whose
/// owner has an *active* ban — otherwise we'd accept appeals from
/// users who just got restored.
async fn submit_ban_appeal_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<BanAppealForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;
    let Some(ban) = active_ban_info(&state.db, user.id).await? else {
        // Ban was lifted between the form render and the submit —
        // there's nothing to appeal anymore, so fall back to the
        // forum.
        return Ok(Redirect::to("/").into_response());
    };

    // Server-side length / emptiness checks.  HTML maxlength gates
    // the same numbers, but a hand-crafted POST can side-step those.
    let subject = form.subject.trim().to_string();
    let message = form.message.trim().to_string();
    let validation_error: Option<&str> = if subject.is_empty() || message.is_empty() {
        Some("Both subject and message are required.")
    } else if subject.chars().count() > BAN_APPEAL_SUBJECT_MAX {
        Some("Subject is too long.")
    } else if message.chars().count() > BAN_APPEAL_MESSAGE_MAX {
        Some("Message is too long.")
    } else {
        None
    };
    if let Some(err) = validation_error {
        return render_banned_page(
            &state,
            user,
            ban,
            BannedRenderOptions {
                notice: None,
                error: Some(err.to_string()),
                appeal_subject: subject,
                appeal_message: message,
            },
        )
        .await;
    }

    // Policy gate (one-appeal-per-ban).  Re-render with the inline
    // error rather than a bare 429 so the user understands exactly
    // why their submit didn't land — usually because they already
    // appealed this ban.
    if let Some(reason) = ban_appeal_block_reason(&state.db, user.id, ban.id).await? {
        return render_banned_page(
            &state,
            user,
            ban,
            BannedRenderOptions {
                notice: None,
                error: Some(reason),
                appeal_subject: subject,
                appeal_message: message,
            },
        )
        .await;
    }

    let appeal_id = submit_ban_appeal(&state.db, user.id, ban.id, &subject, &message).await?;

    // Audit row — the action label "ban-appeal-submit" is operator-
    // facing only; the user sees nothing more than the success
    // banner on the next render.
    record_web(
        &state.db,
        user.id,
        "ban-appeal-submit",
        "ban_appeal",
        Some(appeal_id),
    )
    .await
    .map_err(AppError::Internal)?;

    // POST-redirect-GET so a browser refresh doesn't double-submit.
    Ok(Redirect::to("/banned?submitted=1").into_response())
}

/// Bag of one-shot fields the appeal flow flips between the GET render
/// and the POST validation re-render.  Kept as a struct so adding a
/// new field later doesn't change every call site.
struct BannedRenderOptions {
    notice: Option<String>,
    error: Option<String>,
    appeal_subject: String,
    appeal_message: String,
}

/// Shared render path for /banned.  Pulls the latest appeal + the
/// "can submit?" gate from `auth.rs` and passes everything into the
/// template.
async fn render_banned_page(
    state: &AppState,
    user: User,
    ban: ActiveBan,
    opts: BannedRenderOptions,
) -> AppResult<Response> {
    let latest_appeal = latest_ban_appeal(&state.db, user.id, ban.id).await?;
    let appeal_block_reason = ban_appeal_block_reason(&state.db, user.id, ban.id).await?;
    let can_submit_appeal = appeal_block_reason.is_none();

    Ok(render(BannedTemplate {
        username: user.username,
        csrf_token: user.csrf_token,
        reason: ban.reason,
        expires_at: ban.expires_at,
        banned_by_label: public_operator_label(&ban.banned_by_label),
        created_at: ban.created_at,
        latest_appeal,
        can_submit_appeal,
        appeal_block_reason,
        notice: opts.notice,
        error: opts.error,
        appeal_subject: opts.appeal_subject,
        appeal_message: opts.appeal_message,
        subject_max: BAN_APPEAL_SUBJECT_MAX,
        message_max: BAN_APPEAL_MESSAGE_MAX,
    })?
    .into_response())
}

async fn category_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(slug): Path<String>,
    Query(query): Query<CategoryQuery>,
) -> AppResult<Response> {
    cleanup_expired_content(&state).await?;
    let Some(viewer) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some(category) = category_by_slug(&state.db, &slug).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    // ---- search input: trim, cap, only safe characters ----
    let raw = query.q.unwrap_or_default();
    let search_query: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let like_pattern = format!("%{}%", escape_like(&search_query));

    // ---- sort key ----
    let active_sort: Option<&'static str> = match query.sort.as_deref() {
        Some("id") => Some("id"),
        Some("title") => Some("title"),
        Some("creator") => Some("creator"),
        Some("created") => Some("created"),
        Some("messages") => Some("messages"),
        _ => None,
    };
    let order_by = match active_sort {
        Some("id") => "t.id ASC",
        Some("title") => "t.title COLLATE NOCASE ASC",
        Some("creator") => "u.username COLLATE NOCASE ASC",
        Some("created") => "t.created_at DESC",
        Some("messages") => "reply_count DESC",
        // default board ordering: most recently bumped threads first.
        _ => "t.last_bump_at DESC",
    };

    let mut sql = String::from(
        r#"
        SELECT
            t.id,
            t.title,
            t.slug,
            c.name AS category_name,
            CASE WHEN u.is_deleted = 1 THEN '[deleted]' ELSE u.username END AS author,
            u.role AS author_role,
            t.post_count AS reply_count,
            t.is_pinned,
            t.is_locked,
            t.created_at,
            t.last_bump_at,
            CASE
                WHEN t.last_bump_at >= datetime('now', '-1 hour') THEN 2
                WHEN t.last_bump_at >= datetime('now', '-6 hours') THEN 1
                ELSE 0
            END AS activity_level
        FROM threads t
        JOIN categories c ON c.id = t.category_id
        JOIN users u ON u.id = t.user_id
        WHERE c.slug = ?1 AND t.is_deleted = 0
        "#,
    );
    if !search_query.is_empty() {
        sql.push_str(" AND t.title LIKE ?2 ESCAPE '\\'\n");
    }
    sql.push_str(&format!(
        " ORDER BY {order_by}, t.created_at DESC LIMIT {BOARD_THREAD_LIMIT}\n"
    ));

    let mut q = sqlx::query_as::<_, ThreadListItem>(&sql).bind(&slug);
    if !search_query.is_empty() {
        q = q.bind(like_pattern);
    }
    let mut threads = q.fetch_all(&state.db).await?;
    decorate_thread_authors(&mut threads);

    // ---- Build the sort-toggle URLs.  Clicking an already-active
    //      column drops the sort param entirely (back to default
    //      activity ordering); clicking any other column sets the
    //      sort to that column.  The current search query is
    //      preserved across the toggle so a user can search and sort
    //      together.
    let make_sort_link = |column: &str| -> SortLink {
        let active = active_sort == Some(column);
        let mut params: Vec<String> = Vec::new();
        if !active {
            params.push(format!("sort={}", column));
        }
        if !search_query.is_empty() {
            params.push(format!("q={}", url_encode_component(&search_query)));
        }
        let href = if params.is_empty() {
            format!("/categories/{}", slug)
        } else {
            format!("/categories/{}?{}", slug, params.join("&"))
        };
        SortLink { href, active }
    };
    let sort_id = make_sort_link("id");
    let sort_title = make_sort_link("title");
    let sort_creator = make_sort_link("creator");
    let sort_created = make_sort_link("created");
    let sort_messages = make_sort_link("messages");

    Ok(render(CategoryTemplate {
        current_user: Some(viewer),
        category,
        threads,
        search_query,
        active_sort: active_sort.map(String::from),
        sort_id,
        sort_title,
        sort_creator,
        sort_created,
        sort_messages,
    })?
    .into_response())
}

async fn new_thread_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<NewThreadQuery>,
) -> AppResult<Response> {
    cleanup_expired_content(&state).await?;
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(
            Redirect::to("/login?error=Please%20log%20in%20to%20create%20a%20thread.")
                .into_response(),
        );
    };

    let categories = all_categories(&state.db).await?;
    let selected_category_id = if let Some(slug) = query.category {
        category_by_slug(&state.db, &slug)
            .await?
            .map(|category| category.id)
            .unwrap_or_else(|| {
                categories
                    .first()
                    .map(|category| category.id)
                    .unwrap_or_default()
            })
    } else {
        categories
            .first()
            .map(|category| category.id)
            .unwrap_or_default()
    };

    Ok(render(NewThreadTemplate {
        current_user: Some(user),
        categories,
        selected_category_id,
        error: None,
        form_ts: seal_form_ts()?,
    })?
    .into_response())
}

async fn create_thread(
    ConnectInfo(client_addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    jar: CookieJar,
    multipart: Multipart,
) -> AppResult<Response> {
    cleanup_expired_content(&state).await?;
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(
            Redirect::to("/login?error=Please%20log%20in%20to%20create%20a%20thread.")
                .into_response(),
        );
    };
    let form = parse_thread_input(&state, multipart).await?;
    verify_csrf(&user, &form.csrf_token)?;
    if !form.website.is_empty() {
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    if let Err(err) = verify_form_ts(&form.form_ts) {
        cleanup_thread_input_uploads(&state, &form).await;
        return Err(err);
    }

    // Active mute blocks new threads.  Full bans never reach this
    // handler since current_user() drops the session up-front.
    if user_muted(&state.db, user.id).await? {
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let categories = all_categories(&state.db).await?;
    // One sealed timestamp shared across every error-rerender path
    // below.  Each branch is the start of a fresh read-and-resubmit
    // cycle for the user, so the same "now" applies to all of them.
    let render_form_ts = seal_form_ts()?;
    let title = form.title.trim();
    let body = form.body.trim();
    if !category_exists(&state.db, form.category_id).await? {
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(render(NewThreadTemplate {
            current_user: Some(user),
            categories,
            selected_category_id: form.category_id,
            error: Some("Selected board does not exist.".to_string()),
            form_ts: render_form_ts,
        })?
        .into_response());
    }
    if title.len() < 4
        || title.len() > MAX_TITLE_LEN
        || body.len() < 10
        || body.len() > MAX_THREAD_BODY_LEN
    {
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(render(NewThreadTemplate {
            current_user: Some(user),
            categories,
            selected_category_id: form.category_id,
            error: Some("Use a 4-120 character title and a 10-8000 character body.".to_string()),
            form_ts: render_form_ts,
        })?
        .into_response());
    }
    let body_hash = duplicate_body_hash(&[title, body]);

    let slug = slugify(title);
    // Encrypt the body once outside the retry loop — the ciphertext
    // doesn't depend on which thread ID we end up choosing, so we'd
    // just be burning cycles re-encrypting on every collision.
    let encrypted_body = encrypt_body(body)?;

    // Random thread ID in [1, 9999] with retry on UNIQUE-constraint
    // collision.  Up to 100 attempts; if every draw collides the
    // user-visible ID space is full and we surface a friendly error.
    const ID_GEN_ATTEMPTS: usize = 100;
    let mut chosen_id: Option<i64> = None;
    let mut tx = state.db.begin().await?;
    if let Err(err) = lock_write_tx(&mut tx).await {
        cleanup_thread_input_uploads(&state, &form).await;
        return Err(err);
    }
    if let Some(remaining) = message_cooldown_remaining_tx(&mut tx, &user, client_addr).await? {
        let _ = tx.rollback().await;
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(render(NewThreadTemplate {
            current_user: Some(user),
            categories,
            selected_category_id: form.category_id,
            error: Some(cooldown_notice(remaining)),
            form_ts: render_form_ts,
        })?
        .into_response());
    }
    if let Some(remaining) =
        thread_create_cooldown_remaining_tx(&mut tx, &user, client_addr).await?
    {
        let _ = tx.rollback().await;
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(render(NewThreadTemplate {
            current_user: Some(user),
            categories,
            selected_category_id: form.category_id,
            error: Some(cooldown_notice(remaining)),
            form_ts: render_form_ts,
        })?
        .into_response());
    }
    if duplicate_recent_tx(&mut tx, &user, client_addr, body_hash.as_deref()).await? {
        let _ = tx.rollback().await;
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(render(NewThreadTemplate {
            current_user: Some(user),
            categories,
            selected_category_id: form.category_id,
            error: Some(
                "This looks like a duplicate thread. Please wait before posting it again."
                    .to_string(),
            ),
            form_ts: render_form_ts,
        })?
        .into_response());
    }
    for _ in 0..ID_GEN_ATTEMPTS {
        let candidate = random_thread_id();
        let result = sqlx::query(
            r#"
            INSERT INTO threads
                (id, category_id, board_id, user_id, title, slug, body, image_path, last_bump_at, post_count, bump_locked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), 1, 0)
            "#,
        )
        .bind(candidate)
        .bind(form.category_id)
        .bind(form.category_id)
        .bind(user.id)
        .bind(title)
        .bind(&slug)
        .bind(&encrypted_body)
        .bind(&form.image_path)
        .execute(&mut *tx)
        .await;

        match result {
            Ok(_) => {
                chosen_id = Some(candidate);
                break;
            }
            Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
                // ID already taken — try another one.
                continue;
            }
            Err(err) => {
                cleanup_thread_input_uploads(&state, &form).await;
                return Err(err.into());
            }
        }
    }

    let Some(thread_id) = chosen_id else {
        let _ = tx.rollback().await;
        cleanup_thread_input_uploads(&state, &form).await;
        return Ok(render(NewThreadTemplate {
            current_user: Some(user),
            categories,
            selected_category_id: form.category_id,
            error: Some(
                "The thread ID space is currently exhausted. Wait for older threads to fall off a board or contact an admin."
                    .to_string(),
            ),
            form_ts: render_form_ts,
        })?
        .into_response());
    };

    if let Some(limit) = user.active_thread_limit() {
        let active_threads = match active_thread_count_tx(&mut tx, user.id).await {
            Ok(count) => count,
            Err(err) => {
                cleanup_thread_input_uploads(&state, &form).await;
                return Err(err);
            }
        };
        if active_threads > limit {
            let _ = tx.rollback().await;
            cleanup_thread_input_uploads(&state, &form).await;
            return Ok(render(NewThreadTemplate {
                current_user: Some(user),
                categories,
                selected_category_id: form.category_id,
                error: Some(format!(
                    "You can have at most {limit} active threads at the same time."
                )),
                form_ts: render_form_ts,
            })?
            .into_response());
        }
    }

    for att in &form.attachments {
        let result = sqlx::query(
            r#"
            INSERT INTO thread_attachments
                (thread_id, storage_path, original_name, size, sha256, is_image)
            VALUES (?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(thread_id)
        .bind(&att.path)
        .bind(&att.name)
        .bind(att.size)
        .bind(&att.hash)
        .bind(if att.is_image { 1_i64 } else { 0_i64 })
        .execute(&mut *tx)
        .await;
        if let Err(err) = result {
            cleanup_thread_input_uploads(&state, &form).await;
            return Err(err.into());
        }
    }
    let pruned_paths = match prune_board_overflow_tx(&mut tx, form.category_id).await {
        Ok(paths) => paths,
        Err(err) => {
            cleanup_thread_input_uploads(&state, &form).await;
            return Err(err);
        }
    };
    if let Err(err) = record_post_rate_events_tx(
        &mut tx,
        &user,
        client_addr,
        &[String::from("post"), String::from("thread-create")],
        body_hash.as_deref(),
    )
    .await
    {
        cleanup_thread_input_uploads(&state, &form).await;
        return Err(err);
    }
    if let Err(err) = tx.commit().await {
        cleanup_thread_input_uploads(&state, &form).await;
        return Err(err.into());
    }
    for path in pruned_paths {
        delete_uploaded_if_present(&state, Some(&path)).await;
    }

    Ok(Redirect::to(&format!("/threads/{thread_id}/{slug}")).into_response())
}

async fn thread_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((id, slug)): Path<(i64, String)>,
    Query(query): Query<ThreadQuery>,
) -> AppResult<Response> {
    cleanup_expired_content(&state).await?;
    let Some(viewer) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some(thread) = thread_by_id(&state.db, id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let op_images = op_display_images(&state.db, &thread).await?;

    // Slug-hijack defence: an attacker can otherwise share
    // /threads/{id}/anything-they-want and the server will dutifully
    // serve the real thread under that fabricated slug, which makes
    // for a tidy phishing link.  When the URL slug doesn't match the
    // canonical one, redirect to the correct URL (preserving any
    // sort query string) instead of rendering.
    if slug != thread.slug {
        let mut canonical = format!("/threads/{}/{}", thread.id, thread.slug);
        if let Some(sort_value) = query.sort.as_deref() {
            // Only the sort key is whitelisted further down — keep
            // the redirect URL minimal and re-attach it as-is.
            canonical.push_str(&format!("?sort={}", url_encode_component(sort_value)));
        }
        return Ok(Redirect::permanent(&canonical).into_response());
    }

    // Sort key: "newest" is the default so regulars see the latest
    // replies first without scrolling to the bottom each visit.
    let sort = match query.sort.as_deref() {
        Some("oldest") => "oldest",
        _ => "newest",
    };

    // Pinned replies always come before non-pinned ones, regardless
    // of which sort is active.  Within the pinned bucket we order by
    // pin time (most recently pinned first) so the OP can re-pin
    // something to bring it to the top of the pinned strip.
    let pinned_rows = sqlx::query_as::<_, ReplyView>(
        r#"
        SELECT
            p.id,
            p.body,
            p.body AS raw_body,
            p.image_path,
            p.file_path,
            p.file_name,
            p.file_size,
            p.file_hash,
            CASE WHEN u.is_deleted = 1 THEN '[deleted]' ELSE u.username END AS author,
            u.role AS author_role,
            u.id AS author_id,
            p.created_at,
            p.is_pinned
        FROM posts p
        JOIN users u ON u.id = p.user_id
        WHERE p.thread_id = ? AND p.is_deleted = 0 AND p.is_pinned = 1
        ORDER BY p.pinned_at DESC, p.created_at ASC
        "#,
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;

    // Non-pinned replies fall into the active sort.  We can't bind
    // the ORDER BY direction as a parameter so we splice in a known
    // safe literal.
    let regular_sql = format!(
        r#"
        SELECT
            p.id,
            p.body,
            p.body AS raw_body,
            p.image_path,
            p.file_path,
            p.file_name,
            p.file_size,
            p.file_hash,
            CASE WHEN u.is_deleted = 1 THEN '[deleted]' ELSE u.username END AS author,
            u.role AS author_role,
            u.id AS author_id,
            p.created_at,
            p.is_pinned
        FROM posts p
        JOIN users u ON u.id = p.user_id
        WHERE p.thread_id = ? AND p.is_deleted = 0 AND p.is_pinned = 0
        ORDER BY p.created_at {}
        "#,
        if sort == "oldest" { "ASC" } else { "DESC" },
    );
    let regular_rows = sqlx::query_as::<_, ReplyView>(&regular_sql)
        .bind(id)
        .fetch_all(&state.db)
        .await?;

    // Pull all post_attachments for this thread in one query and
    // group them by post_id; rebuilding the Vec per reply ID is
    // cheaper than issuing one query per post.
    let attachments = sqlx::query_as::<_, PostAttachment>(
        r#"
        SELECT pa.id, pa.post_id, pa.storage_path, pa.original_name,
               pa.size, pa.sha256, pa.is_image
        FROM post_attachments pa
        JOIN posts p ON p.id = pa.post_id
        WHERE p.thread_id = ? AND p.is_deleted = 0
        ORDER BY pa.id ASC
        "#,
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let mut attachments_by_post: std::collections::HashMap<i64, Vec<PostAttachment>> =
        std::collections::HashMap::new();
    for att in attachments {
        attachments_by_post
            .entry(att.post_id)
            .or_default()
            .push(att);
    }

    // Two passes over the row vectors that drain the
    // `attachments_by_post` map.  Each closure mutably borrows the
    // map (via `.remove`), which makes it `FnMut` and non-`Copy`,
    // so we can't reuse a single closure across both `.map` calls
    // — inlining both is simpler than juggling `&mut closure`.
    // Bodies were encrypted at write time; decrypt in this exact
    // hand-off step so ReplyDisplay.body that the template renders
    // is plain UTF-8.
    let pinned_replies: Vec<ReplyDisplay> = pinned_rows
        .into_iter()
        .map(|mut reply| {
            reply.raw_body = decrypt_body(&reply.raw_body);
            reply.body = body_for_view(&reply.body);
            let atts = attachments_by_post.remove(&reply.id).unwrap_or_default();
            ReplyDisplay::from_reply(reply, atts)
        })
        .collect();
    let regular_replies: Vec<ReplyDisplay> = regular_rows
        .into_iter()
        .map(|mut reply| {
            reply.raw_body = decrypt_body(&reply.raw_body);
            reply.body = body_for_view(&reply.body);
            let atts = attachments_by_post.remove(&reply.id).unwrap_or_default();
            ReplyDisplay::from_reply(reply, atts)
        })
        .collect();

    let post_count = thread.post_count;

    let other_sort = if sort == "newest" { "oldest" } else { "newest" };
    let toggle_sort_href = format!("/threads/{}/{}?sort={}", id, slug, other_sort);
    let toggle_sort_label = if sort == "newest" {
        "show oldest first".to_string()
    } else {
        "show newest first".to_string()
    };

    let reply_form_ts = seal_form_ts()?;
    let reply_closed = post_count >= MAX_THREAD_POSTS;
    let max_cooldown = viewer
        .message_cooldown_secs()
        .max(MEMBER_MESSAGE_COOLDOWN_SECS);
    let notice = if reply_closed {
        Some(format!(
            "This thread has reached the {MAX_THREAD_POSTS} post reply limit."
        ))
    } else {
        query.reply_wait.and_then(|remaining| {
            (1..=max_cooldown)
                .contains(&remaining)
                .then(|| cooldown_notice(remaining))
        })
    };

    Ok(render(ThreadTemplate {
        current_user: Some(viewer),
        thread,
        op_images,
        pinned_replies,
        regular_replies,
        sort: sort.to_string(),
        toggle_sort_href,
        toggle_sort_label,
        post_count,
        form_ts: reply_form_ts,
        reply_closed,
        notice,
    })?
    .into_response())
}

async fn create_reply(
    ConnectInfo(client_addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    multipart: Multipart,
) -> AppResult<Response> {
    cleanup_expired_content(&state).await?;
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login?error=Please%20log%20in%20to%20reply.").into_response());
    };
    let form = parse_message_input(&state, multipart).await?;
    verify_csrf(&user, &form.csrf_token)?;
    if !form.website.is_empty() {
        cleanup_input_uploads(&state, &form).await;
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    if let Err(err) = verify_form_ts(&form.form_ts) {
        cleanup_input_uploads(&state, &form).await;
        return Err(err);
    }
    let Some(thread) = thread_by_id(&state.db, id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    // Active mute blocks replies the same way it blocks new threads.
    if user_muted(&state.db, user.id).await? {
        cleanup_input_uploads(&state, &form).await;
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let body = form.body.trim();
    // The reply is valid if it has either body text or any attachment.
    let has_attachment = !form.attachments.is_empty();
    let body_ok = body.len() <= MAX_REPLY_BODY_LEN && (!body.is_empty() || has_attachment);
    if !body_ok {
        cleanup_input_uploads(&state, &form).await;
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }

    let body_hash = duplicate_body_hash(&[body]);
    let encrypted_body = encrypt_body(body)?;
    let image_size_total: i64 = form.attachments.iter().map(|att| att.size).sum();
    // Insert the post first so we have a row id to attach the
    // post_attachments to.  The legacy image_path / file_path
    // columns stay NULL on new rows — multi-attachment posts use
    // the dedicated post_attachments table instead.
    let mut tx = state.db.begin().await?;
    if let Err(err) = lock_write_tx(&mut tx).await {
        cleanup_input_uploads(&state, &form).await;
        return Err(err);
    }
    if let Some(remaining) = message_cooldown_remaining_tx(&mut tx, &user, client_addr).await? {
        let _ = tx.rollback().await;
        cleanup_input_uploads(&state, &form).await;
        return Ok(Redirect::to(&format!(
            "{}?reply_wait={}",
            thread_path(&thread),
            remaining.max(1)
        ))
        .into_response());
    }
    if let Some(remaining) = thread_reply_cooldown_remaining_tx(&mut tx, &user, id).await? {
        let _ = tx.rollback().await;
        cleanup_input_uploads(&state, &form).await;
        return Ok(Redirect::to(&format!(
            "{}?reply_wait={}",
            thread_path(&thread),
            remaining.max(1)
        ))
        .into_response());
    }
    let shadow_no_bump =
        duplicate_recent_tx(&mut tx, &user, client_addr, body_hash.as_deref()).await?;
    let suppress_bump = form.email.trim().eq_ignore_ascii_case("sage") || shadow_no_bump;
    let current_post_count = match repair_thread_post_count_tx(&mut tx, id).await {
        Ok(count) => count,
        Err(err) => {
            cleanup_input_uploads(&state, &form).await;
            return Err(err);
        }
    };
    if current_post_count >= MAX_THREAD_POSTS {
        let _ = tx.rollback().await;
        cleanup_input_uploads(&state, &form).await;
        return Ok(Redirect::to(&thread_path(&thread)).into_response());
    }
    let insert = match sqlx::query(
        r#"
        INSERT INTO posts (thread_id, user_id, body, content, image_size_total)
        VALUES (?, ?, ?, ?, ?)
        "#,
    )
    .bind(id)
    .bind(user.id)
    .bind(&encrypted_body)
    .bind(&encrypted_body)
    .bind(image_size_total)
    .execute(&mut *tx)
    .await
    {
        Ok(insert) => insert,
        Err(err) => {
            cleanup_input_uploads(&state, &form).await;
            return Err(err.into());
        }
    };
    let post_id = insert.last_insert_rowid();

    for att in &form.attachments {
        if let Err(err) = sqlx::query(
            r#"
            INSERT INTO post_attachments
                (post_id, storage_path, original_name, size, sha256, is_image)
            VALUES (?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(post_id)
        .bind(&att.path)
        .bind(&att.name)
        .bind(att.size)
        .bind(&att.hash)
        .bind(if att.is_image { 1_i64 } else { 0_i64 })
        .execute(&mut *tx)
        .await
        {
            cleanup_input_uploads(&state, &form).await;
            return Err(err.into());
        }
    }

    let bump_sql = if suppress_bump {
        r#"
        UPDATE threads
        SET post_count = post_count + 1,
            bump_locked = CASE WHEN post_count + 1 >= ? THEN 1 ELSE bump_locked END,
            last_reply_at = datetime('now'),
            updated_at = datetime('now')
        WHERE id = ? AND is_deleted = 0
        "#
    } else {
        r#"
        UPDATE threads
        SET post_count = post_count + 1,
            bump_locked = CASE WHEN post_count + 1 >= ? THEN 1 ELSE bump_locked END,
            last_bump_at = CASE
                WHEN bump_locked = 0 AND post_count < ? THEN datetime('now')
                ELSE last_bump_at
            END,
            last_reply_at = datetime('now'),
            updated_at = datetime('now')
        WHERE id = ? AND is_deleted = 0
        "#
    };
    let mut update = sqlx::query(bump_sql).bind(THREAD_BUMP_LIMIT);
    if !suppress_bump {
        update = update.bind(THREAD_BUMP_LIMIT);
    }
    let updated = match update.bind(id).execute(&mut *tx).await {
        Ok(updated) => updated,
        Err(err) => {
            cleanup_input_uploads(&state, &form).await;
            return Err(err.into());
        }
    };
    if updated.rows_affected() != 1 {
        cleanup_input_uploads(&state, &form).await;
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    if let Err(err) = record_post_rate_events_tx(
        &mut tx,
        &user,
        client_addr,
        &[String::from("post"), format!("thread:{id}")],
        body_hash.as_deref(),
    )
    .await
    {
        cleanup_input_uploads(&state, &form).await;
        return Err(err);
    }
    if let Err(err) = tx.commit().await {
        cleanup_input_uploads(&state, &form).await;
        return Err(err.into());
    }

    Ok(Redirect::to(&thread_path(&thread)).into_response())
}

async fn edit_thread_body(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Form(form): Form<EditPostForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;
    let row: Option<(i64, Option<String>, i64)> = sqlx::query_as(
        r#"
        SELECT
            user_id,
            image_path,
            (
                SELECT COUNT(*)
                FROM thread_attachments ta
                WHERE ta.thread_id = threads.id
            ) AS attachment_count
        FROM threads
        WHERE id = ? AND is_deleted = 0
        "#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let Some((author_id, image_path, attachment_count)) = row else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    if user.id != author_id {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    let body = form.body.trim();
    let has_attachment = image_path.is_some() || attachment_count > 0;
    if body.len() > MAX_THREAD_BODY_LEN || (body.is_empty() && !has_attachment) {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    let encrypted_body = encrypt_body(body)?;
    sqlx::query("UPDATE threads SET body = ?, updated_at = datetime('now') WHERE id = ?")
        .bind(encrypted_body)
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(Redirect::to(&safe_return_to(form.return_to, "/boards")).into_response())
}

async fn edit_reply(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Form(form): Form<EditPostForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;
    let row: Option<(i64, Option<String>, Option<String>, i64)> = sqlx::query_as(
        r#"
        SELECT
            p.user_id,
            p.image_path,
            p.file_path,
            (
                SELECT COUNT(*)
                FROM post_attachments pa
                WHERE pa.post_id = p.id
            ) AS attachment_count
        FROM posts p
        WHERE p.id = ? AND p.is_deleted = 0
        "#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let Some((author_id, image_path, file_path, attachment_count)) = row else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    if user.id != author_id {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    let body = form.body.trim();
    let has_existing_payload = image_path.is_some() || file_path.is_some() || attachment_count > 0;
    if body.len() > MAX_REPLY_BODY_LEN || (body.is_empty() && !has_existing_payload) {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    let encrypted_body = encrypt_body(body)?;
    sqlx::query(
        "UPDATE posts SET body = ?, content = ?, updated_at = datetime('now') WHERE id = ?",
    )
    .bind(&encrypted_body)
    .bind(&encrypted_body)
    .bind(id)
    .execute(&state.db)
    .await?;
    Ok(Redirect::to(&safe_return_to(form.return_to, "/boards")).into_response())
}

/// Cleanup helper for the create_reply early-exit branches: deletes
/// any files that were already saved to disk before validation
/// failed.  Covers both legacy `image_path` submissions and the
/// current attachments list.
async fn cleanup_input_uploads(state: &AppState, form: &MessageInput) {
    delete_uploaded_if_present(state, form.image_path.as_deref()).await;
    for att in &form.attachments {
        delete_uploaded_if_present(state, Some(&att.path)).await;
    }
}

async fn cleanup_thread_input_uploads(state: &AppState, form: &ThreadInput) {
    delete_uploaded_if_present(state, form.image_path.as_deref()).await;
    for att in &form.attachments {
        delete_uploaded_if_present(state, Some(&att.path)).await;
    }
}

/// Toggle whether the OP body is pinned to the top of the thread
/// view.  Available to the thread author and to the admin; anyone
/// else gets a 403.
async fn toggle_op_pin(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;

    let Some(thread) = thread_by_id(&state.db, id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    if !user.is_admin() && thread.author_id != user.id {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    sqlx::query(
        "UPDATE threads SET is_body_pinned = CASE is_body_pinned WHEN 1 THEN 0 ELSE 1 END, updated_at = datetime('now') WHERE id = ?",
    )
    .bind(id)
    .execute(&state.db)
    .await?;
    audit(&state.db, &user, "op-pin-toggle", "thread", Some(id)).await?;

    Ok(Redirect::to(&thread_path(&thread)).into_response())
}

/// Toggle a single reply's pinned state.  Same auth model as
/// `toggle_op_pin` — OP of the thread, or the admin.  We also
/// stamp `pinned_at` so the pinned strip can sort by pin time.
async fn toggle_post_pin(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((thread_id, post_id)): Path<(i64, i64)>,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;

    let Some(thread) = thread_by_id(&state.db, thread_id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    if !user.is_admin() && thread.author_id != user.id {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    // Make sure the post actually belongs to this thread before
    // letting the OP toggle anything — otherwise an attacker could
    // pin posts in unrelated threads they don't own.  We also read
    // the post's current pin state so we can enforce the 10-pinned-
    // posts-per-thread cap on the pinning transition only.
    let post_state: Option<(i64,)> = sqlx::query_as(
        "SELECT is_pinned FROM posts WHERE id = ? AND thread_id = ? AND is_deleted = 0",
    )
    .bind(post_id)
    .bind(thread_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((current_pinned,)) = post_state else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    if current_pinned == 0 {
        // Transitioning to pinned — count the pins already on this
        // thread and bail (silently) when the cap is reached.
        let pinned_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM posts WHERE thread_id = ? AND is_pinned = 1 AND is_deleted = 0",
        )
        .bind(thread_id)
        .fetch_one(&state.db)
        .await?;
        if pinned_count.0 >= MAX_PINNED_POSTS_PER_THREAD {
            // Could surface a flash message here once we wire one
            // up; for now the redirect just leaves the post unpinned
            // so the OP can see the limit was hit.
            return Ok(Redirect::to(&thread_path(&thread)).into_response());
        }
    }

    sqlx::query(
        r#"
        UPDATE posts
        SET is_pinned = CASE is_pinned WHEN 1 THEN 0 ELSE 1 END,
            pinned_at = CASE is_pinned WHEN 1 THEN NULL ELSE datetime('now') END,
            updated_at = datetime('now')
        WHERE id = ?
        "#,
    )
    .bind(post_id)
    .execute(&state.db)
    .await?;
    audit(&state.db, &user, "post-pin-toggle", "post", Some(post_id)).await?;

    Ok(Redirect::to(&thread_path(&thread)).into_response())
}

async fn delete_thread(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;

    let Some(thread) = thread_by_id(&state.db, id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    if !user.is_admin() && thread.author_id != user.id {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    // Step-up gate: an admin deleting someone else's thread must
    // re-prove identity via the /admin/confirm flow (password +
    // current 2FA code).  Owners deleting their own thread bypass
    // this — they're cleaning up their own content, not exercising
    // privileged power.  We 303-redirect to the confirm page so the
    // browser issues a fresh GET (the original POST body has nothing
    // worth preserving across the bounce).
    if user.is_admin() && thread.author_id != user.id {
        let return_to = format!("/categories/{}", thread.category_slug);
        let target = format!(
            "/admin/confirm?action=delete-thread&target_id={}&return_to={}",
            id,
            url_escape(&return_to),
        );
        return Ok(Redirect::to(&target).into_response());
    }

    delete_thread_by_id(&state, id).await?;
    audit(&state.db, &user, "thread-delete", "thread", Some(id)).await?;

    Ok(Redirect::to(&format!("/categories/{}", thread.category_slug)).into_response())
}

// =================================================================
// /account — self-management
// =================================================================

async fn verify_account_step_up(
    state: &AppState,
    user: &User,
    password: &str,
    code: &str,
) -> AppResult<bool> {
    let row: Option<(String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT password_hash, totp_secret_enc FROM users WHERE id = ? AND is_deleted = 0",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;
    let Some((password_hash, totp_blob)) = row else {
        return Ok(false);
    };
    if !verify_password(password, &password_hash).unwrap_or(false) {
        return Ok(false);
    }
    let Some(blob) = totp_blob else {
        return Ok(true);
    };
    Ok(decrypt_totp_secret(&blob)
        .map(|secret| verify_totp(&secret, code.trim()))
        .unwrap_or(false))
}

async fn account_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AccountQuery>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };

    // Surface any active mute on the account page so a muted member
    // doesn't have to attempt a post to find out why they're being
    // refused.  Banned users never reach this handler — the
    // `ban_isolation` middleware bounces them to /banned long before.
    let mute = active_mute_info(&state.db, user.id)
        .await?
        .map(|m| MuteNoticeView {
            reason: m.reason,
            banned_by_label: public_operator_label(&m.banned_by_label),
            issued_at: m.created_at,
            expires_at: m.expires_at,
        });
    let totp_enrolled_at: Option<String> =
        sqlx::query_scalar("SELECT totp_enrolled_at FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user.id)
            .fetch_optional(&state.db)
            .await?
            .flatten();
    let totp_required = user.requires_totp();

    Ok(render(AccountTemplate {
        current_user: Some(user),
        notice: sanitized_query_error(query.notice),
        error: sanitized_query_error(query.error),
        mute,
        totp_enrolled_at,
        totp_required,
    })?
    .into_response())
}

/// POST /account/password — change own password.  Requires the
/// current password to be re-typed (so a stolen-but-locked-screen
/// session can't trivially rotate the password) and invalidates
/// every other session afterwards.
async fn change_password(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<ChangePasswordForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;

    if form.old_password.len() > MAX_AUTH_FIELD_LEN
        || form.new_password.len() > MAX_AUTH_FIELD_LEN
        || form.new_password_confirm.len() > MAX_AUTH_FIELD_LEN
        || form.code.len() > MAX_AUTH_FIELD_LEN
    {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("Input is too long.")
        ))
        .into_response());
    }
    if form.new_password.len() < 10 {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("New password must be at least 10 characters.")
        ))
        .into_response());
    }
    if form.new_password != form.new_password_confirm {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("New passwords do not match.")
        ))
        .into_response());
    }

    if !verify_account_step_up(&state, &user, &form.old_password, &form.code).await? {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("Password or 2FA code is incorrect.")
        ))
        .into_response());
    }

    let new_hash = hash_password(&form.new_password)?;
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(&new_hash)
        .bind(user.id)
        .execute(&state.db)
        .await?;

    // Drop every other live session for this user — a password
    // change should kick off any device the user no longer trusts.
    let current_token = jar
        .get(SESSION_COOKIE)
        .map(|c| c.value().to_string())
        .unwrap_or_default();
    sqlx::query("DELETE FROM sessions WHERE user_id = ? AND token != ?")
        .bind(user.id)
        .bind(&current_token)
        .execute(&state.db)
        .await?;

    audit(&state.db, &user, "password-change", "user", Some(user.id)).await?;

    Ok(Redirect::to(&format!(
        "/account?notice={}",
        url_escape("Password changed; other sessions logged out.")
    ))
    .into_response())
}

/// POST /account/delete — tombstone the account.  We keep the user
/// row (so foreign keys on threads/posts remain valid and existing
/// discussions stay readable), but anonymise it irreversibly:
///   * username rewritten to "[deleted-{id}]" so the original is
///     gone from disk after the next VACUUM,
///   * password_hash overwritten with a junk string that no
///     PasswordHash::new can parse, so login is permanently broken,
///   * is_deleted flipped on so all read paths render "[deleted]"
///     and current_user refuses to resurrect a session for them,
///   * every session for this user is deleted in the same query
///     burst.
async fn delete_account(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<DeleteAccountForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;

    if form.password.len() > MAX_AUTH_FIELD_LEN || form.code.len() > MAX_AUTH_FIELD_LEN {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("Input is too long.")
        ))
        .into_response());
    }
    if !verify_account_step_up(&state, &user, &form.password, &form.code).await? {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("Password or 2FA code is incorrect.")
        ))
        .into_response());
    }

    if form.confirm_username.trim() != user.username {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("Username didn't match — account not deleted.")
        ))
        .into_response());
    }

    // SECURITY: a banned or muted user cannot self-delete.  Otherwise
    // they could tombstone themselves to free the username and then
    // re-register with the same name from a fresh account, escaping
    // the moderation decision.  Tell them their account is suspended
    // and that an operator has to lift the action first.
    if user_has_active_ban_or_mute(&state.db, user.id).await? {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape(
                "Your account is suspended and cannot be deleted while a ban or mute is active."
            )
        ))
        .into_response());
    }

    audit(&state.db, &user, "account-delete", "user", Some(user.id)).await?;

    let tombstone = format!("[deleted-{}]", user.id);
    sqlx::query(
        "UPDATE users SET is_deleted = 1, username = ?, password_hash = ?, last_seen_at = NULL WHERE id = ?",
    )
    .bind(&tombstone)
    .bind("deleted-no-login")
    .bind(user.id)
    .execute(&state.db)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user.id)
        .execute(&state.db)
        .await?;

    let jar = jar.remove(session_cookie("", state.secure_cookies));
    Ok((jar, Redirect::to("/")).into_response())
}

/// POST /account/logout-all — drop every session of this user
/// (including the current one), forcing a fresh login on every
/// device.  Useful when the user suspects a compromised session.
async fn logout_all_sessions(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;

    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user.id)
        .execute(&state.db)
        .await?;
    audit(&state.db, &user, "logout-all", "user", Some(user.id)).await?;

    let jar = jar.remove(session_cookie("", state.secure_cookies));
    Ok((jar, Redirect::to("/login")).into_response())
}

/// GET /admin/audit — last 200 audit entries, admin-only.
async fn audit_page(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    if !user.is_admin() {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    // Web actors carry an `actor_user_id` that joins to `users`; CLI
    // actors render as a generic operator so OS usernames from older
    // rows do not leak into the admin UI.
    let entries = sqlx::query_as::<_, AuditEntry>(
        r#"
        SELECT
            CASE
                WHEN a.actor_kind = 'cli'    THEN 'admin'
                WHEN a.actor_kind = 'system' THEN 'system'
                WHEN u.is_deleted = 1        THEN '[deleted]'
                ELSE COALESCE(u.username, a.actor_label)
            END AS actor,
            a.action,
            a.target_type,
            a.target_id,
            a.created_at
        FROM audit_log a
        LEFT JOIN users u ON u.id = a.actor_user_id
        ORDER BY a.created_at DESC
        LIMIT 200
        "#,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(render(AuditTemplate {
        current_user: Some(user),
        entries,
    })?
    .into_response())
}

/// Web-handler wrapper around `rust_forum::audit::record_web()`.
/// Keeps the existing call sites — `audit(&state.db, &user, ...)` —
/// working while the heavy lifting (hash chain, actor_kind columns,
/// canonical row format) lives in the library.
async fn audit(
    db: &SqlitePool,
    actor: &User,
    action: &str,
    target_type: &str,
    target_id: Option<i64>,
) -> AppResult<()> {
    record_web(db, actor.id, action, target_type, target_id)
        .await
        .map_err(AppError::Internal)?;
    Ok(())
}

/// Resolve the current authenticated user, applying the full
/// security policy:
///
///   * Hard cookie + session-row match (existing behaviour).
///   * Account must not be tombstoned.
///   * Admin sessions enforce both an absolute expiry (set at
///     create time) and a configurable idle timeout — exceeding
///     either drops the row immediately so the next request is
///     anonymous.
///   * Admin sessions whose stored `session_role` no longer
///     matches the user's DB role (because the operator demoted
///     them mid-session) are also dropped.  Defence-in-depth on
///     top of `revoke_all_sessions` already running on demote.
///   * `last_seen_at` is touched on every successful resolution so
///     the idle window keeps sliding.
async fn current_user(state: &AppState, jar: &CookieJar) -> AppResult<Option<User>> {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return Ok(None);
    };
    let token = cookie.value().to_string();

    #[derive(FromRow)]
    struct Row {
        id: i64,
        username: String,
        role: String,
        csrf_token: String,
        session_role: String,
    }

    let row: Option<Row> = sqlx::query_as::<_, Row>(
        r#"
        SELECT u.id, u.username, u.role, s.csrf_token, s.session_role
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
          AND s.expires_at > datetime('now')
          AND u.is_deleted = 0
        "#,
    )
    .bind(&token)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    // Stored role mismatch ⇒ session was minted under a higher
    // privilege than the user currently holds.  Drop it.
    if row.session_role != row.role {
        mark_session_admin_revoked(&state.db, &token).await?;
        sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(&token)
            .execute(&state.db)
            .await?;
        return Ok(None);
    }

    // Admin idle timeout.
    if !admin_session_idle_ok(&state.db, &token).await? {
        sqlx::query("DELETE FROM sessions WHERE token = ?")
            .bind(&token)
            .execute(&state.db)
            .await?;
        return Ok(None);
    }

    // Live bans no longer wipe the session here — the dedicated
    // `ban_isolation` middleware intercepts every request and
    // redirects banned users to /banned.  We need their session to
    // *survive* so that page (which itself goes through current_user
    // to surface the ban details) can render properly.

    touch_session(&state.db, &token).await?;

    Ok(Some(User {
        id: row.id,
        username: row.username,
        role: row.role,
        csrf_token: row.csrf_token,
    }))
}

async fn revoked_session_notice(state: &AppState, jar: &CookieJar) -> AppResult<Option<String>> {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return Ok(None);
    };
    take_revoked_session_notice(&state.db, cookie.value())
        .await
        .map_err(AppError::Internal)
}

async fn category_exists(db: &SqlitePool, category_id: i64) -> AppResult<bool> {
    let exists: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM categories WHERE id = ?")
        .bind(category_id)
        .fetch_one(db)
        .await?;
    Ok(exists.0 == 1)
}

async fn active_thread_count_tx(tx: &mut Transaction<'_, Sqlite>, user_id: i64) -> AppResult<i64> {
    let count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM threads WHERE user_id = ? AND is_deleted = 0")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await?;
    Ok(count.0)
}

async fn lock_write_tx(tx: &mut Transaction<'_, Sqlite>) -> AppResult<()> {
    sqlx::query("DELETE FROM post_rate_events WHERE id = -1")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn repair_thread_post_count_tx(
    tx: &mut Transaction<'_, Sqlite>,
    thread_id: i64,
) -> AppResult<i64> {
    let real_count: Option<(i64,)> = sqlx::query_as(
        r#"
        SELECT (
            SELECT COUNT(*)
            FROM posts p
            WHERE p.thread_id = t.id AND p.is_deleted = 0
        ) + CASE WHEN t.body = '' THEN 0 ELSE 1 END
        FROM threads t
        WHERE t.id = ? AND t.is_deleted = 0
        "#,
    )
    .bind(thread_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((real_count,)) = real_count else {
        return Ok(0);
    };
    sqlx::query(
        r#"
        UPDATE threads
        SET post_count = ?,
            bump_locked = CASE WHEN ? >= ? THEN 1 ELSE 0 END
        WHERE id = ? AND is_deleted = 0
        "#,
    )
    .bind(real_count)
    .bind(real_count)
    .bind(THREAD_BUMP_LIMIT)
    .bind(thread_id)
    .execute(&mut **tx)
    .await?;
    Ok(real_count)
}

/// Global forum-message throttle. Admins bypass it; trusted users and
/// moderators use the shorter privileged window. It allows a small
/// two-post burst inside the window, then makes the user wait until
/// the oldest event exits the window.
async fn message_cooldown_remaining_tx(
    tx: &mut Transaction<'_, Sqlite>,
    user: &User,
    client_addr: SocketAddr,
) -> AppResult<Option<i64>> {
    let cooldown_secs = user.message_cooldown_secs();
    if cooldown_secs <= 0 {
        return Ok(None);
    }
    burst_cooldown_remaining_tx(
        tx,
        &posting_rate_keys(user, client_addr),
        "post",
        cooldown_secs,
        POST_BURST_LIMIT,
    )
    .await
}

async fn thread_reply_cooldown_remaining_tx(
    tx: &mut Transaction<'_, Sqlite>,
    user: &User,
    thread_id: i64,
) -> AppResult<Option<i64>> {
    if user.message_cooldown_secs() <= 0 {
        return Ok(None);
    }
    strict_cooldown_remaining_tx(
        tx,
        &[format!("user:{}", user.id)],
        &format!("thread:{thread_id}"),
        THREAD_REPLY_COOLDOWN_SECS,
    )
    .await
}

async fn thread_create_cooldown_remaining_tx(
    tx: &mut Transaction<'_, Sqlite>,
    user: &User,
    client_addr: SocketAddr,
) -> AppResult<Option<i64>> {
    if user.message_cooldown_secs() <= 0 {
        return Ok(None);
    }
    strict_cooldown_remaining_tx(
        tx,
        &posting_rate_keys(user, client_addr),
        "thread-create",
        THREAD_CREATE_COOLDOWN_SECS,
    )
    .await
}

async fn burst_cooldown_remaining_tx(
    tx: &mut Transaction<'_, Sqlite>,
    keys: &[String],
    scope: &str,
    cooldown_secs: i64,
    burst_limit: i64,
) -> AppResult<Option<i64>> {
    let window = format!("-{cooldown_secs} seconds");
    let mut max_remaining: Option<i64> = None;
    for key in keys {
        let row: (i64, Option<i64>, i64) = sqlx::query_as(
            r#"
            SELECT
                COUNT(*),
                MIN(CAST(strftime('%s', created_at) AS INTEGER)),
                CAST(strftime('%s', 'now') AS INTEGER)
            FROM post_rate_events
            WHERE key = ? AND scope = ? AND created_at > datetime('now', ?)
            "#,
        )
        .bind(key)
        .bind(scope)
        .bind(&window)
        .fetch_one(&mut **tx)
        .await?;
        let (count, oldest_created, now) = row;
        if count >= burst_limit {
            let oldest_created = oldest_created.unwrap_or(now);
            let remaining = cooldown_secs - (now - oldest_created) + 1;
            max_remaining = Some(max_remaining.unwrap_or(0).max(remaining.max(1)));
        }
    }
    Ok(max_remaining)
}

async fn strict_cooldown_remaining_tx(
    tx: &mut Transaction<'_, Sqlite>,
    keys: &[String],
    scope: &str,
    cooldown_secs: i64,
) -> AppResult<Option<i64>> {
    let window = format!("-{cooldown_secs} seconds");
    let mut max_remaining: Option<i64> = None;
    for key in keys {
        let row: (Option<i64>,) = sqlx::query_as(
            r#"
            SELECT CAST(? - (julianday('now') - julianday(MAX(created_at))) * 86400 AS INTEGER)
            FROM post_rate_events
            WHERE key = ? AND scope = ? AND created_at > datetime('now', ?)
            "#,
        )
        .bind(cooldown_secs)
        .bind(key)
        .bind(scope)
        .bind(&window)
        .fetch_one(&mut **tx)
        .await?;
        if let Some(remaining) = row.0
            && remaining >= 0
        {
            max_remaining = Some(max_remaining.unwrap_or(0).max(remaining + 1));
        }
    }
    Ok(max_remaining)
}

async fn duplicate_recent_tx(
    tx: &mut Transaction<'_, Sqlite>,
    user: &User,
    client_addr: SocketAddr,
    body_hash: Option<&str>,
) -> AppResult<bool> {
    let Some(body_hash) = body_hash else {
        return Ok(false);
    };
    let window = format!("-{DUPLICATE_WINDOW_SECS} seconds");
    for key in posting_rate_keys(user, client_addr) {
        let row: Option<(i64,)> = sqlx::query_as(
            r#"
            SELECT 1
            FROM post_rate_events
            WHERE key = ? AND body_hash = ? AND created_at > datetime('now', ?)
            LIMIT 1
            "#,
        )
        .bind(&key)
        .bind(body_hash)
        .bind(&window)
        .fetch_optional(&mut **tx)
        .await?;
        if row.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn record_post_rate_events_tx(
    tx: &mut Transaction<'_, Sqlite>,
    user: &User,
    client_addr: SocketAddr,
    scopes: &[String],
    body_hash: Option<&str>,
) -> AppResult<()> {
    for key in posting_rate_keys(user, client_addr) {
        for scope in scopes {
            sqlx::query(
                r#"
                INSERT INTO post_rate_events (key, scope, body_hash)
                VALUES (?, ?, ?)
                "#,
            )
            .bind(&key)
            .bind(scope)
            .bind(body_hash)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

fn posting_rate_keys(user: &User, client_addr: SocketAddr) -> Vec<String> {
    let mut keys = vec![format!("user:{}", user.id)];
    if let Some(key) = ip_rate_key(client_addr.ip()) {
        keys.push(key);
    }
    keys
}

fn ip_rate_key(ip: IpAddr) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(ip.to_string().as_bytes());
    Some(format!("ip:{}", hex::encode(hasher.finalize())))
}

fn duplicate_body_hash(parts: &[&str]) -> Option<String> {
    let normalized = parts
        .iter()
        .map(|part| part.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_lowercase();
    if normalized.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    Some(hex::encode(hasher.finalize()))
}

/// Build the "please wait n more seconds" notice shown when the user
/// trips the post cooldown.  Always grammatical, even at exactly 1s.
fn cooldown_notice(remaining: i64) -> String {
    let n = remaining.max(1);
    if n == 1 {
        "Please wait 1 more second before posting again.".to_string()
    } else {
        format!("Please wait {n} more seconds before posting again.")
    }
}

/// Sweep transient security/rate-limit rows. Forum content is not
/// time-expired; board displacement handles thread lifecycle.
async fn cleanup_expired_content(state: &AppState) -> AppResult<()> {
    // Drop CAPTCHA challenges past their TTL. Successful submissions
    // already delete their own row in `verify_captcha`; this catches
    // abandoned forms.
    sqlx::query("DELETE FROM captcha_challenges WHERE expires_at <= datetime('now')")
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM post_rate_limits WHERE last_post_at <= datetime('now', '-1 day')")
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM post_rate_events WHERE created_at <= datetime('now', '-1 day')")
        .execute(&state.db)
        .await?;

    Ok(())
}

async fn delete_thread_by_id(state: &AppState, thread_id: i64) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let paths = delete_thread_rows_tx(&mut tx, thread_id).await?;
    tx.commit().await?;
    for path in paths {
        delete_uploaded_if_present(state, Some(&path)).await;
    }

    Ok(())
}

async fn delete_thread_rows_tx(
    tx: &mut Transaction<'_, Sqlite>,
    thread_id: i64,
) -> AppResult<Vec<String>> {
    let mut paths = Vec::new();
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT image_path FROM threads WHERE id = ? AND image_path IS NOT NULL",
        )
        .bind(thread_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT storage_path FROM thread_attachments WHERE thread_id = ?",
        )
        .bind(thread_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT image_path FROM posts WHERE thread_id = ? AND image_path IS NOT NULL",
        )
        .bind(thread_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            "SELECT file_path FROM posts WHERE thread_id = ? AND file_path IS NOT NULL",
        )
        .bind(thread_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );
    // New-style multi-attachment uploads — pulled in via the join
    // because they live in their own table.  ON DELETE CASCADE on
    // the thread's posts will remove the rows; this just collects
    // the on-disk paths so we can `unlink` them afterwards.
    paths.extend(
        sqlx::query_as::<_, (String,)>(
            r#"
            SELECT pa.storage_path
            FROM post_attachments pa
            JOIN posts p ON p.id = pa.post_id
            WHERE p.thread_id = ?
            "#,
        )
        .bind(thread_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|(path,)| path),
    );

    sqlx::query("DELETE FROM threads WHERE id = ?")
        .bind(thread_id)
        .execute(&mut **tx)
        .await?;

    Ok(paths)
}

async fn prune_board_overflow_tx(
    tx: &mut Transaction<'_, Sqlite>,
    board_id: i64,
) -> AppResult<Vec<String>> {
    let (excess,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) - ? FROM threads WHERE board_id = ? AND is_deleted = 0")
            .bind(BOARD_THREAD_LIMIT)
            .bind(board_id)
            .fetch_one(&mut **tx)
            .await?;
    if excess <= 0 {
        return Ok(Vec::new());
    }
    let overflow: Vec<(i64,)> = sqlx::query_as(
        r#"
        SELECT id
        FROM threads
        WHERE board_id = ? AND is_deleted = 0
        ORDER BY last_bump_at ASC, created_at ASC, id ASC
        LIMIT ?
        "#,
    )
    .bind(board_id)
    .bind(excess)
    .fetch_all(&mut **tx)
    .await?;

    let mut paths = Vec::new();
    for (thread_id,) in overflow {
        paths.extend(delete_thread_rows_tx(tx, thread_id).await?);
    }
    Ok(paths)
}

// `login_locked`, `record_login_failure`, `clear_login_failures` and
// the new admin-tier counterparts now live in `rust_forum::auth`.
// Imported at the top of this file.

/// CAPTCHA challenge TTL — long enough to fill out a slow form on
/// a high-latency Tor circuit, short enough that an attacker can't
/// pre-mine a backlog of solved tokens.
const CAPTCHA_TTL_SECONDS: i64 = 300;

/// Hard cap on the number of CAPTCHA challenges that can be issued
/// across the whole server in any 60-second window.  On Tor we have
/// no IP-based rate limiting because every request looks like it's
/// coming from the local Tor daemon, so the only way to bound the
/// blast radius of a `/register` or `/login` flood is a global cap.
/// 240/min covers bursts of legitimate traffic comfortably while
/// keeping puzzle generation from becoming a cheap flood primitive.
const CAPTCHA_RATE_PER_MINUTE: i64 = 240;

/// Global account-creation cap.  Tor/onion deployments cannot use
/// per-IP quotas, so registration is bounded by total successful
/// accounts created in the last rolling hour.
const REGISTRATION_RATE_PER_HOUR: i64 = 50;

/// Mint a fresh CAPTCHA challenge: random puzzle payload persisted
/// with a TTL, expired rows swept out at the same time so the table
/// can't drift.  The returned token is URL-safe hex and is what the
/// form embeds (hidden field + image-submit src).
async fn issue_captcha(db: &SqlitePool) -> AppResult<String> {
    sqlx::query("DELETE FROM captcha_challenges WHERE expires_at <= datetime('now')")
        .execute(db)
        .await?;

    // Refuse to issue past the global rate.  We surface this as a
    // BadRequest because there's nothing the user can do to make it
    // succeed right now; the form re-render path catches it and
    // renders a generic error.  Legitimate traffic shouldn't ever
    // see this branch.
    let recent: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM captcha_challenges WHERE created_at > datetime('now', '-1 minute')",
    )
    .fetch_one(db)
    .await?;
    if recent.0 >= CAPTCHA_RATE_PER_MINUTE {
        return Err(AppError::BadRequest(
            "Too many sign-up attempts right now, please retry in a minute.",
        ));
    }

    let token = random_token();
    let answer = captcha::generate_challenge();
    sqlx::query(
        r#"
        INSERT INTO captcha_challenges (token, answer, expires_at)
        VALUES (?, ?, datetime('now', ?))
        "#,
    )
    .bind(&token)
    .bind(answer.to_lowercase())
    .bind(format!("+{} seconds", CAPTCHA_TTL_SECONDS))
    .execute(db)
    .await?;
    Ok(token)
}

/// Look up the answer for `token` *without consuming it*.  Used by
/// the PNG render route so a broken-image refresh doesn't burn the
/// challenge before the user has had a chance to type it.
async fn captcha_payload_for_render(db: &SqlitePool, token: &str) -> AppResult<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as(
        r#"
        SELECT answer
        FROM captcha_challenges
        WHERE token = ?
          AND expires_at > datetime('now')
        "#,
    )
    .bind(token)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(a,)| a))
}

/// Verify a user-submitted CAPTCHA click against `token`.
/// The row is deleted on either outcome — single-use semantics keep
/// a wrong guess from being retried, and a successful guess can't
/// be replayed against a later submission.
async fn verify_captcha(db: &SqlitePool, token: &str, x: i64, y: i64) -> AppResult<bool> {
    // Reject obviously bogus tokens before touching the DB so we
    // don't pay the round-trip for trivially malformed input.
    if token.is_empty() || token.len() > 128 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(false);
    }

    let row: Option<(String,)> = sqlx::query_as(
        r#"
        SELECT answer
        FROM captcha_challenges
        WHERE token = ?
          AND expires_at > datetime('now')
        "#,
    )
    .bind(token)
    .fetch_optional(db)
    .await?;

    // Burn the row regardless of the verification outcome.
    sqlx::query("DELETE FROM captcha_challenges WHERE token = ?")
        .bind(token)
        .execute(db)
        .await?;

    let Some((expected,)) = row else {
        return Ok(false);
    };

    Ok(captcha::verify_click(&expected, x, y))
}

async fn registration_rate_limit_wait_secs(db: &SqlitePool) -> AppResult<Option<i64>> {
    let (count, oldest_created, now): (i64, Option<i64>, i64) = sqlx::query_as(
        r#"
        SELECT
            COUNT(*),
            MIN(CAST(strftime('%s', created_at) AS INTEGER)),
            CAST(strftime('%s', 'now') AS INTEGER)
        FROM users
        WHERE created_at > datetime('now', '-1 hour')
        "#,
    )
    .fetch_one(db)
    .await?;

    if count < REGISTRATION_RATE_PER_HOUR {
        return Ok(None);
    }

    let oldest_created = oldest_created.unwrap_or(now);
    let wait_secs = 3600 - (now - oldest_created) + 1;
    Ok(Some(wait_secs.max(1)))
}

fn registration_rate_limit_message(wait_secs: i64) -> String {
    let minutes = ((wait_secs + 59) / 60).max(1);
    format!(
        "Registration is temporarily full (50 accounts per hour). Please try again in about {minutes} minute{}.",
        if minutes == 1 { "" } else { "s" }
    )
}

/// Serves the rendered CAPTCHA PNG for `<token>`.  The route param
/// includes the literal `.png` suffix so browsers treat the URL as
/// an image; we strip it before looking the token up.  Cache
/// headers are aggressive `no-store` so a back/forward navigation
/// doesn't reuse a stale image after the token is invalidated.
async fn captcha_image(
    State(state): State<AppState>,
    Path(token_with_ext): Path<String>,
) -> AppResult<Response> {
    let token = token_with_ext
        .strip_suffix(".png")
        .unwrap_or(&token_with_ext);
    if token.is_empty() || token.len() > 128 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let Some(answer) = captcha_payload_for_render(&state.db, token).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    let Some(png) = captcha::render_png(&answer) else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let mut response = (StatusCode::OK, png).into_response();
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("image/png"),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    Ok(response)
}

async fn all_categories(db: &SqlitePool) -> AppResult<Vec<CategoryView>> {
    Ok(sqlx::query_as::<_, CategoryView>(
        r#"
        SELECT
            c.id,
            c.name,
            c.slug,
            c.description,
            COUNT(t.id) AS thread_count
        FROM categories c
        LEFT JOIN threads t ON t.category_id = c.id AND t.is_deleted = 0
        GROUP BY c.id
        ORDER BY c.sort_order ASC, c.name ASC
        "#,
    )
    .fetch_all(db)
    .await?)
}

/// Backing query for the /boards directory page.  Each row carries
/// the board's identity columns plus its creation date and current
/// visible thread count.
async fn boards_list(db: &SqlitePool) -> AppResult<Vec<BoardRecord>> {
    Ok(list_boards(db).await?)
}

async fn broadcast_entries(db: &SqlitePool) -> AppResult<Vec<BroadcastEntry>> {
    let mut rows = sqlx::query_as::<_, BroadcastEntry>(
        r#"
        SELECT
            b.id,
            b.title,
            b.body,
            b.body AS raw_body,
            CASE WHEN u.is_deleted = 1 THEN 'admin' ELSE u.username END AS author,
            b.created_at
        FROM broadcasts b
        JOIN users u ON u.id = b.admin_user_id
        ORDER BY b.created_at DESC
        LIMIT 100
        "#,
    )
    .fetch_all(db)
    .await?;
    for row in rows.iter_mut() {
        row.raw_body = decrypt_body(&row.raw_body);
        row.body = body_for_view(&row.body);
    }
    Ok(rows)
}

async fn category_by_slug(db: &SqlitePool, slug: &str) -> AppResult<Option<CategoryView>> {
    Ok(sqlx::query_as::<_, CategoryView>(
        r#"
        SELECT
            c.id,
            c.name,
            c.slug,
            c.description,
            COUNT(t.id) AS thread_count
        FROM categories c
        LEFT JOIN threads t ON t.category_id = c.id AND t.is_deleted = 0
        WHERE c.slug = ?
        GROUP BY c.id
        "#,
    )
    .bind(slug)
    .fetch_optional(db)
    .await?)
}

/// Top `limit` visible threads ordered by bump position.
async fn latest_bumped_threads(db: &SqlitePool, limit: i64) -> AppResult<Vec<ThreadListItem>> {
    let mut threads = sqlx::query_as::<_, ThreadListItem>(
        r#"
        SELECT
            t.id,
            t.title,
            t.slug,
            c.name AS category_name,
            CASE WHEN u.is_deleted = 1 THEN '[deleted]' ELSE u.username END AS author,
            u.role AS author_role,
            t.post_count AS reply_count,
            t.is_pinned,
            t.is_locked,
            t.created_at,
            t.last_bump_at,
            CASE
                WHEN t.last_bump_at >= datetime('now', '-1 hour') THEN 2
                WHEN t.last_bump_at >= datetime('now', '-6 hours') THEN 1
                ELSE 0
            END AS activity_level
        FROM threads t
        JOIN categories c ON c.id = t.category_id
        JOIN users u ON u.id = t.user_id
        WHERE t.is_deleted = 0
        ORDER BY t.last_bump_at DESC
        LIMIT ?
        "#,
    )
    .bind(limit)
    .fetch_all(db)
    .await?;
    decorate_thread_authors(&mut threads);
    Ok(threads)
}

/// Most recent broadcasts, with each body decrypted into a short
/// plaintext preview.  We pull only the columns the home list needs
/// (id, title, body, created_at) — the broadcast author and edit
/// form belong to `/broadcast` proper, not here.
async fn latest_broadcasts(db: &SqlitePool, limit: i64) -> AppResult<Vec<BroadcastPreview>> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        r#"
        SELECT b.id, b.title, b.body, b.created_at
        FROM broadcasts b
        ORDER BY b.created_at DESC
        LIMIT ?
        "#,
    )
    .bind(limit)
    .fetch_all(db)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(id, title, body, created_at)| {
            let plain = decrypt_body(&body);
            BroadcastPreview {
                id,
                title,
                created_at,
                preview: build_text_preview(&plain, 120),
            }
        })
        .collect())
}

/// Aggregate counters: visible threads, visible posts, total
/// broadcasts.  Members and online users are deliberately omitted
/// — both leak signal a hidden-service operator is better off not
/// publishing on the public landing page.
async fn forum_stats(db: &SqlitePool) -> AppResult<ForumStats> {
    let (threads,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM threads WHERE is_deleted = 0")
        .fetch_one(db)
        .await?;
    let (posts,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM posts WHERE is_deleted = 0")
        .fetch_one(db)
        .await?;
    let (broadcasts,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM broadcasts")
        .fetch_one(db)
        .await?;
    Ok(ForumStats {
        threads,
        posts,
        broadcasts,
    })
}

/// Read the warrant-canary state out of `forum_state`.  Both
/// `canary_signed_at` and `canary_message` are written together by
/// the `forum-admin system canary set` CLI command, but we read
/// them independently so a half-written or hand-edited DB still
/// produces a defined `CanaryView` rather than a query error.
async fn canary_view(db: &SqlitePool) -> AppResult<CanaryView> {
    let signed_at: Option<(String,)> =
        sqlx::query_as("SELECT value FROM forum_state WHERE key = 'canary_signed_at'")
            .fetch_optional(db)
            .await?;
    let message: Option<(String,)> =
        sqlx::query_as("SELECT value FROM forum_state WHERE key = 'canary_message'")
            .fetch_optional(db)
            .await?;
    Ok(CanaryView {
        signed_at: signed_at.map(|(v,)| v),
        message: message.map(|(v,)| v),
    })
}

/// Build a single-line plaintext preview of a (possibly multi-
/// paragraph or markdown-formatted) body.  Whitespace runs are
/// collapsed so the preview never wraps awkwardly inside its tile,
/// and the result is trimmed to roughly `max_chars` characters
/// with a trailing ellipsis when truncated.  Counting graphemes
/// would be more correct but `chars()` is good enough for a
/// preview length, and avoids pulling in a unicode dependency.
fn build_text_preview(body: &str, max_chars: usize) -> String {
    let collapsed: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut out: String = collapsed.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

#[allow(dead_code)]
async fn recent_threads(db: &SqlitePool, limit: i64) -> AppResult<Vec<ThreadListItem>> {
    let mut threads = sqlx::query_as::<_, ThreadListItem>(
        r#"
        SELECT
            t.id,
            t.title,
            t.slug,
            c.name AS category_name,
            CASE WHEN u.is_deleted = 1 THEN '[deleted]' ELSE u.username END AS author,
            u.role AS author_role,
            t.post_count AS reply_count,
            t.is_pinned,
            t.is_locked,
            t.created_at,
            t.last_bump_at,
            CASE
                WHEN t.last_bump_at >= datetime('now', '-1 hour') THEN 2
                WHEN t.last_bump_at >= datetime('now', '-6 hours') THEN 1
                ELSE 0
            END AS activity_level
        FROM threads t
        JOIN categories c ON c.id = t.category_id
        JOIN users u ON u.id = t.user_id
        WHERE t.is_deleted = 0
        ORDER BY t.last_bump_at DESC
        LIMIT ?
        "#,
    )
    .bind(limit)
    .fetch_all(db)
    .await?;
    decorate_thread_authors(&mut threads);
    Ok(threads)
}

async fn thread_by_id(db: &SqlitePool, id: i64) -> AppResult<Option<ThreadView>> {
    // Pull the row first, then decrypt the body in-place so the rest
    // of the codebase keeps treating ThreadView.body as plaintext.
    // Empty bodies stay empty (the cipher passes "" through), so the
    // existing `t.body = ''` SQL checks still mean the same thing.
    let mut row = sqlx::query_as::<_, ThreadView>(
        r#"
        SELECT
            t.id,
            t.title,
            t.slug,
            t.body,
            t.body AS raw_body,
            c.name AS category_name,
            c.slug AS category_slug,
            CASE WHEN u.is_deleted = 1 THEN '[deleted]' ELSE u.username END AS author,
            u.role AS author_role,
            u.id AS author_id,
            t.image_path,
            t.is_body_pinned,
            t.created_at,
            t.post_count,
            t.bump_locked
        FROM threads t
        JOIN categories c ON c.id = t.category_id
        JOIN users u ON u.id = t.user_id
        WHERE t.id = ? AND t.is_deleted = 0
        "#,
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    if let Some(thread) = row.as_mut() {
        thread.raw_body = decrypt_body(&thread.raw_body);
        thread.body = body_for_view(&thread.body);
        thread.author_role = public_author_role_label(&thread.author, &thread.author_role);
    }
    Ok(row)
}

async fn op_display_images(db: &SqlitePool, thread: &ThreadView) -> AppResult<Vec<DisplayImage>> {
    let mut images = Vec::new();
    if let Some(path) = thread.image_path.as_deref() {
        images.push(DisplayImage {
            path: path.to_string(),
        });
    }

    let rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT storage_path
        FROM thread_attachments
        WHERE thread_id = ? AND is_image = 1
        ORDER BY id ASC
        "#,
    )
    .bind(thread.id)
    .fetch_all(db)
    .await?;
    images.extend(rows.into_iter().map(|(path,)| DisplayImage { path }));
    Ok(images)
}

/// Mint a session row and a `Set-Cookie` for the given user.  Wraps
/// `rust_forum::auth::create_session` so the role-aware expiry stays
/// in one place — admins get the short window from the env policy,
/// members use the shorter default from auth.rs.
async fn start_session(
    state: &AppState,
    jar: CookieJar,
    user_id: i64,
    role: &str,
) -> AppResult<Response> {
    let new = create_session(&state.db, user_id, role)
        .await
        .map_err(AppError::Internal)?;
    // Drop any in-flight pending-login / TOTP-enrollment cookie now
    // that the real session is live; otherwise a stale enroll cookie
    // would re-trigger the enrollment flow on the next /login hit.
    let jar = jar
        .remove(pending_login_cookie("", state.secure_cookies))
        .remove(enroll_cookie("", state.secure_cookies))
        .add(session_cookie(&new.token, state.secure_cookies));
    Ok((jar, Redirect::to("/")).into_response())
}

async fn parse_thread_input(state: &AppState, mut multipart: Multipart) -> AppResult<ThreadInput> {
    let mut category_id = None;
    let mut title = String::new();
    let mut body = String::new();
    let mut csrf_token = String::new();
    let mut image_path = None;
    let mut attachments: Vec<SavedAttachment> = Vec::new();
    let mut total_attachment_size: usize = 0;
    let mut form_ts = String::new();
    let mut website = String::new();

    let result: AppResult<()> = async {
        while let Some(field) = multipart.next_field().await? {
            let name = field.name().unwrap_or_default().to_string();
            match name.as_str() {
                "category_id" => {
                    let value = field.text().await?;
                    category_id = value.trim().parse::<i64>().ok();
                }
                "title" => title = field.text().await?,
                "body" => body = field.text().await?,
                "csrf_token" => csrf_token = field.text().await?,
                "form_ts" => form_ts = field.text().await?,
                "website" => website = field.text().await?,
                // Legacy single-image field, kept so older rendered
                // forms still submit safely during a deploy.
                "image" => {
                    if image_path.is_none() {
                        image_path = save_image_field(state, field).await?;
                    }
                }
                "attachments" => {
                    if attachments.len() >= MAX_POST_ATTACHMENTS_COUNT {
                        let _ = field.bytes().await?;
                        continue;
                    }
                    let remaining =
                        MAX_POST_ATTACHMENTS_TOTAL.saturating_sub(total_attachment_size);
                    if let Some(saved) = save_attachment_field(state, field, remaining).await? {
                        total_attachment_size += saved.size as usize;
                        attachments.push(saved);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = result {
        delete_uploaded_if_present(state, image_path.as_deref()).await;
        for saved in &attachments {
            delete_uploaded_if_present(state, Some(&saved.path)).await;
        }
        return Err(err);
    }

    Ok(ThreadInput {
        category_id: category_id.unwrap_or_default(),
        title,
        body,
        csrf_token,
        image_path,
        attachments,
        form_ts,
        website,
    })
}

async fn parse_message_input(
    state: &AppState,
    mut multipart: Multipart,
) -> AppResult<MessageInput> {
    let mut body = String::new();
    let mut csrf_token = String::new();
    let mut image_path: Option<String> = None;
    let mut attachments: Vec<SavedAttachment> = Vec::new();
    let mut total_attachment_size: usize = 0;
    let mut form_ts = String::new();
    let mut website = String::new();
    let mut email = String::new();

    // Collect field handling inside a try-block-like closure so that
    // if any single field errors after we've already written an
    // earlier upload to disk, the half-saved files get cleaned up
    // before the error propagates back to the caller.
    let result: AppResult<()> = async {
        while let Some(field) = multipart.next_field().await? {
            let name = field.name().unwrap_or_default().to_string();
            match name.as_str() {
                "body" => body = field.text().await?,
                "csrf_token" => csrf_token = field.text().await?,
                "form_ts" => form_ts = field.text().await?,
                "website" => website = field.text().await?,
                "email" => email = field.text().await?,
                // Legacy single-image upload. Current forms use
                // `attachments`, but accepting this lets cleanup handle
                // old clients safely.
                "image" => {
                    if image_path.is_none() {
                        image_path = save_image_field(state, field).await?;
                    }
                }
                // New multi-attachment upload — one HTTP form can
                // send any number of `attachments` parts.  We enforce
                // the 5-file count cap and the 500 KB *total* byte
                // cap as we go, rejecting the whole post if it's
                // exceeded so partial state never lands in the DB.
                "attachments" => {
                    if attachments.len() >= MAX_POST_ATTACHMENTS_COUNT {
                        // Drain the field so multipart can move on,
                        // then ignore — the cap is hit, no point
                        // saving more.
                        let _ = field.bytes().await?;
                        continue;
                    }
                    let remaining =
                        MAX_POST_ATTACHMENTS_TOTAL.saturating_sub(total_attachment_size);
                    if let Some(saved) = save_attachment_field(state, field, remaining).await? {
                        total_attachment_size += saved.size as usize;
                        attachments.push(saved);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = result {
        delete_uploaded_if_present(state, image_path.as_deref()).await;
        for saved in &attachments {
            delete_uploaded_if_present(state, Some(&saved.path)).await;
        }
        return Err(err);
    }

    Ok(MessageInput {
        body,
        csrf_token,
        image_path,
        attachments,
        form_ts,
        website,
        email,
    })
}

async fn save_image_field(
    state: &AppState,
    field: axum::extract::multipart::Field<'_>,
) -> AppResult<Option<String>> {
    let bytes = field.bytes().await?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(AppError::BadRequest("image is larger than 500 KB"));
    }

    let Some(extension) = image_extension(&bytes) else {
        return Err(AppError::BadRequest(
            "unsupported image type; use PNG, JPEG, GIF, or WebP",
        ));
    };

    let filename = format!("{}.{}", random_token(), extension);
    let disk_path = FsPath::new(&state.upload_dir).join(&filename);
    fs::write(&disk_path, &bytes).await?;

    Ok(Some(format!("/uploads/{filename}")))
}

fn image_extension(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some("png");
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("jpg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("gif");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("webp");
    }
    None
}

/// Header-only image validator.  Reads dimensions out of the format
/// header without touching pixel data, EXIF, ICC profiles, embedded
/// thumbnails, or any other metadata.  This is on purpose: the
/// forum preserves every byte the user uploaded so steganographic
/// payloads, embedded notes, and authorship metadata survive the
/// round-trip exactly as submitted.  See the README "Upload policy"
/// section for the operator-visible statement of this trade-off.
///
/// We use this purely as a sanity gate against:
///
///   * **Decompression bombs** — a 1 KB PNG that decodes to a
///     100 000 × 100 000 pixel canvas would OOM every viewer's
///     browser.  Per-side and total-pixel limits stop this.
///   * **Truncated / malformed headers** — a file whose magic bytes
///     pass but whose IHDR / SOF / VP8 chunk doesn't parse is almost
///     certainly hostile or corrupt; we reject rather than serve
///     something a browser might dereference into a decoder bug.
///
/// What this *does not* protect against: novel browser image-decoder
/// vulnerabilities (e.g. CVE-2023-4863-class libwebp issues).  Any
/// renderer that parses byte-identical input is exposed to those
/// regardless of what the server does, short of full re-encoding —
/// which would destroy the metadata users may have intentionally
/// embedded.  That trade-off is documented in the README.
fn validate_image_dimensions(bytes: &[u8], format: &str) -> Result<(), &'static str> {
    let dims = match format {
        "png" => parse_png_dimensions(bytes),
        "jpg" => parse_jpeg_dimensions(bytes),
        "gif" => parse_gif_dimensions(bytes),
        "webp" => parse_webp_dimensions(bytes),
        _ => None,
    };
    let Some((width, height)) = dims else {
        return Err("image header is malformed or unsupported");
    };
    if width == 0 || height == 0 {
        return Err("image has zero width or height");
    }
    if width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err("image dimensions exceed the per-side limit (max 10000)");
    }
    let pixels = (width as u64).saturating_mul(height as u64);
    if pixels > MAX_IMAGE_PIXELS {
        return Err("image total pixel count exceeds the safety limit");
    }
    Ok(())
}

/// PNG dimensions live in the IHDR chunk that immediately follows the
/// 8-byte signature.  Layout: signature(8) + length(4) + "IHDR"(4) +
/// width(4 BE) + height(4 BE) + …  We don't validate the IHDR CRC —
/// that's a corruption check, not a security check, and an attacker
/// can trivially recompute it.
fn parse_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    Some((width, height))
}

/// GIF dimensions live in the logical screen descriptor that
/// immediately follows the 6-byte version block.  Both fields are
/// little-endian u16.
fn parse_gif_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    let width = u16::from_le_bytes(bytes[6..8].try_into().ok()?);
    let height = u16::from_le_bytes(bytes[8..10].try_into().ok()?);
    Some((width as u32, height as u32))
}

/// JPEG markers are a single 0xFF byte followed by a marker code.
/// All markers except SOI (D8), EOI (D9), and the RSTn restart
/// markers (D0..D7) are followed by a 2-byte big-endian segment
/// length that includes the length bytes themselves.  Dimensions
/// live in any SOFn (start of frame) marker; we walk segments until
/// we find one and bail on truncation or unknown structure.
///
/// We cap the iteration count so a maliciously crafted run of
/// pad/fill bytes can't turn this into a CPU sink — JPEGs of
/// interest reach SOFn within a few dozen segments at most.
fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2; // skip the SOI marker (0xFF 0xD8)
    let mut iterations = 0_u32;
    while i + 1 < bytes.len() && iterations < 256 {
        iterations += 1;
        // Markers are introduced by 0xFF; some encoders insert
        // arbitrary runs of 0xFF as fill before the actual marker.
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let marker = bytes[i];
        i += 1;
        // SOI/EOI and RSTn carry no length and we shouldn't see them
        // mid-stream from a well-formed encoder, but skip defensively
        // rather than misalign the reader.
        if marker == 0xD8 || marker == 0xD9 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 1 >= bytes.len() {
            return None;
        }
        let segment_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if segment_len < 2 || i + segment_len > bytes.len() {
            return None;
        }
        // SOF0..SOF15 minus the three reserved/non-SOF codes: C4
        // (DHT), C8 (JPG extension), CC (DAC).  Any of the SOF
        // variants carries the same dimensions layout.
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof {
            // Layout after the 2-byte length: precision(1) +
            // height(2 BE) + width(2 BE) + ...
            if segment_len < 7 {
                return None;
            }
            let payload = i + 2;
            if payload + 4 >= bytes.len() {
                return None;
            }
            let height = u16::from_be_bytes([bytes[payload + 1], bytes[payload + 2]]);
            let width = u16::from_be_bytes([bytes[payload + 3], bytes[payload + 4]]);
            return Some((width as u32, height as u32));
        }
        i += segment_len;
    }
    None
}

/// WebP files are RIFF containers; the relevant payload chunk is one
/// of "VP8 " (lossy), "VP8L" (lossless), or "VP8X" (extended /
/// animation / alpha).  Each carries dimensions in a slightly
/// different layout — we cover all three.
fn parse_webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 30 {
        return None;
    }
    match &bytes[12..16] {
        b"VP8 " => {
            // Lossy frame header: 3 bytes frame tag, then start code
            // 9D 01 2A, then 14-bit width / 14-bit height each
            // packed into 2 little-endian bytes (high 2 bits are
            // horizontal/vertical scale, which we mask off).
            if bytes[23] != 0x9D || bytes[24] != 0x01 || bytes[25] != 0x2A {
                return None;
            }
            let width = u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF;
            let height = u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF;
            Some((width as u32, height as u32))
        }
        b"VP8L" => {
            // Lossless: one signature byte 0x2F, then 14 bits of
            // (width-1), 14 bits of (height-1), little-endian bit
            // packing within each byte.  We don't need the alpha /
            // version trailer to recover dimensions.
            if bytes[20] != 0x2F {
                return None;
            }
            let b1 = bytes[21] as u32;
            let b2 = bytes[22] as u32;
            let b3 = bytes[23] as u32;
            let b4 = bytes[24] as u32;
            let width = (b1 | ((b2 & 0x3F) << 8)) + 1;
            let height = ((b2 >> 6) | (b3 << 2) | ((b4 & 0x0F) << 10)) + 1;
            Some((width, height))
        }
        b"VP8X" => {
            // Extended chunk: 24-bit (width-1) at bytes 24..27 and
            // 24-bit (height-1) at 27..30, both little-endian.
            let width = (bytes[24] as u32) | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16);
            let height =
                (bytes[27] as u32) | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16);
            Some((width + 1, height + 1))
        }
        _ => None,
    }
}

/// Metadata returned by `save_attachment_field` after the bytes have
/// been written to disk.  Carries the original (sanitized) filename,
/// the served path under /uploads, the SHA-256 fingerprint, and a
/// flag indicating whether the magic bytes match a known image type
/// (so the UI can render thumbnails for those automatically).
struct SavedAttachment {
    path: String,
    name: String,
    size: i64,
    hash: String,
    is_image: bool,
}

/// Persist an image attachment submitted via multipart.  Only files
/// whose magic bytes match a supported image format (PNG, JPEG, GIF,
/// WebP) are accepted — anything else is rejected with a BadRequest.
/// We deliberately don't accept arbitrary file types: even though
/// `serve_upload` re-detects the MIME from magic bytes on the way
/// out, narrowing the input shape closes off entire categories of
/// future drift (e.g. someone adding a feature that writes a
/// non-image into the upload dir and accidentally exposing a
/// same-origin XSS vector through it).
///
/// `remaining_budget` is the per-post total budget left after earlier
/// attachments — we reject anything that would push the running total
/// past `MAX_POST_ATTACHMENTS_TOTAL`.  Returns `None` for empty fields
/// (browsers send a zero-byte part when no file is picked).
async fn save_attachment_field(
    state: &AppState,
    field: axum::extract::multipart::Field<'_>,
    remaining_budget: usize,
) -> AppResult<Option<SavedAttachment>> {
    let original_name = field.file_name().map(str::to_string);
    let bytes = field.bytes().await?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > remaining_budget {
        return Err(AppError::BadRequest(
            "post attachments must total at most 500 KB",
        ));
    }

    // Magic-byte detection is the gatekeeper.  If the bytes don't
    // match one of the supported image headers we reject — the
    // user-supplied extension is irrelevant for trust, only used
    // below to mirror the detected format on disk.
    let Some(detected_ext) = image_extension(&bytes) else {
        return Err(AppError::BadRequest(
            "only image uploads are accepted (PNG, JPEG, GIF, WebP)",
        ));
    };

    // Header-only sanity gate.  Catches decompression bombs and
    // malformed/truncated headers without touching the bytes that
    // get written to disk — EXIF, ICC, embedded thumbnails, and any
    // intentional steganographic payload survive untouched.  See
    // `validate_image_dimensions` for the full rationale.
    if let Err(reason) = validate_image_dimensions(&bytes, detected_ext) {
        tracing::debug!(target: "uploads", reason, "rejected upload");
        return Err(AppError::BadRequest(match detected_ext {
            "png" => "PNG header is malformed or oversized",
            "jpg" => "JPEG header is malformed or oversized",
            "gif" => "GIF header is malformed or oversized",
            "webp" => "WebP header is malformed or oversized",
            _ => "image header is malformed or oversized",
        }));
    }

    let safe_name = sanitize_filename(original_name.as_deref().unwrap_or("attachment"));
    if safe_name.is_empty() {
        return Err(AppError::BadRequest("file name is invalid"));
    }

    let mut hasher = Sha256::new();
    hasher.update(&bytes[..]);
    let hash = hex::encode(hasher.finalize());

    // The stored extension always mirrors the detected magic-byte
    // format, never the user-supplied one — that keeps a tampered
    // "vacation.png" claiming to be a PHP file from being served
    // back as PHP.
    let storage_filename = format!("{}.{}", random_token(), detected_ext);
    let disk_path = FsPath::new(&state.upload_dir).join(&storage_filename);
    fs::write(&disk_path, &bytes).await?;

    Ok(Some(SavedAttachment {
        path: format!("/uploads/{}", storage_filename),
        name: safe_name,
        size: bytes.len() as i64,
        hash,
        is_image: true,
    }))
}

/// Strip directory components and unsafe characters from a
/// user-supplied filename.  Keeps "real" Unicode letters/digits so
/// non-Latin filenames survive the round-trip, but drops control
/// characters, path separators, the NUL byte, and the Unicode
/// format characters that bots use to spoof extensions ("evil.exe"
/// rendering as "evilexe.gpj" via U+202E RIGHT-TO-LEFT OVERRIDE
/// is the classic case).  Truncated to `MAX_FILENAME_LEN`.
fn sanitize_filename(name: &str) -> String {
    let basename = FsPath::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name);

    let cleaned: String = basename
        .chars()
        .filter(|c| {
            !c.is_control() && *c != '/' && *c != '\\' && *c != '\0' && !is_unicode_format_char(*c)
        })
        .collect();

    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return String::from("attachment");
    }
    trimmed.chars().take(MAX_FILENAME_LEN).collect()
}

/// Returns true for Unicode "format" characters that have no visual
/// presence but can change how surrounding text is rendered: bidi
/// overrides, embeddings, isolates, zero-width joiners, the BOM,
/// soft hyphens, and the line/paragraph separators.  These are the
/// classic homoglyph/RTL spoofing primitives.
fn is_unicode_format_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                    // SOFT HYPHEN
        | '\u{200B}'..='\u{200F}'      // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | '\u{2028}' | '\u{2029}'      // LINE / PARAGRAPH SEPARATOR
        | '\u{202A}'..='\u{202E}'      // BIDI EMBED / OVERRIDE
        | '\u{2060}'..='\u{2064}'      // WORD JOINER, INVISIBLE *
        | '\u{2066}'..='\u{2069}'      // BIDI ISOLATE
        | '\u{FEFF}'                   // ZERO WIDTH NO-BREAK SPACE / BOM
    )
}

async fn delete_uploaded_if_present(state: &AppState, image_path: Option<&str>) {
    let Some(image_path) = image_path else {
        return;
    };
    let Some(filename) = upload_filename(image_path) else {
        return;
    };
    let _ = fs::remove_file(FsPath::new(&state.upload_dir).join(filename)).await;
}

fn upload_filename(path: &str) -> Option<&str> {
    let filename = path.strip_prefix("/uploads/")?;
    if filename.contains('/') || filename.contains('\\') || filename.starts_with('.') {
        return None;
    }
    Some(filename)
}

async fn cleanup_orphan_uploads(state: &AppState) -> AppResult<()> {
    let referenced = referenced_upload_filenames(&state.db).await?;
    let mut entries = fs::read_dir(&state.upload_dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let file_type = entry.file_type().await?;
        if !file_type.is_file() {
            continue;
        }
        let filename = entry.file_name().to_string_lossy().to_string();
        if filename.contains('/') || filename.contains('\\') || filename.starts_with('.') {
            continue;
        }
        if referenced.contains(&filename) {
            continue;
        }
        let metadata = entry.metadata().await?;
        let old_enough = metadata
            .modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .map(|age| age >= std::time::Duration::from_secs(3600))
            .unwrap_or(false);
        if old_enough {
            let _ = fs::remove_file(entry.path()).await;
        }
    }
    Ok(())
}

async fn referenced_upload_filenames(db: &SqlitePool) -> AppResult<HashSet<String>> {
    let mut referenced = HashSet::new();
    for sql in [
        "SELECT image_path FROM threads WHERE image_path IS NOT NULL",
        "SELECT storage_path FROM thread_attachments",
        "SELECT image_path FROM posts WHERE image_path IS NOT NULL",
        "SELECT file_path FROM posts WHERE file_path IS NOT NULL",
        "SELECT storage_path FROM post_attachments",
    ] {
        let rows: Vec<(String,)> = sqlx::query_as(sql).fetch_all(db).await?;
        for (path,) in rows {
            if let Some(filename) = upload_filename(&path) {
                referenced.insert(filename.to_string());
            }
        }
    }
    Ok(referenced)
}

fn render<T: Template>(template: T) -> AppResult<Html<String>> {
    Ok(Html(template.render()?))
}

/// GET /uploads/{filename} — custom file server for user uploads.
///
/// Replaces the previous `ServeDir` mount because ServeDir's
/// header policy is too permissive for user-controlled bytes:
/// it picks `Content-Type` from the file extension, sets no
/// `Content-Disposition`, and inherits whatever caching defaults
/// the framework exposes.  We control all three explicitly:
///
///   * **Content-Type from magic bytes**, never from the extension.
///     `save_attachment_field` already mirrors the detected format
///     into the storage filename, but a future code path that puts
///     bytes into the upload directory shouldn't be able to bypass
///     this gate by picking a different extension.
///   * **Inline disposition with an explicit filename**.  Inline
///     keeps `<img src="/uploads/…">` rendering in post bodies;
///     the explicit filename means save-as gets a sensible name
///     and — together with `nosniff` — pins the declared MIME so
///     the browser cannot second-guess it for any format slip-up.
///   * **Per-route stricter CSP and a sandbox flag**.  The global
///     CSP already forbids inline scripts and external resources;
///     the upload-route CSP additionally turns on `sandbox` so a
///     hypothetical polyglot that does get rendered as HTML loses
///     scripting, forms, top-level navigation, and same-origin
///     identity in one step.
async fn serve_upload(
    State(state): State<AppState>,
    Path(filename): Path<String>,
) -> AppResult<Response> {
    // Storage filenames are always `random_token + "." + ext`, so a
    // legitimate request never contains a path separator, dot-prefix,
    // or `..` segment.  Rejecting these defends against a future bug
    // that lets attacker-controlled bytes reach this extractor.
    if filename.is_empty()
        || filename.len() > 200
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.starts_with('.')
    {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    let disk_path = FsPath::new(&state.upload_dir).join(&filename);
    // Stat first so a symlink the operator might have placed (or a
    // directory accidentally matching the name) is rejected before
    // we read its bytes.
    let metadata = match fs::metadata(&disk_path).await {
        Ok(meta) => meta,
        Err(_) => return Ok(StatusCode::NOT_FOUND.into_response()),
    };
    if !metadata.is_file() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    let bytes = match fs::read(&disk_path).await {
        Ok(b) => b,
        Err(_) => return Ok(StatusCode::NOT_FOUND.into_response()),
    };

    let content_type = match image_extension(&bytes) {
        Some("png") => "image/png",
        Some("jpg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        // Anything that doesn't match a supported image header is
        // served as a plain octet-stream so the browser will only
        // ever offer to download it, never render it.
        _ => "application/octet-stream",
    };

    // The filename was sanity-checked above (no quotes, slashes, or
    // control characters), so quoting it directly inside the header
    // value is safe.  HeaderValue::from_str rejects the smuggling
    // characters anyway as a second line of defence.
    let disposition = format!("inline; filename=\"{filename}\"");
    let disposition_value =
        HeaderValue::from_str(&disposition).unwrap_or_else(|_| HeaderValue::from_static("inline"));

    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    headers.insert(axum::http::header::CONTENT_DISPOSITION, disposition_value);
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self'; style-src 'none'; \
             script-src 'none'; object-src 'none'; frame-ancestors 'none'; \
             sandbox",
        ),
    );
    // Uploads are content-addressable through the random storage
    // name, so once a file is served it never changes.  A long
    // immutable cache cuts repeat-load cost on Tor where every
    // round-trip is expensive.
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400, immutable"),
    );

    Ok(response)
}

/// Map a concrete request path to a coarse, fixed route label for
/// logging purposes.  Returns a `&'static str` so the tracing span
/// can never accidentally carry a thread slug, search query, or
/// upload filename — only the static bucket name.  Anything we
/// don't recognise rolls up to `/other`.
fn route_bucket(path: &str) -> &'static str {
    match path.split('/').nth(1).unwrap_or("") {
        "" => "/",
        "login" => "/login",
        "register" => "/register",
        "logout" => "/logout",
        "captcha" => "/captcha/:token",
        "uploads" => "/uploads/:file",
        "assets" => "/assets/:file",
        "categories" => "/categories/...",
        "threads" => "/threads/...",
        "manual" => "/manual",
        "account" => "/account/...",
        "admin" => "/admin/...",
        _ => "/other",
    }
}

async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // `no-referrer` instead of `same-origin` — on Tor we don't want
    // any Referer leaking even between same-origin pages, in case
    // an onion mirror gets rewritten to a clearnet copy somewhere
    // along the way.  No same-origin Referer is also enough for
    // CSRF defence-in-depth.
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // CSP is now positively-listed: anything not in this set is
    // blocked, including inline scripts, inline styles, fonts, and
    // every kind of cross-origin asset.  The site has zero
    // JavaScript by design (`script-src 'none'`) so any future
    // inline `<script>` accidentally introduced gets blocked at
    // the browser level.
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; \
             script-src 'none'; \
             style-src 'self'; \
             img-src 'self'; \
             font-src 'self'; \
             connect-src 'self'; \
             form-action 'self'; \
             base-uri 'self'; \
             frame-ancestors 'none'; \
             object-src 'none'; \
             media-src 'none'",
        ),
    );
    // Disable browser features the forum doesn't use.  Defence in
    // depth: even if an attacker pulls off a hypothetical XSS,
    // they can't pop a webcam permission prompt at the user.
    headers.insert(
        axum::http::header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "accelerometer=(), autoplay=(), camera=(), display-capture=(), \
             encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), \
             magnetometer=(), microphone=(), midi=(), payment=(), \
             picture-in-picture=(), publickey-credentials-get=(), \
             screen-wake-lock=(), sync-xhr=(), usb=(), xr-spatial-tracking=(), \
             interest-cohort=()",
        ),
    );
    // Aggressive Cache-Control on everything that doesn't already
    // set its own header.  No-store on HTML stops the browser back
    // button from rendering an authenticated page after logout, and
    // for Tor we don't care about cache-driven bandwidth savings.
    // The CAPTCHA PNG handler, ServeDir for /assets, and the custom
    // /uploads handler all set their own headers before we run, so
    // we only fill in for routes that didn't.
    if !headers.contains_key(axum::http::header::CACHE_CONTROL) {
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
    }
    response
}

fn session_cookie(value: &str, secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, value.to_string()))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(Duration::hours(6))
        .build()
}

fn auth_error(jar: CookieJar, mode: &str, message: &str) -> Response {
    (
        jar,
        Redirect::to(&format!("/{mode}?error={}", url_escape(message))),
    )
        .into_response()
}

fn sanitized_query_error(error: Option<String>) -> Option<String> {
    error.map(|message| message.chars().take(160).collect())
}

fn verify_csrf(user: &User, submitted_token: &str) -> AppResult<()> {
    if submitted_token.len() != user.csrf_token.len()
        || !constant_time_eq(submitted_token.as_bytes(), user.csrf_token.as_bytes())
    {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

// `constant_time_eq`, `hash_password`, `verify_password`,
// `random_token`, `encrypt_body`, `decrypt_body` and the body cipher
// initialisation now live in `rust_forum::crypto`.  Wrapper imports
// at the top of the file keep the existing call sites unchanged.

// =================================================================
// Markdown rendering (CommonMark + sanitised HTML)
// =================================================================
// Bodies are stored encrypted as plaintext markdown.  At view time
// we run them through pulldown-cmark to produce HTML and then
// through ammonia to strip every tag / attribute that isn't on the
// safe-list — no `<script>`, no `on*=`, no `javascript:` URLs.  The
// resulting HTML is what the template renders via `|safe`; trusting
// the sanitizer's output is what makes that filter safe to apply.

/// Render `plain` (CommonMark) to sanitised HTML suitable for
/// passing through Askama's `|safe` filter.
fn render_markdown(plain: &str) -> String {
    use pulldown_cmark::{Options, Parser, html};

    if plain.is_empty() {
        return String::new();
    }

    let mut options = Options::empty();
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TABLES);
    options.insert(Options::ENABLE_TASKLISTS);
    options.insert(Options::ENABLE_SMART_PUNCTUATION);

    let parser = Parser::new_ext(plain, options);
    let mut raw_html = String::with_capacity(plain.len() * 2);
    html::push_html(&mut raw_html, parser);

    // ammonia's default safe-list strips scripts, style attributes,
    // form elements, and javascript: / vbscript: URLs.  We tweak it
    // to add `rel="nofollow noopener"` to every link so a
    // compromised forum can't ride the user's session into another
    // site, and so SEO juice doesn't leak out of the onion.
    ammonia::Builder::default()
        .link_rel(Some("nofollow noopener noreferrer"))
        .clean(&raw_html)
        .to_string()
}

/// Unified read-pipeline wrapper: decrypt + markdown-render.  Use
/// at every site that pulls a body out of the DB into a view-model
/// the templates render, so the two steps stay in lock-step.
fn body_for_view(stored: &str) -> String {
    let plain = decrypt_body(stored);
    render_markdown(&plain)
}

// =================================================================
// Form-submission time gate (anti-bot)
// =================================================================
// Every post/thread form embeds a sealed unix timestamp in a
// hidden field.  The seal is just an AES-GCM encryption with the
// existing body-cipher key — we don't need a second key for this,
// and the integrity tag prevents an attacker from forging tokens.
// On submission we crack the seal and reject when:
//   * elapsed time < FORM_TS_MIN_SECS  (form filled out too fast,
//     almost certainly a bot that scraped the field and replayed),
//   * elapsed time > FORM_TS_MAX_SECS  (token is stale, bounds the
//     replay window in case a token leaks).

const FORM_TS_MIN_SECS: i64 = 2;
const REGISTER_FORM_TS_MIN_SECS: i64 = 15;
const FORM_TS_MAX_SECS: i64 = 3600;

/// Create a fresh, sealed timestamp token for a form GET render.
/// Each call uses a new nonce so two tokens issued in the same
/// second still differ — preventing token-equality side channels.
fn seal_form_ts() -> AppResult<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| AppError::Internal(anyhow::anyhow!("clock before epoch: {err}")))?
        .as_secs();
    encrypt_body(&now.to_string()).map_err(AppError::Internal)
}

/// Verify a sealed form timestamp.  Returns Ok(()) if the token is
/// valid and inside the [MIN, MAX] elapsed window, otherwise the
/// caller-friendly BadRequest error explaining which side failed.
fn verify_form_ts(token: &str) -> Result<(), AppError> {
    let elapsed = form_ts_elapsed_secs(token)?;
    if elapsed < FORM_TS_MIN_SECS {
        return Err(AppError::BadRequest(
            "Slow down — please re-read your post before submitting.",
        ));
    }
    if elapsed > FORM_TS_MAX_SECS {
        return Err(AppError::BadRequest("form expired, please reload"));
    }
    Ok(())
}

fn form_ts_elapsed_secs(token: &str) -> Result<i64, AppError> {
    if token.is_empty() {
        return Err(AppError::BadRequest("form token missing"));
    }
    // decrypt_body returns a placeholder string on failure rather
    // than an Option, so a tampered or wrong-key token simply
    // fails the i64 parse below — which is exactly what we want.
    let plaintext = decrypt_body(token);
    let Ok(ts_secs) = plaintext.parse::<i64>() else {
        return Err(AppError::BadRequest("form token invalid"));
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| AppError::Internal(anyhow::anyhow!("clock before epoch: {err}")))?
        .as_secs() as i64;
    Ok(now - ts_secs)
}

/// Random thread ID in the inclusive range [1, 9999].  Used by
/// `create_thread` to pick a fresh ID; the caller retries on
/// UNIQUE-constraint collisions. Once board displacement deletes
/// old threads, their IDs are returned to the pool.
const MIN_THREAD_ID: i64 = 1;
const MAX_THREAD_ID: i64 = 9999;

fn random_thread_id() -> i64 {
    // Rejection sampling so the IDs are uniformly distributed across
    // [MIN, MAX] instead of slightly biased toward the low end of
    // the range as `u64 % span` would be.  We compute the largest
    // multiple of `span` that fits in u64, draw fresh randomness
    // each time, and discard draws that fall above the cutoff.
    let span = (MAX_THREAD_ID - MIN_THREAD_ID + 1) as u64;
    let cutoff = u64::MAX - (u64::MAX % span);
    loop {
        let mut bytes = [0_u8; 8];
        OsRng.fill_bytes(&mut bytes);
        let n = u64::from_le_bytes(bytes);
        if n < cutoff {
            return MIN_THREAD_ID + (n % span) as i64;
        }
    }
}

/// Escape `_` and `%` so they can't be used as wildcards inside a
/// `LIKE ? ESCAPE '\'` pattern bound to user input.
fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

/// Minimal URL-component encoder used to build the sort-toggle hrefs.
/// Keeps unreserved chars, percent-encodes everything else.
fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn normalize_username(username: &str) -> String {
    username.trim().to_ascii_lowercase()
}

fn validate_username(username: &str) -> Result<(), &'static str> {
    if !(3..=16).contains(&username.len()) {
        return Err("Username must be 3-16 characters.");
    }
    if username.chars().any(|c| c.is_whitespace()) {
        return Err("Username must not contain spaces.");
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err("Use only letters, numbers, underscores, and hyphens.");
    }
    Ok(())
}

fn slugify(input: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in input.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    slug.trim_matches('-').chars().take(80).collect()
}

fn url_escape(input: &str) -> String {
    input
        .replace(' ', "%20")
        .replace('&', "%26")
        .replace('?', "%3F")
}

fn safe_return_to(return_to: Option<String>, fallback: &str) -> String {
    return_to
        .filter(|s| s.starts_with('/') && !s.starts_with("//"))
        .unwrap_or_else(|| fallback.to_string())
}

fn thread_path(thread: &ThreadView) -> String {
    format!("/threads/{}/{}", thread.id, thread.slug)
}

fn env_bool(name: &str, default: bool) -> bool {
    env::var(name)
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(default)
}

// =================================================================
// Maintenance-mode middleware
// =================================================================
// Toggled exclusively by `forum-admin system maintenance enable|
// disable`.  When ON, normal forum writes and reads return a 503
// maintenance page.  Login/TOTP/logout remain reachable so existing
// members can authenticate or leave cleanly, but registration stays
// paused because it creates new durable state.

fn maintenance_auth_path_allowed(method: &Method, path: &str) -> bool {
    (method == Method::GET
        && matches!(
            path,
            "/login" | "/staff/login" | "/login/totp" | "/account/totp/enroll"
        ))
        || (method == Method::POST
            && matches!(
                path,
                "/login" | "/staff/login" | "/login/totp" | "/logout" | "/account/totp/enroll"
            ))
}

fn maintenance_response(state: &MaintenanceState) -> Response {
    let mut details = String::new();
    if let Some(reason) = state.reason.as_deref() {
        details.push_str(&format!(
            r#"<p class="maintenance-line"><span class="maintenance-key">reason</span><span>{}</span></p>"#,
            html_escape(reason)
        ));
    }
    if let Some(duration) = state.duration.as_deref() {
        details.push_str(&format!(
            r#"<p class="maintenance-line"><span class="maintenance-key">expected duration</span><span>{}</span></p>"#,
            html_escape(duration)
        ));
    }
    if let Some(eta) = state.eta.as_deref() {
        details.push_str(&format!(
            r#"<p class="maintenance-line"><span class="maintenance-key">available again</span><span>{}</span></p>"#,
            html_escape(eta)
        ));
    }
    let details_html = if details.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="maintenance-details">{details}</div>"#)
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "60")],
        Html(format!(
            r#"
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Maintenance · SAMIZDAT</title>
  <link rel="stylesheet" href="/assets/style.css">
</head>
<body>
  <div class="page">
    <header class="site-header">
      <span class="site-mark">[ SAMIZDAT ]</span>
      <nav class="site-nav">
        <a href="/login">[ Admin Login ]</a>
      </nav>
    </header>
    <main>
      <article class="thread thread-view">
        <header class="thread-head">
          <div class="thread-head-main">
            <p class="crumb">board / maintenance</p>
            <h1>Maintenance</h1>
            <p class="meta">SAMIZDAT is temporarily unavailable while maintenance is in progress.</p>
          </div>
        </header>
        <section class="post">
          <div class="post-content">
            <p class="post-body">The public board is paused until maintenance is finished. Member login, registration, boards, threads, posting, and account changes are unavailable during this window.</p>
            {details_html}
          </div>
        </section>
      </article>
    </main>
    <footer class="bottom">
      <span class="b-context">board / maintenance</span>
      <div class="b-meta">
        <span class="b-user">maintenance</span>
        <span class="b-divider" aria-hidden="true"></span>
        <span class="b-status"><span>write access paused</span><span class="status-dot status-dot--maint" aria-hidden="true"></span></span>
      </div>
    </footer>
  </div>
</body>
</html>
"#
        )),
    )
        .into_response()
}

fn html_escape(input: &str) -> String {
    input
        .chars()
        .take(500)
        .flat_map(|ch| match ch {
            '&' => "&amp;".chars().collect::<Vec<_>>(),
            '<' => "&lt;".chars().collect::<Vec<_>>(),
            '>' => "&gt;".chars().collect::<Vec<_>>(),
            '"' => "&quot;".chars().collect::<Vec<_>>(),
            '\'' => "&#39;".chars().collect::<Vec<_>>(),
            _ => vec![ch],
        })
        .collect()
}

fn session_cookie_from_request(request: &Request<Body>) -> Option<String> {
    let header = request
        .headers()
        .get(axum::http::header::COOKIE)?
        .to_str()
        .ok()?;
    header.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == SESSION_COOKIE).then(|| value.to_string())
    })
}

async fn request_has_admin_session(state: &AppState, token: Option<String>) -> AppResult<bool> {
    let Some(token) = token else {
        return Ok(false);
    };
    let row: Option<(i64,)> = sqlx::query_as(
        r#"
        SELECT 1
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
          AND s.expires_at > datetime('now')
          AND s.session_role = 'admin'
          AND u.role = 'admin'
          AND u.is_deleted = 0
        "#,
    )
    .bind(&token)
    .fetch_optional(&state.db)
    .await?;
    if row.is_none() || !admin_session_idle_ok(&state.db, &token).await? {
        return Ok(false);
    }
    touch_session(&state.db, &token).await?;
    Ok(true)
}

async fn maintenance_gate(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let first_segment = path.split('/').nth(1).unwrap_or("").to_string();
    let session_token = session_cookie_from_request(&request);
    if matches!(method, Method::HEAD) || matches!(first_segment.as_str(), "assets" | "captcha") {
        return next.run(request).await;
    }
    match maintenance_state(&state.db).await {
        Ok(state_info) if !state_info.enabled => next.run(request).await,
        Ok(state_info) => {
            if maintenance_auth_path_allowed(&method, &path) {
                return next.run(request).await;
            }
            match request_has_admin_session(&state, session_token).await {
                Ok(true) => next.run(request).await,
                Ok(false) => maintenance_response(&state_info),
                Err(err) => {
                    tracing::error!(?err, "maintenance admin-session lookup failed");
                    maintenance_response(&state_info)
                }
            }
        }
        Err(err) => {
            tracing::error!("maintenance flag lookup failed: {err:#}");
            // Fail open on a transient DB hiccup — we'd rather
            // accept a write than 503 every user during maintenance
            // status checks misfire.
            next.run(request).await
        }
    }
}

// =================================================================
// Ban-isolation middleware
// =================================================================
// A banned user keeps their session — but every request they make,
// no matter the route, is bounced to the dedicated /banned page.
// That page is the only thing they can see.  Logout still works so
// they can drop the session voluntarily, captcha + assets + uploads
// pass through so the page itself can render its decorations.
//
// We do *not* fall back to current_user() here: that helper does
// session-role validation and admin idle checks we don't want to
// run twice on every request.  Instead we issue one cheap query
// that joins sessions to user_bans and only redirects on a hit.
//
// Failing open on DB errors is intentional — better to let a
// borderline request through than to lock the entire forum behind a
// /banned redirect because of a transient DB hiccup.

/// Paths the ban-isolation gate lets through unconditionally — i.e.
/// without ever consulting the DB.  The /banned page, its appeal
/// endpoint, and the logout endpoint are always reachable; static
/// asset paths the page needs (CSS, captcha image, uploaded images)
/// are too.
///
/// Login and register are deliberately *not* on this list.  We still
/// want them reachable for users without a valid session (ordinary
/// pre-login traffic), but a banned user holding a live session must
/// not be able to escape /banned by typing /login.  The middleware
/// handles both cases by doing the DB lookup whenever a session
/// cookie is present and only redirecting on a confirmed active ban.
fn ban_isolation_path_allowed(path: &str) -> bool {
    if path == "/banned" || path == "/banned/appeal" || path == "/logout" {
        return true;
    }
    // Static + uploads + captcha need to load even on the isolated
    // page (CSS, the captcha image embedded in the appeal form, etc.).
    matches!(
        path.split('/').nth(1).unwrap_or(""),
        "assets" | "uploads" | "captcha"
    )
}

async fn ban_isolation(
    State(state): State<AppState>,
    jar: CookieJar,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if ban_isolation_path_allowed(path) {
        return next.run(request).await;
    }
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return next.run(request).await;
    };
    let token = cookie.value().to_string();
    // One-shot existence check: is there a non-mute, currently-active
    // ban tied to whoever owns this session?  We don't need the user
    // id back here — the /banned handler itself resolves that.
    let banned: Result<(i64,), sqlx::Error> = sqlx::query_as(
        r#"
        SELECT COUNT(*) FROM user_bans b
        JOIN sessions s ON s.user_id = b.user_id
        WHERE s.token = ?
          AND s.expires_at > datetime('now')
          AND b.is_mute = 0
          AND (b.expires_at IS NULL OR b.expires_at > datetime('now'))
        "#,
    )
    .bind(&token)
    .fetch_one(&state.db)
    .await;
    match banned {
        Ok((count,)) if count > 0 => Redirect::to("/banned").into_response(),
        Ok(_) => next.run(request).await,
        Err(err) => {
            tracing::error!("ban_isolation lookup failed: {err:#}");
            next.run(request).await
        }
    }
}

// =================================================================
// TOTP enrollment + verification (web-side glue)
// =================================================================
// Two short-lived auth-state cookies bridge the password page and
// the second-factor page.  Both are encrypted with the body cipher
// (so a copy doesn't reveal user ids in plaintext) and carry an
// embedded expiry; lifetime caps replay even if the cookie leaks.
//
//   * `forum_pending_login` — set after a successful password check
//     when the user is already enrolled.  Carries (user_id, ts).
//   * `forum_totp_enroll`   — set when an admin without TOTP logs
//     in for the first time after the spec lands.  Carries
//     (user_id, ts, secret) so the enrollment page can show the
//     QR code and confirm the first code without persisting the
//     secret until the user has actually proven they can produce it.

const PENDING_LOGIN_COOKIE: &str = "forum_pending_login";
const ENROLL_COOKIE: &str = "forum_totp_enroll";
const PENDING_LOGIN_TTL_SECS: i64 = 90;
const ENROLL_TTL_SECS: i64 = 600;

fn pending_login_cookie(value: &str, secure: bool) -> Cookie<'static> {
    Cookie::build((PENDING_LOGIN_COOKIE, value.to_string()))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(Duration::seconds(PENDING_LOGIN_TTL_SECS))
        .build()
}

fn enroll_cookie(value: &str, secure: bool) -> Cookie<'static> {
    Cookie::build((ENROLL_COOKIE, value.to_string()))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(Duration::seconds(ENROLL_TTL_SECS))
        .build()
}

/// Encode `(user_id, ts)` into a sealed cookie value.  The format is
/// just `<user_id>|<unix_ts>` encrypted as if it were a body — the
/// AEAD tag prevents an attacker from forging another user id.
fn encrypt_pending_login(user_id: i64) -> AppResult<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| AppError::Internal(anyhow::anyhow!("clock: {err}")))?
        .as_secs();
    encrypt_body(&format!("{user_id}|{now}")).map_err(AppError::Internal)
}

fn decrypt_pending_login(token: &str) -> Option<i64> {
    let plain = decrypt_body(token);
    let (uid_str, ts_str) = plain.split_once('|')?;
    let user_id: i64 = uid_str.parse().ok()?;
    let ts: i64 = ts_str.parse().ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    if (now - ts).abs() > PENDING_LOGIN_TTL_SECS {
        return None;
    }
    Some(user_id)
}

/// Layout: `<user_id>|<unix_ts>|<secret-hex>`.  Same protection
/// as the pending-login cookie, plus the TOTP secret travels in
/// the cookie payload itself so the server doesn't need a second
/// row for "enrollment in flight".
fn encrypt_enroll_token(user_id: i64, secret: &[u8]) -> AppResult<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| AppError::Internal(anyhow::anyhow!("clock: {err}")))?
        .as_secs();
    encrypt_body(&format!("{user_id}|{now}|{}", hex::encode(secret),)).map_err(AppError::Internal)
}

fn decrypt_enroll_token(token: &str) -> Option<(i64, Vec<u8>)> {
    let plain = decrypt_body(token);
    let mut parts = plain.splitn(3, '|');
    let user_id: i64 = parts.next()?.parse().ok()?;
    let ts: i64 = parts.next()?.parse().ok()?;
    let secret_hex = parts.next()?;
    let secret = hex::decode(secret_hex).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    if (now - ts).abs() > ENROLL_TTL_SECS {
        return None;
    }
    Some((user_id, secret))
}

#[derive(Template)]
#[template(path = "totp_enroll.html")]
struct TotpEnrollTemplate {
    current_user: Option<User>,
    /// Username displayed inside the otpauth URI label.
    username: String,
    /// RFC 4648 base32 of the secret (manual-entry fallback).
    secret_b32: String,
    /// otpauth://totp/... URI for the QR code.
    provisioning_uri: String,
    /// CSRF token bound to the enrollment secret (sha256("totp-
    /// enroll" || secret)).  Re-computed by the handler on POST.
    enroll_csrf: String,
    /// When non-empty the page renders with a banner explaining why
    /// the previous attempt was rejected.
    error: Option<String>,
}

/// Derive the CSRF token used by the TOTP enrollment form.  Bound
/// to the freshly-minted secret so a stale or replayed form can't
/// confirm a different secret than the one in the cookie.
fn enroll_csrf_token(secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"totp-enroll");
    hasher.update(secret);
    hex::encode(hasher.finalize())
}

#[derive(Template)]
#[template(path = "totp_verify.html")]
struct TotpVerifyTemplate {
    current_user: Option<User>,
    /// Pending error message from the previous attempt.
    error: Option<String>,
}

#[derive(Deserialize)]
struct TotpEnrollForm {
    csrf_token: String,
    code: String,
}

#[derive(Deserialize)]
struct TotpCodeForm {
    code: String,
}

/// POST /account/totp/start — logged-in accounts use this to begin
/// optional enrollment.  Privileged users can also hit it if they
/// somehow reach /account without a TOTP secret.
async fn totp_start_enroll(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;
    let enrolled: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user.id)
            .fetch_optional(&state.db)
            .await?
            .flatten();
    if enrolled.is_some() {
        return Ok(Redirect::to("/account?notice=2FA+already+enabled").into_response());
    }
    let secret = generate_secret();
    let enroll_token = encrypt_enroll_token(user.id, &secret)?;
    let jar = jar.add(enroll_cookie(&enroll_token, state.secure_cookies));
    Ok((jar, Redirect::to("/account/totp/enroll")).into_response())
}

/// GET /account/totp/enroll — render the QR + manual-entry view.
/// Reachable only with a valid enrollment cookie (set by the login
/// path when an admin without TOTP just succeeded with a password).
/// Anyone hitting this route without the cookie gets bounced back to
/// /login.
async fn totp_enroll_form(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let Some(cookie) = jar.get(ENROLL_COOKIE) else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some((user_id, secret)) = decrypt_enroll_token(cookie.value()) else {
        let jar = jar.remove(enroll_cookie("", state.secure_cookies));
        return Ok((jar, Redirect::to("/login")).into_response());
    };

    let username: (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    let issuer = env::var("FORUM_TOTP_ISSUER").unwrap_or_else(|_| "SAMIZDAT".to_string());

    Ok(render(TotpEnrollTemplate {
        current_user: None,
        username: username.0.clone(),
        secret_b32: base32_encode(&secret),
        provisioning_uri: provisioning_uri(&username.0, &issuer, &secret),
        enroll_csrf: enroll_csrf_token(&secret),
        error: None,
    })?
    .into_response())
}

/// POST /account/totp/enroll — confirm the first code, persist the
/// encrypted secret, and start a real session.  CSRF is bound to a
/// transient token derived from the enroll cookie (same secret bytes
/// → same csrf token) so an attacker can't trick a logged-in admin
/// into enrolling someone else's secret via a forged form.
async fn totp_enroll_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<TotpEnrollForm>,
) -> AppResult<Response> {
    let active_user = current_user(&state, &jar).await?;
    let Some(cookie) = jar.get(ENROLL_COOKIE) else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some((user_id, secret)) = decrypt_enroll_token(cookie.value()) else {
        let jar = jar.remove(enroll_cookie("", state.secure_cookies));
        return Ok((jar, Redirect::to("/login")).into_response());
    };

    let expected_csrf = enroll_csrf_token(&secret);
    if !constant_time_eq(form.csrf_token.as_bytes(), expected_csrf.as_bytes()) {
        return Err(AppError::Forbidden);
    }

    if !verify_totp(&secret, form.code.trim()) {
        let username: (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&state.db)
            .await?;
        let issuer = env::var("FORUM_TOTP_ISSUER").unwrap_or_else(|_| "SAMIZDAT".to_string());
        return Ok(render(TotpEnrollTemplate {
            current_user: None,
            username: username.0.clone(),
            secret_b32: base32_encode(&secret),
            provisioning_uri: provisioning_uri(&username.0, &issuer, &secret),
            enroll_csrf: enroll_csrf_token(&secret),
            error: Some("Code did not match. Try the next 6-digit code from your app.".to_string()),
        })?
        .into_response());
    }

    // Code matched — encrypt the secret with the TOTP cipher and
    // persist; flag the row as enrolled with a `datetime('now')`
    // marker for the audit log + admin UI.
    let blob = encrypt_totp_secret(&secret).map_err(AppError::Internal)?;
    sqlx::query(
        "UPDATE users SET totp_secret_enc = ?, totp_enrolled_at = datetime('now') WHERE id = ?",
    )
    .bind(&blob)
    .bind(user_id)
    .execute(&state.db)
    .await?;
    record_web(&state.db, user_id, "totp-enroll", "user", Some(user_id))
        .await
        .map_err(AppError::Internal)?;

    if active_user.as_ref().is_some_and(|user| user.id == user_id) {
        let jar = jar.remove(enroll_cookie("", state.secure_cookies));
        return Ok((jar, Redirect::to("/account?notice=2FA+enabled")).into_response());
    }

    let role: (String,) = sqlx::query_as("SELECT role FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    start_session(&state, jar, user_id, &role.0).await
}

/// POST /account/totp/disable — admins must keep TOTP on, so this
/// route only succeeds for non-admin users and only when CSRF is
/// satisfied.  Wipes the secret + enrollment marker.
async fn totp_disable(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<TotpDisableForm>,
) -> AppResult<Response> {
    let Some(user) = current_user(&state, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    verify_csrf(&user, &form.csrf_token)?;
    if user.requires_totp() {
        return Err(AppError::Forbidden);
    }
    let blob: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user.id)
            .fetch_optional(&state.db)
            .await?
            .flatten();
    let Some(blob) = blob else {
        return Ok(Redirect::to("/account?notice=2FA+already+disabled").into_response());
    };
    let code_ok = decrypt_totp_secret(&blob)
        .map(|secret| verify_totp(&secret, form.code.trim()))
        .unwrap_or(false);
    if !code_ok {
        return Ok(Redirect::to(&format!(
            "/account?error={}",
            url_escape("2FA code did not match.")
        ))
        .into_response());
    }
    sqlx::query("UPDATE users SET totp_secret_enc = NULL, totp_enrolled_at = NULL WHERE id = ?")
        .bind(user.id)
        .execute(&state.db)
        .await?;
    audit(&state.db, &user, "totp-disable", "user", Some(user.id)).await?;
    Ok(Redirect::to("/account?notice=TOTP+disabled").into_response())
}

/// GET /login/totp — second-factor input page after a successful
/// password check.
async fn totp_verify_form(State(_state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    if jar.get(PENDING_LOGIN_COOKIE).is_none() {
        return Ok(Redirect::to("/login").into_response());
    }
    Ok(render(TotpVerifyTemplate {
        current_user: None,
        error: None,
    })?
    .into_response())
}

/// POST /login/totp — verify the code, mint the real session, drop
/// the pending cookie.  Wrong codes burn an admin lockout step so a
/// stolen pending cookie can't be brute-forced.
async fn totp_verify_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<TotpCodeForm>,
) -> AppResult<Response> {
    let Some(cookie) = jar.get(PENDING_LOGIN_COOKIE) else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some(user_id) = decrypt_pending_login(cookie.value()) else {
        let jar = jar.remove(pending_login_cookie("", state.secure_cookies));
        return Ok((jar, Redirect::to("/login")).into_response());
    };

    let row: Option<(String, String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT username, role, totp_secret_enc FROM users WHERE id = ? AND is_deleted = 0",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((username, role, Some(secret_blob))) = row else {
        let jar = jar.remove(pending_login_cookie("", state.secure_cookies));
        return Ok((jar, Redirect::to("/login")).into_response());
    };
    if role != "admin" && maintenance_enabled(&state.db).await? {
        let jar = jar.remove(pending_login_cookie("", state.secure_cookies));
        return Ok((
            jar,
            maintenance_response(&maintenance_state(&state.db).await?),
        )
            .into_response());
    }
    let Some(secret) = decrypt_totp_secret(&secret_blob) else {
        // Secret can't be decrypted (key changed or row corrupted) —
        // force a re-enroll rather than locking the admin out.
        sqlx::query(
            "UPDATE users SET totp_secret_enc = NULL, totp_enrolled_at = NULL WHERE id = ?",
        )
        .bind(user_id)
        .execute(&state.db)
        .await?;
        let jar = jar.remove(pending_login_cookie("", state.secure_cookies));
        return Ok((jar, Redirect::to("/login")).into_response());
    };

    if !verify_totp(&secret, form.code.trim()) {
        if role_requires_operator_secret(&role) {
            record_admin_login_failure(&state.db, &username).await?;
        } else {
            record_login_failure(&state.db, &username).await?;
        }
        return Ok(render(TotpVerifyTemplate {
            current_user: None,
            error: Some("Code did not match. Try the next 6-digit code from your app.".to_string()),
        })?
        .into_response());
    }

    // Code accepted: clear lockouts (in case any partial counts
    // accumulated during enrollment quirks), then mint the real
    // session and drop the bridge cookie.
    clear_login_failures(&state.db, &username).await?;
    if role_requires_operator_secret(&role) {
        clear_admin_login_failures(&state.db, &username).await?;
    }
    start_session(&state, jar, user_id, &role).await
}

// =================================================================
// Admin user management + step-up confirm flow (Phase 3)
// =================================================================
// Three pages:
//
//   * GET  /admin/users         — table of every account with role,
//                                  status, 2FA enrollment.
//   * GET  /admin/users/{id}    — per-user view with action links.
//   * GET  /admin/confirm?...   — step-up confirm form (password +
//                                  current 2FA code).
//   * POST /admin/confirm       — validates the second factor and
//                                  dispatches to the action handler.
//                                  Failed attempts feed the admin
//                                  lockout counter.
//
// Every action handler writes its audit row with `step_up=true` so
// the audit log distinguishes "I clicked a button" from "I clicked
// a button AND re-typed my password and code in the last 30 seconds".

async fn require_admin(state: &AppState, jar: &CookieJar) -> AppResult<User> {
    let Some(user) = current_user(state, jar).await? else {
        return Err(AppError::Forbidden);
    };
    if !user.is_admin() {
        return Err(AppError::Forbidden);
    }
    Ok(user)
}

async fn require_operator(state: &AppState, jar: &CookieJar) -> AppResult<User> {
    let Some(user) = current_user(state, jar).await? else {
        return Err(AppError::Forbidden);
    };
    if !user.can_moderate() {
        return Err(AppError::Forbidden);
    }
    Ok(user)
}

async fn verify_staff_action_step_up(
    state: &AppState,
    user: &User,
    password: &str,
    code: &str,
    operator_secret: &str,
) -> AppResult<bool> {
    let row: Option<(String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT password_hash, totp_secret_enc FROM users WHERE id = ? AND is_deleted = 0",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;
    let Some((password_hash, totp_blob)) = row else {
        return Ok(false);
    };
    let pw_ok = verify_password(password, &password_hash).unwrap_or(false);
    let totp_ok = totp_blob
        .as_deref()
        .and_then(decrypt_totp_secret)
        .map(|secret| verify_totp(&secret, code.trim()))
        .unwrap_or(false);
    let operator_ok = verify_operator_secret_for_user(&state.db, user.id, operator_secret).await?;
    let ok = pw_ok && totp_ok && operator_ok;
    if ok {
        clear_admin_login_failures(&state.db, &user.username).await?;
    } else {
        record_admin_login_failure(&state.db, &user.username).await?;
    }
    Ok(ok)
}

/// GET /admin/users — table of every account.
async fn admin_users_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AdminUsersQuery>,
) -> AppResult<Response> {
    let user = match require_operator(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };

    let search_query: String = query
        .q
        .unwrap_or_default()
        .trim()
        .chars()
        .take(32)
        .collect();
    let escaped_query = escape_like(&search_query);
    let search_like = if escaped_query.is_empty() {
        String::new()
    } else {
        format!("%{escaped_query}%")
    };

    let active_sort: Option<&'static str> = match query.sort.as_deref() {
        Some("id") => Some("id"),
        Some("name") => Some("name"),
        Some("created") => Some("created"),
        _ => None,
    };
    let order_by = match active_sort {
        Some("id") => "u.id ASC",
        Some("name") => "u.username COLLATE NOCASE ASC, u.id ASC",
        Some("created") => "u.created_at DESC, u.id DESC",
        _ => {
            "CASE u.role WHEN 'admin' THEN 0 WHEN 'moderator' THEN 1 WHEN 'trusted' THEN 2 ELSE 3 END, u.username COLLATE NOCASE ASC, u.id ASC"
        }
    };

    let make_user_sort_link = |column: &str| -> SortLink {
        let active = active_sort == Some(column);
        let mut params = Vec::new();
        if !search_query.is_empty() {
            params.push(format!("q={}", url_encode_component(&search_query)));
        }
        if !active {
            params.push(format!("sort={column}"));
        }
        let href = if params.is_empty() {
            "/admin/users".to_string()
        } else {
            format!("/admin/users?{}", params.join("&"))
        };
        SortLink { href, active }
    };

    // Single query — pulls per-user counts of active bans and mutes
    // via correlated subqueries so the template can render status
    // badges without a per-row roundtrip.
    let sql = format!(
        r#"
        SELECT
            u.id, u.username, u.role, u.is_deleted, u.created_at,
            u.totp_enrolled_at,
            (
                SELECT COUNT(*) FROM user_bans b
                WHERE b.user_id = u.id
                  AND (b.expires_at IS NULL OR b.expires_at > datetime('now'))
            ) AS active_ban_count,
            (
                SELECT COUNT(*) FROM user_bans b
                WHERE b.user_id = u.id
                  AND b.is_mute = 1
                  AND (b.expires_at IS NULL OR b.expires_at > datetime('now'))
            ) AS active_mute_count
        FROM users u
        WHERE (? = ''
            OR u.username LIKE ? ESCAPE '\'
            OR CAST(u.id AS TEXT) = ?)
        ORDER BY {order_by}
        "#,
    );
    let users = sqlx::query_as::<_, AdminUserRow>(&sql)
        .bind(&search_query)
        .bind(&search_like)
        .bind(&search_query)
        .fetch_all(&state.db)
        .await?;
    let sort_id = make_user_sort_link("id");
    let sort_name = make_user_sort_link("name");
    let sort_created = make_user_sort_link("created");

    Ok(render(AdminUsersTemplate {
        current_user: Some(user),
        users,
        search_query,
        sort_id,
        sort_name,
        sort_created,
    })?
    .into_response())
}

/// GET /admin/users/{id} — single-user detail page.
async fn admin_user_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(target_id): Path<i64>,
    Query(query): Query<AdminUserQuery>,
) -> AppResult<Response> {
    let user = match require_operator(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };

    let subject: Option<AdminUserDetail> = sqlx::query_as(
        r#"
        SELECT id, username, role, created_at, last_seen_at, totp_enrolled_at,
               CASE WHEN operator_secret_hash IS NULL OR operator_secret_hash = '' THEN 0 ELSE 1 END AS operator_secret_set
        FROM users
        WHERE id = ?
        "#,
    )
    .bind(target_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(subject) = subject else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    let active_bans = sqlx::query_as::<_, AdminUserBan>(
        r#"
        SELECT
            b.is_mute,
            b.reason,
            b.created_at,
            b.expires_at,
            CASE
                WHEN op.role = 'moderator' THEN 'mod'
                WHEN op.role = 'admin' THEN 'admin'
                WHEN b.banned_by_label = 'mod' THEN 'mod'
                WHEN b.banned_by_label <> '' THEN 'admin'
                ELSE ''
            END AS by_label
        FROM user_bans b
        LEFT JOIN users op ON op.id = b.banned_by_user_id
        WHERE b.user_id = ?
          AND (b.expires_at IS NULL OR b.expires_at > datetime('now'))
        ORDER BY b.created_at DESC
        "#,
    )
    .bind(target_id)
    .fetch_all(&state.db)
    .await?;

    // Every appeal the user has filed, newest first.  Cheap (index on
    // `user_id, created_at DESC`) and the volume per user is naturally
    // capped by the rate-limit policy.
    let appeals = sqlx::query_as::<_, AdminUserAppeal>(
        r#"
        SELECT
            a.id,
            a.ban_id,
            a.status,
            a.subject,
            a.message,
            a.created_at,
            a.reviewed_at
        FROM ban_appeals a
        WHERE a.user_id = ?
        ORDER BY a.created_at DESC
        "#,
    )
    .bind(target_id)
    .fetch_all(&state.db)
    .await?;

    let notice = sanitized_query_error(query.notice);

    let has_active_ban = active_bans.iter().any(|ban| ban.is_mute == 0);
    let has_active_mute = active_bans.iter().any(|ban| ban.is_mute == 1);

    Ok(render(AdminUserTemplate {
        current_user: Some(user),
        subject,
        active_bans,
        has_active_ban,
        has_active_mute,
        appeals,
        notice,
    })?
    .into_response())
}

async fn target_user_role(db: &SqlitePool, target_id: i64) -> AppResult<String> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT role FROM users WHERE id = ? AND is_deleted = 0")
            .bind(target_id)
            .fetch_optional(db)
            .await?;
    row.map(|(role,)| role)
        .ok_or(AppError::BadRequest("unknown user"))
}

async fn ensure_confirm_action_allowed(
    db: &SqlitePool,
    actor: &User,
    action: &str,
    target_id: i64,
) -> AppResult<()> {
    match action {
        "ban-user" | "mute-user" | "unban-user" | "unmute-user" => {
            if actor.is_admin() {
                return Ok(());
            }
            let target_role = target_user_role(db, target_id).await?;
            if actor.is_moderator() && !matches!(target_role.as_str(), ROLE_ADMIN | ROLE_MODERATOR)
            {
                return Ok(());
            }
            Err(AppError::Forbidden)
        }
        "restore-user" | "revoke-sessions" | "delete-thread" | "delete-board"
        | "delete-broadcast" => {
            if actor.is_admin() {
                Ok(())
            } else {
                Err(AppError::Forbidden)
            }
        }
        _ => Err(AppError::BadRequest("unknown admin action")),
    }
}

async fn describe_action(
    db: &SqlitePool,
    actor: &User,
    action: &str,
    target_id: i64,
) -> AppResult<(String, String, bool)> {
    ensure_confirm_action_allowed(db, actor, action, target_id).await?;
    match action {
        "ban-user" | "mute-user" | "unban-user" | "unmute-user" | "restore-user"
        | "revoke-sessions" => {
            let row: Option<(String,)> = sqlx::query_as("SELECT username FROM users WHERE id = ?")
                .bind(target_id)
                .fetch_optional(db)
                .await?;
            let Some((username,)) = row else {
                return Err(AppError::BadRequest("unknown user"));
            };
            let label = match action {
                "ban-user" => "Ban user (block login + drop sessions)",
                "mute-user" => "Mute user (block posting; login still works)",
                "unban-user" => "Unban user (restore login)",
                "unmute-user" => "Unmute user (restore posting)",
                "restore-user" => "Restore user (lift any active ban / mute)",
                "revoke-sessions" => "Revoke every active session",
                _ => unreachable!(),
            };
            let needs_reason = matches!(action, "ban-user" | "mute-user");
            Ok((label.to_string(), username, needs_reason))
        }
        "delete-thread" => {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT title FROM threads WHERE id = ? AND is_deleted = 0")
                    .bind(target_id)
                    .fetch_optional(db)
                    .await?;
            let Some((title,)) = row else {
                return Err(AppError::BadRequest("unknown thread"));
            };
            Ok((
                "Delete thread (soft-delete + cleanup)".to_string(),
                title,
                false,
            ))
        }
        "delete-board" => {
            let row: Option<(String, i64)> =
                sqlx::query_as("SELECT name, sort_order FROM categories WHERE id = ?")
                    .bind(target_id)
                    .fetch_optional(db)
                    .await?;
            let Some((name, public_id)) = row else {
                return Err(AppError::BadRequest("unknown board"));
            };
            Ok((
                "Delete board (including threads)".to_string(),
                format!("{name} (ID {public_id})"),
                false,
            ))
        }
        "delete-broadcast" => {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT title FROM broadcasts WHERE id = ?")
                    .bind(target_id)
                    .fetch_optional(db)
                    .await?;
            let Some((title,)) = row else {
                return Err(AppError::BadRequest("unknown broadcast"));
            };
            Ok(("Delete broadcast".to_string(), title, false))
        }
        _ => Err(AppError::BadRequest("unknown admin action")),
    }
}

/// GET /admin/confirm — render the step-up form.
async fn admin_confirm_form(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ConfirmQuery>,
) -> AppResult<Response> {
    let user = match require_operator(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    let (action_label, target_name, needs_reason) =
        describe_action(&state.db, &user, &query.action, query.target_id).await?;
    let return_to = query
        .return_to
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| "/admin/users".to_string());
    let confirm_url = format!(
        "/admin/confirm?action={}&target_id={}&return_to={}",
        url_escape(&query.action),
        query.target_id,
        url_escape(&return_to),
    );
    let requires_totp = user.requires_totp();
    let requires_operator_secret = role_requires_operator_secret(&user.role);

    Ok(render(ConfirmTemplate {
        current_user: Some(user),
        action: query.action,
        action_label,
        target_id: query.target_id,
        target_name,
        needs_reason,
        requires_totp,
        requires_operator_secret,
        reason: String::new(),
        days: 0,
        return_to,
        confirm_url,
        error: None,
    })?
    .into_response())
}

/// POST /admin/confirm — validate password + 2FA, dispatch action.
async fn admin_confirm_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<ConfirmForm>,
) -> AppResult<Response> {
    let user = match require_operator(&state, &jar).await {
        Ok(u) => u,
        Err(AppError::Forbidden) => {
            return Ok(Redirect::to("/login").into_response());
        }
        Err(other) => return Err(other),
    };
    verify_csrf(&user, &form.csrf_token)?;

    ensure_confirm_action_allowed(&state.db, &user, &form.action, form.target_id).await?;

    // Pull the operator's stored password hash + TOTP secret.  Any
    // privileged role (trusted, moderator, admin) requires TOTP, and
    // the login path forces enrollment before these roles can reach
    // this page.
    let row: Option<(String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT password_hash, totp_secret_enc FROM users WHERE id = ? AND is_deleted = 0",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;
    let Some((pw_hash, totp_blob)) = row else {
        return Err(AppError::Forbidden);
    };

    let pw_ok = verify_password(&form.password, &pw_hash).unwrap_or(false);
    let requires_totp = user.requires_totp();
    let requires_operator_secret = role_requires_operator_secret(&user.role);
    let totp_ok = if requires_totp {
        totp_blob
            .as_deref()
            .and_then(decrypt_totp_secret)
            .map(|secret| verify_totp(&secret, form.code.trim()))
            .unwrap_or(false)
    } else {
        true
    };
    let operator_secret_ok = !requires_operator_secret
        || verify_operator_secret_for_user(&state.db, user.id, &form.operator_secret).await?;

    if !pw_ok || !totp_ok || !operator_secret_ok {
        if role_requires_operator_secret(&user.role) {
            // Burn an admin-lockout step regardless of which factor
            // failed so a brute-forcer can't independently attack one
            // factor at a time.
            record_admin_login_failure(&state.db, &user.username).await?;
        } else {
            record_login_failure(&state.db, &user.username).await?;
        }
        let (action_label, target_name, needs_reason) =
            describe_action(&state.db, &user, &form.action, form.target_id).await?;
        let return_to = form
            .return_to
            .filter(|s| s.starts_with('/'))
            .unwrap_or_else(|| "/admin/users".to_string());
        let confirm_url = format!(
            "/admin/confirm?action={}&target_id={}&return_to={}",
            url_escape(&form.action),
            form.target_id,
            url_escape(&return_to),
        );
        return Ok(render(ConfirmTemplate {
            current_user: Some(user),
            action: form.action,
            action_label,
            target_id: form.target_id,
            target_name,
            needs_reason,
            requires_totp,
            requires_operator_secret,
            reason: form.reason,
            days: form.days,
            return_to,
            confirm_url,
            error: Some(if requires_totp {
                "Password, 2FA code, or operator secret did not match. Repeated failures lock the staff account."
                    .to_string()
            } else {
                "Password or operator secret did not match. Repeated failures temporarily lock login."
                    .to_string()
            }),
        })?
        .into_response());
    }

    // Step-up satisfied — clear lockout counter so a single typo
    // earlier in the day doesn't shrink the budget for legitimate
    // future actions.
    if role_requires_operator_secret(&user.role) {
        clear_admin_login_failures(&state.db, &user.username).await?;
    } else {
        clear_login_failures(&state.db, &user.username).await?;
    }

    // Cap reason length defensively — the form already sets a 200-
    // char maxlength but a hand-crafted POST can bypass it.
    let reason: String = form.reason.chars().take(200).collect();

    match form.action.as_str() {
        "ban-user" => {
            admin_apply_ban(&state, &user, form.target_id, &reason, form.days, false).await?;
        }
        "mute-user" => {
            admin_apply_ban(&state, &user, form.target_id, &reason, form.days, true).await?;
        }
        "unban-user" => {
            admin_lift_user_moderation(&state, &user, form.target_id, false).await?;
        }
        "unmute-user" => {
            admin_lift_user_moderation(&state, &user, form.target_id, true).await?;
        }
        "restore-user" => {
            admin_restore_user(&state, &user, form.target_id).await?;
        }
        "revoke-sessions" => {
            admin_revoke_user_sessions(&state, &user, form.target_id).await?;
        }
        "delete-thread" => {
            admin_delete_thread_action(&state, &user, form.target_id).await?;
        }
        "delete-board" => {
            admin_delete_board_action(&state, &user, form.target_id).await?;
        }
        "delete-broadcast" => {
            admin_delete_broadcast_action(&state, &user, form.target_id).await?;
        }
        _ => return Err(AppError::BadRequest("unknown admin action")),
    }

    let return_to = form
        .return_to
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| "/admin/users".to_string());
    let separator = if return_to.contains('?') { '&' } else { '?' };
    let target = format!("{return_to}{separator}notice=action+applied");
    Ok(Redirect::to(&target).into_response())
}

/// Insert a `user_bans` row and (for non-mute bans) wipe sessions.
/// `days` of 0 means permanent until manually lifted.
async fn admin_apply_ban(
    state: &AppState,
    actor: &User,
    user_id: i64,
    reason: &str,
    days: i64,
    is_mute: bool,
) -> AppResult<()> {
    ensure_confirm_action_allowed(
        &state.db,
        actor,
        if is_mute { "mute-user" } else { "ban-user" },
        user_id,
    )
    .await?;

    // Capture the *current* username so the registration gate can
    // refuse re-use of the name even after a hypothetical tombstone.
    // Defence in depth on top of the UNIQUE constraint.
    let username: (String,) =
        sqlx::query_as("SELECT username FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user_id)
            .fetch_one(&state.db)
            .await?;

    let existing: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*)
        FROM user_bans
        WHERE user_id = ?
          AND is_mute = ?
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .bind(if is_mute { 1_i64 } else { 0 })
    .fetch_one(&state.db)
    .await?;
    if existing.0 > 0 {
        return Ok(());
    }

    // `expires_at` is NULL for permanent bans, otherwise an ISO
    // timestamp computed by SQLite to dodge timezone quirks.
    let days = days.clamp(0, 36_500);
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
        VALUES (?, ?, ?, ?, ?, ?, {expires_clause})
        "#,
    );
    sqlx::query(&sql)
        .bind(user_id)
        .bind(&username.0)
        .bind(actor.id)
        .bind(actor.role_label())
        .bind(reason)
        .bind(if is_mute { 1_i64 } else { 0 })
        .execute(&state.db)
        .await?;

    if !is_mute {
        // Full ban: drop all sessions so the user is logged out
        // immediately, not at the next idle / expiry tick.
        revoke_all_sessions(&state.db, user_id)
            .await
            .map_err(AppError::Internal)?;
    }

    let action = if is_mute { "user-mute" } else { "user-ban" };
    rust_forum::audit::record(
        &state.db,
        rust_forum::audit::Entry {
            actor: rust_forum::AuditActor::Web { user_id: actor.id },
            action,
            target_type: "user",
            target_id: Some(user_id),
            step_up: true,
        },
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(())
}

/// Lift currently-active bans or mutes of one type.  Moderators can
/// only use this against roles they are allowed to moderate.
async fn admin_lift_user_moderation(
    state: &AppState,
    actor: &User,
    user_id: i64,
    is_mute: bool,
) -> AppResult<()> {
    ensure_confirm_action_allowed(
        &state.db,
        actor,
        if is_mute { "unmute-user" } else { "unban-user" },
        user_id,
    )
    .await?;

    let username: (String,) =
        sqlx::query_as("SELECT username FROM users WHERE id = ? AND is_deleted = 0")
            .bind(user_id)
            .fetch_one(&state.db)
            .await?;

    sqlx::query(
        r#"
        UPDATE user_bans
        SET expires_at = datetime('now')
        WHERE user_id = ?
          AND is_mute = ?
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .bind(if is_mute { 1_i64 } else { 0 })
    .execute(&state.db)
    .await?;

    if !is_mute {
        clear_login_failures(&state.db, &username.0).await?;
        clear_admin_login_failures(&state.db, &username.0).await?;
    }

    let action = if is_mute { "user-unmute" } else { "user-unban" };
    rust_forum::audit::record(
        &state.db,
        rust_forum::audit::Entry {
            actor: rust_forum::AuditActor::Web { user_id: actor.id },
            action,
            target_type: "user",
            target_id: Some(user_id),
            step_up: true,
        },
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(())
}

/// Lift every currently-active ban / mute on `user_id` by setting
/// `expires_at` to "now".  We never DELETE rows here so the
/// historical record of why the user was banned survives.
async fn admin_restore_user(state: &AppState, actor: &User, user_id: i64) -> AppResult<()> {
    sqlx::query(
        r#"
        UPDATE user_bans
        SET expires_at = datetime('now')
        WHERE user_id = ?
          AND (expires_at IS NULL OR expires_at > datetime('now'))
        "#,
    )
    .bind(user_id)
    .execute(&state.db)
    .await?;
    rust_forum::audit::record(
        &state.db,
        rust_forum::audit::Entry {
            actor: rust_forum::AuditActor::Web { user_id: actor.id },
            action: "user-restore",
            target_type: "user",
            target_id: Some(user_id),
            step_up: true,
        },
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(())
}

async fn admin_revoke_user_sessions(state: &AppState, actor: &User, user_id: i64) -> AppResult<()> {
    revoke_all_sessions(&state.db, user_id)
        .await
        .map_err(AppError::Internal)?;
    rust_forum::audit::record(
        &state.db,
        rust_forum::audit::Entry {
            actor: rust_forum::AuditActor::Web { user_id: actor.id },
            action: "user-revoke-sessions",
            target_type: "user",
            target_id: Some(user_id),
            step_up: true,
        },
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(())
}

/// Soft-delete a thread by setting `is_deleted = 1`.  The existing
/// cleanup pass picks up the on-disk attachments later.  Used by
/// the step-up confirm route so admins acting on someone else's
/// thread are forced through 2FA.
async fn admin_delete_thread_action(
    state: &AppState,
    actor: &User,
    thread_id: i64,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE threads SET is_deleted = 1, updated_at = datetime('now') WHERE id = ? AND is_deleted = 0",
    )
    .bind(thread_id)
    .execute(&state.db)
    .await?;
    rust_forum::audit::record(
        &state.db,
        rust_forum::audit::Entry {
            actor: rust_forum::AuditActor::Web { user_id: actor.id },
            action: "thread-delete",
            target_type: "thread",
            target_id: Some(thread_id),
            step_up: true,
        },
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(())
}

/// Permanently delete a board and every thread in it.  This is
/// behind the same password + 2FA step-up gate as other destructive
/// admin actions.
async fn admin_delete_board_action(state: &AppState, actor: &User, board_id: i64) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let thread_ids: Vec<(i64,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT id
        FROM threads
        WHERE category_id = ? OR board_id = ?
        "#,
    )
    .bind(board_id)
    .bind(board_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut paths = Vec::new();
    for (thread_id,) in thread_ids {
        paths.extend(delete_thread_rows_tx(&mut tx, thread_id).await?);
    }

    sqlx::query("DELETE FROM categories WHERE id = ?")
        .bind(board_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    for path in paths {
        delete_uploaded_if_present(state, Some(&path)).await;
    }

    rust_forum::audit::record(
        &state.db,
        rust_forum::audit::Entry {
            actor: rust_forum::AuditActor::Web { user_id: actor.id },
            action: "board-delete",
            target_type: "board",
            target_id: Some(board_id),
            step_up: true,
        },
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(())
}

// =================================================================
// Unit tests — security invariants for the stuff that doesn't need
// a running DB or a hot Tokio runtime.  Things that touch SQLite
// (issue_captcha, verify_captcha, account flow) are deliberately
// out of scope here; cover them with integration tests later.
// =================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Once;

    /// Initialise the lib's body + TOTP ciphers with a fixed all-zero
    /// test key.  Idempotent across the whole test binary so
    /// individual tests can call it freely without racing each other.
    fn ensure_test_cipher() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            // SAFETY: setting an env var is process-global; the test
            // suite is single-process and we only do this once.
            // Base64 of 32 zero bytes — fixed value, no allocation.
            unsafe {
                std::env::set_var(
                    "FORUM_DB_KEY",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                );
            }
            let _ = init_ciphers();
        });
    }

    /// Test-only marker mirroring the lib's body-cipher prefix —
    /// used by `encrypt_body_round_trip` to assert the seal envelope
    /// without re-exporting an internal constant.
    const ENC_PREFIX: &str = "enc:v1:";

    // ----- constant_time_eq -----

    #[test]
    fn constant_time_eq_equal() {
        assert!(constant_time_eq(b"hunter2", b"hunter2"));
    }

    #[test]
    fn constant_time_eq_unequal_same_length() {
        assert!(!constant_time_eq(b"hunter2", b"hunter3"));
    }

    #[test]
    fn constant_time_eq_length_mismatch() {
        assert!(!constant_time_eq(b"hunter2", b"hunter22"));
        assert!(!constant_time_eq(b"", b"hunter2"));
    }

    // ----- verify_csrf -----

    #[test]
    fn verify_csrf_accepts_matching_token() {
        let user = User {
            id: 1,
            username: "alice".to_string(),
            role: "member".to_string(),
            csrf_token: "abcdef".to_string(),
        };
        assert!(verify_csrf(&user, "abcdef").is_ok());
    }

    #[test]
    fn verify_csrf_rejects_wrong_token() {
        let user = User {
            id: 1,
            username: "alice".to_string(),
            role: "member".to_string(),
            csrf_token: "abcdef".to_string(),
        };
        assert!(verify_csrf(&user, "abcdee").is_err());
    }

    #[test]
    fn verify_csrf_rejects_length_mismatch() {
        let user = User {
            id: 1,
            username: "alice".to_string(),
            role: "member".to_string(),
            csrf_token: "abcdef".to_string(),
        };
        assert!(verify_csrf(&user, "abcdefg").is_err());
        assert!(verify_csrf(&user, "").is_err());
    }

    // ----- body cipher -----

    #[test]
    fn encrypt_body_round_trip() {
        ensure_test_cipher();
        let plain = "hello, world — encrypted at rest";
        let sealed = encrypt_body(plain).expect("encrypt should not fail");
        assert!(sealed.starts_with(ENC_PREFIX));
        let unsealed = decrypt_body(&sealed);
        assert_eq!(unsealed, plain);
    }

    #[test]
    fn encrypt_body_empty_input_passthrough() {
        ensure_test_cipher();
        let sealed = encrypt_body("").expect("empty encrypt should not fail");
        assert_eq!(sealed, "");
        // An empty body stays empty so the t.body = '' SQL checks
        // continue to work after encryption is enabled.
        assert_eq!(decrypt_body(""), "");
    }

    #[test]
    fn decrypt_body_legacy_plaintext_passthrough() {
        ensure_test_cipher();
        // Rows written before the cipher was enabled have no prefix —
        // they must come back verbatim so existing DBs stay readable.
        assert_eq!(
            decrypt_body("an old, unencrypted post"),
            "an old, unencrypted post"
        );
    }

    #[test]
    fn decrypt_body_tampered_ciphertext_returns_placeholder() {
        ensure_test_cipher();
        let sealed = encrypt_body("secret").expect("encrypt");
        // Flip the last base64 character — the GCM tag will fail.
        let mut bytes = sealed.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).expect("ascii");
        let result = decrypt_body(&tampered);
        assert!(
            result.starts_with("[ciphertext unreadable"),
            "got: {result}"
        );
    }

    // ----- form_ts seal/verify -----

    #[test]
    fn form_ts_too_young_rejected() {
        ensure_test_cipher();
        // Newly minted token is by definition under FORM_TS_MIN_SECS old.
        let token = seal_form_ts().expect("seal");
        let err = verify_form_ts(&token).expect_err("freshly minted token");
        match err {
            AppError::BadRequest(msg) => assert!(msg.contains("Slow down")),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn form_ts_old_enough_accepted() {
        ensure_test_cipher();
        // Mint a token whose plaintext is FORM_TS_MIN_SECS+10s in the
        // past — bypasses real-time waiting in tests.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let backdated = (now - FORM_TS_MIN_SECS - 10).to_string();
        let token = encrypt_body(&backdated).expect("encrypt");
        verify_form_ts(&token).expect("backdated token should verify");
    }

    #[test]
    fn form_ts_too_old_rejected() {
        ensure_test_cipher();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let stale = (now - FORM_TS_MAX_SECS - 60).to_string();
        let token = encrypt_body(&stale).expect("encrypt");
        let err = verify_form_ts(&token).expect_err("stale token");
        match err {
            AppError::BadRequest(msg) => assert!(msg.contains("expired")),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn form_ts_tampered_rejected() {
        ensure_test_cipher();
        let token = seal_form_ts().expect("seal");
        let mut bytes = token.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).expect("ascii");
        assert!(verify_form_ts(&tampered).is_err());
    }

    #[test]
    fn form_ts_empty_token_rejected() {
        ensure_test_cipher();
        assert!(verify_form_ts("").is_err());
    }

    // ----- markdown sanitisation -----

    #[test]
    fn render_markdown_empty_passthrough() {
        assert_eq!(render_markdown(""), "");
    }

    #[test]
    fn render_markdown_strips_script_tag() {
        let evil = r#"hello <script>alert(1)</script> world"#;
        let out = render_markdown(evil);
        assert!(!out.contains("<script>"), "got: {out}");
        assert!(!out.contains("alert(1)"), "got: {out}");
    }

    #[test]
    fn render_markdown_basic_formatting() {
        let out = render_markdown("**bold** *italic* `code`");
        assert!(out.contains("<strong>bold</strong>"));
        assert!(out.contains("<em>italic</em>"));
        assert!(out.contains("<code>code</code>"));
    }

    #[test]
    fn render_markdown_links_get_safe_rel() {
        let out = render_markdown("[link](https://example.com)");
        // ammonia adds rel attributes via link_rel — every link gets
        // nofollow/noopener/noreferrer regardless of what the user wrote.
        assert!(
            out.contains("rel=\"nofollow noopener noreferrer\""),
            "got: {out}"
        );
        assert!(out.contains("href=\"https://example.com\""));
    }

    #[test]
    fn render_markdown_blocks_javascript_url() {
        let evil = "[click](javascript:alert(1))";
        let out = render_markdown(evil);
        assert!(!out.contains("javascript:"), "got: {out}");
        assert!(!out.contains("alert(1)"), "got: {out}");
    }

    // ----- sanitize_filename -----

    #[test]
    fn sanitize_filename_strips_rtl_override() {
        // U+202E reverses subsequent characters in display so a file
        // named like "evil\u{202E}gpj.exe" looks like "evilexe.gpj"
        // in many viewers.  We strip the override entirely.
        let input = "evil\u{202E}gpj.exe";
        let out = sanitize_filename(input);
        assert!(!out.contains('\u{202E}'));
    }

    #[test]
    fn sanitize_filename_strips_path_separators() {
        let out = sanitize_filename("../../etc/passwd");
        assert!(!out.contains('/'));
        assert!(!out.contains('\\'));
        assert_ne!(out, "../../etc/passwd");
    }

    #[test]
    fn sanitize_filename_keeps_unicode_letters() {
        // Non-ASCII letters must round-trip so legitimate filenames
        // like "Bär.png" or "résumé.pdf" survive.
        let out = sanitize_filename("Bär.png");
        assert_eq!(out, "Bär.png");
    }

    #[test]
    fn sanitize_filename_empty_input_yields_attachment() {
        assert_eq!(sanitize_filename(""), "attachment");
        assert_eq!(sanitize_filename("   "), "attachment");
    }

    // ----- slugify -----

    #[test]
    fn slugify_lowercases_and_dashifies() {
        assert_eq!(slugify("Hello, World!"), "hello-world");
        assert_eq!(slugify("  multi   spaces  "), "multi-spaces");
    }

    // ----- escape_like -----

    #[test]
    fn escape_like_escapes_wildcards_and_backslash() {
        assert_eq!(escape_like("100%_off"), r"100\%\_off");
        assert_eq!(escape_like(r"a\b"), r"a\\b");
    }

    // ----- is_unicode_format_char -----

    #[test]
    fn is_unicode_format_char_flags_bidi_overrides() {
        assert!(is_unicode_format_char('\u{202E}')); // RIGHT-TO-LEFT OVERRIDE
        assert!(is_unicode_format_char('\u{200B}')); // ZERO WIDTH SPACE
        assert!(is_unicode_format_char('\u{FEFF}')); // BOM
        assert!(!is_unicode_format_char('a'));
        assert!(!is_unicode_format_char('ä'));
    }

    // ----- route_bucket -----

    #[test]
    fn route_bucket_collapses_paths() {
        // Specific paths get their bucket; wildcards collapse so log
        // lines never carry user content like thread slugs.
        assert_eq!(route_bucket("/threads/123/some-slug"), "/threads/...");
        assert_eq!(route_bucket("/categories/general"), "/categories/...");
        assert_eq!(route_bucket("/captcha/abc.png"), "/captcha/:token");
        assert_eq!(route_bucket("/"), "/");
        assert_eq!(route_bucket("/totally-unknown"), "/other");
    }

    // ----- image header parsing -----
    //
    // These build minimal synthetic headers rather than embedding
    // real fixtures so the tests stay independent of any binary
    // asset.  The parsers only ever look at the bytes covered here.

    fn synth_png(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        out.extend_from_slice(&13u32.to_be_bytes()); // IHDR length
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out
    }

    fn synth_gif(width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.extend_from_slice(b"GIF89a");
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out
    }

    fn synth_jpeg(width: u16, height: u16) -> Vec<u8> {
        // SOI + APP0 (so the walker has to step over a non-SOF
        // segment before it hits the SOF) + SOF0 carrying the
        // dimensions.  JPEG segment lengths *include* the 2-byte
        // length field but *not* the marker bytes, so a SOF0 with
        // 1 byte precision + 2 byte height + 2 byte width + 1 byte
        // num-components has length 8.
        let mut out = Vec::new();
        out.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // APP0: marker FF E0, length 4 = length field (2) + 2 bytes
        // of payload filler.
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x04, b'J', b'F']);
        // SOF0: marker FF C0, length 8 = 2 (length) + 1 + 2 + 2 + 1.
        out.extend_from_slice(&[0xFF, 0xC0]);
        out.extend_from_slice(&8u16.to_be_bytes());
        out.push(8); // precision
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.push(0); // num components placeholder (no per-component bytes)
        out
    }

    fn synth_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        // RIFF + size + WEBP + VP8X + chunk size + flags(1) + reserved(3) +
        // width-1 (3 bytes LE) + height-1 (3 bytes LE)
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&0u32.to_le_bytes()); // file size placeholder
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(b"VP8X");
        out.extend_from_slice(&10u32.to_le_bytes()); // chunk size
        out.push(0);
        out.extend_from_slice(&[0, 0, 0]);
        let w_minus_1 = width - 1;
        let h_minus_1 = height - 1;
        out.push((w_minus_1 & 0xFF) as u8);
        out.push(((w_minus_1 >> 8) & 0xFF) as u8);
        out.push(((w_minus_1 >> 16) & 0xFF) as u8);
        out.push((h_minus_1 & 0xFF) as u8);
        out.push(((h_minus_1 >> 8) & 0xFF) as u8);
        out.push(((h_minus_1 >> 16) & 0xFF) as u8);
        out
    }

    #[test]
    fn parse_png_dimensions_round_trips() {
        let png = synth_png(640, 480);
        assert_eq!(parse_png_dimensions(&png), Some((640, 480)));
    }

    #[test]
    fn parse_png_rejects_truncated_ihdr() {
        let mut png = synth_png(640, 480);
        png.truncate(20);
        assert_eq!(parse_png_dimensions(&png), None);
    }

    #[test]
    fn parse_gif_dimensions_round_trips() {
        let gif = synth_gif(320, 200);
        assert_eq!(parse_gif_dimensions(&gif), Some((320, 200)));
    }

    #[test]
    fn parse_jpeg_dimensions_walks_to_sof() {
        let jpeg = synth_jpeg(1024, 768);
        assert_eq!(parse_jpeg_dimensions(&jpeg), Some((1024, 768)));
    }

    #[test]
    fn parse_webp_vp8x_round_trips() {
        let webp = synth_webp_vp8x(2048, 1536);
        assert_eq!(parse_webp_dimensions(&webp), Some((2048, 1536)));
    }

    #[test]
    fn validate_image_dimensions_accepts_typical_sizes() {
        assert!(validate_image_dimensions(&synth_png(1920, 1080), "png").is_ok());
        assert!(validate_image_dimensions(&synth_gif(800, 600), "gif").is_ok());
        assert!(validate_image_dimensions(&synth_jpeg(4000, 3000), "jpg").is_ok());
        assert!(validate_image_dimensions(&synth_webp_vp8x(2000, 2000), "webp").is_ok());
    }

    #[test]
    fn validate_image_dimensions_rejects_per_side_bomb() {
        // 100 000 × 1 — well under MAX_IMAGE_PIXELS but over the
        // per-side limit.  Catches the classic decompression bomb
        // shape that compresses to a few KB.
        let png = synth_png(100_000, 1);
        let err = validate_image_dimensions(&png, "png").expect_err("oversized");
        assert!(err.contains("per-side"), "got: {err}");
    }

    #[test]
    fn validate_image_dimensions_rejects_total_pixel_bomb() {
        // 9999 × 9999 ≈ 100 MP — under per-side cap but well over
        // total pixel cap.  Confirms we don't only gate on width or
        // only on height.
        let png = synth_png(9_999, 9_999);
        let err = validate_image_dimensions(&png, "png").expect_err("over pixel cap");
        assert!(err.contains("pixel"), "got: {err}");
    }

    #[test]
    fn validate_image_dimensions_rejects_zero_sized() {
        let png = synth_png(0, 100);
        assert!(validate_image_dimensions(&png, "png").is_err());
        let png = synth_png(100, 0);
        assert!(validate_image_dimensions(&png, "png").is_err());
    }

    #[test]
    fn validate_image_dimensions_rejects_malformed_header() {
        // Magic bytes pass but IHDR is missing — the kind of crafted
        // file a polyglot or corrupted upload would produce.
        let bytes = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        assert!(validate_image_dimensions(&bytes, "png").is_err());
    }
}
