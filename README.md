# SAMIZDAT

A small production-minded board built with Rust, Axum, Askama templates, SQLite, server-side sessions, and Argon2 password hashing.

## Run locally

```sh
cargo run
```

The server listens on `127.0.0.1:3000` by default and stores data in `forum.db`.

Optional environment variables:

```sh
DATABASE_URL=sqlite://forum.db
FORUM_BIND=127.0.0.1:3000
FORUM_SECURE_COOKIES=false
FORUM_UPLOAD_DIR=uploads
FORUM_ADMIN_USERNAME=alice          # optional: bootstrap promote at server start
FORUM_ADMIN_SESSION_HOURS=2         # default 2
FORUM_ADMIN_IDLE_MINUTES=30         # default 30
FORUM_AUDIT_ANCHOR_PATH=…           # optional: external audit-chain anchor file
```

Set `FORUM_SECURE_COOKIES=true` when the forum is served over HTTPS. Leave it `false` only for local plain-HTTP development or a deployment path where the client cannot use HTTPS cookies (notably Tor hidden services, which are end-to-end authenticated by Tor itself).

## Bootstrapping the first admin

Newly registered accounts are always `member`. There is no automatic "first user becomes admin" path; that would let anyone who reaches a fresh deployment first capture the admin role. Instead, promote a known account to admin out-of-band using one of:

```sh
# A — set the env var before starting the server.  After the named
#     account registers (or already exists), the next server start
#     promotes it to admin and warns if no operator secret is set yet.
FORUM_ADMIN_USERNAME=alice cargo run --release

# B — promote interactively from a shell on the host.  Generates a
#     one-time operator secret in the same step so staff login and
#     step-up auth work immediately after.
cargo run --release --bin forum-admin -- user promote alice
```

The dedicated CLI binary (`forum-admin`) is also the only place to demote admins, reset TOTP enrollment, rotate operator secrets, verify the audit chain, toggle maintenance mode, sign or clear the warrant canary, and lift bans permanently. Anything that could let an attacker self-promote or hide their tracks lives outside the web surface on purpose.

## Security posture

- Passwords are salted and hashed with Argon2id; never stored in plaintext or reversibly encrypted.
- Post and reply bodies are encrypted at rest (AES-256-GCM with a key supplied via `FORUM_DB_KEY`).
- The app does not collect email addresses or real names, so those values are not stored in the database.
- All SQL uses bound parameters; user-generated text is rendered through Askama templates with HTML escaping enabled and a positive-list CSP that forbids inline scripts and external resources.
- Mutating authenticated forms require a per-session CSRF token; sessions use random 256-bit tokens in `HttpOnly`, `SameSite=Lax` cookies.
- Login attempts are throttled after repeated failures. Admin / moderator accounts get an aggressive lockout (3 fails / 15 min ⇒ 1 h, 6 fails / 1 h ⇒ 24 h) keyed off the DB role to avoid timing oracles.
- Admin login requires TOTP. The first admin login forces enrollment via a single-use signed bridge cookie before any session is issued.
- Admin sessions have a 2 h hard cap and 30 min idle timeout (configurable). Role changes wipe every session the affected user holds.
- Destructive moderation actions (delete thread, ban / mute, restore, force-logout) require step-up auth: password + current TOTP + operator secret are re-verified inside a 2 min CSRF-bound confirm form before the action runs.
- The audit log is append-only with a per-row SHA-256 hash chain. `forum-admin audit verify` walks the chain end-to-end; an optional 24 h-cron writes the latest row hash to an external append-only anchor file so post-hoc tampering is detectable.
- Responses set `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, a strict positive-list CSP, and a `Permissions-Policy` that disables every browser feature the forum doesn't use.
- The router enforces a request-body limit and a per-route static label for tracing so log lines never carry user content (slugs, search terms, upload filenames).

## Upload policy

Uploads are restricted to PNG, JPEG, GIF, and WebP. Magic bytes are checked on the way in; the server-issued storage filename mirrors the detected format, never the user-supplied extension. SVG is intentionally not accepted (XXE / inline-script vector).

**Metadata is preserved on purpose.** EXIF, ICC profiles, embedded thumbnails, and any pixel-level steganographic payload survive the round-trip exactly as uploaded. This is a deliberate trade-off: it lets users embed authorship metadata, hidden notes, and steganographic content if they choose to, at the cost of the server not stripping camera GPS coordinates or device serials for them. **Anything you upload may carry identifying metadata; strip it client-side before posting if you don't want it visible.**

To keep that policy from becoming a code-execution vector, the server still:

- Re-validates every upload as a parseable image header before writing to disk. Decompression bombs (malformed or oversized PNG/JPEG/GIF/WebP headers, > 10 000 px on a side, > 50 MP total) are rejected.
- Caps individual uploads at 500 KiB and combined attachments per post at 500 KiB across at most five files.
- Serves `/uploads/{file}` through a custom handler that re-detects MIME from the actual bytes (never the extension), pins it with `Content-Type` + `nosniff`, sends `Content-Disposition: inline; filename="…"`, and overrides CSP with a stricter `default-src 'none'; sandbox` policy so a hypothetical polyglot file rendered as HTML loses scripting, forms, and same-origin identity.

What the policy does *not* defend against is novel browser image-decoder vulnerabilities (CVE-2023-4863-class issues): any renderer that parses byte-identical input is exposed to those, and short of full re-encoding (which would destroy intentionally embedded data) the server cannot mitigate them.

## Board limits and lifecycle

- Each board keeps a fixed thread catalog, currently 100 threads.
- Members may have at most 3 active threads, trusted users and moderators may have at most 5, and admins are unlimited.
- New replies bump a thread to the top until the thread reaches 250 posts.
- Replies after the bump limit are accepted but do not update the thread's bump position.
- Threads reject new replies after 300 total posts.
- When a new thread pushes a board over its limit, the thread with the oldest bump is deleted with its posts and media.
- Admins can delete any active thread. Thread creators can delete their own threads at any time.
- Opening posts are limited to 8,000 characters, replies to 5,000 characters, and images to 500 KiB combined per post.
- Posting allows a two-post burst, then enforces a 30 second member cooldown or 20 second trusted/moderator cooldown. Thread replies also have a 10 second per-thread cooldown, and thread creation has a 3 minute cooldown. Admins are not rate-limited.

## Notes for private hosting

This app is intentionally a normal, lawful board application. It does not include tracking scripts, external CDN calls, or third-party frontend dependencies, so it is suitable for privacy-sensitive hosting. If you expose it through a Tor hidden service:

- Bind the Rust app to `127.0.0.1` (the default) and let `tor` forward the hidden-service port to it. The application has no need to be reachable from outside that loopback.
- Run `forum-admin audit verify` as a pre-deploy / cron health check so chain corruption is caught before it has time to compound.
- Keep the at-rest encryption key (`FORUM_DB_KEY`) backed up separately from `forum.db` — without it, encrypted bodies are unreadable.
- Consider sealing the audit anchor file on a dedicated mount with `chattr +a` so the most recent chain head is genuinely append-only from the OS layer up.
- Review and sign the warrant canary on a regular schedule (`forum-admin system canary set "<message>"`); a stale canary is no signal at all.
