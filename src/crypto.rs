//! Symmetric crypto used across the forum.
//!
//! Two ciphers, both keyed off `FORUM_DB_KEY`:
//!
//! * `body_cipher()` — encrypts user-typed bodies (threads, posts,
//!   chat messages).  Format: `enc:v1:` + base64(nonce || ct || tag).
//! * `totp_cipher()` — encrypts admin TOTP secrets.  Domain-separated
//!   from the body cipher via HKDF-style key derivation: instead of
//!   reusing the raw 32-byte key, we derive a per-purpose subkey by
//!   hashing the master key with a fixed context tag.  That way a
//!   ciphertext written under one purpose can never be successfully
//!   decrypted under another, even if an attacker tricks the server
//!   into reading TOTP rows as post bodies (or vice versa).
//!
//! The web server calls [`init_ciphers()`] from `main()` before
//! touching the DB.  The CLI binary calls it from its own startup.

use std::{env, sync::OnceLock};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::Context;
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

const ENC_PREFIX: &str = "enc:v1:";
const ENC_NONCE_LEN: usize = 12;
const ENC_TAG_LEN: usize = 16;

/// Domain-separator string hashed into the master key to derive a
/// per-purpose subkey for TOTP secrets.  The body cipher continues
/// to use the *raw* key so that databases encrypted by older
/// versions of the server stay decryptable — running a key-rotation
/// migration is out of scope for this hardening pass.
const KDF_CONTEXT_TOTP: &[u8] = b"rust_forum/v1/totp_secret";

static BODY_CIPHER: OnceLock<Aes256Gcm> = OnceLock::new();
static TOTP_CIPHER: OnceLock<Aes256Gcm> = OnceLock::new();

/// Initialise both ciphers.  Idempotent — safe to call from anywhere
/// during early startup.  Hard-fails if `FORUM_DB_KEY` is missing or
/// malformed; we'd rather refuse to boot than start writing
/// plaintext rows because the env var got typo'd.
pub fn init_ciphers() -> anyhow::Result<()> {
    let key_b64 = env::var("FORUM_DB_KEY").context(
        "FORUM_DB_KEY env var must be set to a base64-encoded 32-byte key. \
         Generate one with:  head -c 32 /dev/urandom | base64",
    )?;
    let key_bytes = B64
        .decode(key_b64.trim())
        .context("FORUM_DB_KEY must be valid base64")?;
    if key_bytes.len() != 32 {
        anyhow::bail!(
            "FORUM_DB_KEY must decode to exactly 32 bytes (got {})",
            key_bytes.len()
        );
    }

    // Body cipher: raw key (backwards-compatible with existing DBs).
    // TOTP cipher: derived subkey (a leak of TOTP ciphertext under
    // one key shape never compromises body ciphertext under the
    // other; equally importantly, a stored TOTP blob can't be
    // re-interpreted as a post body or vice versa).
    let totp_subkey = derive_subkey(&key_bytes, KDF_CONTEXT_TOTP);

    let body_key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let totp_key = Key::<Aes256Gcm>::from_slice(&totp_subkey);

    // `set` is fallible if already initialised — we ignore that case
    // so the CLI and the web server can both call init_ciphers()
    // without coordinating.
    let _ = BODY_CIPHER.set(Aes256Gcm::new(body_key));
    let _ = TOTP_CIPHER.set(Aes256Gcm::new(totp_key));
    Ok(())
}

/// SHA-256 of `master || context` truncated to 32 bytes — same idea
/// as HKDF-Extract with a fixed salt, just simpler because we don't
/// need the variable-length expand step (every consumer wants exactly
/// one 32-byte AES-256 key).
fn derive_subkey(master: &[u8], context: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(context);
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn body_cipher() -> &'static Aes256Gcm {
    BODY_CIPHER.get().expect(
        "body cipher not initialised — init_ciphers() must be called before any DB read/write",
    )
}

fn totp_cipher() -> &'static Aes256Gcm {
    TOTP_CIPHER.get().expect(
        "totp cipher not initialised — init_ciphers() must be called before any DB read/write",
    )
}

/// Encrypt a plaintext body for storage.  Empty input passes through
/// unchanged so the SQL checks for "expired" threads still work.
pub fn encrypt_body(plain: &str) -> anyhow::Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let cipher = body_cipher();
    let mut nonce_bytes = [0_u8; ENC_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plain.as_bytes())
        .map_err(|err| anyhow::anyhow!("encrypt body: {err}"))?;
    let mut combined = Vec::with_capacity(ENC_NONCE_LEN + ct.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ct);
    Ok(format!("{}{}", ENC_PREFIX, B64.encode(combined)))
}

/// Decrypt a stored body.  Returns the plaintext, or, if anything
/// goes wrong, a placeholder string that the UI can show without
/// crashing the request.  Legacy plaintext (no prefix) passes through.
pub fn decrypt_body(stored: &str) -> String {
    if stored.is_empty() {
        return String::new();
    }
    let Some(rest) = stored.strip_prefix(ENC_PREFIX) else {
        return stored.to_string();
    };
    let Ok(combined) = B64.decode(rest.as_bytes()) else {
        return String::from("[ciphertext unreadable: bad base64]");
    };
    if combined.len() < ENC_NONCE_LEN + ENC_TAG_LEN {
        return String::from("[ciphertext unreadable: truncated]");
    }
    let cipher = body_cipher();
    let (nonce_bytes, ct) = combined.split_at(ENC_NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    match cipher.decrypt(nonce, ct) {
        Ok(plain) => String::from_utf8(plain)
            .unwrap_or_else(|_| String::from("[ciphertext unreadable: bad utf-8]")),
        Err(_) => String::from("[ciphertext unreadable: wrong key or tampered]"),
    }
}

/// Encrypt raw TOTP secret bytes for storage in `users.totp_secret_enc`.
/// Output layout: nonce(12) || ct || tag(16).  Returned as a `Vec<u8>`
/// because we store it in a SQLite BLOB column rather than a text
/// column — no base64 wrapping, smaller rows.
pub fn encrypt_totp_secret(secret: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = totp_cipher();
    let mut nonce_bytes = [0_u8; ENC_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, secret)
        .map_err(|err| anyhow::anyhow!("encrypt totp: {err}"))?;
    let mut combined = Vec::with_capacity(ENC_NONCE_LEN + ct.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ct);
    Ok(combined)
}

/// Decrypt a TOTP secret blob.  Returns `None` on any failure — bad
/// length, AEAD verification failure, etc.  The caller treats `None`
/// as "secret unrecoverable, force re-enrollment".
pub fn decrypt_totp_secret(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < ENC_NONCE_LEN + ENC_TAG_LEN {
        return None;
    }
    let cipher = totp_cipher();
    let (nonce_bytes, ct) = blob.split_at(ENC_NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher.decrypt(nonce, ct).ok()
}

/// Argon2id with explicit parameters that won't drift across crate
/// versions.  m=64 MiB, t=3, p=1 sits comfortably above the OWASP
/// 2023 minimum.
pub fn argon2_instance() -> Argon2<'static> {
    let params = Params::new(64 * 1024, 3, 1, None)
        .expect("argon2 params: m=64MiB, t=3, p=1 are within the valid range");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash a fresh password for storage.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| anyhow::anyhow!("password hashing failed: {err}"))?
        .to_string())
}

/// Verify a password against a stored Argon2 hash.  Returns `Ok(false)`
/// for any mismatch, `Err` only on malformed-hash errors.
pub fn verify_password(password: &str, password_hash: &str) -> anyhow::Result<bool> {
    let parsed_hash = PasswordHash::new(password_hash)
        .map_err(|err| anyhow::anyhow!("invalid password hash: {err}"))?;
    Ok(argon2_instance()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

/// 32-byte random hex token (session tokens, csrf tokens, captcha
/// handles, ad-hoc nonces).
pub fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time byte comparison.  Returns `false` on differing
/// lengths without falling through to a length-leaking `==`.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
