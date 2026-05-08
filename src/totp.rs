//! RFC 6238 / RFC 4226 — Time-Based One-Time Passwords.
//!
//! Standard parameters used everywhere in the codebase:
//!   * algorithm: HMAC-SHA1
//!   * digit count: 6
//!   * step: 30 seconds
//!   * window: ±1 step (so a code generated up to ~30s ago and a
//!     code generated up to ~30s in the future will still verify;
//!     handles the common case of clocks drifting a few seconds.)
//!
//! Compatible with Google Authenticator, Aegis, FreeOTP, etc.
//!
//! No external `totp` crate is pulled in — the algorithm is small,
//! and the security boundary lives entirely inside the standard
//! `hmac` + `sha1` crates we already use elsewhere.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as B32_FALLBACK};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha1::Sha1;

use crate::crypto::constant_time_eq;

type HmacSha1 = Hmac<Sha1>;

/// Standard TOTP step size (seconds).
pub const STEP_SECONDS: u64 = 30;
/// Number of digits in a generated code.
pub const DIGITS: u32 = 6;
/// Verification window: number of steps to look forwards/backwards.
pub const WINDOW: i64 = 1;
/// Length of the shared-secret key (RFC 4226 §4 recommends >= 128
/// bits; 160 bits matches Google Authenticator's default).
pub const SECRET_BYTES: usize = 20;

/// Generate a fresh 160-bit TOTP secret.  Caller is responsible for
/// surfacing it to the user (as base32 + a QR-code-friendly URI) and
/// then encrypting it with [`crate::crypto::encrypt_totp_secret`]
/// before persisting.
pub fn generate_secret() -> [u8; SECRET_BYTES] {
    let mut secret = [0_u8; SECRET_BYTES];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// Encode a binary secret as RFC 4648 base32 (A-Z, 2-7) with no
/// padding — what every TOTP authenticator app expects when manual
/// entry is the user's only option (no QR code).
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Decode a base32 (RFC 4648, no padding) string back to bytes.
/// Returns `None` for any invalid character.  Used so a user pasting
/// a secret into manual setup gets the same parsing the QR code's
/// auto-import would have produced.
#[allow(dead_code)]
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let input: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8 + 1);
    for c in input.chars() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            // Common alias used by some authenticators.
            '0' => 14, // O
            '1' => 8,  // I
            _ => {
                // Last-ditch fallback: treat the input as standard
                // base64 (some helper docs suggest pasting that).
                // Mostly here so confused-but-honest user input
                // doesn't bounce off the parser.
                return B32_FALLBACK.decode(input.as_bytes()).ok();
            }
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Produce the standard `otpauth://totp/...` URI that authenticator
/// apps consume when scanning a QR code or pasting a link.  The
/// forum embeds this string in the enrollment page.
pub fn provisioning_uri(account: &str, issuer: &str, secret: &[u8]) -> String {
    let secret_b32 = base32_encode(secret);
    let issuer_enc = url_encode(issuer);
    let account_enc = url_encode(account);
    format!(
        "otpauth://totp/{issuer_enc}:{account_enc}?secret={secret_b32}&issuer={issuer_enc}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
    )
}

/// RFC 3986 `application/x-www-form-urlencoded` for the few characters
/// that actually appear in usernames or issuer strings (we bound the
/// charset elsewhere; this is a safety net).
fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Generate the 6-digit TOTP code for the given step counter.
fn hotp(secret: &[u8], counter: u64) -> u32 {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC-SHA1 accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0F) as usize;
    let bin_code = ((digest[offset] as u32 & 0x7F) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    bin_code % 10_u32.pow(DIGITS)
}

/// Format the integer as a zero-padded `DIGITS`-digit string.
fn format_code(code: u32) -> String {
    format!("{code:0width$}", width = DIGITS as usize)
}

/// Generate the current code at the given absolute Unix timestamp.
/// Mostly useful for tests; the production verify path uses
/// [`verify`] which hides the timestamp lookup.
pub fn code_at(secret: &[u8], unix_seconds: u64) -> String {
    format_code(hotp(secret, unix_seconds / STEP_SECONDS))
}

/// Verify a user-submitted code against the stored secret.  Tolerates
/// ±[`WINDOW`] steps to absorb small clock drift between the server
/// and the user's phone.  Comparison is constant-time over the
/// formatted string so a fast-string-compare timing oracle can't peel
/// digits off one at a time.
pub fn verify(secret: &[u8], submitted: &str) -> bool {
    let submitted = submitted.trim();
    if submitted.len() != DIGITS as usize || !submitted.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let counter = now / STEP_SECONDS;
    for offset in -WINDOW..=WINDOW {
        let candidate_counter = counter as i64 + offset;
        if candidate_counter < 0 {
            continue;
        }
        let expected = format_code(hotp(secret, candidate_counter as u64));
        if constant_time_eq(expected.as_bytes(), submitted.as_bytes()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test vectors with the SHA1 secret
    /// `12345678901234567890`.  We know-good against the first three
    /// timestamps from the spec.
    #[test]
    fn rfc6238_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59), "287082");
        assert_eq!(code_at(secret, 1_111_111_109), "081804");
        assert_eq!(code_at(secret, 1_111_111_111), "050471");
    }

    #[test]
    fn base32_roundtrip() {
        let s = generate_secret();
        let encoded = base32_encode(&s);
        let decoded = base32_decode(&encoded).unwrap();
        assert_eq!(&decoded, &s);
    }
}
