//! Constant-time GitHub HMAC-SHA-256 webhook signature (`X-Hub-Signature-256`) verification.

use std::fmt::Write as _;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Required prefix on GitHub's `X-Hub-Signature-256` HTTP header.
pub const GITHUB_SIGNATURE_PREFIX: &str = "sha256=";

/// Compute a GitHub-compatible `X-Hub-Signature-256` header value (`sha256=<64-lowercase-hex>`).
///
/// Useful for webhook clients and unit tests.
#[must_use]
pub fn compute_github_signature_256(secret: &str, raw_body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(raw_body);
    let digest = mac.finalize().into_bytes();

    let mut out = String::with_capacity(GITHUB_SIGNATURE_PREFIX.len() + 64);
    out.push_str(GITHUB_SIGNATURE_PREFIX);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Verify GitHub's `X-Hub-Signature-256` header against `raw_body` using constant-time HMAC-SHA-256.
///
/// Returns `false` if:
/// - `secret` is empty,
/// - `signature_header` is `None`,
/// - the header does not begin with `"sha256="`,
/// - the hex digest is not exactly 64 hex characters (32 bytes) or contains non-hex characters, or
/// - the computed HMAC digest does not match in constant time.
#[must_use]
pub fn verify_github_signature_256(
    secret: &str,
    raw_body: &[u8],
    signature_header: Option<&str>,
) -> bool {
    if secret.is_empty() {
        return false;
    }

    let Some(header) = signature_header else {
        return false;
    };

    let Some(hex_digest) = header.strip_prefix(GITHUB_SIGNATURE_PREFIX) else {
        return false;
    };

    let Some(expected_bytes) = decode_sha256_hex(hex_digest) else {
        return false;
    };

    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(raw_body);
    mac.verify_slice(&expected_bytes).is_ok()
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, &[hi_b, lo_b]) in pairs.iter().enumerate() {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_signature_roundtrips_and_verifies() {
        let secret = "whsec_super_secret_123";
        let body = br#"{"event_type":"tutorial-updated","client_payload":{"slug":"cap-start"}}"#;

        let sig = compute_github_signature_256(secret, body);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert!(verify_github_signature_256(secret, body, Some(&sig)));
    }

    #[test]
    fn matches_github_docs_reference_vector() {
        // Official GitHub webhook documentation test vector:
        // secret = "It's a Secret to Everybody", payload = "Hello, World!"
        let secret = "It's a Secret to Everybody";
        let body = b"Hello, World!";
        let expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

        assert_eq!(compute_github_signature_256(secret, body), expected);
        assert!(verify_github_signature_256(secret, body, Some(expected)));
    }

    #[test]
    fn accepts_uppercase_hex_digest() {
        let secret = "my-secret";
        let body = b"payload";
        let sig = compute_github_signature_256(secret, body);
        let upper = format!("sha256={}", sig["sha256=".len()..].to_ascii_uppercase());
        assert!(verify_github_signature_256(secret, body, Some(&upper)));
    }

    #[test]
    fn rejects_empty_secret() {
        let body = b"payload";
        let sig = compute_github_signature_256("", body);
        assert!(!verify_github_signature_256("", body, Some(&sig)));
    }

    #[test]
    fn rejects_missing_header_or_missing_prefix() {
        let secret = "secret";
        let body = b"payload";
        let sig = compute_github_signature_256(secret, body);
        let bare_hex = &sig["sha256=".len()..];

        assert!(!verify_github_signature_256(secret, body, None));
        assert!(!verify_github_signature_256(secret, body, Some("")));
        assert!(!verify_github_signature_256(secret, body, Some(bare_hex)));
        assert!(!verify_github_signature_256(
            secret,
            body,
            Some(&format!("sha1={bare_hex}"))
        ));
        assert!(!verify_github_signature_256(
            secret,
            body,
            Some(&format!("SHA256={bare_hex}"))
        ));
    }

    #[test]
    fn rejects_wrong_length_and_invalid_hex() {
        let secret = "secret";
        let body = b"payload";
        let sig = compute_github_signature_256(secret, body);

        // Truncated by 2 hex chars
        assert!(!verify_github_signature_256(
            secret,
            body,
            Some(&sig[..sig.len() - 2])
        ));
        // Extended by 2 hex chars
        assert!(!verify_github_signature_256(
            secret,
            body,
            Some(&format!("{sig}00"))
        ));
        // Invalid hex character ('z') at exact 64-char length
        let invalid_hex = format!("sha256={}z", "a".repeat(63));
        assert!(!verify_github_signature_256(
            secret,
            body,
            Some(&invalid_hex)
        ));
    }

    #[test]
    fn rejects_tampered_body_or_wrong_secret() {
        let secret = "secret-a";
        let body = br#"{"slug":"cap-start"}"#;
        let sig = compute_github_signature_256(secret, body);

        assert!(!verify_github_signature_256(
            secret,
            br#"{"slug":"cap-stard"}"#,
            Some(&sig)
        ));
        assert!(!verify_github_signature_256("secret-b", body, Some(&sig)));

        // Single-character tamper in signature hex
        let mut tampered = sig.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        let tampered = String::from_utf8(tampered).expect("ascii hex");
        assert!(!verify_github_signature_256(secret, body, Some(&tampered)));
    }
}
