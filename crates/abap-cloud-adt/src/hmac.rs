//! Pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time comparison,
//! and wire-contract header signing/verification for CAP workspace persistence.
//!
//! Zero external crypto crates; fully compatible with `#![forbid(unsafe_code)]`.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;

/// Maximum permitted clock skew / replay window in seconds (`|now - ts| <= 300`).
pub const HMAC_REPLAY_WINDOW_SECS: u64 = 300;

/// AppRouter -> `abap-cloud-mcp` authenticated user header names.
pub const HEADER_USER_ID: &str = "x-abap-user-id";
pub const HEADER_USER_TS: &str = "x-abap-user-ts";
pub const HEADER_USER_SIG: &str = "x-abap-user-sig";

/// Service-to-service (`abap-cloud-mcp` <-> CAP) header names.
pub const HEADER_AUTH_TS: &str = "x-abap-auth-ts";
pub const HEADER_AUTH_SIG: &str = "x-abap-auth-sig";

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Compute FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;

    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        compress_block(&mut state, chunk);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);

    // Final 1 or 2 padded blocks (56 bytes payload space + 8 bytes length).
    let mut block = [0u8; 64];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x80;

    if rem.len() >= 56 {
        compress_block(&mut state, &block);
        block = [0u8; 64];
    }
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_block(&mut state, &block);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (slot, chunk) in w.iter_mut().zip(word_chunks) {
        *slot = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Encode bytes as lowercase hexadecimal string.
#[must_use]
pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase hex SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    to_hex_lower(&sha256(data))
}

/// Compute RFC 2104 HMAC-SHA256 of `message` with `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_data = Vec::with_capacity(64 + message.len());
    for b in key_block {
        inner_data.push(b ^ 0x36);
    }
    inner_data.extend_from_slice(message);
    let inner_hash = sha256(&inner_data);

    let mut outer_data = [0u8; 64 + 32];
    for (i, b) in key_block.iter().enumerate() {
        outer_data[i] = b ^ 0x5c;
    }
    outer_data[64..].copy_from_slice(&inner_hash);
    sha256(&outer_data)
}

/// Compute lowercase hex RFC 2104 HMAC-SHA256 of `message` with `key`.
#[must_use]
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    to_hex_lower(&hmac_sha256(key, message))
}

/// Constant-time byte slice equality check (avoids early-exit timing leaks).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Current Unix timestamp in whole seconds.
#[must_use]
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Validate that a `user_id` string is safe to embed in a CAP URL path segment.
#[must_use]
pub fn is_valid_user_id(user_id: &str) -> bool {
    !user_id.is_empty()
        && user_id.len() <= 128
        && user_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Compute `X-Abap-User-Sig` = lowercase hex `HMAC-SHA256(key, "{userId}:{ts}")`.
#[must_use]
pub fn sign_user_header(key: &str, user_id: &str, ts: i64) -> String {
    let payload = format!("{user_id}:{ts}");
    hmac_sha256_hex(key.as_bytes(), payload.as_bytes())
}

/// Verify `X-Abap-User-*` values against a supplied reference clock `now_secs`.
#[must_use]
pub fn verify_user_header_values(
    key: &str,
    user_id: &str,
    ts_str: &str,
    sig: &str,
    now_secs: i64,
) -> bool {
    if key.is_empty() || !is_valid_user_id(user_id) {
        return false;
    }
    let Ok(ts) = ts_str.trim().parse::<i64>() else {
        return false;
    };
    if now_secs.abs_diff(ts) > HMAC_REPLAY_WINDOW_SECS {
        return false;
    }
    let expected = sign_user_header(key, user_id, ts);
    constant_time_eq(expected.as_bytes(), sig.trim().as_bytes())
}

/// Extract and verify AppRouter `X-Abap-User-Id` / `X-Abap-User-Ts` / `X-Abap-User-Sig` headers.
/// Returns `Some(user_id)` if all headers are present, within the replay window, and validly signed.
#[must_use]
pub fn verify_user_headers(key: &str, headers: &HeaderMap) -> Option<String> {
    let user_id = headers.get(HEADER_USER_ID)?.to_str().ok()?.trim();
    let ts_str = headers.get(HEADER_USER_TS)?.to_str().ok()?.trim();
    let sig = headers.get(HEADER_USER_SIG)?.to_str().ok()?.trim();
    if verify_user_header_values(key, user_id, ts_str, sig, now_unix_secs()) {
        Some(user_id.to_owned())
    } else {
        eprintln!(
            "[abap-cloud-adt] rejecting invalid or expired X-Abap-User-* signature; falling back to anonymous session"
        );
        None
    }
}

/// Compute `X-Abap-Auth-Sig` = lowercase hex `HMAC-SHA256(key, "{METHOD}:{path}:{ts}:{sha256Hex(rawBody)}")`.
#[must_use]
pub fn sign_service_request(
    key: &str,
    method: &str,
    path: &str,
    ts: i64,
    raw_body: &[u8],
) -> String {
    let method_up = method.trim().to_ascii_uppercase();
    let path_only = path.split_once('?').map_or(path, |(p, _)| p);
    let body_hash = sha256_hex(raw_body);
    let canonical = format!("{method_up}:{path_only}:{ts}:{body_hash}");
    hmac_sha256_hex(key.as_bytes(), canonical.as_bytes())
}

/// Verify service-to-service `X-Abap-Auth-*` values against a supplied reference clock `now_secs`.
#[must_use]
pub fn verify_service_request_values(
    key: &str,
    method: &str,
    path: &str,
    ts_str: &str,
    sig: &str,
    raw_body: &[u8],
    now_secs: i64,
) -> bool {
    if key.is_empty() {
        return false;
    }
    let Ok(ts) = ts_str.trim().parse::<i64>() else {
        return false;
    };
    if now_secs.abs_diff(ts) > HMAC_REPLAY_WINDOW_SECS {
        return false;
    }
    let expected = sign_service_request(key, method, path, ts, raw_body);
    constant_time_eq(expected.as_bytes(), sig.trim().as_bytes())
}

/// Verify incoming service-to-service `X-Abap-Auth-Ts` + `X-Abap-Auth-Sig` headers.
#[must_use]
pub fn verify_service_request(
    key: &str,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    raw_body: &[u8],
) -> bool {
    let Some(ts_str) = headers
        .get(HEADER_AUTH_TS)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    let Some(sig) = headers
        .get(HEADER_AUTH_SIG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    verify_service_request_values(key, method, path, ts_str, sig, raw_body, now_unix_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Exactly 56 bytes (forces 2-block padding boundary)
        assert_eq!(
            sha256_hex(&[b'a'; 56]),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 3
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        assert_eq!(
            hmac_sha256_hex(&key3, &data3),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // Test Case 4
        let key4: Vec<u8> = (0x01u8..=0x19u8).collect();
        let data4 = [0xcdu8; 50];
        assert_eq!(
            hmac_sha256_hex(&key4, &data4),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        // Test Case 6 (key > 64 bytes — triggers key hashing)
        let key6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // Test Case 7 (key > 64 bytes and data > 64 bytes)
        let key7 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &key7,
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            ),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn user_header_verification_enforces_replay_window_and_sig() {
        let key = "super-secret-shared-key";
        let uid = "550e8400-e29b-41d4-a716-446655440000";
        let now = 1_760_000_000i64;

        // Exact boundary +/- 300s succeeds
        for ts in [now - 300, now, now + 300] {
            let sig = sign_user_header(key, uid, ts);
            assert!(verify_user_header_values(
                key,
                uid,
                &ts.to_string(),
                &sig,
                now
            ));
        }

        // Beyond +/- 300s fails
        for ts in [now - 301, now + 301] {
            let sig = sign_user_header(key, uid, ts);
            assert!(!verify_user_header_values(
                key,
                uid,
                &ts.to_string(),
                &sig,
                now
            ));
        }

        // Tampered signature or user ID fails
        let sig = sign_user_header(key, uid, now);
        assert!(!verify_user_header_values(
            key,
            "550e8400-e29b-41d4-a716-446655440001",
            &now.to_string(),
            &sig,
            now
        ));
        let mut bad_sig = sig.clone();
        bad_sig.replace_range(0..2, if sig.starts_with("00") { "ff" } else { "00" });
        assert!(!verify_user_header_values(
            key,
            uid,
            &now.to_string(),
            &bad_sig,
            now
        ));

        // Path traversal user ID rejected even with valid signature
        let evil_uid = "../admin";
        let evil_sig = sign_user_header(key, evil_uid, now);
        assert!(!verify_user_header_values(
            key,
            evil_uid,
            &now.to_string(),
            &evil_sig,
            now
        ));
    }

    #[test]
    fn service_request_verification_strips_query_and_checks_body_hash() {
        let key = "service-shared-key";
        let now = 1_760_000_000i64;
        let body = br#"{"userId":"550e8400-e29b-41d4-a716-446655440000"}"#;
        let sig =
            sign_service_request(key, "post", "/internal/adt/evict-user?ignored=1", now, body);

        assert!(verify_service_request_values(
            key,
            "POST",
            "/internal/adt/evict-user",
            &now.to_string(),
            &sig,
            body,
            now
        ));
        // Wrong body fails
        assert!(!verify_service_request_values(
            key,
            "POST",
            "/internal/adt/evict-user",
            &now.to_string(),
            &sig,
            b"{}",
            now
        ));
        // Wrong method fails
        assert!(!verify_service_request_values(
            key,
            "GET",
            "/internal/adt/evict-user",
            &now.to_string(),
            &sig,
            body,
            now
        ));
        // Replay expired fails
        assert!(!verify_service_request_values(
            key,
            "POST",
            "/internal/adt/evict-user",
            &(now - 301).to_string(),
            &sig,
            body,
            now
        ));
    }
}
