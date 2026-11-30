//! Signed BFF-to-backend account requests. The Next.js BFF holds the signed-in
//! session and signs each account call with a shared secret; the backend
//! accepts it only when the account, method, path, body digest, a fresh
//! timestamp and (for writes) a single-use nonce all match.
use crate::{server::AppState, wallet};
use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub(crate) fn authorize_account_request(
    headers: &HeaderMap,
    state: &AppState,
    method: &str,
    body: &[u8],
    now: i64,
    domain: &str,
    path: &str,
) -> Option<(String, Option<Uuid>)> {
    let secret = state
        .account_bridge_secret
        .as_ref()
        .filter(|s| s.len() >= 32)?;
    let account = headers.get("x-stealthbridge-account")?.to_str().ok()?;
    wallet::decode_account_address(account)?;
    let issued = headers.get("x-stealthbridge-issued-at")?.to_str().ok()?;
    if issued.is_empty() || issued.len() > 12 || !issued.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let timestamp = issued.parse::<i64>().ok()?;
    if timestamp <= 0 || timestamp > now + 5 || now.saturating_sub(timestamp) > 30 {
        return None;
    }
    let raw_nonce = if method == "GET" {
        ""
    } else {
        headers.get("x-stealthbridge-nonce")?.to_str().ok()?
    };
    let nonce = if method == "GET" {
        None
    } else {
        Some(
            Uuid::parse_str(raw_nonce)
                .ok()
                .filter(|u| !u.is_nil() && u.to_string() == raw_nonce)?,
        )
    };
    let digest = if method == "GET" {
        String::new()
    } else {
        hex::encode(Sha256::digest(body))
    };
    let signature = headers.get("x-stealthbridge-signature")?.to_str().ok()?;
    if signature.len() != 64 || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let supplied = hex::decode(signature).ok()?;
    let text = format!("{domain}\n{method}\n{path}\n{account}\n{issued}\n{raw_nonce}\n{digest}\n");
    let mut mac = HmacSha256::new_from_slice(secret.as_ref()).ok()?;
    mac.update(text.as_bytes());
    mac.verify_slice(&supplied).ok()?;
    Some((account.into(), nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };
    const DOMAIN: &str = "stealthbridge-account-auth-test-v1";
    const PATH: &str = "/v1/account/test";
    fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
    fn authorized(
        headers: &HeaderMap,
        state: &AppState,
        method: &str,
        body: &[u8],
        now: i64,
    ) -> Option<(String, Option<Uuid>)> {
        authorize_account_request(headers, state, method, body, now, DOMAIN, PATH)
    }
    fn signed(secret: &[u8], account: &str, issued: &str, nonce: &str, body: &[u8]) -> HeaderMap {
        let digest = hex::encode(Sha256::digest(body));
        let payload = format!("{DOMAIN}\nPUT\n{PATH}\n{account}\n{issued}\n{nonce}\n{digest}\n");
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(payload.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());
        let mut headers = HeaderMap::new();
        headers.insert("x-stealthbridge-account", account.parse().unwrap());
        headers.insert("x-stealthbridge-issued-at", issued.parse().unwrap());
        headers.insert("x-stealthbridge-nonce", nonce.parse().unwrap());
        headers.insert("x-stealthbridge-signature", signature.parse().unwrap());
        headers
    }

    #[test]
    fn rejects_unsigned_requests() {
        let state = AppState::without_db();
        assert!(authorized(&HeaderMap::new(), &state, "PUT", b"{}", now_unix()).is_none());
    }

    #[test]
    fn signatures_are_account_method_body_time_and_nonce_bound() {
        let mut state = AppState::without_db();
        let secret = b"secure-ci-only-account-bridge-secret-0000000";
        state.account_bridge_secret = Some(Arc::new(secret.to_vec()));
        let account = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";
        let issued = now_unix().to_string();
        let nonce = Uuid::new_v4().to_string();
        let body = b"{\"example\":1}";
        let headers = signed(secret, account, &issued, &nonce, body);
        assert_eq!(
            authorized(&headers, &state, "PUT", body, now_unix())
                .unwrap()
                .0,
            account
        );
        assert!(authorized(&headers, &state, "DELETE", body, now_unix()).is_none());
        assert!(authorized(&headers, &state, "PUT", b"altered", now_unix()).is_none());
        assert!(authorized(&headers, &state, "PUT", body, now_unix() + 31).is_none());
        let mut forged = headers.clone();
        forged.insert(
            "x-stealthbridge-account",
            "GC3YRVLB7IN7SNUYVWFUC6OD3QWJXCUZ4HOBNIPVGY7BZDVOYMDNX5TN"
                .parse()
                .unwrap(),
        );
        assert!(authorized(&forged, &state, "PUT", body, now_unix()).is_none());
        let mut forged = headers.clone();
        forged.insert(
            "x-stealthbridge-nonce",
            Uuid::new_v4().to_string().parse().unwrap(),
        );
        assert!(authorized(&forged, &state, "PUT", body, now_unix()).is_none());
    }
}
