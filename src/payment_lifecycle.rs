//! Durable payment lifecycle: idempotent requests, atomic status transitions
//! with a transactional outbox, and worker checkpoints.
//!
//! `account_smart_account_payments` is the execution record. Every status
//! change goes through [`transition`], which updates the row only if it is
//! still in the expected state and, in the same database transaction,
//! appends the matching `payment_events` row. Events are unique per payment
//! and type, so a retried or concurrent reconciler can never emit twice.
//!
//! Settlement (the Stellar transaction) and payout (a provider delivering
//! funds off-chain) are separate: `payout_status` stays `not_applicable` for
//! direct Stellar payments, and nothing here can mark a payout complete.
//!
//! Migration 202611290001 is optional for readiness. Until it is applied the
//! lifecycle tables are absent and callers fall back to the execution record
//! alone (no idempotency, no outbox); [`schema_ready`] reports which applies.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::sync::atomic::{AtomicU8, Ordering};
use uuid::Uuid;

static SCHEMA: AtomicU8 = AtomicU8::new(0);

/// Whether the lifecycle tables exist. A successful answer is cached for the
/// process; a failed lookup is not cached.
pub async fn schema_ready(db: &PgPool) -> bool {
    match SCHEMA.load(Ordering::Relaxed) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    let answer = sqlx::query_scalar::<_, bool>(
        "SELECT to_regclass('payment_lifecycle') IS NOT NULL
            AND to_regclass('payment_events') IS NOT NULL
            AND to_regclass('worker_checkpoints') IS NOT NULL",
    )
    .fetch_one(db)
    .await;
    match answer {
        Ok(ok) => {
            SCHEMA.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
            ok
        }
        Err(_) => false,
    }
}

/// Idempotency keys are client-chosen, 16-64 URL-safe characters.
pub fn valid_idempotency_key(key: &str) -> bool {
    (16..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Canonical digest of what a payment request asks for. A replayed key with
/// a different digest is a conflict, never a silent second payment.
pub fn request_digest(
    account: &str,
    contract: &str,
    destination: &str,
    asset: &str,
    amount: i64,
) -> String {
    let canonical = format!("v1\n{account}\n{contract}\n{destination}\n{asset}\n{amount}\n");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Replay {
    Fresh,
    Existing(Uuid),
    Conflict,
}

pub fn classify_replay(existing: Option<(Uuid, String)>, digest: &str) -> Replay {
    match existing {
        None => Replay::Fresh,
        Some((id, d)) if d == digest => Replay::Existing(id),
        Some(_) => Replay::Conflict,
    }
}

pub async fn find_replay(
    db: &PgPool,
    account: &str,
    key: &str,
    digest: &str,
) -> Result<Replay, sqlx::Error> {
    let row = sqlx::query(
        "SELECT payment_id, request_digest FROM payment_lifecycle
         WHERE account_address=$1 AND idempotency_key=$2",
    )
    .bind(account)
    .bind(key)
    .fetch_optional(db)
    .await?;
    Ok(classify_replay(
        row.map(|r| (r.get("payment_id"), r.get("request_digest"))),
        digest,
    ))
}

/// Public, non-secret event body: what a customer's receipt shows anyway.
pub fn event_payload(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "payment_id": r.get::<Uuid, _>("id"),
        "status": r.get::<String, _>("status"),
        "amount_stroops": r.get::<i64, _>("amount_stroops"),
        "asset": r.get::<String, _>("asset"),
        "destination": r.get::<String, _>("destination"),
        "tx_hash": r.get::<Option<String>, _>("tx_hash"),
        "ledger": r.get::<Option<i64>, _>("ledger"),
        "error_code": r.get::<Option<String>, _>("error_code"),
    })
}

pub fn event_for(status: &str) -> Option<&'static str> {
    match status {
        "submitted" => Some("payment.submitted"),
        "confirmed" => Some("payment.confirmed"),
        "failed" => Some("payment.failed"),
        "expired" => Some("payment.expired"),
        _ => None,
    }
}

/// The payment state machine. Confirmed, failed and expired are terminal: a
/// confirmed Stellar payment is irreversible, so a refund is a new payment
/// linked through `related_payment_id`, never a status change.
pub fn allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("prepared", "submitting" | "expired")
            | (
                "submitting",
                "prepared" | "submitted" | "failed" | "expired"
            )
            | ("submitted", "confirmed" | "failed")
    )
}

const RETURNING: &str =
    "RETURNING id, account_address, status, amount_stroops, asset, destination, tx_hash, ledger, error_code";

/// Inserts a prepared payment's lifecycle row and its `payment.created`
/// event inside the caller's transaction.
pub async fn record_created(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payment_id: Uuid,
    account: &str,
    key: Option<&str>,
    digest: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO payment_lifecycle(payment_id, account_address, idempotency_key, request_digest)
         VALUES($1,$2,$3,$4)",
    )
    .bind(payment_id)
    .bind(account)
    .bind(key)
    .bind(digest)
    .execute(&mut **tx)
    .await?;
    let row = sqlx::query(&format!(
        "UPDATE account_smart_account_payments SET updated_at_unix=updated_at_unix WHERE id=$1 {RETURNING}"
    ))
    .bind(payment_id)
    .fetch_one(&mut **tx)
    .await?;
    insert_event(
        tx,
        payment_id,
        account,
        "payment.created",
        &event_payload(&row),
        now,
    )
    .await
}

async fn insert_event(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payment_id: Uuid,
    account: &str,
    event: &str,
    payload: &Value,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO payment_events(payment_id, account_address, event_type, payload, created_at_unix)
         VALUES($1,$2,$3,$4,$5) ON CONFLICT (payment_id, event_type) DO NOTHING",
    )
    .bind(payment_id)
    .bind(account)
    .bind(event)
    .bind(payload)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// A guarded status change. `observer` records who saw chain evidence
/// (`worker`, `scheduler` or `account-read`); `submitted_ledger` is set when
/// the transaction is broadcast.
#[derive(Debug, Default)]
pub struct Transition<'a> {
    pub id: Uuid,
    pub from: &'a str,
    pub to: &'a str,
    pub ledger: Option<i64>,
    pub error_code: Option<&'a str>,
    pub tx_hash: Option<&'a str>,
    pub observer: Option<&'a str>,
    pub submitted_ledger: Option<i64>,
}

/// Applies the transition atomically with its outbox event. Returns whether
/// this caller made the change (false: someone else already moved it).
pub async fn transition(db: &PgPool, t: Transition<'_>, now: i64) -> Result<bool, sqlx::Error> {
    if !allowed(t.from, t.to) {
        return Err(sqlx::Error::Protocol(format!(
            "illegal payment transition {} -> {}",
            t.from, t.to
        )));
    }
    let lifecycle = schema_ready(db).await;
    let mut tx = db.begin().await?;
    let row = sqlx::query(&format!(
        "UPDATE account_smart_account_payments
            SET status=$3, ledger=COALESCE($4, ledger), error_code=$5,
                tx_hash=COALESCE($6, tx_hash), updated_at_unix=$7
          WHERE id=$1 AND status=$2 {RETURNING}"
    ))
    .bind(t.id)
    .bind(t.from)
    .bind(t.to)
    .bind(t.ledger)
    .bind(t.error_code)
    .bind(t.tx_hash)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Ok(false);
    };
    if lifecycle {
        let reconciliation = match (t.to, t.error_code) {
            ("confirmed", _) => Some("matched"),
            ("failed", Some("EVIDENCE_MISMATCH")) => Some("mismatch"),
            ("failed" | "expired", _) => Some("matched"),
            _ => None,
        };
        sqlx::query(
            "UPDATE payment_lifecycle
                SET observed_by=COALESCE($2, observed_by),
                    submitted_ledger=COALESCE($3, submitted_ledger),
                    settled_at_unix=CASE WHEN $4 THEN $5 ELSE settled_at_unix END,
                    reconciliation=COALESCE($6, reconciliation)
              WHERE payment_id=$1",
        )
        .bind(t.id)
        .bind(t.observer)
        .bind(t.submitted_ledger)
        .bind(t.to == "confirmed")
        .bind(now)
        .bind(reconciliation)
        .execute(&mut *tx)
        .await?;
        if let Some(event) = event_for(t.to) {
            let account: String = row.get("account_address");
            insert_event(&mut tx, t.id, &account, event, &event_payload(&row), now).await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}

/// The RPC no longer covers the submission ledger and still has no record:
/// the outcome is unknown, not "not included". Flag it once for backfill.
pub async fn flag_backfill(db: &PgPool, id: Uuid, now: i64) -> Result<bool, sqlx::Error> {
    if !schema_ready(db).await {
        return Ok(false);
    }
    let mut tx = db.begin().await?;
    let row = sqlx::query(&format!(
        "UPDATE account_smart_account_payments SET updated_at_unix=updated_at_unix WHERE id=$1 AND status='submitted' AND $2 > 0 {RETURNING}"
    ))
    .bind(id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Ok(false);
    };
    sqlx::query("UPDATE payment_lifecycle SET reconciliation='needs_backfill' WHERE payment_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let account: String = row.get("account_address");
    insert_event(
        &mut tx,
        id,
        &account,
        "payment.reconciliation_required",
        &event_payload(&row),
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

pub async fn checkpoint(
    db: &PgPool,
    name: &str,
    progress: &Value,
    now: i64,
) -> Result<(), sqlx::Error> {
    if !schema_ready(db).await {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO worker_checkpoints(name, progress, heartbeat_unix) VALUES($1,$2,$3)
         ON CONFLICT (name) DO UPDATE SET progress=EXCLUDED.progress, heartbeat_unix=EXCLUDED.heartbeat_unix",
    )
    .bind(name)
    .bind(progress)
    .bind(now)
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotency_keys_are_bounded_and_url_safe() {
        assert!(valid_idempotency_key("pay_2026-11-29_000001"));
        assert!(!valid_idempotency_key("short"));
        assert!(!valid_idempotency_key(&"a".repeat(65)));
        assert!(!valid_idempotency_key("has space in it here!"));
    }

    #[test]
    fn replay_is_existing_only_for_the_identical_request() {
        let id = Uuid::new_v4();
        let d = request_digest("GA", "CA", "GB", "XLM", 10);
        assert_eq!(classify_replay(None, &d), Replay::Fresh);
        assert_eq!(
            classify_replay(Some((id, d.clone())), &d),
            Replay::Existing(id)
        );
        let other = request_digest("GA", "CA", "GB", "XLM", 11);
        assert_eq!(classify_replay(Some((id, d)), &other), Replay::Conflict);
    }

    #[test]
    fn terminal_states_never_change() {
        for terminal in ["confirmed", "failed", "expired"] {
            for to in [
                "prepared",
                "submitting",
                "submitted",
                "confirmed",
                "failed",
                "expired",
            ] {
                assert!(!allowed(terminal, to), "{terminal} -> {to}");
            }
        }
        assert!(allowed("submitted", "confirmed"));
        assert!(allowed("submitting", "prepared"));
        assert!(!allowed("prepared", "confirmed"));
        assert!(!allowed("prepared", "submitted"));
    }

    #[test]
    fn only_terminal_or_submitted_states_emit_events() {
        assert_eq!(event_for("submitted"), Some("payment.submitted"));
        assert_eq!(event_for("confirmed"), Some("payment.confirmed"));
        assert_eq!(event_for("submitting"), None);
        assert_eq!(event_for("prepared"), None);
    }
}
