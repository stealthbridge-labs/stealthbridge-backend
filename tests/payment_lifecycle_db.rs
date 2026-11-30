//! Isolated PostgreSQL tests for the durable payment lifecycle: guarded
//! transitions, exactly-once outbox events, idempotency replay, backfill
//! flagging, and the refund/payout invariants. Synthetic rows only; no RPC,
//! no Testnet, never a shared database.
use sqlx::{PgPool, Row};
use stealthbridge_backend::payment_lifecycle::{
    self as lifecycle, find_replay, flag_backfill, record_created, request_digest, transition,
    Replay, Transition,
};
use uuid::Uuid;

const CONTRACT: &str = "CAUJ5FMGDISNYEU7T6EQDYRLFF7CVC5F2PXJVEHQHY7HM275I2X6ITH6";
const DEST: &str = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("isolated CI DB");
    let pool = PgPool::connect(&url).await.expect("connect PostgreSQL");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("migrations");
    pool
}

/// A fresh customer (random valid G-address shape) with one deployed account.
async fn customer(pool: &PgPool) -> String {
    let tail: String = Uuid::new_v4()
        .simple()
        .to_string()
        .to_uppercase()
        .chars()
        .map(|c| {
            if c.is_ascii_digit() {
                (b'A' + (c as u8 - b'0')) as char
            } else {
                c
            }
        })
        .collect();
    let account = format!("G{}{}", tail, "A".repeat(55 - tail.len()));
    let tx: String = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO account_smart_account_deployments(account_address,contract_address,label,owner_public_key,credential_id,rp_id,factory_address,network,tx_hash,status,ledger,created_at_unix,updated_at_unix)
         VALUES($1,$2,'Everyday',$3,'credential-id-0000000001','stealthbridge.vercel.app',$2,'testnet',$4,'deployed',10,1,1)",
    )
    .bind(&account)
    .bind(CONTRACT)
    .bind(format!("04{}", "a".repeat(128)))
    .bind(tx)
    .execute(pool)
    .await
    .expect("deployment fixture");
    account
}

async fn prepared(pool: &PgPool, account: &str, key: Option<&str>, amount: i64) -> Uuid {
    let id = Uuid::new_v4();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO account_smart_account_payments(id,account_address,contract_address,destination,asset,asset_contract,amount_stroops,network_passphrase,auth_entry_xdr,signature_payload,auth_nonce,expiration_ledger,fee_estimate_stroops,status,created_at_unix,updated_at_unix)
         VALUES($1,$2,$3,$4,'XLM','CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC',$5,'Test SDF Network ; September 2015','AAAAAAAA',$6,$7,1000,100,'prepared',100,100)",
    )
    .bind(id)
    .bind(account)
    .bind(CONTRACT)
    .bind(DEST)
    .bind(amount)
    .bind("b".repeat(64))
    .bind(i64::from(rand_nonce()))
    .execute(&mut *tx)
    .await
    .expect("payment fixture");
    let digest = request_digest(account, CONTRACT, DEST, "XLM", amount);
    record_created(&mut tx, id, account, key, &digest, 100)
        .await
        .expect("lifecycle row");
    tx.commit().await.unwrap();
    id
}

fn rand_hash() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn rand_nonce() -> u32 {
    Uuid::new_v4().as_u128() as u32
}

async fn events(pool: &PgPool, id: Uuid) -> Vec<String> {
    sqlx::query("SELECT event_type FROM payment_events WHERE payment_id=$1 ORDER BY id")
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("event_type"))
        .collect()
}

#[tokio::test]
async fn lifecycle_transitions_are_guarded_and_emit_each_event_once() {
    let pool = pool().await;
    assert!(lifecycle::schema_ready(&pool).await);
    let account = customer(&pool).await;
    let id = prepared(&pool, &account, Some("pay-0000000000000001"), 1_250).await;
    assert_eq!(events(&pool, id).await, ["payment.created"]);

    let claim = |from, to| Transition {
        id,
        from,
        to,
        ..Default::default()
    };
    assert!(transition(&pool, claim("prepared", "submitting"), 110)
        .await
        .unwrap());
    // A second claim of the same transition loses: no double submission.
    assert!(!transition(&pool, claim("prepared", "submitting"), 111)
        .await
        .unwrap());

    let hash = rand_hash();
    let submit = Transition {
        id,
        from: "submitting",
        to: "submitted",
        tx_hash: Some(&hash),
        submitted_ledger: Some(500),
        ..Default::default()
    };
    assert!(transition(&pool, submit, 120).await.unwrap());

    let confirm = |observer| Transition {
        id,
        from: "submitted",
        to: "confirmed",
        ledger: Some(505),
        observer: Some(observer),
        ..Default::default()
    };
    // Worker and a customer read race to confirm: exactly one wins, one event.
    let (a, b) = tokio::join!(
        transition(&pool, confirm("worker"), 130),
        transition(&pool, confirm("account-read"), 130)
    );
    assert!(a.unwrap() ^ b.unwrap());
    assert_eq!(
        events(&pool, id).await,
        ["payment.created", "payment.submitted", "payment.confirmed"]
    );

    let row = sqlx::query(
        "SELECT p.status,p.ledger,p.tx_hash,l.submitted_ledger,l.observed_by,l.settled_at_unix,l.reconciliation,l.payout_status
           FROM account_smart_account_payments p JOIN payment_lifecycle l ON l.payment_id=p.id WHERE p.id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("status"), "confirmed");
    assert_eq!(row.get::<Option<i64>, _>("ledger"), Some(505));
    assert_eq!(row.get::<Option<i64>, _>("submitted_ledger"), Some(500));
    assert_eq!(row.get::<Option<i64>, _>("settled_at_unix"), Some(130));
    assert_eq!(row.get::<String, _>("reconciliation"), "matched");
    // Settlement is not payout: a direct Stellar payment has no payout step.
    assert_eq!(row.get::<String, _>("payout_status"), "not_applicable");
    assert!(["worker", "account-read"].contains(
        &row.get::<Option<String>, _>("observed_by")
            .unwrap()
            .as_str()
    ));

    // A confirmed payment cannot be moved again (irreversible on Stellar).
    assert!(transition(&pool, claim("confirmed", "failed"), 140)
        .await
        .is_err());
    // Event payloads carry public receipt data only.
    let payload: serde_json::Value = sqlx::query_scalar(
        "SELECT payload FROM payment_events WHERE payment_id=$1 AND event_type='payment.confirmed'",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["status"], "confirmed");
    assert_eq!(payload["tx_hash"], hash);
    assert!(payload.get("auth_entry_xdr").is_none() && payload.get("signature_payload").is_none());
}

#[tokio::test]
async fn idempotency_keys_replay_the_same_payment_and_refuse_a_different_one() {
    let pool = pool().await;
    let account = customer(&pool).await;
    let key = "retry-safe-key-000000002";
    let id = prepared(&pool, &account, Some(key), 500).await;
    let same = request_digest(&account, CONTRACT, DEST, "XLM", 500);
    let other = request_digest(&account, CONTRACT, DEST, "XLM", 501);
    assert_eq!(
        find_replay(&pool, &account, key, &same).await.unwrap(),
        Replay::Existing(id)
    );
    assert_eq!(
        find_replay(&pool, &account, key, &other).await.unwrap(),
        Replay::Conflict
    );
    assert_eq!(
        find_replay(&pool, &account, "unused-key-000000000003", &same)
            .await
            .unwrap(),
        Replay::Fresh
    );
    // Keys are scoped per customer: another account may reuse the string.
    let stranger = customer(&pool).await;
    assert_eq!(
        find_replay(&pool, &stranger, key, &same).await.unwrap(),
        Replay::Fresh
    );
    // The database itself refuses a second payment under the same key.
    let mut tx = pool.begin().await.unwrap();
    let dup = record_created(&mut tx, id, &account, Some(key), &same, 101).await;
    assert!(dup.is_err());
}

#[tokio::test]
async fn unknown_outcomes_are_flagged_for_backfill_once_and_never_failed() {
    let pool = pool().await;
    let account = customer(&pool).await;
    let id = prepared(&pool, &account, None, 700).await;
    let hash = rand_hash();
    for (from, to) in [("prepared", "submitting"), ("submitting", "submitted")] {
        let t = Transition {
            id,
            from,
            to,
            tx_hash: Some(&hash),
            ..Default::default()
        };
        assert!(transition(&pool, t, 150).await.unwrap());
    }
    assert!(flag_backfill(&pool, id, 200).await.unwrap());
    assert!(flag_backfill(&pool, id, 260).await.unwrap());
    let status: String =
        sqlx::query_scalar("SELECT status FROM account_smart_account_payments WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "submitted");
    let rec: String =
        sqlx::query_scalar("SELECT reconciliation FROM payment_lifecycle WHERE payment_id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rec, "needs_backfill");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM payment_events WHERE payment_id=$1 AND event_type='payment.reconciliation_required'",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn refunds_are_new_linked_payments_and_checkpoints_upsert() {
    let pool = pool().await;
    let account = customer(&pool).await;
    let original = prepared(&pool, &account, None, 900).await;
    let refund = prepared(&pool, &account, None, 900).await;
    // A refund must reference the payment it compensates; a payment must not.
    let unlinked = sqlx::query("UPDATE payment_lifecycle SET kind='refund' WHERE payment_id=$1")
        .bind(refund)
        .execute(&pool)
        .await;
    assert!(unlinked.is_err());
    sqlx::query(
        "UPDATE payment_lifecycle SET kind='refund', related_payment_id=$2 WHERE payment_id=$1",
    )
    .bind(refund)
    .bind(original)
    .execute(&pool)
    .await
    .expect("linked refund");
    // Payout states are provider-owned and constrained to a closed set.
    let bogus =
        sqlx::query("UPDATE payment_lifecycle SET payout_status='delivered' WHERE payment_id=$1")
            .bind(original)
            .execute(&pool)
            .await;
    assert!(bogus.is_err());

    let name = format!("test-worker-{}", &Uuid::new_v4().simple().to_string()[..8]);
    lifecycle::checkpoint(&pool, &name, &serde_json::json!({"passes": 1}), 300)
        .await
        .unwrap();
    lifecycle::checkpoint(&pool, &name, &serde_json::json!({"passes": 2}), 305)
        .await
        .unwrap();
    let (progress, beat): (serde_json::Value, i64) =
        sqlx::query_as("SELECT progress, heartbeat_unix FROM worker_checkpoints WHERE name=$1")
            .bind(&name)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(progress["passes"], 2);
    assert_eq!(beat, 305);
}

/// The feature diagnostic must see the migrated schema as active: its
/// table probes are checked here against the real migrations, not mocks.
#[tokio::test]
async fn feature_readiness_sees_migrated_lifecycle_schema() {
    use stealthbridge_backend::feature_readiness::{observe, SchemaFeature};
    let pool = pool().await;
    let features = observe(Some(&pool)).await;
    assert_eq!(features.payment_lifecycle, SchemaFeature::Active);
    assert_eq!(features.private_payments, "unavailable");
    // No pool: never active.
    assert_eq!(
        observe(None).await.payment_lifecycle,
        SchemaFeature::DatabaseUnavailable
    );
}
