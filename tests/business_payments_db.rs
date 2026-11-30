//! Isolated PostgreSQL tests for business maker-checker payments: role rules,
//! four-eyes approval, rejection and cancellation, the audit log, and the
//! execution guard that binds an approved request to exactly one matching
//! payment. Synthetic rows only; no RPC, no Testnet, never a shared database.
use sqlx::{PgPool, Row};
use stealthbridge_backend::business_payments::{
    create, decide, guard_execution, list, Decision, Execution,
};
use uuid::Uuid;

const DEST: &str = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";
const XLM_SAC: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("isolated CI DB");
    let pool = PgPool::connect(&url).await.expect("connect PostgreSQL");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("migrations");
    pool
}

fn strkey(prefix: char) -> String {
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
    format!("{prefix}{}{}", tail, "A".repeat(55 - tail.len()))
}

struct Org {
    id: Uuid,
    owner: String,
    operator: String,
    approver: String,
    viewer: String,
    contract: String,
}

/// An active organization; the operator owns one deployed smart account.
async fn org(pool: &PgPool) -> Org {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id,display_name,status) VALUES($1,'CI business payments','active')")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    let o = Org {
        id,
        owner: strkey('G'),
        operator: strkey('G'),
        approver: strkey('G'),
        viewer: strkey('G'),
        contract: strkey('C'),
    };
    for (subject, role) in [
        (&o.owner, "owner"),
        (&o.operator, "operator"),
        (&o.approver, "approver"),
        (&o.viewer, "viewer"),
    ] {
        sqlx::query(
            "INSERT INTO organization_members(organization_id,subject,role) VALUES($1,$2,$3)",
        )
        .bind(id)
        .bind(subject)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO account_smart_account_deployments(account_address,contract_address,label,owner_public_key,credential_id,rp_id,factory_address,network,tx_hash,status,ledger,created_at_unix,updated_at_unix)
         VALUES($1,$2,'Treasury',$3,'credential-id-0000000001','stealthbridge.vercel.app',$2,'testnet',$4,'deployed',10,1,1)",
    )
    .bind(&o.operator)
    .bind(&o.contract)
    .bind(format!("04{}", "a".repeat(128)))
    .bind(format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()))
    .execute(pool)
    .await
    .unwrap();
    o
}

async fn request(pool: &PgPool, o: &Org, required: i16) -> Uuid {
    create(
        pool,
        o.id,
        &o.operator,
        &o.contract,
        DEST,
        "XLM",
        5_000_000,
        "INV-114",
        required,
        1_000,
    )
    .await
    .expect("operator can request")
}

async fn actions(pool: &PgPool, o: &Org, id: Uuid) -> Vec<String> {
    sqlx::query("SELECT action FROM business_payment_events WHERE organization_id=$1 AND request_id=$2 ORDER BY at_unix, action")
        .bind(o.id)
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("action"))
        .collect()
}

#[tokio::test]
async fn only_requesting_roles_can_request_from_their_own_account() {
    let pool = pool().await;
    let o = org(&pool).await;
    let viewer = create(
        &pool,
        o.id,
        &o.viewer,
        &o.contract,
        DEST,
        "XLM",
        1,
        "",
        1,
        1_000,
    )
    .await;
    assert_eq!(viewer.unwrap_err().0, "ROLE_CANNOT_REQUEST");
    // The owner may request, but not from an account they don't own.
    let not_owned = create(
        &pool,
        o.id,
        &o.owner,
        &o.contract,
        DEST,
        "XLM",
        1,
        "",
        1,
        1_000,
    )
    .await;
    assert_eq!(not_owned.unwrap_err().0, "SMART_ACCOUNT_NOT_FOUND");
    let outsider = create(
        &pool,
        o.id,
        &strkey('G'),
        &o.contract,
        DEST,
        "XLM",
        1,
        "",
        1,
        1_000,
    )
    .await;
    assert_eq!(outsider.unwrap_err().0, "NOT_A_MEMBER");
    for (amount, reference, required) in [(0, "", 1), (1, "", 0), (1, "", 4), (1, "bad\nref", 1)] {
        let bad = create(
            &pool,
            o.id,
            &o.operator,
            &o.contract,
            DEST,
            "XLM",
            amount,
            reference,
            required,
            1_000,
        )
        .await;
        assert_eq!(bad.unwrap_err().0, "INVALID_REQUEST");
    }
    let id = request(&pool, &o, 1).await;
    assert_eq!(actions(&pool, &o, id).await, ["requested"]);
}

#[tokio::test]
async fn four_eyes_approval_is_enforced() {
    let pool = pool().await;
    let o = org(&pool).await;
    let id = request(&pool, &o, 2).await;
    let own = decide(&pool, o.id, &o.operator, id, Decision::Approve, 1_001).await;
    assert_eq!(
        own.unwrap_err().0,
        "ROLE_CANNOT_APPROVE",
        "operators cannot approve at all"
    );
    let viewer = decide(&pool, o.id, &o.viewer, id, Decision::Approve, 1_001).await;
    assert_eq!(viewer.unwrap_err().0, "ROLE_CANNOT_APPROVE");
    assert_eq!(
        decide(&pool, o.id, &o.approver, id, Decision::Approve, 1_002)
            .await
            .unwrap(),
        "awaiting_approval"
    );
    let twice = decide(&pool, o.id, &o.approver, id, Decision::Approve, 1_003).await;
    assert_eq!(twice.unwrap_err().0, "ALREADY_DECIDED");
    assert_eq!(
        decide(&pool, o.id, &o.owner, id, Decision::Approve, 1_004)
            .await
            .unwrap(),
        "approved"
    );
    let body = list(&pool, o.id, &o.operator, 1_010).await.unwrap();
    let r = &body["requests"][0];
    assert_eq!(r["status"], "approved");
    assert_eq!(r["approvals"], 2);
    assert_eq!(r["you_can_execute"], true);
    assert_eq!(body["your_role"], "operator");
    assert_eq!(body["can_approve"], false);
    assert_eq!(
        actions(&pool, &o, id).await,
        ["requested", "approved", "approved"]
    );
}

#[tokio::test]
async fn owner_requests_cannot_be_self_approved() {
    let pool = pool().await;
    let o = org(&pool).await;
    // Give the owner their own account, then have them request and try to approve.
    let contract = strkey('C');
    sqlx::query(
        "INSERT INTO account_smart_account_deployments(account_address,contract_address,label,owner_public_key,credential_id,rp_id,factory_address,network,tx_hash,status,ledger,created_at_unix,updated_at_unix)
         VALUES($1,$2,'Owner',$3,'credential-id-0000000002','stealthbridge.vercel.app',$2,'testnet',$4,'deployed',10,1,1)",
    )
    .bind(&o.owner)
    .bind(&contract)
    .bind(format!("04{}", "a".repeat(128)))
    .bind(format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()))
    .execute(&pool)
    .await
    .unwrap();
    let id = create(
        &pool, o.id, &o.owner, &contract, DEST, "XLM", 10, "", 1, 1_000,
    )
    .await
    .unwrap();
    let own = decide(&pool, o.id, &o.owner, id, Decision::Approve, 1_001).await;
    assert_eq!(own.unwrap_err().0, "REQUESTER_CANNOT_APPROVE");
}

#[tokio::test]
async fn rejection_and_cancellation_close_the_request() {
    let pool = pool().await;
    let o = org(&pool).await;
    let rejected = request(&pool, &o, 1).await;
    assert_eq!(
        decide(&pool, o.id, &o.approver, rejected, Decision::Reject, 1_001)
            .await
            .unwrap(),
        "rejected"
    );
    let late = decide(&pool, o.id, &o.owner, rejected, Decision::Approve, 1_002).await;
    assert_eq!(late.unwrap_err().0, "REQUEST_NOT_OPEN");

    let cancelled = request(&pool, &o, 1).await;
    let viewer = decide(&pool, o.id, &o.viewer, cancelled, Decision::Cancel, 1_001).await;
    assert_eq!(viewer.unwrap_err().0, "ROLE_CANNOT_CANCEL");
    assert_eq!(
        decide(&pool, o.id, &o.operator, cancelled, Decision::Cancel, 1_002)
            .await
            .unwrap(),
        "cancelled"
    );

    let expired = request(&pool, &o, 1).await;
    let after = 1_000 + 7 * 24 * 3600 + 1;
    let stale = decide(&pool, o.id, &o.approver, expired, Decision::Approve, after).await;
    assert_eq!(stale.unwrap_err().0, "REQUEST_NOT_OPEN");
}

async fn payment_row(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, o: &Org, amount: i64) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO account_smart_account_payments(id,account_address,contract_address,destination,asset,asset_contract,amount_stroops,network_passphrase,auth_entry_xdr,signature_payload,auth_nonce,expiration_ledger,fee_estimate_stroops,status,created_at_unix,updated_at_unix)
         VALUES($1,$2,$3,$4,'XLM',$5,$6,'Test SDF Network ; September 2015','AAAAAAAA',$7,$8,1000,100,'prepared',100,100)",
    )
    .bind(id)
    .bind(&o.operator)
    .bind(&o.contract)
    .bind(DEST)
    .bind(XLM_SAC)
    .bind(amount)
    .bind("b".repeat(64))
    .bind(i64::from(Uuid::new_v4().as_u128() as u32))
    .execute(&mut **tx)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn execution_binds_only_an_approved_exact_match_once() {
    let pool = pool().await;
    let o = org(&pool).await;
    let id = request(&pool, &o, 1).await;

    // Not yet approved.
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        guard_execution(&mut tx, &exact(id, &o.operator, &o.contract), None, 1_001).await,
        Err("BUSINESS_REQUEST_NOT_APPROVED")
    );
    tx.rollback().await.unwrap();

    decide(&pool, o.id, &o.approver, id, Decision::Approve, 1_002)
        .await
        .unwrap();

    // Someone else cannot execute it, and changed details are refused.
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        guard_execution(&mut tx, &exact(id, &o.approver, &o.contract), None, 1_003).await,
        Err("BUSINESS_REQUEST_NOT_FOUND")
    );
    let mut changed = exact(id, &o.operator, &o.contract);
    changed.amount = 5_000_001;
    assert_eq!(
        guard_execution(&mut tx, &changed, None, 1_003).await,
        Err("BUSINESS_REQUEST_MISMATCH")
    );
    tx.rollback().await.unwrap();

    // The approved, exact payment binds and moves the request to executing.
    let mut tx = pool.begin().await.unwrap();
    let payment = payment_row(&mut tx, &o, 5_000_000).await;
    guard_execution(
        &mut tx,
        &exact(id, &o.operator, &o.contract),
        Some(payment),
        1_004,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let body = list(&pool, o.id, &o.operator, 1_010).await.unwrap();
    assert_eq!(body["requests"][0]["status"], "awaiting_signature");
    assert_eq!(body["requests"][0]["payment_id"], payment.to_string());

    // A second payment cannot bind while the first is live.
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        guard_execution(&mut tx, &exact(id, &o.operator, &o.contract), None, 1_005).await,
        Err("BUSINESS_REQUEST_NOT_APPROVED")
    );
    tx.rollback().await.unwrap();

    // If the signing window lapses unsigned, it can be signed again.
    sqlx::query("UPDATE account_smart_account_payments SET status='expired' WHERE id=$1")
        .bind(payment)
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(
        guard_execution(&mut tx, &exact(id, &o.operator, &o.contract), None, 1_006)
            .await
            .is_ok()
    );
    tx.rollback().await.unwrap();

    // A revoked requester can no longer execute.
    sqlx::query(
        "UPDATE organization_members SET revoked_at=now() WHERE organization_id=$1 AND subject=$2",
    )
    .bind(o.id)
    .bind(&o.operator)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        guard_execution(&mut tx, &exact(id, &o.operator, &o.contract), None, 1_007).await,
        Err("ROLE_CANNOT_EXECUTE")
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        actions(&pool, &o, id).await,
        ["requested", "approved", "executing"]
    );
}

fn exact<'a>(request: Uuid, account: &'a str, contract: &'a str) -> Execution<'a> {
    Execution {
        request,
        account,
        contract,
        destination: DEST,
        asset: "XLM",
        amount: 5_000_000,
    }
}
