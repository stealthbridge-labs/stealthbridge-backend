//! Business payment requests with maker-checker approval.
//!
//! `GET/POST /v1/account/organizations/{id}/payments`, signed by the BFF like
//! every other account route.
//!
//! * **Request** (owner, admin, operator): pay from one of the caller's own
//!   deployed passkey smart accounts, with the number of approvals required.
//! * **Approve / reject** (owner, admin, approver): only members other than the
//!   requester. Enough approvals move the request to `approved`; one rejection
//!   closes it.
//! * **Cancel**: the requester, or an owner or admin, before execution.
//! * **Execute**: the requester prepares the payment through the normal
//!   smart-account payment route with `business_request_id`. [`bind_payment`]
//!   runs inside that route's transaction. It locks the request and the
//!   requester's membership, checks that the request is approved and unexpired
//!   and that source, destination, asset and amount are exactly what was
//!   approved, then links the payment. The requester still signs with their
//!   own passkey: approval never moves funds.
//!
//! Every action appends to `business_payment_events` (the audit log). Status
//! shown to users after execution comes from the payment lifecycle, never from
//! this table alone.
//!
//! Off unless `STEALTHBRIDGE_BUSINESS_PAYMENTS_ENABLED=true` and migration
//! 202612010001 is applied.

use crate::{
    authz::{permits, Permission, Role},
    customer_ciphertext_vault::authorize_account_request,
    server::AppState,
    smart_account_payments::{address_scval, allowed_assets, PayAsset},
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::sync::Arc;
use uuid::Uuid;

pub const DOMAIN: &str = "stealthbridge-business-payments-v1";
const REQUEST_LIFETIME_SECS: i64 = 7 * 24 * 3600;
const LIST_LIMIT: i64 = 50;

pub fn path_for(organization: Uuid) -> String {
    format!("/v1/account/organizations/{organization}/payments")
}

pub(crate) fn enabled() -> bool {
    std::env::var("STEALTHBRIDGE_BUSINESS_PAYMENTS_ENABLED")
        .ok()
        .as_deref()
        == Some("true")
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1)
}

fn reply(body: Value, status: StatusCode) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(body),
    )
        .into_response()
}

fn fail(code: &str, status: StatusCode) -> Response {
    reply(json!({ "code": code }), status)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub enum BusinessAction {
    Request {
        source_contract: String,
        destination: String,
        asset: String,
        amount_stroops: i64,
        #[serde(default)]
        reference: String,
        required_approvals: i16,
    },
    Approve {
        id: Uuid,
    },
    Reject {
        id: Uuid,
    },
    Cancel {
        id: Uuid,
    },
}

/// Status a person sees. After execution it follows the linked payment.
pub fn display_status(stored: &str, payment_status: Option<&str>, expired: bool) -> &'static str {
    match stored {
        "rejected" => "rejected",
        "cancelled" => "cancelled",
        "executing" => match payment_status {
            Some("prepared") => "awaiting_signature",
            Some("submitting") | Some("submitted") => "submitted",
            Some("confirmed") => "confirmed",
            Some("failed") => "failed",
            // The signing window lapsed: nothing moved, it can be signed again.
            Some("expired") if !expired => "approved",
            _ => "expired",
        },
        "approved" if !expired => "approved",
        "awaiting_approval" if !expired => "awaiting_approval",
        _ => "expired",
    }
}

/// Bounded plain-text reference (an invoice number or note).
pub fn valid_reference(r: &str) -> bool {
    r.chars().count() <= 140 && !r.chars().any(char::is_control) && r.trim() == r
}

async fn member_role(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    account: &str,
) -> Result<Option<Role>, sqlx::Error> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT m.role FROM organization_members m JOIN organizations o ON o.id=m.organization_id
          WHERE m.organization_id=$1 AND m.subject=$2 AND m.revoked_at IS NULL AND o.status='active'
          FOR UPDATE OF m",
    )
    .bind(organization)
    .bind(account)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(role.as_deref().and_then(Role::from_db))
}

async fn event(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    request: Uuid,
    actor: &str,
    action: &str,
    payment: Option<Uuid>,
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO business_payment_events(id,organization_id,request_id,actor,action,payment_id,at_unix)
         VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(Uuid::new_v4())
    .bind(organization)
    .bind(request)
    .bind(actor)
    .bind(action)
    .bind(payment)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn schema_ready(db: &PgPool) -> Option<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT to_regclass('business_payment_requests') IS NOT NULL
            AND to_regclass('business_payment_decisions') IS NOT NULL
            AND to_regclass('business_payment_events') IS NOT NULL
            AND to_regclass('business_payment_receipts') IS NOT NULL",
    )
    .fetch_one(db)
    .await
    .ok()
}

// ------------------------------------------------------------------ reads

pub async fn list(
    db: &PgPool,
    organization: Uuid,
    account: &str,
    at: i64,
) -> Result<Value, StatusCode> {
    let mut tx = db
        .begin()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let role = member_role(&mut tx, organization, account)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .ok_or(StatusCode::FORBIDDEN)?;
    let approvers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_members
          WHERE organization_id=$1 AND revoked_at IS NULL AND role IN('owner','admin','approver')",
    )
    .bind(organization)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let rows = sqlx::query(
        "SELECT r.id,r.requested_by,r.source_contract,r.destination,r.asset,r.amount_stroops,r.reference,
                r.required_approvals,r.status,r.payment_id,r.created_at_unix,r.expires_at_unix,
                p.status AS payment_status,p.tx_hash,p.ledger
           FROM business_payment_requests r
           LEFT JOIN account_smart_account_payments p ON p.id=r.payment_id
          WHERE r.organization_id=$1
          ORDER BY r.created_at_unix DESC, r.id LIMIT $2",
    )
    .bind(organization)
    .bind(LIST_LIMIT)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let decisions = sqlx::query(
        "SELECT request_id,member,decision,recorded_at_unix FROM business_payment_decisions
          WHERE organization_id=$1 AND request_id = ANY($2) ORDER BY recorded_at_unix",
    )
    .bind(organization)
    .bind(
        rows.iter()
            .map(|r| r.get::<Uuid, _>("id"))
            .collect::<Vec<_>>(),
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let _ = tx.commit().await;
    let requests: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: Uuid = r.get("id");
            let expires: i64 = r.get("expires_at_unix");
            let stored: String = r.get("status");
            let payment_status: Option<String> = r.get("payment_status");
            let mine: Vec<&sqlx::postgres::PgRow> = decisions
                .iter()
                .filter(|d| d.get::<Uuid, _>("request_id") == id)
                .collect();
            let approvals = mine
                .iter()
                .filter(|d| d.get::<String, _>("decision") == "approve")
                .count();
            let requested_by: String = r.get("requested_by");
            let status = display_status(&stored, payment_status.as_deref(), at > expires);
            json!({
                "id": id,
                "requested_by": requested_by,
                "source_contract": r.get::<String,_>("source_contract"),
                "destination": r.get::<String,_>("destination"),
                "asset": r.get::<String,_>("asset"),
                "amount_stroops": r.get::<i64,_>("amount_stroops"),
                "reference": r.get::<String,_>("reference"),
                "required_approvals": r.get::<i16,_>("required_approvals"),
                "approvals": approvals,
                "decisions": mine.iter().map(|d| json!({
                    "member": d.get::<String,_>("member"),
                    "decision": d.get::<String,_>("decision"),
                    "recorded_at_unix": d.get::<i64,_>("recorded_at_unix"),
                })).collect::<Vec<_>>(),
                "status": status,
                "payment_id": r.get::<Option<Uuid>,_>("payment_id"),
                "tx_hash": r.get::<Option<String>,_>("tx_hash"),
                "ledger": r.get::<Option<i64>,_>("ledger"),
                "created_at_unix": r.get::<i64,_>("created_at_unix"),
                "expires_at_unix": expires,
                "you_can_approve": status == "awaiting_approval"
                    && requested_by != account
                    && permits(role, Permission::ApproveIntent)
                    && !mine.iter().any(|d| d.get::<String,_>("member") == account),
                "you_can_execute": status == "approved" && requested_by == account,
            })
        })
        .collect();
    Ok(json!({
        "schema_version": 1,
        "network": "testnet",
        "organization_id": organization,
        "account_address": account,
        "your_role": role_name(role),
        "can_request": permits(role, Permission::CreateDraft),
        "can_approve": permits(role, Permission::ApproveIntent),
        "eligible_approvers": approvers,
        "assets": allowed_assets().iter().map(PayAsset::id).collect::<Vec<_>>(),
        "requests": requests,
    }))
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Operator => "operator",
        Role::Approver => "approver",
        Role::Viewer => "viewer",
    }
}

// ----------------------------------------------------------------- writes

#[allow(clippy::too_many_arguments)]
pub async fn create(
    db: &PgPool,
    organization: Uuid,
    account: &str,
    source: &str,
    destination: &str,
    asset: &str,
    amount: i64,
    reference: &str,
    required: i16,
    at: i64,
) -> Result<Uuid, (&'static str, StatusCode)> {
    let bad = ("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    if !(1..=3).contains(&required) || amount <= 0 || !valid_reference(reference) {
        return Err(bad);
    }
    if PayAsset::parse(asset)
        .filter(|a| allowed_assets().contains(a))
        .is_none()
    {
        return Err(("ASSET_NOT_SUPPORTED", StatusCode::BAD_REQUEST));
    }
    // The source must be one of the caller's deployed accounts (checked below),
    // which also proves it is a well-formed contract address.
    if destination == source || address_scval(destination).is_none() {
        return Err(bad);
    }
    let unavailable = ("SERVICE_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
    let mut tx = db.begin().await.map_err(|_| unavailable)?;
    let role = member_role(&mut tx, organization, account)
        .await
        .map_err(|_| unavailable)?
        .ok_or(("NOT_A_MEMBER", StatusCode::FORBIDDEN))?;
    if !permits(role, Permission::CreateDraft) {
        return Err(("ROLE_CANNOT_REQUEST", StatusCode::FORBIDDEN));
    }
    let owned: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM account_smart_account_deployments
          WHERE account_address=$1 AND contract_address=$2 AND status='deployed')",
    )
    .bind(account)
    .bind(source)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| unavailable)?;
    if !owned {
        return Err(("SMART_ACCOUNT_NOT_FOUND", StatusCode::NOT_FOUND));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO business_payment_requests(organization_id,id,requested_by,source_contract,destination,asset,
            amount_stroops,reference,required_approvals,status,created_at_unix,expires_at_unix,updated_at_unix)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'awaiting_approval',$10,$11,$10)",
    )
    .bind(organization)
    .bind(id)
    .bind(account)
    .bind(source)
    .bind(destination)
    .bind(asset)
    .bind(amount)
    .bind(reference)
    .bind(required)
    .bind(at)
    .bind(at + REQUEST_LIFETIME_SECS)
    .execute(&mut *tx)
    .await
    .map_err(|_| unavailable)?;
    event(&mut tx, organization, id, account, "requested", None, at)
        .await
        .map_err(|_| unavailable)?;
    tx.commit().await.map_err(|_| unavailable)?;
    Ok(id)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Approve,
    Reject,
    Cancel,
}

/// Approve, reject or cancel, with the request and the actor's membership
/// locked in one transaction so a concurrent revocation or vote cannot race.
pub async fn decide(
    db: &PgPool,
    organization: Uuid,
    account: &str,
    id: Uuid,
    decision: Decision,
    at: i64,
) -> Result<&'static str, (&'static str, StatusCode)> {
    let unavailable = ("SERVICE_UNAVAILABLE", StatusCode::SERVICE_UNAVAILABLE);
    let mut tx = db.begin().await.map_err(|_| unavailable)?;
    let role = member_role(&mut tx, organization, account)
        .await
        .map_err(|_| unavailable)?
        .ok_or(("NOT_A_MEMBER", StatusCode::FORBIDDEN))?;
    let row = sqlx::query(
        "SELECT requested_by,status,required_approvals,expires_at_unix FROM business_payment_requests
          WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| unavailable)?
    .ok_or(("REQUEST_NOT_FOUND", StatusCode::NOT_FOUND))?;
    let requested_by: String = row.get("requested_by");
    let status: String = row.get("status");
    let required: i16 = row.get("required_approvals");
    let expired = at > row.get::<i64, _>("expires_at_unix");
    let next = match decision {
        Decision::Cancel => {
            let allowed = requested_by == account || matches!(role, Role::Owner | Role::Admin);
            if !allowed {
                return Err(("ROLE_CANNOT_CANCEL", StatusCode::FORBIDDEN));
            }
            if !matches!(status.as_str(), "awaiting_approval" | "approved") {
                return Err(("REQUEST_NOT_OPEN", StatusCode::CONFLICT));
            }
            "cancelled"
        }
        Decision::Approve | Decision::Reject => {
            if !permits(role, Permission::ApproveIntent) {
                return Err(("ROLE_CANNOT_APPROVE", StatusCode::FORBIDDEN));
            }
            // Four eyes: the requester can never approve their own payment.
            if requested_by == account {
                return Err(("REQUESTER_CANNOT_APPROVE", StatusCode::FORBIDDEN));
            }
            if status != "awaiting_approval" || expired {
                return Err(("REQUEST_NOT_OPEN", StatusCode::CONFLICT));
            }
            let vote = if decision == Decision::Approve {
                "approve"
            } else {
                "reject"
            };
            let inserted = sqlx::query(
                "INSERT INTO business_payment_decisions(organization_id,request_id,member,decision,recorded_at_unix)
                 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
            )
            .bind(organization)
            .bind(id)
            .bind(account)
            .bind(vote)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(|_| unavailable)?;
            if inserted.rows_affected() != 1 {
                return Err(("ALREADY_DECIDED", StatusCode::CONFLICT));
            }
            if decision == Decision::Reject {
                "rejected"
            } else {
                let approvals: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM business_payment_decisions
                      WHERE organization_id=$1 AND request_id=$2 AND decision='approve'",
                )
                .bind(organization)
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| unavailable)?;
                if approvals >= i64::from(required) {
                    "approved"
                } else {
                    "awaiting_approval"
                }
            }
        }
    };
    sqlx::query(
        "UPDATE business_payment_requests SET status=$3,updated_at_unix=$4 WHERE organization_id=$1 AND id=$2",
    )
    .bind(organization)
    .bind(id)
    .bind(next)
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(|_| unavailable)?;
    let action = match decision {
        Decision::Approve => "approved",
        Decision::Reject => "rejected",
        Decision::Cancel => "cancelled",
    };
    event(&mut tx, organization, id, account, action, None, at)
        .await
        .map_err(|_| unavailable)?;
    tx.commit().await.map_err(|_| unavailable)?;
    Ok(next)
}

/// What a payment must match to execute a business request.
pub struct Execution<'a> {
    pub request: Uuid,
    pub account: &'a str,
    pub contract: &'a str,
    pub destination: &'a str,
    pub asset: &'a str,
    pub amount: i64,
}

/// Checks (and with `bind`, links) an approved request. Called once before
/// the payment is simulated, to fail fast, and again inside the transaction
/// that inserts the payment, where the request row and the requester's
/// membership are locked.
pub async fn guard_execution(
    tx: &mut Transaction<'_, Postgres>,
    e: &Execution<'_>,
    bind: Option<Uuid>,
    at: i64,
) -> Result<(), &'static str> {
    let row = sqlx::query(
        "SELECT r.organization_id,r.requested_by,r.source_contract,r.destination,r.asset,r.amount_stroops,
                r.status,r.expires_at_unix,p.status AS payment_status
           FROM business_payment_requests r
           LEFT JOIN account_smart_account_payments p ON p.id=r.payment_id
          WHERE r.id=$1 FOR UPDATE OF r",
    )
    .bind(e.request)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| "SERVICE_UNAVAILABLE")?
    .ok_or("BUSINESS_REQUEST_NOT_FOUND")?;
    let organization: Uuid = row.get("organization_id");
    if row.get::<String, _>("requested_by") != e.account {
        return Err("BUSINESS_REQUEST_NOT_FOUND");
    }
    let role = member_role(tx, organization, e.account)
        .await
        .map_err(|_| "SERVICE_UNAVAILABLE")?;
    if !role.is_some_and(|r| permits(r, Permission::SubmitAuthorizedIntent)) {
        return Err("ROLE_CANNOT_EXECUTE");
    }
    if row.get::<String, _>("source_contract") != e.contract
        || row.get::<String, _>("destination") != e.destination
        || row.get::<String, _>("asset") != e.asset
        || row.get::<i64, _>("amount_stroops") != e.amount
    {
        return Err("BUSINESS_REQUEST_MISMATCH");
    }
    if at > row.get::<i64, _>("expires_at_unix") {
        return Err("BUSINESS_REQUEST_EXPIRED");
    }
    let status: String = row.get("status");
    let payment_status: Option<String> = row.get("payment_status");
    // An approved request, or one whose earlier signing window lapsed unsigned.
    let open = status == "approved"
        || (status == "executing" && payment_status.as_deref() == Some("expired"));
    if !open {
        return Err("BUSINESS_REQUEST_NOT_APPROVED");
    }
    if let Some(payment) = bind {
        sqlx::query(
            "UPDATE business_payment_requests SET status='executing',payment_id=$2,updated_at_unix=$3 WHERE id=$1",
        )
        .bind(e.request)
        .bind(payment)
        .bind(at)
        .execute(&mut **tx)
        .await
        .map_err(|_| "SERVICE_UNAVAILABLE")?;
        event(
            tx,
            organization,
            e.request,
            e.account,
            "executing",
            Some(payment),
            at,
        )
        .await
        .map_err(|_| "SERVICE_UNAVAILABLE")?;
    }
    Ok(())
}

// ------------------------------------------------------------------- HTTP

async fn ready(state: &AppState) -> Result<&PgPool, StatusCode> {
    if !enabled() {
        return Err(StatusCode::NOT_FOUND);
    }
    let db = state.db.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if schema_ready(db).await != Some(true) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(db)
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Path(organization): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let path = path_for(organization);
    let Some((account, _)) =
        authorize_account_request(&headers, &state, "GET", &[], now(), DOMAIN, &path)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let db = match ready(&state).await {
        Ok(db) => db,
        Err(status) => return fail("BUSINESS_PAYMENTS_DISABLED", status),
    };
    match list(db, organization, &account, now()).await {
        Ok(body) => reply(body, StatusCode::OK),
        Err(status) => status.into_response(),
    }
}

pub async fn post(
    State(state): State<Arc<AppState>>,
    Path(organization): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let at = now();
    let path = path_for(organization);
    let Some((account, Some(nonce))) =
        authorize_account_request(&headers, &state, "POST", &body, at, DOMAIN, &path)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let db = match ready(&state).await {
        Ok(db) => db,
        Err(status) => return fail("BUSINESS_PAYMENTS_DISABLED", status),
    };
    let Ok(action) = serde_json::from_slice::<BusinessAction>(&body) else {
        return fail("INVALID_REQUEST", StatusCode::BAD_REQUEST);
    };
    let claimed = sqlx::query(
        "INSERT INTO business_payment_receipts(nonce,account_address) VALUES($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(nonce)
    .bind(&account)
    .execute(db)
    .await;
    if !matches!(claimed, Ok(r) if r.rows_affected() == 1) {
        return fail("REPLAYED_REQUEST", StatusCode::CONFLICT);
    }
    match action {
        BusinessAction::Request {
            source_contract,
            destination,
            asset,
            amount_stroops,
            reference,
            required_approvals,
        } => match create(
            db,
            organization,
            &account,
            &source_contract,
            &destination,
            &asset,
            amount_stroops,
            &reference,
            required_approvals,
            at,
        )
        .await
        {
            Ok(id) => reply(
                json!({"id": id, "status": "awaiting_approval"}),
                StatusCode::CREATED,
            ),
            Err((code, status)) => fail(code, status),
        },
        BusinessAction::Approve { id }
        | BusinessAction::Reject { id }
        | BusinessAction::Cancel { id } => {
            let decision = match action {
                BusinessAction::Approve { .. } => Decision::Approve,
                BusinessAction::Reject { .. } => Decision::Reject,
                _ => Decision::Cancel,
            };
            match decide(db, organization, &account, id, decision, at).await {
                Ok(status) => reply(json!({"id": id, "status": status}), StatusCode::OK),
                Err((code, status)) => fail(code, status),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_follows_the_payment_after_execution() {
        assert_eq!(
            display_status("executing", Some("prepared"), false),
            "awaiting_signature"
        );
        assert_eq!(
            display_status("executing", Some("submitted"), false),
            "submitted"
        );
        assert_eq!(
            display_status("executing", Some("confirmed"), true),
            "confirmed"
        );
        assert_eq!(display_status("executing", Some("failed"), false), "failed");
        // A lapsed signing window means nothing moved: sign again while the request lives.
        assert_eq!(
            display_status("executing", Some("expired"), false),
            "approved"
        );
        assert_eq!(
            display_status("executing", Some("expired"), true),
            "expired"
        );
    }

    #[test]
    fn open_requests_expire_but_closed_ones_keep_their_outcome() {
        assert_eq!(display_status("awaiting_approval", None, true), "expired");
        assert_eq!(display_status("approved", None, true), "expired");
        assert_eq!(display_status("rejected", None, true), "rejected");
        assert_eq!(display_status("cancelled", None, false), "cancelled");
    }

    #[test]
    fn references_are_bounded_plain_text() {
        assert!(valid_reference("INV-2026-114"));
        assert!(valid_reference(""));
        assert!(!valid_reference(&"x".repeat(141)));
        assert!(!valid_reference("line\nbreak"));
        assert!(!valid_reference(" padded"));
    }

    #[test]
    fn actions_are_closed() {
        assert!(serde_json::from_str::<BusinessAction>(
            r#"{"action":"approve","id":"0b4f2c1e-8a7d-4f6e-9c3b-2a1d0e9f8c7b"}"#
        )
        .is_ok());
        assert!(serde_json::from_str::<BusinessAction>(
            r#"{"action":"approve","id":"0b4f2c1e-8a7d-4f6e-9c3b-2a1d0e9f8c7b","as":"owner"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<BusinessAction>(
            r#"{"action":"execute","id":"0b4f2c1e-8a7d-4f6e-9c3b-2a1d0e9f8c7b"}"#
        )
        .is_err());
    }
}
