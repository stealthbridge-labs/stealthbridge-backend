//! Per-feature readiness: which customer features can actually run on this
//! deployment, derived from the live schema and server configuration.
//!
//! `/ready` and `/v1/diagnostics` answer "is the process healthy". They do not
//! say whether an optional migration was applied or a flag-gated feature is
//! on, so a green `/ready` was being read as "the payment lifecycle is live".
//! This endpoint answers that question per feature, from evidence:
//!
//! * `payment_lifecycle`: the lifecycle tables exist (migration
//!   202611290001), so prepare is idempotent and every status change emits an
//!   outbox event. Without them payments still work, without idempotency.
//! * `account_beneficiaries`: the server flag is on **and** the table exists
//!   (migration 202611200001). Either one alone is not usable.
//! * `business_payments`: the server flag **and** migration 202612010001.
//! * `smart_account_payments`: a relayer key is configured. The key itself is
//!   never read into the response.
//!
//! Private payment rails are compiled out (`PERSONAL_PRIVACY_RAIL_ENABLED`),
//! so they are reported as a constant, never from a flag.
//!
//! The response is public: it names features and states, never tables,
//! environment variable names, keys or counts. Its shape is closed so the
//! SDK can validate it strictly.

use axum::{extract::State, http::header, response::IntoResponse, Json};
use serde::Serialize;
use sqlx::PgPool;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::server::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SchemaFeature {
    /// Schema present; the feature runs with its full guarantees.
    Active,
    /// Database reachable but the optional migration is not applied.
    SchemaMissing,
    /// No database configured, or it did not answer in time.
    DatabaseUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlaggedFeature {
    Active,
    /// Turned off by server configuration; schema state is irrelevant.
    Disabled,
    SchemaMissing,
    DatabaseUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Configured {
    Configured,
    NotConfigured,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Features {
    pub payment_lifecycle: SchemaFeature,
    pub account_beneficiaries: FlaggedFeature,
    /// Maker-checker business payments: flag AND migration 202612010001.
    pub business_payments: FlaggedFeature,
    pub smart_account_payments: Configured,
    /// Always "unavailable": both private rails are NO_GO (ADR-0002, ADR-0008).
    pub private_payments: &'static str,
}

#[derive(Debug, Serialize)]
pub struct FeatureReadiness {
    pub schema_version: u8,
    pub network: &'static str,
    pub observed_at_unix: u64,
    pub features: Features,
}

/// What the probes saw. `None` for a table means the database did not answer.
#[derive(Debug, Clone, Copy)]
pub struct Observed {
    pub lifecycle_tables: Option<bool>,
    pub beneficiaries_table: Option<bool>,
    pub beneficiaries_flag: bool,
    pub business_tables: Option<bool>,
    pub business_flag: bool,
    pub relayer_configured: bool,
}

/// Pure projection, so every combination is unit-tested without a database.
pub fn project(o: Observed) -> Features {
    let schema = |t: Option<bool>| match t {
        Some(true) => SchemaFeature::Active,
        Some(false) => SchemaFeature::SchemaMissing,
        None => SchemaFeature::DatabaseUnavailable,
    };
    let flagged = |flag: bool, t: Option<bool>| {
        if !flag {
            return FlaggedFeature::Disabled;
        }
        match schema(t) {
            SchemaFeature::Active => FlaggedFeature::Active,
            SchemaFeature::SchemaMissing => FlaggedFeature::SchemaMissing,
            SchemaFeature::DatabaseUnavailable => FlaggedFeature::DatabaseUnavailable,
        }
    };
    Features {
        payment_lifecycle: schema(o.lifecycle_tables),
        account_beneficiaries: flagged(o.beneficiaries_flag, o.beneficiaries_table),
        business_payments: flagged(o.business_flag, o.business_tables),
        smart_account_payments: if o.relayer_configured {
            Configured::Configured
        } else {
            Configured::NotConfigured
        },
        private_payments: if crate::oz_relay::PERSONAL_PRIVACY_RAIL_ENABLED {
            // Unreachable while the rail is compiled out; kept so enabling it
            // is a visible, reviewed change to this contract too.
            "review-required"
        } else {
            "unavailable"
        },
    }
}

/// Bounded table probe. Uncached on purpose: a migration applied while the
/// process runs must show up on the next read.
async fn tables_exist(db: &PgPool, sql: &'static str) -> Option<bool> {
    tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, bool>(sql).fetch_one(db),
    )
    .await
    .ok()?
    .ok()
}

/// Probe the schema-backed features. Public so the isolated-database test
/// can check the SQL against real migrations.
pub async fn observe(db: Option<&PgPool>) -> Features {
    let (lifecycle, beneficiaries, business) = match db {
        Some(db) => tokio::join!(
            tables_exist(
                db,
                "SELECT to_regclass('payment_lifecycle') IS NOT NULL
                    AND to_regclass('payment_events') IS NOT NULL
                    AND to_regclass('worker_checkpoints') IS NOT NULL",
            ),
            tables_exist(
                db,
                "SELECT to_regclass('account_beneficiaries') IS NOT NULL"
            ),
            tables_exist(
                db,
                "SELECT to_regclass('business_payment_requests') IS NOT NULL
                    AND to_regclass('business_payment_decisions') IS NOT NULL
                    AND to_regclass('business_payment_events') IS NOT NULL
                    AND to_regclass('business_payment_receipts') IS NOT NULL",
            ),
        ),
        None => (None, None, None),
    };
    project(Observed {
        lifecycle_tables: lifecycle,
        beneficiaries_table: beneficiaries,
        beneficiaries_flag: crate::account_beneficiaries::enabled(),
        business_tables: business,
        business_flag: crate::business_payments::enabled(),
        relayer_configured: crate::smart_account_payments::configured(),
    })
}

pub async fn feature_readiness(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let features = observe(state.db.as_ref()).await;
    let observed_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(FeatureReadiness {
            schema_version: 1,
            network: "testnet",
            observed_at_unix,
            features,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(l: Option<bool>, b: Option<bool>, flag: bool, relayer: bool) -> Observed {
        Observed {
            lifecycle_tables: l,
            beneficiaries_table: b,
            beneficiaries_flag: flag,
            business_tables: b,
            business_flag: flag,
            relayer_configured: relayer,
        }
    }

    #[test]
    fn lifecycle_follows_schema_evidence() {
        assert_eq!(
            project(obs(Some(true), None, false, false)).payment_lifecycle,
            SchemaFeature::Active
        );
        assert_eq!(
            project(obs(Some(false), None, false, false)).payment_lifecycle,
            SchemaFeature::SchemaMissing
        );
        assert_eq!(
            project(obs(None, None, false, false)).payment_lifecycle,
            SchemaFeature::DatabaseUnavailable
        );
    }

    #[test]
    fn beneficiaries_need_flag_and_schema() {
        // The flag alone is not enough: the regression this endpoint exists for.
        assert_eq!(
            project(obs(None, Some(false), true, false)).account_beneficiaries,
            FlaggedFeature::SchemaMissing
        );
        assert_eq!(
            project(obs(None, None, true, false)).account_beneficiaries,
            FlaggedFeature::DatabaseUnavailable
        );
        assert_eq!(
            project(obs(None, Some(true), true, false)).account_beneficiaries,
            FlaggedFeature::Active
        );
        // Schema alone is not enough either.
        assert_eq!(
            project(obs(None, Some(true), false, false)).account_beneficiaries,
            FlaggedFeature::Disabled
        );
    }

    #[test]
    fn private_payments_are_never_reported_available() {
        for l in [None, Some(false), Some(true)] {
            for flag in [false, true] {
                assert_eq!(
                    project(obs(l, Some(true), flag, true)).private_payments,
                    "unavailable"
                );
            }
        }
    }

    #[test]
    fn response_shape_is_closed_and_kebab_cased() {
        let body = serde_json::to_value(FeatureReadiness {
            schema_version: 1,
            network: "testnet",
            observed_at_unix: 1,
            features: project(obs(Some(false), Some(true), true, true)),
        })
        .unwrap();
        let f = body["features"].as_object().unwrap();
        assert_eq!(f.len(), 5);
        assert_eq!(f["business_payments"], "active");
        assert_eq!(f["payment_lifecycle"], "schema-missing");
        assert_eq!(f["account_beneficiaries"], "active");
        assert_eq!(f["smart_account_payments"], "configured");
        assert_eq!(body.as_object().unwrap().len(), 4);
    }
}
