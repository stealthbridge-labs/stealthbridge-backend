//! Per-feature readiness: which customer features can actually run on this
//! deployment, derived from the live schema and server configuration.
//!
//! `/ready` and `/v1/diagnostics` answer "is the process healthy". They do not
//! say whether an optional migration was applied or a flag-gated feature is on.
//! This endpoint answers that per feature, from evidence:
//!
//! * `account_beneficiaries`: the server flag is on **and** the table exists
//!   (migration 202611200001). Either one alone is not usable.
//! * `relay`: a fee-sponsoring relayer key is configured. The key itself is
//!   never read into the response.
//! * `private_payments`: `"testnet"` when this deployment serves Stellar
//!   Testnet, where the Personal shielded-pool rail runs with test assets
//!   (privacy lock `release.testnet`). Proving and submission happen on the
//!   customer's device; this is not a server capability. Mainnet is NO_GO and
//!   this service refuses any other network.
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
    pub account_beneficiaries: FlaggedFeature,
    pub relay: Configured,
    /// "testnet" or "unavailable"; never a mainnet claim.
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
    pub beneficiaries_table: Option<bool>,
    pub beneficiaries_flag: bool,
    pub relayer_configured: bool,
    pub testnet: bool,
}

/// Pure projection, so every combination is unit-tested without a database.
pub fn project(o: Observed) -> Features {
    let beneficiaries = if !o.beneficiaries_flag {
        FlaggedFeature::Disabled
    } else {
        match o.beneficiaries_table {
            Some(true) => FlaggedFeature::Active,
            Some(false) => FlaggedFeature::SchemaMissing,
            None => FlaggedFeature::DatabaseUnavailable,
        }
    };
    Features {
        account_beneficiaries: beneficiaries,
        relay: if o.relayer_configured {
            Configured::Configured
        } else {
            Configured::NotConfigured
        },
        private_payments: if o.testnet && crate::oz_relay::personal_rail_enabled_on_testnet() {
            "testnet"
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
pub async fn observe(db: Option<&PgPool>, testnet: bool) -> Features {
    let beneficiaries = match db {
        Some(db) => {
            tables_exist(
                db,
                "SELECT to_regclass('account_beneficiaries') IS NOT NULL",
            )
            .await
        }
        None => None,
    };
    project(Observed {
        beneficiaries_table: beneficiaries,
        beneficiaries_flag: crate::account_beneficiaries::enabled(),
        relayer_configured: crate::oz_relay::relayer_configured(),
        testnet,
    })
}

pub async fn feature_readiness(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // The service is Testnet-only: AppState refuses any other passphrase at startup.
    let features = observe(state.db.as_ref(), true).await;
    let observed_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(FeatureReadiness {
            schema_version: 2,
            network: "testnet",
            observed_at_unix,
            features,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(table: Option<bool>, flag: bool, relayer: bool, testnet: bool) -> Observed {
        Observed {
            beneficiaries_table: table,
            beneficiaries_flag: flag,
            relayer_configured: relayer,
            testnet,
        }
    }

    #[test]
    fn beneficiaries_need_flag_and_schema() {
        assert_eq!(
            project(obs(Some(false), true, false, true)).account_beneficiaries,
            FlaggedFeature::SchemaMissing
        );
        assert_eq!(
            project(obs(None, true, false, true)).account_beneficiaries,
            FlaggedFeature::DatabaseUnavailable
        );
        assert_eq!(
            project(obs(Some(true), true, false, true)).account_beneficiaries,
            FlaggedFeature::Active
        );
        assert_eq!(
            project(obs(Some(true), false, false, true)).account_beneficiaries,
            FlaggedFeature::Disabled
        );
    }

    #[test]
    fn private_payments_are_testnet_only() {
        // Regression (CLAUDE.md section 3): this used to be a constant "unavailable".
        assert_eq!(
            project(obs(None, false, false, true)).private_payments,
            "testnet"
        );
        assert_eq!(
            project(obs(None, false, true, false)).private_payments,
            "unavailable"
        );
    }

    #[test]
    fn response_shape_is_closed_and_kebab_cased() {
        let body = serde_json::to_value(FeatureReadiness {
            schema_version: 2,
            network: "testnet",
            observed_at_unix: 1,
            features: project(obs(Some(true), true, true, true)),
        })
        .unwrap();
        let f = body["features"].as_object().unwrap();
        assert_eq!(f.len(), 3);
        assert_eq!(f["account_beneficiaries"], "active");
        assert_eq!(f["relay"], "configured");
        assert_eq!(f["private_payments"], "testnet");
        assert_eq!(body.as_object().unwrap().len(), 4);
    }
}
