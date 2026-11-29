//! Durable payment observation worker.
//!
//! A long-lived, supervised process (systemd, a container platform or a
//! Vercel Daemon), never a request handler. Each pass it loads unfinished
//! payments, reads their transactions from Stellar RPC, and advances them
//! only from chain evidence through guarded lifecycle transitions (each with
//! one outbox event). It records a checkpoint and heartbeat every pass so an
//! operator can see it is alive. Safe to run more than one copy: every write
//! is conditional on the current status, and events are unique per payment.
use serde_json::json;
use std::{env, time::Duration};
use stealthbridge_backend::{payment_lifecycle, server::AppState, smart_account_payments};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    if env::var("STEALTHBRIDGE_WORKER_MODE").ok().as_deref() != Some("payment-worker") {
        return Err("Explicit STEALTHBRIDGE_WORKER_MODE=payment-worker required".into());
    }
    let interval = env::var("STEALTHBRIDGE_WORKER_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| (1..=300).contains(v))
        .unwrap_or(5);
    let state = AppState::from_env().await?;
    let Some(db) = state.database() else {
        return Err("payment-worker requires PostgreSQL DATABASE_URL".into());
    };
    if !payment_lifecycle::schema_ready(&db).await {
        tracing::warn!("payment lifecycle schema missing: observing without outbox or checkpoints");
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (mut passes, mut total_changed) = (0u64, 0u64);
    tracing::info!(interval, "payment worker started");
    loop {
        let (scanned, changed) = smart_account_payments::observe_once(&state, &db, "worker").await;
        passes += 1;
        total_changed += changed as u64;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1);
        let progress = json!({"passes": passes, "last_scanned": scanned, "last_changed": changed, "total_changed": total_changed});
        if let Err(e) = payment_lifecycle::checkpoint(&db, "payment-worker", &progress, now).await {
            tracing::warn!(error = %e, "checkpoint write failed");
        }
        if changed > 0 {
            tracing::info!(scanned, changed, "payments advanced from chain evidence");
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
    }
    tracing::info!(passes, total_changed, "payment worker stopped");
    Ok(())
}
