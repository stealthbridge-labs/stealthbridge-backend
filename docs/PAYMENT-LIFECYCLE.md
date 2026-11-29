# Payment lifecycle

The durable payment domain for passkey-authorized Stellar payments. Code: `src/payment_lifecycle.rs`, `src/smart_account_payments.rs`, `src/bin/payment-worker.rs`. Schema: `migrations/202611290001_payment_lifecycle.sql`.

## States

| From | To | Cause |
|---|---|---|
| `prepared` | `submitting` | the customer's passkey assertion is accepted for submission |
| `prepared` | `expired` | the authorization's expiry ledger has passed |
| `submitting` | `submitted` | the transaction hash is persisted **before** broadcast |
| `submitting` | `prepared` | nothing was broadcast; safe to retry |
| `submitting` | `failed` / `expired` | the account was rejected, or authorization lapsed before broadcast |
| `submitted` | `confirmed` | RPC `SUCCESS` and the executed envelope matches exactly what was authorized |
| `submitted` | `failed` | RPC `FAILED`, an evidence mismatch, or not included while RPC history still covers the submission |

`confirmed`, `failed` and `expired` are terminal (`payment_lifecycle::allowed`). A confirmed Stellar payment is irreversible, so a refund or compensation is a **new payment** with `kind` and `related_payment_id`, never a status change.

## Settlement is not payout

`payout_status` is `not_applicable` for direct Stellar payments. It can only become `awaiting_payout`, `paid_out` or `payout_failed` through a payout provider integration. None exists yet, so nothing sets it.

## Guarantees

- **Idempotency:** `prepare` accepts `idempotency_key` (16–64 URL-safe characters), scoped to the customer.
  - The same key with the same request returns the same payment and the same challenge (HTTP 200, `replayed: true`).
  - The same key with a different request returns 409 `IDEMPOTENCY_CONFLICT`.
  - A unique index enforces this under concurrency.
- **Exactly-once events:** every transition runs in a database transaction that updates the payment only if it is still in the expected state, and inserts its `payment_events` row there too. Events are unique per payment and type, so concurrent observers cannot emit twice.
- **Evidence, not claims:** status changes come from RPC observations and time, never from a client.
- **Unknown is not failed:** NOT_FOUND after the validity window is treated as "not included" only while RPC's `oldestLedger` still covers `submitted_ledger`. Otherwise the payment stays `submitted`, `reconciliation=needs_backfill`, and one `payment.reconciliation_required` event is emitted.

## The worker

`payment-worker` is a long-lived process: a container, systemd or a Vercel Daemon, **never** a request handler.

```bash
STEALTHBRIDGE_WORKER_MODE=payment-worker DATABASE_URL=... STELLAR_RPC_URL=... \
STEALTHBRIDGE_WORKER_INTERVAL_SECS=5 cargo run --bin payment-worker
```

Each pass observes up to 100 unfinished payments and writes `worker_checkpoints('payment-worker')` with its progress and a heartbeat. It stops cleanly on SIGTERM or SIGINT. Several copies may run at once.

The existing `/internal/payments/reconcile` scheduler endpoint and customer reads use the same guarded transitions (observer `scheduler` / `account-read`).

## Rollout

Migration 202611290001 is optional for readiness. Until an approved operator applies it, production keeps the earlier behaviour: no idempotency, no outbox, no backfill flag. `payment_lifecycle::schema_ready` reports which mode is active.

## Evidence (2026-11-29)

- **Isolated DB** (`tests/payment_lifecycle_db.rs`):
  - guarded transitions, with a confirmation race won exactly once;
  - exactly-once events with public-only payloads;
  - illegal moves out of `confirmed` refused;
  - idempotent replay and conflict, scoped per customer;
  - backfill flagged once;
  - refund link constraint, closed payout set, checkpoint upsert.
- **Local Protocol 30 network** (`tests/payments_local_e2e.rs`): a passkey-authorized payment is prepared, replayed idempotently (same id and challenge), refused on a conflicting reuse, submitted, then observed and confirmed **by the worker**. Events are `created`, `submitted`, `confirmed`, with `observed_by=worker` and `reconciliation=matched`.
