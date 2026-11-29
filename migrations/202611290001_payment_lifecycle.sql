-- Durable payment lifecycle (additive; existing payment rows are untouched).
--
-- account_smart_account_payments stays the execution record: what the
-- customer authorised and what the chain later proved. This migration adds:
--  * payment_lifecycle  - per-payment request identity (idempotency), the
--    ledger at submission (bounds the "not included" decision to the RPC
--    history window), who observed the outcome, settlement and payout as
--    separate states, and links for refunds/compensations (a confirmed
--    Stellar payment is irreversible; a refund is a new linked payment);
--  * payment_events     - transactional outbox, one row per payment and
--    event type, written in the same transaction as the status change;
--  * worker_checkpoints - liveness and progress of long-lived workers.
-- No secrets, keys, signatures or private amounts are stored here.

CREATE TABLE IF NOT EXISTS payment_lifecycle (
 payment_id UUID PRIMARY KEY REFERENCES account_smart_account_payments(id) ON DELETE RESTRICT,
 account_address VARCHAR(56) NOT NULL CHECK(account_address ~ '^G[A-Z2-7]{55}$'),
 idempotency_key VARCHAR(64) CHECK(idempotency_key IS NULL OR idempotency_key ~ '^[A-Za-z0-9_-]{16,64}$'),
 request_digest CHAR(64) NOT NULL CHECK(request_digest ~ '^[0-9a-f]{64}$'),
 kind VARCHAR(16) NOT NULL DEFAULT 'payment' CHECK(kind IN('payment','refund','compensation')),
 related_payment_id UUID REFERENCES account_smart_account_payments(id) ON DELETE RESTRICT,
 submitted_ledger BIGINT CHECK(submitted_ledger IS NULL OR submitted_ledger > 0),
 observed_by VARCHAR(16) CHECK(observed_by IS NULL OR observed_by IN('worker','scheduler','account-read')),
 settled_at_unix BIGINT CHECK(settled_at_unix IS NULL OR settled_at_unix > 0),
 payout_status VARCHAR(24) NOT NULL DEFAULT 'not_applicable'
   CHECK(payout_status IN('not_applicable','awaiting_payout','paid_out','payout_failed')),
 reconciliation VARCHAR(24) NOT NULL DEFAULT 'pending'
   CHECK(reconciliation IN('pending','matched','needs_backfill','mismatch')),
 CHECK((kind = 'payment') = (related_payment_id IS NULL)),
 UNIQUE(account_address, idempotency_key)
);

CREATE TABLE IF NOT EXISTS payment_events (
 id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 payment_id UUID NOT NULL REFERENCES account_smart_account_payments(id) ON DELETE RESTRICT,
 account_address VARCHAR(56) NOT NULL CHECK(account_address ~ '^G[A-Z2-7]{55}$'),
 event_type VARCHAR(48) NOT NULL CHECK(event_type IN(
   'payment.created','payment.submitted','payment.confirmed','payment.failed',
   'payment.expired','payment.reconciliation_required')),
 payload JSONB NOT NULL CHECK(octet_length(payload::text) <= 2048),
 created_at_unix BIGINT NOT NULL CHECK(created_at_unix > 0),
 dispatched_at_unix BIGINT CHECK(dispatched_at_unix IS NULL OR dispatched_at_unix >= created_at_unix),
 UNIQUE(payment_id, event_type)
);
CREATE INDEX IF NOT EXISTS payment_events_undispatched
 ON payment_events(id) WHERE dispatched_at_unix IS NULL;
CREATE INDEX IF NOT EXISTS payment_events_by_account
 ON payment_events(account_address, id DESC);

CREATE TABLE IF NOT EXISTS worker_checkpoints (
 name VARCHAR(48) PRIMARY KEY CHECK(name ~ '^[a-z][a-z0-9-]{2,47}$'),
 progress JSONB NOT NULL CHECK(octet_length(progress::text) <= 1024),
 heartbeat_unix BIGINT NOT NULL CHECK(heartbeat_unix > 0)
);
