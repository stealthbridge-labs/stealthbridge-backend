-- Hidden-sender relay (#58): channel leases and signed jobs. Additive.
-- Rows hold day-keyed HMACs of the account and IP, never the address, and
-- jobs are deleted after two days by the relay itself.
CREATE TABLE IF NOT EXISTS private_relay_leases (
    channel TEXT PRIMARY KEY,
    lease_token TEXT NOT NULL,
    session_hash TEXT NOT NULL,
    leased_until TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS private_relay_jobs (
    id BIGSERIAL PRIMARY KEY,
    session_hash TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    channel TEXT NOT NULL,
    tx_hash TEXT NOT NULL,
    fee BIGINT NOT NULL CHECK (fee >= 0),
    status TEXT NOT NULL CHECK (status IN ('signed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (session_hash, idempotency_key)
);

CREATE INDEX IF NOT EXISTS private_relay_jobs_created_idx ON private_relay_jobs (created_at);
CREATE INDEX IF NOT EXISTS private_relay_jobs_session_idx ON private_relay_jobs (session_hash, created_at);
CREATE INDEX IF NOT EXISTS private_relay_jobs_ip_idx ON private_relay_jobs (ip_hash, created_at);
