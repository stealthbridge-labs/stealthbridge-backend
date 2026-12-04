-- Server-side record of each signed-in browser session, so an account can
-- list its sessions and sign out everywhere. Additive only (new table).
-- The BFF registers a random session id at sign-in and checks it on use;
-- no wallet keys, notes or payment data are stored.
CREATE TABLE IF NOT EXISTS account_sessions (
 id UUID PRIMARY KEY,
 account VARCHAR(56) NOT NULL CHECK(account ~ '^G[A-Z2-7]{55}$'),
 label VARCHAR(64) NOT NULL CHECK(char_length(label) BETWEEN 1 AND 64),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 expires_at TIMESTAMPTZ NOT NULL,
 revoked_at TIMESTAMPTZ,
 CONSTRAINT account_session_lifetime CHECK(expires_at > created_at AND expires_at <= created_at + INTERVAL '1 day')
);
CREATE INDEX IF NOT EXISTS account_sessions_by_account
 ON account_sessions(account, created_at DESC);
