-- Business workspace: team changes, invitation links and webhook deliveries.
-- Additive only (new tables). Code degrades with 503 on the routes that need
-- these tables until this migration is applied. No rows are seeded.

-- Role changes and removals by an owner or admin. The id is the signed
-- request nonce, so a replayed request cannot apply twice; the rows are the
-- organisation's audit trail of team changes.
CREATE TABLE IF NOT EXISTS organization_member_events (
 id UUID PRIMARY KEY,
 organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
 actor VARCHAR(56) NOT NULL CHECK(actor ~ '^G[A-Z2-7]{55}$'),
 subject VARCHAR(56) NOT NULL CHECK(subject ~ '^G[A-Z2-7]{55}$'),
 action VARCHAR(16) NOT NULL CHECK(action IN('role_changed','removed')),
 from_role VARCHAR(16) NOT NULL CHECK(from_role IN('owner','admin','operator','approver','viewer')),
 to_role VARCHAR(16) CHECK(to_role IS NULL OR to_role IN('owner','admin','operator','approver','viewer')),
 recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 CONSTRAINT member_event_shape CHECK((action = 'removed') = (to_role IS NULL))
);
CREATE INDEX IF NOT EXISTS organization_member_events_by_org
 ON organization_member_events(organization_id, recorded_at DESC);

-- Single-use viewer invitation links. Only the SHA-256 of the link token is
-- stored; the token is shown once to the owner or admin who created it.
CREATE TABLE IF NOT EXISTS organization_invite_links (
 id UUID PRIMARY KEY,
 organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
 token_sha256 CHAR(64) NOT NULL UNIQUE CHECK(token_sha256 ~ '^[a-f0-9]{64}$'),
 created_by VARCHAR(56) NOT NULL CHECK(created_by ~ '^G[A-Z2-7]{55}$'),
 role VARCHAR(16) NOT NULL DEFAULT 'viewer' CHECK(role = 'viewer'),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 expires_at TIMESTAMPTZ NOT NULL,
 accepted_by VARCHAR(56) CHECK(accepted_by IS NULL OR accepted_by ~ '^G[A-Z2-7]{55}$'),
 accepted_at TIMESTAMPTZ,
 revoked_at TIMESTAMPTZ,
 CONSTRAINT invite_link_lifetime CHECK(expires_at > created_at AND expires_at <= created_at + INTERVAL '7 days'),
 CONSTRAINT invite_link_acceptance CHECK((accepted_by IS NULL) = (accepted_at IS NULL)),
 CONSTRAINT invite_link_not_self CHECK(accepted_by IS NULL OR accepted_by <> created_by),
 CONSTRAINT invite_link_single_terminal_state CHECK(accepted_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX IF NOT EXISTS organization_invite_links_by_org
 ON organization_invite_links(organization_id, created_at DESC);

-- One row per webhook delivery attempt. Payloads are not stored.
CREATE TABLE IF NOT EXISTS business_webhook_deliveries (
 id UUID PRIMARY KEY,
 organization_id UUID NOT NULL,
 webhook_id UUID NOT NULL,
 event_id UUID NOT NULL,
 event_type VARCHAR(48) NOT NULL CHECK(event_type ~ '^[a-z_]+\.[a-z_]+$'),
 status VARCHAR(16) NOT NULL CHECK(status IN('delivered','failed')),
 http_status SMALLINT CHECK(http_status IS NULL OR http_status BETWEEN 100 AND 599),
 failure VARCHAR(32) CHECK(failure IS NULL OR failure ~ '^[a-z_]+$'),
 duration_ms INTEGER NOT NULL CHECK(duration_ms >= 0),
 attempted_at_unix BIGINT NOT NULL CHECK(attempted_at_unix > 0),
 CONSTRAINT webhook_delivery_outcome CHECK((status = 'delivered') = (failure IS NULL)),
 FOREIGN KEY(organization_id, webhook_id) REFERENCES business_webhooks(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS business_webhook_deliveries_by_hook
 ON business_webhook_deliveries(organization_id, webhook_id, attempted_at_unix DESC);
