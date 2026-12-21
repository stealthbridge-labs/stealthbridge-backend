-- One device at a time pays an approved payout (review L4). The claim is a
-- random value the paying device keeps; it expires on its own.
CREATE TABLE IF NOT EXISTS business_payout_claims (
 organization_id UUID NOT NULL,
 payout_id UUID NOT NULL,
 claim CHAR(64) NOT NULL CHECK(claim ~ '^[0-9a-f]{64}$'),
 paying_until_unix BIGINT NOT NULL,
 PRIMARY KEY(organization_id, payout_id),
 FOREIGN KEY(organization_id, payout_id) REFERENCES business_payouts(organization_id, id) ON DELETE CASCADE
);
