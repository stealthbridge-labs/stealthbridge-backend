-- Business payment requests with maker-checker approval (optional, additive).
--
-- A member with request permission (owner, admin, operator) asks to pay from
-- one of their own deployed passkey smart accounts. The request cannot be
-- bound to a payment until the required number of OTHER members with approve
-- permission (owner, admin, approver) have approved it. Binding happens in
-- the same transaction that creates the payment, and only for the exact
-- source, destination, asset and amount that were approved.
--
-- The requester still signs the payment with their own passkey: approval
-- never moves funds, and StealthBridge never signs for anyone.
-- No organizations, members or requests are seeded.
CREATE TABLE IF NOT EXISTS business_payment_requests (
 organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
 id UUID NOT NULL UNIQUE,
 requested_by VARCHAR(56) NOT NULL CHECK(requested_by ~ '^G[A-Z2-7]{55}$'),
 source_contract VARCHAR(56) NOT NULL CHECK(source_contract ~ '^C[A-Z2-7]{55}$'),
 destination VARCHAR(56) NOT NULL CHECK(destination ~ '^[GC][A-Z2-7]{55}$'),
 asset VARCHAR(69) NOT NULL CHECK(length(asset) BETWEEN 3 AND 69),
 amount_stroops BIGINT NOT NULL CHECK(amount_stroops > 0),
 reference VARCHAR(140) NOT NULL DEFAULT '' CHECK(length(reference) <= 140),
 required_approvals SMALLINT NOT NULL CHECK(required_approvals BETWEEN 1 AND 3),
 status VARCHAR(20) NOT NULL
   CHECK(status IN('awaiting_approval','approved','rejected','cancelled','executing')),
 payment_id UUID UNIQUE REFERENCES account_smart_account_payments(id) ON DELETE RESTRICT,
 created_at_unix BIGINT NOT NULL CHECK(created_at_unix > 0),
 expires_at_unix BIGINT NOT NULL,
 updated_at_unix BIGINT NOT NULL,
 PRIMARY KEY(organization_id, id),
 CONSTRAINT business_payment_window
   CHECK(expires_at_unix > created_at_unix AND expires_at_unix - created_at_unix <= 604800),
 CONSTRAINT business_payment_link CHECK((status = 'executing') = (payment_id IS NOT NULL)),
 CONSTRAINT business_payment_not_self CHECK(destination <> source_contract),
 CONSTRAINT business_payment_requester_membership FOREIGN KEY(organization_id, requested_by)
   REFERENCES organization_members(organization_id, subject) ON DELETE RESTRICT,
 CONSTRAINT business_payment_source_owned FOREIGN KEY(requested_by, source_contract)
   REFERENCES account_smart_account_deployments(account_address, contract_address) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS business_payment_requests_by_org
 ON business_payment_requests(organization_id, created_at_unix DESC, id);

-- One decision per member per request; the primary key makes a second vote impossible.
CREATE TABLE IF NOT EXISTS business_payment_decisions (
 organization_id UUID NOT NULL,
 request_id UUID NOT NULL,
 member VARCHAR(56) NOT NULL CHECK(member ~ '^G[A-Z2-7]{55}$'),
 decision VARCHAR(8) NOT NULL CHECK(decision IN('approve','reject')),
 recorded_at_unix BIGINT NOT NULL CHECK(recorded_at_unix > 0),
 PRIMARY KEY(organization_id, request_id, member),
 FOREIGN KEY(organization_id, request_id)
   REFERENCES business_payment_requests(organization_id, id) ON DELETE RESTRICT,
 FOREIGN KEY(organization_id, member)
   REFERENCES organization_members(organization_id, subject) ON DELETE RESTRICT
);

-- Append-only audit trail of every action on a request.
CREATE TABLE IF NOT EXISTS business_payment_events (
 id UUID PRIMARY KEY,
 organization_id UUID NOT NULL,
 request_id UUID NOT NULL,
 actor VARCHAR(56) NOT NULL CHECK(actor ~ '^G[A-Z2-7]{55}$'),
 action VARCHAR(16) NOT NULL
   CHECK(action IN('requested','approved','rejected','cancelled','executing')),
 payment_id UUID,
 at_unix BIGINT NOT NULL CHECK(at_unix > 0),
 FOREIGN KEY(organization_id, request_id)
   REFERENCES business_payment_requests(organization_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS business_payment_events_by_request
 ON business_payment_events(organization_id, request_id, at_unix);

-- Single-use request nonces (replay protection for signed BFF requests).
CREATE TABLE IF NOT EXISTS business_payment_receipts (
 nonce UUID PRIMARY KEY,
 account_address VARCHAR(56) NOT NULL CHECK(account_address ~ '^G[A-Z2-7]{55}$'),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE business_payment_requests IS
 'Maker-checker payment requests. Approval never moves funds; the requester signs with their own passkey.';
COMMENT ON TABLE business_payment_events IS
 'Append-only audit log; the application role must not update or delete rows.';
