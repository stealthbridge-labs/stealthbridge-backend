-- Confidential-payments reset (workspace CLAUDE.md section 5; audit 2026-11-30).
-- Drops tables that served the removed public payment, corridor, settlement,
-- observer, review, draft-vault and custom smart-account features. Their code
-- is gone; the pre-reset state is tagged archive/pre-confidential-reset.
-- Children before parents. IF EXISTS because production has applied only
-- some of the migrations that created them. Applying this needs owner approval.
-- Kept: organizations, members, invitations, login challenges, profiles,
-- beneficiaries, business webhooks and API credentials, and
-- account_smart_account_payment_receipts (OZ relay single-use nonces).

DROP TABLE IF EXISTS business_payment_receipts;
DROP TABLE IF EXISTS business_payment_events;
DROP TABLE IF EXISTS business_payment_decisions;
DROP TABLE IF EXISTS business_payment_requests;

DROP TABLE IF EXISTS payment_events;
DROP TABLE IF EXISTS payment_lifecycle;
DROP TABLE IF EXISTS worker_checkpoints;

DROP TABLE IF EXISTS account_smart_account_payments;
DROP TABLE IF EXISTS account_smart_account_deploy_receipts;
DROP TABLE IF EXISTS account_smart_account_deployments;
DROP TABLE IF EXISTS account_smart_account_receipts;
DROP TABLE IF EXISTS account_smart_accounts;
DROP TABLE IF EXISTS business_invoice_receipts;
DROP TABLE IF EXISTS business_invoices;

DROP TABLE IF EXISTS account_settlement_receipts;
DROP TABLE IF EXISTS account_settlement_outbox;
DROP TABLE IF EXISTS account_settlement_events;
DROP TABLE IF EXISTS account_settlement_lifecycles;

DROP TABLE IF EXISTS customer_payment_instruction_receipts;
DROP TABLE IF EXISTS customer_payment_instruction_events;
DROP TABLE IF EXISTS customer_payment_instructions;
DROP TABLE IF EXISTS customer_ciphertext_draft_receipts;
DROP TABLE IF EXISTS customer_ciphertext_drafts;

DROP TABLE IF EXISTS business_review_records;
DROP TABLE IF EXISTS business_review_requests;

DROP TABLE IF EXISTS stellar_contract_event_journal;
DROP TABLE IF EXISTS stellar_contract_event_cursors;
DROP TABLE IF EXISTS stellar_ledger_observer;

DROP TABLE IF EXISTS settlement_outbox;
DROP TABLE IF EXISTS settlement_transition_log;
DROP TABLE IF EXISTS provider_event_inbox;
DROP TABLE IF EXISTS settlement_intents;
DROP TABLE IF EXISTS corridors;
