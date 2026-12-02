# StealthBridge backend roadmap

## Product purpose

StealthBridge is open-source financial infrastructure on Stellar for private cross-border stablecoin payments. It serves individuals, businesses and payment providers through one payment system and a shared TypeScript SDK.

This repository owns the Rust/Axum API, account and organization services, persistence, authorization, public-chain observation, payment workflow state and provider-facing server integrations. It is not a wallet and must not become a custodian of customer spending keys, shielded keys, notes, witnesses or proofs.

The [organization roadmap](https://github.com/stealthbridge-labs/.github/blob/main/ROADMAP.md) is the shared product plan. This file describes the backend's part in that plan.

## Current backend responsibilities

- Verify authenticated, account-scoped requests from the frontend BFF.
- Maintain customer profiles, organization membership, roles and invitation state.
- Enforce tenant isolation and least-privilege business permissions.
- Maintain recipient/beneficiary records without claiming address ownership.
- Expose truthful readiness, capability, network, recipient-presence and transaction-observation APIs.
- Provide a narrowly scoped fee relay for approved OpenZeppelin account operations; the relay is not a customer signing key and has no contract admin authority.
- Provide the persistence and event-observation foundation needed for payment tracking and future provider integrations.

The live `/ready` endpoint reports service/dependency readiness; it does not mean that this service executes customer payments. The API's `payments` field remains `disabled` while customer transaction signing and private-payment submission stay in the client/SDK flow.

## Delivery roadmap

### Phase 1 — Personal private payments on Testnet

- Complete account-scoped reads and persistence required by the personal payment journey.
- Provide a reliable public-event archive/indexer so a device can discover relevant pool events beyond the short RPC event-retention window.
- Store only the minimum metadata needed for account ownership, workflow tracking, idempotency, operational reliability and receipts. Never store decrypted payment contents, shielded keys, notes, witnesses or proofs.
- Expose stable, paginated, authenticated status and history interfaces grounded in observed Stellar state.
- Make dependency and feature readiness accurately reflect the actual database schema, RPC freshness, configured rail and supported operations.
- Test duplicate, delayed, out-of-order and missing chain events, restart recovery and reconciliation exceptions.

### Phase 1b — Seedless onboarding and sponsored operations

- Keep the OpenZeppelin account relay narrowly scoped to the exact verified account deployment and pool authorisation calls.
- Validate network, contract, function, authorisation tree, signer and resource limits on the server before sponsoring a request.
- Keep fee-payer keys server-side, protected and unavailable to ordinary account APIs. The relay never signs for a customer and never gains contract administration rights.
- Support passkey recovery design without receiving passkey secrets or shielded keys.

### After Phase 1 — Reduce sender linkability

- Evaluate a fresh, unlinked transaction sender and sponsored reserve/relayer model.
- Prove that the account is not funded by, or otherwise publicly linked to, the user's normal address before advertising a linkability improvement.
- Do not add a relayer path that silently weakens authorization or changes the payment's privacy properties.

### Phase 2 — Business payments

- Enforce organization roles and payment permissions on the server, not in the frontend.
- Persist maker-checker decisions with actor, role, timestamp, payment intent, immutable decision history and replay protection.
- Prevent a creator from approving their own payment where policy requires separation of duties.
- Support batch lifecycle state, per-item outcomes, reconciliation and controlled auditor disclosure without exposing unrelated customer or payment data.
- Keep business activation, compliance review and payment enablement as separate decisions.

### Phase 3 — Provider and fintech API

- Provide authenticated provider payment-intent and status contracts backed by the same supported payment workflow as the app.
- Support API credential creation, hashing, scoped permissions, rotation and revocation.
- Enforce idempotency, request validation, tenant boundaries, rate limits and stable versioned error responses.
- Deliver signed outbound webhook events with timestamping, replay protection, retries, bounded backoff, delivery history and safe secret rotation.
- Keep OpenAPI, SDK validators and runnable examples synchronized with the actual server routes.

### Phase 4 — Cash-out and payment partners

- Integrate SEP-24/SEP-31 or another selected anchor interface only after a real provider and supported test environment are agreed.
- Model on-chain withdrawal and off-chain fiat payout as separate states with independent evidence.
- Record only the partner metadata required for reconciliation. Do not claim a fiat payout is complete based only on a Stellar transaction.
- Make clear that regulated anchors conduct their own identity checks and see the information required to process a payout.

### Phase 5 — Mainnet readiness

No real-value operation is permitted until the upstream privacy rail, asset/pool arrangements, trusted setup, independent audit, compliance policy, operations and incident response have been reviewed and the owner explicitly authorises release. Readiness must fail closed when a required dependency or schema is missing.

## Backend ownership boundaries

The backend owns identity and membership authority, organization RBAC, persisted workflow state, event indexing of public chain data, webhook delivery, API credential validation and operational readiness.

The backend must not sign customer transactions, hold spending/viewing keys, decrypt notes, receive proof witnesses, claim privacy from encrypted database storage, or infer settlement from a client assertion. On-chain state and verified partner evidence are the source of truth for transaction and payout states.

## Definition of done

A backend feature is complete only when its database migrations, authorization rules, OpenAPI contract, tests, SDK consumer contract and operational behavior agree. Tests must cover tenant isolation, replay/idempotency, negative authorization, unavailable dependencies and recovery after interruption. Production migrations remain a controlled owner operation; tests use isolated databases only.
