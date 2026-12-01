# Architecture

One Axum application (`src/server.rs`), deployed to Vercel as a single serverless function (`api/axum.rs`, `vercel.json`), backed by PostgreSQL (Neon) and Stellar Testnet RPC.

Because it is serverless, nothing here runs in the background. Work that must run continuously (the Phase 1 event indexer) needs a persistent host.

## Routes

Public, read-only (documented in `api/openapi.yaml`):

| Route | Answers |
| --- | --- |
| `GET /health` | The process is up |
| `GET /ready` | RPC fresh and database schema current; `database: schema-behind` when any embedded migration is missing |
| `GET /v1/diagnostics`, `GET /v1/diagnostics/features` | Dependency and per-feature readiness (`account_beneficiaries`, `relay`, `private_payments`) |
| `GET /v1/network` | Latest Testnet ledger |
| `GET /v1/wallet/classic-recipient/{address}`, `GET /v1/wallet/recipient/{address}` | Whether a `G…`/`M…` account or a `C…`/`W…` contract exists, never ownership |
| `GET /v1/transactions/{hash}` | Transaction status from RPC, the only source for "confirmed" |

Account routes (called by the frontend BFF, each request HMAC-signed for one account, method, path, body, fresh timestamp and single-use nonce; `src/account_auth.rs`):

`/v1/account/profile`, `/v1/account/directory`, `/v1/account/beneficiaries`, `/v1/account/business-onboarding`, `/v1/account/team-invites`, `/v1/account/organizations/{id}/team`, `/v1/business/webhooks` (with `/test` and `/deliveries`), `/v1/business/api-credentials`, and the relay `POST /v1/account/smart-accounts/oz/relay`.

## Fee relay (`src/oz_relay.rs`)

Pays fees for an OpenZeppelin `stellar-accounts` passkey account and nothing else: account deployment from the pinned WASM, and pool `transact` on the four locked Testnet pools with exactly the authorisation tree the pool demands. It never has admin rights and never signs for users; their passkey signs the authorisation entries. Testnet (and an opt-in local network) only. A customer wallet may not be the sender of an in-pool transfer or withdrawal (`POOL_SENDER_LINKABLE`).

## Database

Migrations live in `migrations/` and are applied only by `cargo run --bin migrate -- --apply`, by the owner, never on deploy. Applied migrations are never edited; changes are forward migrations. `202612020001` drops the tables of features removed in the confidential reset. `/ready` requires every embedded migration, so a database behind its code says so.

## What is not here

Signing, proving, keys, notes and witnesses (customer device, via the SDK). Contract code (upstream, pinned in the contracts repository).
