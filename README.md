<div align="center"><img src="assets/stealthbridge-logo.svg" alt="StealthBridge" width="560" /></div>

# StealthBridge backend

StealthBridge is open-source financial infrastructure on Stellar for private cross-border stablecoin payments. People and businesses send USDC and EURC without exposing who paid whom or how much on the public ledger, using zero-knowledge proofs and passkey smart accounts.

This Rust (Axum, SQLx) service holds what must live on a server: accounts and profiles, organisations, roles and invitations, saved recipients, recipient and transaction checks against Stellar RPC, a narrowly scoped fee relay for passkey accounts, and (Phase 1) a note and event indexer over public chain data.

It never signs for customers and never receives spending or viewing keys, notes, witnesses or proofs. Private payments are proven and submitted on the customer's device.

Status: **Stellar Testnet only, test assets.** See the [privacy model](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md).

## Run

```bash
export DATABASE_URL=postgres://…          # local or throwaway Postgres
export STELLAR_RPC_URL=https://soroban-testnet.stellar.org
cargo run --bin api-server
cargo run --bin migrate -- --apply        # applies migrations; never on deploy
```

| Variable | Purpose |
| --- | --- |
| `STELLAR_RPC_URL` | Testnet RPC (the service refuses any other network passphrase) |
| `DATABASE_URL` | PostgreSQL; remote connections require TLS |
| `STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET` | Shared secret for BFF-signed account requests (≥ 32 bytes) |
| `STEALTHBRIDGE_RELAYER_SECRET` | Fee-payer key for the scoped relay (optional) |
| `STEALTHBRIDGE_ACCOUNT_BENEFICIARIES_ENABLED`, `STEALTHBRIDGE_TEAM_INVITES_ENABLED` | Feature flags |
| `STEALTHBRIDGE_METRICS_TOKEN`, `STEALTHBRIDGE_RPC_READS_PER_MINUTE` | Operations |

## Check

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
DATABASE_URL=postgres://… cargo test --all-targets --locked   # throwaway database only
python3 scripts/validate_migrations.py && python3 scripts/verify_readonly_openapi.py
for t in scripts/test_*.py; do python3 -m unittest $t; done
```

[Architecture](ARCHITECTURE.md) · [Privacy model](PRIVACY-MODEL.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · MIT [license](LICENSE)
