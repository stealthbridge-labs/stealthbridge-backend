# Security policy

## Scope

This repository holds the Axum API, its BFF authentication, the fee relay and database migrations. StealthBridge runs on **Stellar Testnet with test assets only**. The shielded pool it uses is unaudited and has a single-party trusted setup; see the [privacy model](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md). Never use real funds, mainnet keys, real customer data or production secrets with it.

## Reporting a vulnerability

Do not open a public issue. Use GitHub private vulnerability reporting (**Security → Report a vulnerability**) on this repository, or contact the maintainers privately. Include the affected component, reproduction steps or a test vector, the expected and observed security property, and the impact. Do not include private keys, customer data or exploits against live networks.

## Commitments

- Never hold customer spending or viewing keys, notes, witnesses or proofs.
- Never edit an applied migration; add a forward migration. Migrations are applied manually by the owner, never on deploy. New code must degrade cleanly until its migration is applied.
- Never run tests against the production or preview database (they share one store).
- Mainnet and real-money movement stay off until an audited pool, a multi-party trusted setup, an independent audit and an explicit owner decision.
