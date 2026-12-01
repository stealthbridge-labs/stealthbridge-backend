# Roadmap

The live roadmap is the public GitHub Project **[StealthBridge Roadmap](https://github.com/orgs/stealthbridge-labs/projects/1)**. Issues there are the source of truth; this file is only a summary.

- **Phase 1 (now):** private USDC and EURC transfers on Stellar Testnet. Backend: business workspaces, teams, API keys and webhooks ([#56](https://github.com/stealthbridge-labs/stealthbridge-backend/issues/56), done); a note indexer host beyond the ~7-day RPC event window ([#57](https://github.com/stealthbridge-labs/stealthbridge-backend/issues/57)).
- **Phase 1b:** fresh sender through a relayer, so the user's own address does not submit private transfers ([#58](https://github.com/stealthbridge-labs/stealthbridge-backend/issues/58)).
- **Phase 2:** business private payouts with maker-checker approval, batch payouts and auditor disclosure ([#59](https://github.com/stealthbridge-labs/stealthbridge-backend/issues/59)).
- **Phase 3:** fintech platform API with payment endpoints, idempotency and signed payment webhooks ([#60](https://github.com/stealthbridge-labs/stealthbridge-backend/issues/60)).
- **Phase 4:** cash-out through SEP-24 anchors (SDK).
- **Phase 5, before any mainnet:** audited pool, multi-party trusted setup, compliance policy and an explicit owner decision. Until then: Testnet only, no real money.
