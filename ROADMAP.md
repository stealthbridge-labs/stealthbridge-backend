# Roadmap

StealthBridge answers one question: can a person send a stablecoin across borders on Stellar so that the public ledger does not reveal the sender, the recipient or the amount? Work that does not move toward yes is not a priority. The full plan lives in the workspace `EXECUTION_PLAN.md`; this file is the backend slice.

| Phase | Outcome |
| --- | --- |
| 0 Reset | Off-vision code removed, Testnet privacy rail unblocked (mainnet still NO_GO), docs consolidated, CI green |
| 1 Private transfer on Testnet | Shield, private send, receive, withdraw and receipts with any Stellar wallet, each step with a real Testnet transaction hash |
| 1b Seedless onboarding | OpenZeppelin passkey accounts authorise pool deposits through a narrowly scoped relay |
| 2 Business | Organisations, roles, maker-checker before a private send is proven, batch, auditor disclosure |
| 3 SDK for fintechs | The same code path as the app, with typed errors, docs and examples |
| 4 Cash-out | SEP-24/SEP-31 anchor withdrawal on Testnet |
| 5 Before mainnet | Audited pool, multi-party trusted setup, independent audit, compliance policy, owner decision |

After Phase 1: a fresh, unlinked pool sender so the paying address is no longer public (evaluate OpenZeppelin Relayer channel accounts and sponsored reserves first).

## This repository

- Phase 0: remove off-vision modules; readiness requires every migration; scope the relay's pool allow-list to Testnet (done).
- Phase 1: a note/event indexer that outlives the RPC event window (the upstream bootnode), on a persistent host; recipients rebuilt for shielded addresses.
- Phase 1b: the fee relay sponsors only OZ account deployment and pool transact with its nested SAC transfer.
- Phase 2: organisations, roles and maker-checker approval over private sends; auditor disclosure.
- Phase 3: API credentials and webhooks for fintechs.

Done means a real Testnet transaction hash for each step, reproducible from a clean checkout, with tests.
