# Contributing

Thanks for helping. Read the [roadmap](ROADMAP.md) and the [privacy model](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md) first: StealthBridge is private stablecoin payments on Stellar, and work that does not move a private payment forward is not a priority.

## Checks

Run the full gate before you push; `main` deploys automatically.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
DATABASE_URL=postgres://… cargo test --all-targets --locked   # throwaway Postgres only
python3 scripts/validate_migrations.py && python3 scripts/verify_readonly_openapi.py
for t in scripts/test_*.py; do python3 -m unittest $t; done
```

## Rules

- Never hold customer spending or viewing keys, notes, witnesses or proofs.
- Never edit an applied migration; add a forward migration. Migrations are applied manually by the owner, never on deploy. New code must degrade cleanly until its migration is applied.
- Never run tests against the production or preview database (they share one store).
- One concern per commit, with real tests. A fix for a finding comes with a regression test that fails on the old code where practical.
- Conventional Commits (`feat(scope):`, `fix(scope):`, `security(scope):`), explaining why.
- Never commit secrets, `.env` files, keys, notes, witnesses or customer data.
- Keep error codes stable: append new variants, never renumber.

See also the [Code of Conduct](CODE_OF_CONDUCT.md).
