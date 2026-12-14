# Negative fixtures

All fixtures here are synthetic. They exist to make verification failures and
coverage gaps reproducible without real evidence.

| Fixture | Expected behavior |
|---|---|
| `broken-chain/` | Copy of the synthetic mini-pack with the second evidence record's `prev` field changed and no re-seal. `verify` exits 1 with `firstBad` at record index 1 (`prev-mismatch`); artifact hashes also fail. |
| `changed-source-hash/` | Copy of the mini-pack with `manifest.sources[0].sha256` changed and no re-seal. `verify` exits 1 with `manifest-sha-mismatch`. |
| `missing-source/` | Pack built with `--allow-missing-source` from `missing-source.config.json`; the configured `missing-source.json` is absent. The pack verifies as a self-consistent pack, but coverage records `source-missing` and the manifest source entry has `status: "missing"`, `records: 0`, `sha256: null`. |
| `missing-events/` | Pack built from `missing-events.config.json` (using `dsh-session-unpaired.jsonl`). The pack verifies, and coverage records `approval-without-decision`, `approval-decision-without-ask` and `tool-call-without-result`; no missing event is fabricated. |

`broken-chain/` and `changed-source-hash/` are intentionally tampered after
signing. Their outputs are expected to fail verification; do not "fix" them by
re-signing.

```sh
node src/cli.js verify samples/negative/broken-chain --json
node src/cli.js verify samples/negative/changed-source-hash --json
node src/cli.js verify samples/negative/missing-source --json
node src/cli.js verify samples/negative/missing-events --json
```

The two `missing-*` configs are kept so the fixtures can be rebuilt; the missing
source file is intentionally absent.
