# Synthetic samples

Everything under `samples/` is synthetic. No customer data, real user, real
credential, real host or real session is present. The published demo keys are
for these samples only and must never be used for real packs.

## Inputs

| File | What it simulates |
|---|---|
| `inputs/dsh-ee-audit.json` | A saved dsh-ee `audit.view` response. Sensitive fields (tokens, client strings, detail values, target values) are deliberately present to test that they are not copied. |
| `inputs/dsh-session.jsonl` | A DSH session-format generation 4 log in the current `type/seq/time/data` envelope, with plain JSONL lines. Includes approvals, tool calls/results, a sandbox mode switch, a command/run event, an upload delivery marker, a sandbox denial marker and one user message that the adapter intentionally skips. |
| `inputs/dsh-session-unpaired.jsonl` | A session fixture with missing approval/tool pairs for coverage-gap tests. |
| `inputs/dsh-audit-log.jsonl` | A dsh-audit-log-shaped JSONL fixture with a `prev`/`hash` source chain. Its hash formula is the synthetic `hae-source-chain/v1` fixture format documented in `docs/SPEC.md`. |
| `inputs/host-snapshot.json` | A point-in-time host snapshot with plugin metadata, credential references, upload configuration and sandbox default. |

The DSH session fixture uses format generation 4 and the current event envelope.
The adapter also decodes concatenated Zstandard frames when a source file uses
the default DSH compressed encoding. The dsh-ee fixture is a saved response, not
a live API call. The host snapshot is an operator-supplied snapshot format, not
a DSH_HOME crawler.

## Generated packs and mapping

- `mini-pack/` — a signed pack with all eight event kinds, plus derived
  `ecs.jsonl` and `otel.jsonl`. Generated from `pack.config.json` with the demo
  Ed25519 key.
- `mini-pack-mapping/` — derived mapping outputs (`controls.csv`, `report.html`,
  `map.json`) for the synthetic mini-pack. These are outside the sealed pack and
  are not covered by its seal.
- `negative/` — negative fixtures described in `negative/README.md`.

The expected clean verification is:

```sh
node src/cli.js verify samples/mini-pack --check-sources --source-base samples
node src/cli.js verify samples/mini-pack --key samples/example-keys/ed25519.public.pem
```

The first command re-reads the synthetic sources. The second pins the demo public
key. Without a pinned key, verification falls back to the embedded public key and
warns that signer identity is not established.

## Rebuilding

The generated directories are intentionally not overwritten by the build script.
To rebuild from the inputs and demo keys:

1. Remove the generated directories you intend to regenerate: `mini-pack/`,
   `mini-pack-mapping/`, and the generated fixture directories under
   `negative/` (`broken-chain/`, `changed-source-hash/`, `missing-source/`,
   `missing-events/`). Keep the `.config.json` files and the hand-written inputs.
2. Run `node scripts/build-samples.mjs`.
3. Run `npm test`.

The script also re-chains `inputs/dsh-audit-log.jsonl` deterministically.
