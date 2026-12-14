# Harness Audit Evidence

**v0.1 — public RFC and local CLI preview.** Not published to npm. No design
partner or customer pilot is claimed. The product-preview gate in the design
is not satisfied by synthetic samples alone.

> **Not an audit opinion, certification, or compliance determination.**
> **Not enterprise-ready.** This is a prototype evidence compiler, not a
> finished assurance product.
>
> **Independent and unofficial.** Not affiliated with, sponsored by, or endorsed
> by DeepSeek.

[中文](README.zh.md) · [Format specification](docs/SPEC.md) ·
[Non-claims](docs/NON-CLAIMS.md) · [Zero content](docs/ZERO-CONTENT.md) ·
[Retention](docs/RETENTION.md) · [Mapping](docs/MAPPING.md) ·
[Security](SECURITY.md)

## What it is

Harness Audit Evidence compiles read-only DSH execution material and dsh-ee
control-plane audit material into an offline-verifiable evidence pack:

- normalized metadata/digest events from DSH session JSONL, a saved dsh-ee
  `audit.view` response, a dsh-audit-log-shaped JSONL source and a host snapshot;
- a SHA-256 hash chain and Merkle root, a manifest bound to artifacts, and an
  optional local Ed25519 or HMAC-SHA-256 signature;
- zero-content-by-default ingestion and an optional `redact` operation that
  produces a new, re-chained, re-signed pack;
- ECS-style and OTLP-style derived exports;
- evidence-coverage mapping templates for MLPS 2.0 Level 3 (等保 2.0 三级),
  ISO/IEC 27001:2022 and SOC 2 Trust Services Criteria — mapping only.

It is an evidence compiler, not a new host logging agent. It does not rewrite
the dsh-ee control plane and does not require a dsh-ee maintainer role. The
sources stay read-only; any gap is declared rather than inferred.

## What it is not

- Not an audit opinion, legal opinion, certification, attestation or compliance
  determination. It cannot say that a framework requirement is met.
- Not an enterprise-ready service; no design partner or customer pilot is
  claimed. The public-preview gate is not met.
- Not a SIEM, DLP, WORM store, backup product, KMS/TSA or endpoint agent.
- Not a complete host audit: dsh-ee audit covers the control plane, and DSH
  session logs do not contain every host action.
- Not proof that source records are complete or truthful. It chains and
  re-computes what the read-only sources contain.
- Not a guarantee of signer identity or non-repudiation. A local signature only
  shows key possession at signing time.

See [docs/NON-CLAIMS.md](docs/NON-CLAIMS.md) for the full list.

## Supported sources and current boundaries

| Source | v0.1 input | Notes |
|---|---|---|
| dsh-ee control-plane audit | A saved JSON response in the documented `GET /api/admin/audit` shape (`{"logs": [...]}` or an array) | Read-only; requires an account/token with `audit.view` only when an operator exports it. This preview does **not** implement live HTTP pagination, token handling or database access. IP, client, token id, target and detail values are not copied; digest-only for target/detail. |
| DSH session log | Format generation 4 JSONL, plain or concatenated Zstandard frames; current `type/seq/time/data` envelope | Rejects unsupported generations instead of guessing. Only audit-oriented event types are normalized; other event types are counted as coverage gaps. Older generations must be migrated by DSH first. |
| dsh-audit-log | JSONL with a `prev`/`hash` source chain and `detailHash`; the synthetic fixture format is documented in the spec | Source chain is verified before import. Confirm the production dsh-audit-log hash algorithm against the chosen release before connecting a real log. `.state.json` anchors/trim are not handled. |
| Host snapshot | Operator-supplied JSON with `captured_at`, `plugins`, `credentials`, `upload` and `sandbox` | Point-in-time observations only; no DSH_HOME crawler and no previous-snapshot diff. Not proof of installation or credential use. |

Not implemented in this preview: os-trace, approval-ledger, dsh-observe, live
dsh-ee fetching, OTLP/SIEM push, IdP/MFA evidence, remote KMS/TSA, DLP, WORM,
object lock, daily retention segments and tombstones. See
[docs/RETENTION.md](docs/RETENTION.md).

## Zero content by default

The only ingest mode is zero content. Prompt text, user/assistant messages, tool
arguments and results, command text, approval reason text, credential values,
dsh-ee `detail`/target values, dsh-ee IP/client strings and DSH session-header
`cwd`/`agentPreset` are never copied. Metadata is copied; where a content digest
helps, only a SHA-256 digest is kept.

This is a best-effort metadata policy, not a data-loss-prevention product.
Metadata and low-entropy hashes can still be sensitive. See
[docs/ZERO-CONTENT.md](docs/ZERO-CONTENT.md).

## Verification boundary

`hae verify` checks the manifest and its binding to the seal, the exact artifact
hashes and sizes, the evidence schema, sequence/prev/hash chain and Merkle root,
redaction/coverage counts, the seal signature, and optionally the source files
and per-record source hashes (`--check-sources`).

What a green result means:

- the pack's records still match the chain `hae pack`/`hae redact` produced;
- the artifacts still match the manifest;
- when a key is supplied or pinned, the seal signature is valid for that key.

What it does not mean:

- the source systems recorded everything, or recorded it truthfully;
- the pack is authentic if you only use its embedded public key — pin a public
  key (`--key`) or fingerprint (`--fingerprint`) for signer identity;
- a whole-pack deletion or a replacement pack signed by another key cannot
  happen. Pin keys or keep seals/anchors outside the pack;
- redacted metadata is free of personal data.

Tampering is a normal verify outcome: exit 1 with `firstBad`. An unsigned pack
fails by default; `--allow-unsigned` is a debugging aid. A missing HMAC key exits
2.

## Quick start

From this checkout:

```sh
# Verify the synthetic sample and re-read its source files.
node src/cli.js verify samples/mini-pack --check-sources --source-base samples

# Produce a derived mapping report outside the sealed pack.
node src/cli.js map --pack samples/mini-pack --standard ens-l3 --out /tmp/hae-map

# Create a local workspace with a fresh Ed25519 key, config and default policy.
node src/cli.js init demo

# Add read-only sources to demo/hae.config.json, then pack to a new directory.
# (You can also pass sources on the command line; --source replaces configured sources.)
node src/cli.js pack --config demo/hae.config.json \
  --source dsh-session=samples/inputs/dsh-session.jsonl \
  --out demo/pack

node src/cli.js verify demo/pack --json
node src/cli.js redact demo/pack --out demo/pack-redacted --config demo/hae.config.json
node src/cli.js map --pack demo/pack-redacted --standard soc2 --out demo/map --config demo/hae.config.json
```

The package also exposes a `hae` bin for local linking. The CLI options are:

| Command | Purpose |
|---|---|
| `hae init [dir] [--key-type ed25519|hmac-sha256]` | Create config, default policy and a fresh local key. Refuses to overwrite an initialized directory. |
| `hae pack` | Normalize sources, build the chain and seal, sign and write a new pack. Supports `--config`, `--source`, `--from`, `--to`, `--out`, `--ecs`, `--otel`, `--key`, `--no-sign`, `--allow-missing-source`, `--id`, `--now`, `--retention-days`. |
| `hae verify <pack>` | Offline verification; `--json`, `--key`, `--config`, `--fingerprint`, `--allow-unsigned`, `--check-sources`, `--source-base`. |
| `hae redact <pack> --out <new>` | Apply a policy to a new derived pack, re-chain and re-sign. Supports `--policy <id|file>`, `--key`, `--config`, `--id`, `--now`. The target must not exist. |
| `hae map --pack <pack>` | Write `controls.csv`, `report.html` and `map.json` to a separate output directory. `--standard ens-l3|iso27001|soc2` or `--template <file>`. |

Exit codes for verify/map: `0` ok, `1` integrity failure, `2` usage or
unverifiable.

The default signing algorithm is Ed25519. `init --key-type hmac-sha256` creates a
shared-key workspace; verification needs `--key` or `--config`. External keys are
used with `--key <file>`.

The text files under `samples/example-keys/` are **published demo keys** for the
synthetic samples. They are not secrets and must never be used for real packs.

## Pack contents

A sealed pack contains `manifest.json`, `evidence.jsonl`, `seal.json`,
`redaction.json`, `coverage.json` and optional `ecs.jsonl`/`otel.jsonl`.
Mapping reports are outside the pack. `hae redact` never edits the original pack;
the derived pack carries `derived_from` hashes of the original manifest, seal,
evidence and chain head. See [docs/SPEC.md](docs/SPEC.md) for fields, hash inputs,
sources, export mapping and verification rules.

## Export and control mapping

- `--ecs`/`--otel` add derived artifacts sealed by the manifest. ECS category
  mapping is approximate; validate against the target ECS release. There is no
  network push in v0.1 and DSH's optional OTel uploader is not treated as an
  evidence source.
- `hae map` emits evidence-coverage labels only (`satisfied`, `partial`,
  `not-covered`) with explicit caveats. Mapping text is original and
  CC-BY-4.0; standard/control identifiers and short paraphrases only. It does not
  issue compliance conclusions. See [docs/MAPPING.md](docs/MAPPING.md).

## Retention

`retention_days` is recorded in the manifest, and truncation/editing is reported
as a verification failure through the seal. Daily segments, tombstones and
external anchors are specified but not implemented in v0.1. There is no WORM,
backup or automatic deletion. See [docs/RETENTION.md](docs/RETENTION.md).

## Project status and non-release

This is a public RFC/CLI preview. No npm publication is made and no customer
pilot is claimed. The design's product-preview gate
(design partner/LOI, read-only `audit.view` account, lab validation with real
DSH/dsh-ee sources, privacy/license/security review) is not satisfied by
synthetic samples alone.

Plugin Evidence Exchange covers pre-install plugin evidence; this project covers
post-run execution evidence. They are separate projects and do not duplicate each
other.

## Testing

```sh
npm test
```

Tests use temporary directories and synthetic data only. They cover pack and
verify, chain/order/signature tamper detection, source re-reads, missing
sources/events, HMAC and unsigned packs, Ed25519 key pinning, redaction,
mapping, compressed session decoding and CLI exit codes.

## License

Code, CLI, library and tests: Apache-2.0 (`LICENSE`). Schemas, mapping templates,
documentation and synthetic sample data: CC-BY-4.0 (`LICENSE-DATA`). Standard
and control citations are identifiers and short original paraphrases, not
standard text.

## Security reporting

Do not include real evidence, prompts, tool results, credentials or keys in a
report. Use the repository's private vulnerability reporting entry point. See
[SECURITY.md](SECURITY.md).
