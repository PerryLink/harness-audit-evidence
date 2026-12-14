# Harness Audit Evidence 0.1 — format and CLI specification

Status: RFC and local CLI preview. It is not an audit opinion, certification,
legal advice or compliance determination. It does not rewrite the dsh-ee
control plane, and it does not make a live network connection by default.

The long name is **Harness Audit Evidence**. The package bin is `hae` for short
commands; `hae/v1` and `hae-source-chain/v1` are hash-domain labels.

## 1. Pack layout

A sealed pack directory contains:

```text
pack/
  manifest.json      sealed by the seal; source inventory and artifact hashes
  evidence.jsonl     authoritative normalized events, one canonical JSON per line
  seal.json          counts, chain head, Merkle root, manifest hash and optional signature
  redaction.json     policy receipt and counts; never removed values
  coverage.json      sources, kinds, derived confidence, gaps and limitations
  ecs.jsonl          optional derived ECS-style export
  otel.jsonl         optional derived OTLP-style LogRecord export
```

`manifest.json` also lists every derived artifact in `artifacts` with its SHA-256
and byte length. A fresh pack has `derived_from: null`; a redacted pack has a
`derived_from` object with the source pack's identity and hashes.

Mapping outputs (`controls.csv`, `report.html`, `map.json`) are written to a
separate directory. They are derived reports and are not part of the sealed
evidence. The pack directory is never modified by `hae map`.

## 2. Normalized events

`evidence.jsonl` contains one event object per line in chain order. A fresh pack
uses the fields below; optional fields are omitted when the source does not
provide them. See `schema/evidence-0.1.schema.json`.

| Field | Meaning |
|---|---|
| `v` | `"0.1"` |
| `seq` | 1-based position in the pack chain |
| `ts` | source event time, normalized to UTC ISO-8601 |
| `observed_at` | time the pack was generated |
| `source` | `dsh-session`, `dsh-ee`, `dsh-audit-log` or `host-snapshot` |
| `source_ref` | path (unless redacted), line or pointer, and SHA-256 of the raw source row/element |
| `source_seq` | source event sequence or source id when the source provides an integer one |
| `kind` | `session`, `approval`, `tool`, `sandbox`, `plugin`, `credential`, `upload` or `config` |
| `action` | normalized action name, for example `approval.decided` |
| `outcome` | source outcome, for example `allowed-once`, `rejected`, `failed` |
| `actor` | `{id?, name?, via?}` where `via` is `web`, `token`, `agent` or `system` |
| `session_id` | session identity when available |
| `tool` | `{name?, call_id?}` |
| `approval` | `{asked_id?, policy?}` |
| `sandbox` | `{mode?, denied?, confidence?}`; `confidence` is `native` or `derived` |
| `plugin` | `{name?, version?, digest?}` |
| `credential` | `{ref?, provider?}` (references only; never values) |
| `upload` | `{channel?, host?, through_seq?, enabled?, otel_mode?}` |
| `command` | `{name?, source?, command_id?, shell?, exit_code?}` metadata |
| `detail_sha256` | SHA-256 of excluded content (approval reason, tool arguments/result, command arguments, etc.) |
| `target_sha256` | SHA-256 of an excluded target value from dsh-ee |
| `labels` | source/data classification labels |
| `redactions` | ingest or redaction policy markers |
| `prev` | previous event hash or `null` for the genesis event |
| `hash` | `sha256:` event hash |

All sources are parsed read-only. Prompt text, user/assistant message content,
tool arguments/results, command arguments, dsh-ee detail values, credential
values, dsh-ee IP/client strings and session-header cwd/agentPreset fields are
not copied. Where a content digest is useful, the SHA-256 of the content is
stored instead.

### Canonicalization

`JCS` here means deterministic JSON with object keys sorted by UTF-16 code
units, no whitespace, and standard JSON string/number encoding for the value
types used by the format (RFC 8785-compatible for null, booleans, strings,
finite numbers, arrays and plain objects). Undefined object properties are
omitted.

### Hash chain

```text
hash = SHA-256("hae/v1\n" + prev + "\n" + JCS(record without its hash))
```

The genesis record has `prev: null`, rendered as the four characters `null` in
the hash input. `seq` starts at 1 and increases by one in file order. The seal's
`chain_head` is the hash of the last record. The Merkle root is computed over
record hashes in chain order: leaves are the hex digests, an odd level
duplicates its last node, and each parent is SHA-256(hex(left) ++ hex(right)).
A single-record root equals that record's hash; an empty set hashes the empty
string.

`record.source_ref.sha256` identifies the source row/element that produced the
event. For JSONL sources it is the SHA-256 of the raw line (without the line
terminator); for JSON sources it is the SHA-256 of the canonicalized element.
`source_ref.line`/`pointer` locates it. A derived `sandbox.denied` record keeps
the source reference of the tool/result row it was derived from.

## 3. Manifest, seal and signature

### Seal

`seal.json` contains `schema_version`, `pack_id`, `record_count`, `chain_head`,
`merkle_root`, `manifest_sha256` and `created_at`. The seal signature signs this
canonical payload:

```json
{
  "pack_id": "...",
  "schema_version": "0.1",
  "record_count": 33,
  "chain_head": "sha256:...",
  "manifest_sha256": "sha256:...",
  "created_at": "2026-12-14T00:00:00.000Z"
}
```

The signature object records the algorithm (`ed25519` or `hmac-sha256`), key id,
key fingerprint, the exact signed-field list, a digest of the canonical payload
and the signature value. The digest and field list are checked before the
signature.

`manifest.signer` records the same signer metadata and, for Ed25519, the public
key. `identity_established` is always `false`: the format does not assert that a
key belongs to a particular person or organization.

A signature shows that the key holder signed the pack at signing time. It does
not prove non-repudiation, identify the signer or prove source completeness. An
embedded public key only lets the verifier test self-consistency. Pin a public
key with `--key` or a fingerprint with `--fingerprint` when signer identity
matters.

### Manifest

`manifest.json` records:

- `schema_version`, `pack_id`, `generated_at` and tool name/version;
- `policy`: `content: "none"`, `zero_content: true`, a content statement,
  `redaction_policy`, `retention_days` and `network: "offline"`;
- `signer` (or `null` for an unsigned debug pack);
- `sources`: type, path (unless redacted), SHA-256 of the source file, range,
  event count, source chain head, raw source-record count, status, source-chain
  status and source encoding (`utf8` or `zstd`);
- `artifacts`: SHA-256 and byte length for each derived pack file;
- `derived_from`: `null` for a fresh pack, or the source pack's id, hashes,
  chain head and record count for a derived pack.

The seal's `manifest_sha256` covers the exact manifest bytes, so changing a
source hash or any manifest field is detected without a new signature.

## 4. Sources and adapters

### dsh-ee audit response

The adapter accepts a saved JSON response in the documented
`GET /api/admin/audit` shape: a `{"logs": [...]}` object or an array of log
records. Expected fields include `id`, `actor_id`, `actor_name`, `action`,
`target`, `detail`, `ip`, `via`, `token_id`, `client` and `created_at`.

- Only the control-plane read model is consumed. This preview does not connect to
  a database, call the API or handle tokens.
- The operational requirement is an account/token with read-only `audit.view`
  permission and no super-user or management scope. That permission setup is
  outside this package.
- `action` is mapped to a kind by documented prefixes (`auth.` → session,
  `review.` → approval, `connection.credential_*` → credential,
  `data.upload` → upload, `package.` → plugin, settings/user/role/token →
  config). Unrecognized actions are recorded as `config` and listed in coverage
  (`unmapped_actions`); they are not dropped.
- `detail` and `target` values are not copied. Only their SHA-256 digests are
  stored. IP address, client string and token id are not copied.
- An integer `id` is kept as `source_seq` for cursor traceability.

### DSH session JSONL

The adapter supports format generation 4. A physical file may be plain JSONL or
the default concatenation of checksummed Zstandard frames. It is read-only;
plain content is used internally for line references but is never emitted.
`manifest.sources[].sha256` remains the hash of the original file bytes. For
compressed input, `source_ref.line` refers to the decoded logical JSONL line.

The current header line is `{"type":"session","version":4,"id":...,"createdAt":
...}`. The header is normalized as a `session.header` record with kind `session`;
the coverage file records its line, version and session id. Event lines use the
`type` / `seq` / `time` / `data` envelope. Numeric epoch-millisecond times are
accepted and converted to UTC. The preview rejects missing headers and session
format versions other than 4 instead of guessing at historical encodings.

Supported event mappings:

| DSH event | normalized kind | normalized action | Notes |
|---|---|---|---|
| `approval/asked` | approval | `approval.asked` | data `id`/`toolName`/`callId`/`reason`; reason hashed |
| `approval/decided` | approval | `approval.decided` | data `id`/`outcome` |
| `approval/policy` | approval | `approval.policy` | data `policy` |
| `tool/call` | tool | `tool.call` | data `name`/`callId`; arguments hashed |
| `tool/result` | tool | `tool.result` | tool call id comes from `message.toolCallId`; result content hashed |
| `sandbox/mode` | sandbox | `sandbox.mode` | native confidence |
| `command/run` | tool | `command.run` | name/source/command id metadata; args hashed |
| `session-log-deepseek/delivery-accepted` | upload | `upload.delivery-accepted` | channel fixed by event type; `throughSeq` kept |

Other event types (for example `user/message`) are counted in coverage under
`skipped_event_types` and are not copied. They are not inferred into other
events. Approval and tool pairing is checked after any `--from`/`--to` filter;
unpaired records are reported as coverage gaps and missing events are never
fabricated.

A tool/result text block containing
`[sandbox: file access denied under <mode> mode]` produces an additional
`sandbox.denied` record with `confidence: "derived"`. This is a text-derived
signal, not a dedicated denial event; it cannot prove enforcement.

### dsh-audit-log

The adapter accepts JSONL rows with `ts`, `kind`, `action` (and optional actor,
session, tool, approval, sandbox, upload, labels and `detailHash`) plus a source
chain with `prev` and `hash`. The source chain is read-only and verified before
import. The synthetic fixture format uses:

```text
source_hash = SHA-256("hae-source-chain/v1\n" + prev + "\n" + JCS(source record without hash))
```

This is the documented synthetic v1 fixture format. Confirm the real
dsh-audit-log hash algorithm against the selected release before connecting a
real log. The `.state.json` anchor/trim records and anchor enforcement are not
implemented in this preview. `detail` content and target values are never
copied; only digests are retained. Content that the source records only as a
digest stays a digest.

### Host snapshot

A host snapshot is a JSON object with `captured_at` and optional `plugins`
(`name`/`version`/`digest`), `credentials` (`ref`/`provider`), `upload`
(`channels` and/or `otel_mode`) and `sandbox` (`default_mode`). It becomes
point-in-time `plugin.present`, `credential.ref`, `upload.config` and
`sandbox.policy` records. v0.1 does not crawl a DSH_HOME directory, does not
read credential values and does not compute a previous-snapshot diff. The file is
an operator-supplied snapshot; point-in-time observations must not be described
as installation or credential-use events.

### Source gaps

Missing configured source files fail `pack` by default. With
`--allow-missing-source`, the file is recorded as a coverage gap and no records
are fabricated for it. Source-chain failures and malformed input fail the
command. Source-file hashes and per-record source hashes can be re-checked with
`hae verify --check-sources --source-base <dir>`; this requires the source files
to still be available.

## 5. Zero content and redaction

The only ingest mode is zero content: metadata, status fields and SHA-256
digests. There is no flag that turns content collection on. See
`docs/ZERO-CONTENT.md`.

`hae redact` reads a verified pack and writes a **new** pack to a path that must
not exist. It applies a policy to record fields and to `sources[].path` metadata,
recomputes the whole chain, computes new source-level chain heads, writes a new
manifest and seal, and signs with the supplied key. The source pack is never
modified and its signature is never reused. `manifest.derived_from` and
`redaction.json.derived_from` retain hashes (not paths) of the source pack.

Policy shape:

```json
{
  "id": "default",
  "description": "...",
  "rules": [
    { "scope": "record", "field": "actor.name", "action": "remove" },
    { "scope": "record", "field": "actor.id", "action": "hash" },
    { "scope": "manifest", "field": "sources[].path", "action": "remove" }
  ]
}
```

- `scope` is `record`, `manifest` or `coverage`.
- `action` is `remove` or `hash`. The hash action is a salted HMAC-SHA-256
  pseudonym; the random per-pack salt is stored in `redaction.json`.
- Only `sources[].path` and `sources[].source_chain` are allowed for manifest
  rules and only `sources[].path` for coverage rules.
- Record fields needed for the chain, schema and verification (`v`, `seq`, `ts`,
  `observed_at`, `source`, `kind`, `action`, `prev`, `hash`, `labels`,
  `redactions`, `source_ref` and `source_ref.sha256`) are protected.
- Every record gets a `policy:<id>` redaction marker in a derived pack.

The receipt records rule counts, labels and totals but not removed values. The
source pack still exists after redaction; deleting it is a separate retention
decision and is not performed by this tool.

## 6. Verification

`hae verify <pack> [--json]` checks, in order:

1. manifest JSON, required fields and policy statements;
2. seal JSON, manifest byte hash, pack-id/schema/time consistency;
3. evidence line count, schema, sequence/prev/hash chain and Merkle root;
4. artifact hashes/sizes for every artifact listed in the manifest;
5. redaction receipt counts and coverage counts/kind totals;
6. source counts and source chain heads when the manifest still has paths;
7. seal signature (Ed25519 or HMAC), using a supplied key, the configured key or
   the embedded public key; a fingerprint pin can be supplied;
8. optionally with `--check-sources`, the source files and per-record
   `source_ref` hashes.

Tampering is a normal result: the command reports `firstBad` at the first
record-level problem and exits with code 1. Usage/IO problems or a missing HMAC
key exit with code 2. An unsigned pack fails by default; `--allow-unsigned` is
for debugging and does not make it signed. `--json` returns the same result
object used by the CLI.

Exit codes: 0 = ok, 1 = integrity failure, 2 = usage/IO/unverifiable.

## 7. Derived exports

`hae pack --ecs` writes `ecs.jsonl`; `--otel` writes `otel.jsonl`. Both are
derived from the same zero-content records.

- ECS mapping is approximate: `ts → @timestamp`, `kind/action/outcome →
  event.category/action/outcome`, actor → `user.*`, `session_id → session.id`,
  `tool.name → process.name`, and source/record details under `hae.*`.
  `event.category` uses an approximate kind-to-ECS mapping; validate against the
  target ECS 8.x release before shipping to a SIEM.
- OTel export is an OTLP-style LogRecord JSONL shape: `timeUnixNano=ts`,
  `event.name=action`, attributes such as `user.id`, `session.id`,
  `gen_ai.tool.name`, `hae.kind`, `hae.outcome`, `hae.approval_id`,
  `hae.sandbox_mode`, `hae.source_sha256` and resource
  `service.name=harness-audit-evidence`.
- v0.1 does not push OTLP or SIEM data over the network, does not auto-enable
  upload and does not treat DSH's own optional OTel uploader as an evidence
  source.

Exports are derived artifacts listed in the manifest. HTML/CSV mapping reports
are outside the sealed pack and cannot replace the evidence.

## 8. Control mapping

`hae map --pack <pack> --standard ens-l3|iso27001|soc2 --out <dir>` evaluates
the bundled templates in `mappings/`. `--template <file>` accepts customer-owned
YAML in the same shape; only the documented subset of YAML is parsed.

Each template row contains `id`, `title`, `citation`, `evidence_status`
(`supported`, `partial` or `gap`), `selectors`, `test`, `expected` and `gap`.
Selectors are strings such as `kind:approval`, `action_prefix:auth.`,
`source:dsh-ee` or `pack:signed`. Conditions in an alternative are joined by
`&`; alternatives are joined by `|`. Pack conditions are `signed`, `verified`,
`chain`, `coverage`, `redaction`, `retention`, `zero_content` and `derived`.

The result labels are evidence coverage labels: `satisfied`, `partial` or
`not-covered`. `satisfied` means matching records or pack evidence were found
for every selector of a row whose template says `supported`; it does not mean a
requirement was met. Templates and outputs carry an explicit caveat. Mapping
text is CC-BY-4.0; standard/control citations are identifiers and short
paraphrases only. `map.json` records the verification result, template, pack
hashes and derived-output hashes. See `docs/MAPPING.md`.

## 9. Retention

`manifest.policy.retention_days` and `coverage.json` record the configured
retention intent. Truncating or editing `evidence.jsonl` is detected by the
seal's record count/chain head/Merkle root and fails verification. v0.1 does not
implement daily segments, tombstones or external anchors; that design and its
limits are in `docs/RETENTION.md`. WORM storage, backup and deletion are the
operator's responsibility.

## 10. Versioning and compatibility

The format version is `0.1`. Event schema changes, hash-domain changes and seal
changes require a new schema version and a new verifier path. The preview does
not claim compatibility with future DSH session generations or with the
production dsh-audit-log chain until those adapters are re-validated. No
external publication, repository creation or customer pilot is part of this
preview.
