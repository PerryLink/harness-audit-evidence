# Zero-content ingest

Harness Audit Evidence 0.1 has one ingest mode: zero content. Records contain
metadata, status fields, source references and SHA-256 digests. There is no flag
that collects prompts, messages, tool results or credential values.

## What is collected

- event time, observation time and source identity;
- normalized kind/action/outcome and structured metadata (actor reference,
  session reference, tool name/call id, approval id/policy, sandbox mode and
  derived confidence, plugin name/version/digest, credential reference/provider,
  upload channel/host/through sequence, command metadata);
- source references: source file path when not redacted, source line or JSON
  pointer, source sequence/id and SHA-256 of the source row/element;
- SHA-256 digests of excluded content such as approval reasons, tool arguments
  and tool result messages, command arguments and dsh-ee detail/target values;
- labels and redaction-policy markers;
- source/coverage metadata and gap declarations.

## What is never collected

- user, developer, system or assistant message text;
- prompt or request bodies;
- approval reason text (only an optional digest);
- tool arguments and tool result text (only a digest where useful);
- command text and slash-command arguments (only a digest where useful);
- dsh-ee `detail` values and target values (only digests);
- credential values, secret material and tokens;
- dsh-ee IP address, client string and token id;
- DSH session header `cwd` and `agentPreset` fields;
- raw source files.

## Read-only interpretation and derived fields

- Source files are read, never modified. The dsh-ee adapter does not connect to
  the database and does not write to the control plane.
- Zstandard-compressed session files are decoded read-only. The manifest source
  hash covers the original file bytes; `source_ref.line` refers to the decoded
  line.
- `sandbox.denied` is derived from a tool/result text marker. It is marked
  `confidence: "derived"` and is not a substitute for a dedicated denial event.
- Source timestamps are normalized to UTC. No event is fabricated to fill a
  missing pair; missing pairs become coverage gaps.

## Zero-content claim and limits

This is a best-effort metadata policy, not a guarantee that a source file
contains no personal data. Event metadata itself can identify a person, a
session or an account. Hashes of low-entropy text can be dictionary-attacked.
Approval reasons and other digests may need additional review or redaction
before sharing a pack.

The ingest policy is recorded in every manifest (`policy.content: "none"`,
`policy.zero_content: true`) and in `redaction.json`. Redaction is a separate
operation that creates a new pack; it never edits the original pack. It is not a
data-loss-prevention product and does not guarantee that no residual personal
data remains in metadata, labels or hashes.

## Synthetic samples and keys

All repository samples, packs, negative fixtures and tests are synthetic. The
published keys in `samples/example-keys/` are demo material and are not secrets.
They must never be used for real evidence packs. Real deployments should create
a local key with `hae init` or supply a protected external key, keep private key
material out of version control, and follow the operator's key-management
process.
