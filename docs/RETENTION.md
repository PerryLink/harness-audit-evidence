# Retention design and v0.1 status

This document separates the retention model from what the v0.1 pack format
actually implements.

## Policy intent

- A pack records a configured `policy.retention_days`. The default in `init` is
  180 days, chosen as an operator-configurable starting point that can align
  with the six-month network-log retention expectation in the PRC
  Cybersecurity Law when that law applies. It is not a legal recommendation.
- Source systems keep their own retention. Harness Audit Evidence does not copy
  source retention into a second host log.
- Operators decide legal hold, deletion, cross-border transfer and access
  permissions. A derived pack does not cause deletion of its source pack.

## Implemented in v0.1

- `manifest.policy.retention_days` and the coverage file state the configured
  limit.
- The seal binds `record_count`, `chain_head`, `merkle_root` and
  `manifest_sha256`. Truncating or rewriting `evidence.jsonl`, removing records
  or changing a record is reported as a verification failure rather than a
  silent pass.
- A derived pack lists source pack hashes in `derived_from`; the source pack is
  left in place so an operator can follow their own retention and deletion
  process.
- `verify --check-sources` can re-read source files when they still exist. It is
  optional because source files may have been retired under a different
  retention process.

## Not implemented in v0.1 (RFC design)

The original design also describes a storage layer beyond the single pack:

- daily **segments** with an `index.jsonl` chaining segment hashes;
- a retention trim that emits a **tombstone** for deleted oldest segments and
  records a new external anchor;
- a verifier that treats a missing segment as a gap, never as a pass.

That layer is not part of the v0.1 pack format or CLI. A deletion of an entire
pack, a whole segment or an external anchor is outside what the hash chain can
verify. Until the segment layer is built, operators must keep seals/anchors
outside the pack and protect the evidence with their own storage controls.

The v0.1 preview does not provide WORM storage, backup, object lock, a timestamp
authority (RFC 3161) integration or automatic legal-hold handling. Those remain
explicit integration work for a pilot.

## Recommended operator practice for the preview

1. Keep the sealed pack plus its manifest/seal and any external anchor under
   storage controls appropriate to the organization.
2. Record which key fingerprint signed the pack and where that key is protected;
   rotate and revoke keys under the organization's process.
3. Retain source files or their source-side audit records according to their own
   schedule; `--check-sources` is a convenience, not the only integrity anchor.
4. Redact into a new derived pack for sharing. Keep or delete the original
   according to policy; the tool will not delete it for you.
5. Treat coverage gaps as review items, not as proof that an activity did not
   happen.
