# Changelog

## 0.1.0 — local RFC/CLI preview, 2026-12-14

Not published to npm. No GitHub repository was created for this preview.

- Added `hae init`: local Ed25519 (default) or HMAC-SHA-256 key generation,
  config, default redaction policy and a 0600 key-file default.
- Added `hae pack`: normalized metadata/digest records from a saved dsh-ee
  `audit.view` response, DSH session JSONL (format generation 4, plain or
  concatenated Zstandard frames), a synthetic-format dsh-audit-log source and a
  host snapshot; SHA-256 hash chain, Merkle root, seal and local signature.
- Added `hae verify`: schema, chain, seal, manifest/artifact hashes, seal
  signature, optional source re-read and source-record hashes; JSON output and
  0/1/2 exit codes.
- Added `hae redact`: derived pack with `derived_from` hashes, a salted
  pseudonymization receipt, re-chaining and re-signing. The source pack is not
  changed.
- Added `hae map`: bundled templates for MLPS 2.0 Level 3, ISO/IEC 27001:2022
  and SOC 2 Trust Services Criteria; evidence-coverage labels only, written to a
  separate derived output directory.
- Added zero-content ingest, coverage gaps for missing sources/events and
  derived sandbox denial markers (`confidence: derived`), ECS-style and
  OTLP-style derived exports.
- Added synthetic samples, negative fixtures, assessment checklist and tests.
- Retention: `retention_days` policy metadata and truncation detection via the
  seal are implemented. Daily segments, tombstones and external anchors are
  specified in docs/RETENTION.md as future work only.
