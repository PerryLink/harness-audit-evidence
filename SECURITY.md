# Security

Harness Audit Evidence 0.1 is an RFC and CLI preview. Treat it as prototype
code, not as a production control. It does not provide audit opinions,
certifications, legal advice or compliance determinations.

## Reporting a problem

Do not open a public issue containing real evidence, prompts, tool output,
credential values, tokens, keys or customer identifiers.

This preview has no public repository or npm publication. If you received it
through a private review channel, report vulnerabilities through that same
private channel. When a repository is published later, use its private
vulnerability reporting entry point and keep the report minimal and synthetic.

Useful report details:

- the affected command and version;
- a minimal synthetic input or fixture (created with `samples/`-style data);
- whether the problem is in parsing, chaining, signing, verification, redaction
  or mapping;
- the expected and observed verification result.

## Security scope and boundaries

- The local signing key is the operator's responsibility. `init` writes private
  files with mode 0600 where the platform supports it, but file permissions,
  backup, rotation and revocation are not managed by this tool.
- Ed25519 signatures show possession of the signing key at signing time. They do
  not establish signer identity, prove non-repudiation or make source records
  complete. Verify with a supplied public key or a pinned fingerprint when the
  signer identity matters.
- HMAC signatures require the shared key at verification time and provide no
  public verification. They are included for local/symmetric use cases.
- A hash chain detects later edits only relative to the seal. Anyone who can
  replace the whole pack and re-sign with a new key can create another internally
  consistent pack. Pin keys or keep the seal outside the pack for stronger
  integrity expectations. v0.1 does not provide WORM storage or an external
  anchor.
- Zero-content collection and redaction are best-effort metadata policies, not
  data-loss-prevention products. Hashes can still be sensitive; metadata can still
  be personal data.
- v0.1 reads a saved dsh-ee `audit.view`-shaped response from a file. It does not
  connect to dsh-ee, request tokens, change audit settings or write to the
  dsh-ee control plane.
- DSH session parsing accepts format generation 4 JSONL, plain or concatenated
  Zstandard frames. It does not attempt to migrate older formats. Malformed
  input fails the pack command; it is not silently repaired.

Published files under `samples/example-keys/` are demo keys. They are not
secrets and must never be used for real packs.
