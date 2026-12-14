# Non-claims

Harness Audit Evidence 0.1 is an RFC and CLI preview. The following statements
are part of its scope declaration, not boilerplate to be softened in marketing.

## What this project does not provide

- It does not provide an audit opinion, legal opinion, attestation or
  certification. No accredited body has assessed it.
- It does not guarantee or determine compliance with MLPS 2.0, ISO/IEC 27001,
  SOC 2 or any other framework. Mapping rows are evidence-coverage labels only.
  Certification and reports can only be issued by appropriately recognized
  bodies.
- It is not an enterprise-ready product and is not supported as one. No design
  partner, customer pilot or production deployment is claimed by this preview.
- It does not provide data-loss prevention, SIEM, WORM storage, backup, object
  lock, legal hold or certificate transparency services.
- It does not create a complete host audit stream. dsh-ee audit covers the
  control plane; host activity needs a session log, a host audit log or another
  source. Missing sources and missing pairs are shown as coverage gaps, not
  filled in.
- It does not verify that source systems recorded every relevant event, that
  timestamps are correct or that a person reached a particular decision. It
  compiles and chains what the read-only sources contain.
- It does not give semantic assurance about free-text metadata. Zero-content
  collection and redaction are best-effort metadata policies. Hashes can still
  be sensitive, and metadata can still be personal data.
- It does not prevent deletion of a whole pack or replacement of a pack with a
  new internally consistent pack signed by another key. WORM storage, external
  anchors and key pinning belong to the operating environment.
- It does not establish signer identity or non-repudiation. A local Ed25519 or
  HMAC signature shows possession of a key at signing time only.
- It does not replace source-system permissions, retention, legal review or
  privacy assessment. Operators remain responsible for lawful access, data
  residency, deletion, legal hold and the permissions granted to the source
  account.
- It does not modify, rewrite or operate the dsh-ee control plane and it does not
  require a dsh-ee maintainer role. The preview consumes a saved audit response.
- Derived reports (HTML, CSV, ECS, OTel JSONL) cannot replace the authoritative
  pack or be presented as the original evidence.

## Wording and external communication

Use the full project name, Harness Audit Evidence. Do not shorten it to an
acronym in external material. The `hae` CLI bin and the `hae/v1` hash-domain
labels are technical identifiers.

Avoid assurance wording that implies a conclusion this tool cannot issue. State
what was collected, what was verified, what was not covered and what remains the
operator's responsibility.

## Independence

The project is independent and unofficial. It is not affiliated with, sponsored
by, or endorsed by DeepSeek. DeepSeek and DeepSeek Harness are trademarks of
their respective owners.

## Publication status

This checkout is a local RFC/CLI preview. No GitHub repository is created and no
npm publication is made as part of this work. The public-preview gate in the
design (design partner, read-only audit access, lab validation and privacy/security
review) is not satisfied by synthetic samples alone.
