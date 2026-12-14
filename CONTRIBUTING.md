# Contributing

Harness Audit Evidence 0.1 is a local RFC and CLI preview. It has no public
repository, npm publication, design partner or customer pilot. Do not publish it
or open external changes as part of contributing to this preview.

## Ground rules

- All sample inputs, packs, negative fixtures and tests must be synthetic. Do
  not add real customer data, prompts, tool results, credential values, tokens,
  private keys or personal identifiers.
- Keep the v0.1 scope: an evidence compiler with a read-only source adapters,
  hash chain, optional local signatures, derived redaction and evidence-coverage
  mapping. Do not turn it into a control plane, SIEM, DLP or WORM product.
- Do not add marketing or assurance language. The tool does not issue audit
  opinions, certifications or compliance determinations. Use evidence-coverage
  wording and disclose gaps.
- Mapping templates may cite standard/control identifiers and short original
  paraphrases. Do not reproduce standard text.
- Prefer Node built-in modules (crypto, zlib/zstd, fs). A runtime dependency
  needs a concrete reason and a license review.
- Code is Apache-2.0. Schemas, mapping text, documentation and synthetic data
  are CC-BY-4.0. See `LICENSE` and `LICENSE-DATA`.

## Tests

Run:

```sh
npm test
```

Tests use temporary directories and synthetic data only. They cover packing,
verification, tamper detection, signature variants, source-chain failures,
missing sources/events, derived redaction and mapping output.

## Key handling

Never commit a real signing key. The files in `samples/example-keys/` are
published demo keys and are explicitly not secrets. Use `hae init` or an
external key file for anything real, and keep the key outside version control.
