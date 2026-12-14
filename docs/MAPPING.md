# Control mapping

Mapping in Harness Audit Evidence is an evidence-coverage exercise. It is not an
audit opinion, certification, legal advice or compliance determination.

## Outputs

`hae map` writes to a separate directory that must not exist beforehand:

- `controls.csv` — one row per template control with citation, template
  evidence status, coverage label, matched record count, evidence references,
  pack evidence references and the template gap note;
- `report.html` — an offline, self-contained human-readable report with the
  caveat and verification metadata;
- `map.json` — template metadata, pack hashes, verification summary, coverage
  rows and hashes of the CSV/HTML.

The pack directory is not modified. The CSV, HTML and map.json are not listed in
the pack's manifest and are not covered by its seal; they are derived reports.

## Status vocabulary

- Template `evidence_status`: `supported`, `partial` or `gap`. This is the
  template author's assessment of how much evidence this preview format can provide.
- Result `coverage`: `satisfied`, `partial` or `not-covered`. `satisfied` means
  every selector of a `supported` template row found matching records or pack
  evidence. It is a coverage label, not a statement that a control is met.
  `partial` means some evidence was found. `not-covered` means no matching
  evidence was found in this pack.

The status words are deliberately accompanied by an explicit caveat in the
generated CSV, HTML and JSON. Any downstream consumer must preserve that
context.

## Bundled templates

- `mappings/ens-l3.yaml` — MLPS 2.0 Level 3 control-domain mapping.
- `mappings/iso27001-2022.yaml` — ISO/IEC 27001:2022 Annex A references.
- `mappings/soc2-tsc.yaml` — SOC 2 Trust Services Criteria references.

Template text is CC-BY-4.0. It uses only control identifiers and short original
paraphrases; no standard text is reproduced. Applicability, scope and criterion
selection depend on the engagement and the organization's risk assessment.
Before external use, have counsel or an appropriately qualified reviewer check
the citations, applicability, template text and output wording.

## Custom templates

`hae map --template <file.yaml>` accepts this subset of YAML:

```yaml
standard: "customer-template"
title: "Example"
version: "0.1"
controls:
  - id: "EXAMPLE-1"
    title: "Approval evidence"
    citation: "Local policy reference"
    evidence_status: "supported"
    test: "Inspect matching records and coverage gaps."
    expected: "Approval metadata is present."
    gap: "Describe remaining limitations."
    selectors:
      - "kind:approval"
```

Supported selector conditions are `kind:`, `action:`, `action_prefix:`,
`source:`, `outcome:`, `label:`, `session:`, `confidence:` and the pack-level
`pack:` conditions (`signed`, `verified`, `chain`, `coverage`, `redaction`,
`retention`, `zero_content`, `derived`). Conditions within an alternative are
joined with `&`; alternatives are joined with `|`. Every selector in a row must
match for a `supported` row to produce `satisfied`.

The YAML reader supports the subset used by the bundled templates: nested maps,
block lists, lists of maps and JSON-style double-quoted scalars. It is not a
general YAML implementation.

## Manual checklist

See `samples/assessment-checklist.md` for the review items that should accompany
a mapping exercise: scope, source coverage, sampling, chain/signature review,
retention/anchor review, permissions, personal data, upload channels, comparison
with policy/SOP and independent reviewer review.
