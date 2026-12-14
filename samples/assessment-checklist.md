# Assessment checklist

This checklist accompanies a pack and mapping review. It is a review aid, not a
certification or compliance conclusion. Use synthetic data for demos and
customer-authorized data for a real review; do not paste secrets or customer
evidence into public issues.

## 1. Scope and system boundary

- [ ] State which systems, services, hosts and accounts are in scope.
- [ ] State which dsh-ee control-plane actions and DSH host sessions are in
      scope versus out of scope.
- [ ] Identify the operator responsible for the source systems, retention and
      access permissions.
- [ ] State the evidence window and whether any source was filtered with
      `--from`/`--to`.

## 2. Source coverage

- [ ] List every configured source and whether it was included or missing.
- [ ] Read `coverage.json`: sources, kinds, confidence (native/derived), gaps and
      limitations.
- [ ] Confirm unsupported session event types and unmapped actions are declared
      gaps, not silently missing.
- [ ] Confirm dsh-ee `audit.view`-only scope was used for any exported audit
      response, with no super-user permission.
- [ ] Confirm no live source was modified and no database was accessed.

## 3. Sampling and exceptions

- [ ] Describe the sampling method and sample size for each control row or
      evidence kind.
- [ ] Record exceptions, unpaired approvals/tools, missing sources and
      unsupported event types.
- [ ] Reconcile the pack record count, chain head and source record counts with
      the review worksheet.
- [ ] Note derived confidence items, especially `sandbox.denied`, and do not
      describe them as native source events.

## 4. Chain, signature and source hashes

- [ ] Run `verify` without `--allow-unsigned` and record the exit code.
- [ ] Record the signer algorithm, key id, fingerprint and whether a key or
      fingerprint was pinned.
- [ ] Record whether verification relied on the embedded public key; if so,
      treat signer identity as unestablished.
- [ ] Confirm the manifest's artifact hashes, chain head, record count and
      Merkle root.
- [ ] Re-read source files with `--check-sources` when they still exist; record
      any source/path gaps.
- [ ] Record any coverage gaps that affect reliance on the pack.

## 5. Retention and external anchors

- [ ] Confirm the stated `retention_days` matches the organization's policy or
      documented exception.
- [ ] Confirm where the sealed pack, manifest/seal and any external anchor are
      stored and who can modify them.
- [ ] Confirm the source system retention is separate and understood.
- [ ] Record the absence of WORM, object lock, automatic deletion or timestamp
      authority integration if those are expected.
- [ ] Note that whole-pack deletion is outside the hash chain's protection.

## 6. Least privilege and roles

- [ ] List who can read the pack, the derived reports and the redaction salt.
- [ ] Confirm the dsh-ee audit account is read-only and limited to
      `audit.view` (or the locally agreed equivalent).
- [ ] Confirm signing-key custody, rotation and revocation responsibilities.
- [ ] Confirm the reviewer does not rely on a shared account that hides who
      made a control-plane change.

## 7. Personal data and redaction

- [ ] Review labels and metadata for personal or confidential information.
- [ ] Run or review `redact` and keep the source pack according to policy.
- [ ] Record the redaction policy, counts, salt storage and the fact that the
      source pack still exists.
- [ ] Confirm no prompt, message, tool result, approval reason, command text,
      dsh-ee detail/target value or credential value is present.
- [ ] Note that hashes and metadata can still be sensitive and that redaction
      is not DLP.

## 8. Upload channels and egress

- [ ] Identify declared upload channels and their configuration.
- [ ] Confirm OTel/SIEM exports are derived artifacts and no network push was
      enabled by default.
- [ ] Confirm OS-level egress and undeclared channels are outside the pack's
      evidence and declare that gap.
- [ ] Confirm the DSH optional OTel uploader was not counted as an evidence
      source.

## 9. Policy and procedure comparison

- [ ] Compare the evidence and gap list with the organization's policies, SOPs,
      change process and incident handling.
- [ ] Record evidence-coverage labels as evidence findings, not as compliance
      conclusions.
- [ ] Review mapping template citations, applicability and original wording.
- [ ] Record any need for legal/privacy/security review before external use.

## 10. Independent reviewer review

- [ ] Have an independent reviewer inspect the pack, verification result,
      coverage/gap list, redaction receipt and mapping outputs.
- [ ] Keep the reviewer's observations, exceptions and follow-ups.
- [ ] Keep the sealed source evidence separately from derived reports; reports
      cannot replace the evidence pack.
- [ ] If external certification or an audit report is required, engage an
      appropriately recognized body; this tool does not issue those.
