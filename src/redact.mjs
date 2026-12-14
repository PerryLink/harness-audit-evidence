import { createHmac, randomBytes } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import { canonicalize, sha256Prefixed } from './canonical.mjs'
import { SEAL_SIGNED_FIELDS, chainHead, merkleRoot, sealRecords, sealSigningPayload } from './chain.mjs'
import { loadConfig } from './config.mjs'
import { buildEcsJsonl, buildOtelJsonl } from './exports.mjs'
import {
  loadKeyFile,
  loadSigningKeyFromConfig,
  signCanonical,
  signerMetadataForKey
} from './keys.mjs'
import {
  DEFAULT_REDACTION_POLICY,
  validateRedactionPolicy
} from './policies.mjs'
import { verifyPack } from './verify.mjs'
import {
  HaeError,
  deletePath,
  ensureAbsent,
  fileExists,
  makePackId,
  parseIsoTimestamp,
  setPath,
  nowIso
} from './util.mjs'
import { SCHEMA_VERSION } from './version.mjs'

function loadRedactionPolicy(option, { cwd, config, baseDir }) {
  const fromFile = (path, label) => {
    let policy
    try {
      policy = JSON.parse(readFileSync(path, 'utf8'))
    } catch (error) {
      throw new HaeError(`Cannot read ${label} ${path}: ${error.message}`)
    }
    try {
      return structuredClone(validateRedactionPolicy(policy))
    } catch (error) {
      throw new HaeError(`Invalid ${label} ${path}: ${error.message}`)
    }
  }
  if (option !== undefined) {
    if (option === 'default') return structuredClone(DEFAULT_REDACTION_POLICY)
    const path = resolve(cwd, option)
    if (fileExists(path)) return fromFile(path, 'redaction policy')
    throw new HaeError(`Redaction policy not found: ${option}`)
  }
  const configuredFile = config.redaction?.policy_file
  if (typeof configuredFile === 'string') {
    const path = resolve(baseDir, configuredFile)
    if (!fileExists(path)) throw new HaeError(`Configured redaction policy file not found: ${path}`)
    return fromFile(path, 'configured redaction policy')
  }
  if (typeof config.redaction?.policy === 'string' && config.redaction.policy !== 'default') {
    const path = resolve(baseDir, config.redaction.policy)
    if (!fileExists(path)) throw new HaeError(`Configured redaction policy not found: ${path}`)
    return fromFile(path, 'configured redaction policy')
  }
  return structuredClone(DEFAULT_REDACTION_POLICY)
}

function readEvidenceRecords(path) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (error) {
    throw new HaeError(`Cannot read source evidence: ${error.message}`)
  }
  const lines = text.split('\n')
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  return lines.map((line, index) => {
    try {
      return JSON.parse(line)
    } catch (error) {
      throw new HaeError(`Source evidence line ${index + 1} is not valid JSON: ${error.message}`, 1)
    }
  })
}

function countLabels(records) {
  const counts = {}
  for (const record of records) {
    for (const label of record.labels ?? []) counts[label] = (counts[label] ?? 0) + 1
  }
  return counts
}

function insideDirectory(parent, child) {
  const rel = relative(parent, child)
  if (rel === '') return true
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false
  return true
}

function applyRulesToDocument(document, rules, stats, salt, scope) {
  for (const [index, rule] of rules.entries()) {
    if (rule.scope !== scope) continue
    if (rule.action === 'remove') {
      const count = deletePath(document, rule.field)
      stats[index].matched += count
      stats[index].removed += count
    } else {
      const count = setPath(document, rule.field, (value) => pseudonymize(value, salt))
      stats[index].matched += count
      stats[index].hashed += count
    }
  }
}

function pseudonymize(value, salt) {
  return `hmac-sha256:${createHmac('sha256', salt).update(canonicalize(value)).digest('hex')}`
}

/**
 * Produce a new, redacted, re-chained and re-signed pack. The source pack is
 * read-only; its bytes are never modified and the old signature is not reused.
 */
export function redactPack(options = {}) {
  const cwd = options.cwd ?? process.cwd()
  if (!options.sourceDir) throw new HaeError('redact requires a source pack directory')
  if (!options.outDir) throw new HaeError('redact requires --out <new-pack-dir>')
  const sourceDir = resolve(cwd, options.sourceDir)
  const outDir = resolve(cwd, options.outDir)
  if (insideDirectory(sourceDir, outDir) || insideDirectory(outDir, sourceDir)) {
    throw new HaeError('The derived pack must not be the source pack or inside it.')
  }
  ensureAbsent(outDir, 'Derived pack directory')
  const generatedAt = parseIsoTimestamp(options.now ?? nowIso(), 'generated_at')
  const { config, baseDir } = loadConfig(options.configPath, cwd)
  let signingKey
  if (options.keyPath) {
    signingKey = loadKeyFile(resolve(cwd, options.keyPath), { role: 'sign' })
  } else if (config.key) {
    signingKey = loadSigningKeyFromConfig(config.key, baseDir)
  } else {
    throw new HaeError('Redaction must re-sign the derived pack. Pass --key or configure a signing key.')
  }
  if (!signingKey.privateKey && !signingKey.secret) {
    throw new HaeError('The signing key for the derived pack is not a private/shared signing key.')
  }
  const policy = loadRedactionPolicy(options.policy, { cwd, config, baseDir })

  let sourceManifest
  try {
    sourceManifest = JSON.parse(readFileSync(join(sourceDir, 'manifest.json'), 'utf8'))
  } catch {
    sourceManifest = null
  }
  const verifyOptions = { cwd, requireSignature: false }
  if (
    sourceManifest?.signer &&
    sourceManifest.signer.alg === signingKey.alg &&
    sourceManifest.signer.fingerprint === signingKey.fingerprint
  ) {
    verifyOptions.key = signingKey
  }
  const sourceVerification = verifyPack(sourceDir, verifyOptions)
  if (!sourceVerification.ok) {
    const detail = sourceVerification.firstBad
      ? `first bad record ${sourceVerification.firstBad.index + 1}: ${sourceVerification.firstBad.code}`
      : sourceVerification.issues?.[0]?.code ?? 'unknown issue'
    throw new HaeError(
      `Source pack failed verification (${detail}); refusing to derive a new pack from it.`,
      sourceVerification.exitCode || 1
    )
  }

  const manifestBytes = readFileSync(join(sourceDir, 'manifest.json'))
  const sealBytes = readFileSync(join(sourceDir, 'seal.json'))
  const evidenceBytes = readFileSync(join(sourceDir, 'evidence.jsonl'))
  const sourceManifestValue = JSON.parse(manifestBytes.toString('utf8'))
  const sourceSeal = JSON.parse(sealBytes.toString('utf8'))
  const sourceEvidenceSha = sha256Prefixed(evidenceBytes)
  const sourceRecords = readEvidenceRecords(join(sourceDir, 'evidence.jsonl'))
  const coverage = JSON.parse(readFileSync(join(sourceDir, 'coverage.json'), 'utf8'))
  const newPackId = makePackId(generatedAt, options.packId ?? options.id)

  const salt = randomBytes(16)
  const records = structuredClone(sourceRecords)
  const stats = policy.rules.map((rule) => ({
    scope: rule.scope,
    field: rule.field,
    action: rule.action,
    matched: 0,
    removed: 0,
    hashed: 0
  }))
  const touched = new Set()
  for (let recordIndex = 0; recordIndex < records.length; recordIndex += 1) {
    for (const [ruleIndex, rule] of policy.rules.entries()) {
      if (rule.scope !== 'record') continue
      if (rule.action === 'remove') {
        const count = deletePath(records[recordIndex], rule.field)
        if (count > 0) {
          stats[ruleIndex].matched += count
          stats[ruleIndex].removed += count
          touched.add(recordIndex)
        }
      } else {
        const count = setPath(records[recordIndex], rule.field, (value) => pseudonymize(value, salt))
        if (count > 0) {
          stats[ruleIndex].matched += count
          stats[ruleIndex].hashed += count
          touched.add(recordIndex)
        }
      }
    }
  }
  const policyMarks = `policy:${policy.id}`
  for (const record of records) {
    const marks = new Set(Array.isArray(record.redactions) ? record.redactions : [])
    marks.add(policyMarks)
    record.redactions = [...marks]
  }

  const manifest = structuredClone(sourceManifestValue)
  applyRulesToDocument(manifest, policy.rules, stats, salt, 'manifest')
  const newCoverage = structuredClone(coverage)
  applyRulesToDocument(newCoverage, policy.rules, stats, salt, 'coverage')
  newCoverage.pack_id = newPackId
  newCoverage.generated_at = generatedAt

  const sealed = sealRecords(records)
  const evidenceText = `${sealed.map((record) => canonicalize(record)).join('\n')}\n`
  const newChainHead = chainHead(sealed)
  // Source-level chain heads in the manifest/coverage referred to the old chain.
  // Recompute them from the resealed records before writing the derived pack.
  const originalSources = Array.isArray(sourceManifestValue.sources) ? sourceManifestValue.sources : []
  const sourceHeads = originalSources.map((source) => {
    const sameType = originalSources.filter((candidate) => candidate.type === source.type).length
    const pathlessAmbiguous = typeof source.path !== 'string' && sameType > 1
    if (pathlessAmbiguous) return { head: null, records: null, ambiguous: true }
    const matches = sourceRecords
      .map((record, index) => ({ record, index }))
      .filter(
        ({ record }) =>
          record.source === source.type &&
          (typeof source.path === 'string' ? record.source_ref?.path === source.path : true)
      )
    return {
      head: matches.length === 0 ? null : sealed[matches[matches.length - 1].index].hash,
      records: matches.length,
      ambiguous: false
    }
  })
  if (Array.isArray(manifest.sources)) {
    for (let index = 0; index < sourceHeads.length; index += 1) {
      if (!manifest.sources[index]) continue
      manifest.sources[index].chain_head = sourceHeads[index].head
      if (!sourceHeads[index].ambiguous) manifest.sources[index].records = sourceHeads[index].records
    }
  }
  if (Array.isArray(newCoverage.sources) && newCoverage.sources.length === originalSources.length) {
    for (let index = 0; index < sourceHeads.length; index += 1) {
      if (!newCoverage.sources[index]) continue
      newCoverage.sources[index].chain_head = sourceHeads[index].head
      if (!sourceHeads[index].ambiguous) newCoverage.sources[index].records = sourceHeads[index].records
    }
  }
  const derivedFrom = {
    pack_id: sourceManifestValue.pack_id,
    generated_at: sourceManifestValue.generated_at,
    manifest_sha256: sha256Prefixed(manifestBytes),
    seal_sha256: sha256Prefixed(sealBytes),
    evidence_sha256: sourceEvidenceSha,
    chain_head: sourceSeal.chain_head,
    record_count: sourceSeal.record_count,
    redaction: { policy_id: policy.id },
    note:
      'This is a derived pack. The source pack is unchanged. The derived pack was re-chained and re-signed and must not be presented as the original evidence.'
  }
  manifest.pack_id = newPackId
  manifest.generated_at = generatedAt
  manifest.signer = signerMetadataForKey(signingKey)
  manifest.policy = {
    ...manifest.policy,
    content: 'none',
    zero_content: true,
    redaction_policy: policy.id,
    network: 'offline'
  }
  manifest.derived_from = derivedFrom

  const recordRuleStats = stats.filter((stat) => stat.scope === 'record')
  const metadataRuleStats = stats.filter((stat) => stat.scope !== 'record')
  const counts = {
    records: sealed.length,
    redacted_records: touched.size,
    fields_removed: stats.reduce((sum, stat) => sum + stat.removed, 0),
    fields_hashed: stats.reduce((sum, stat) => sum + stat.hashed, 0),
    record_fields_removed: recordRuleStats.reduce((sum, stat) => sum + stat.removed, 0),
    record_fields_hashed: recordRuleStats.reduce((sum, stat) => sum + stat.hashed, 0),
    metadata_fields_removed: metadataRuleStats.reduce((sum, stat) => sum + stat.removed, 0),
    metadata_fields_hashed: metadataRuleStats.reduce((sum, stat) => sum + stat.hashed, 0),
    policy_markers_added: records.length
  }
  const redactionReceipt = {
    schema_version: SCHEMA_VERSION,
    pack_id: newPackId,
    generated_at: generatedAt,
    policy: {
      id: policy.id,
      version: policy.version ?? null,
      description: policy.description ?? null,
      note: policy.note ?? null
    },
    content: 'none',
    zero_content: true,
    labels: countLabels(sealed),
    counts,
    applied_rules: stats,
    record_policy_marker: policyMarks,
    salt: `base64:${salt.toString('base64')}`,
    derived_from: {
      pack_id: sourceManifestValue.pack_id,
      manifest_sha256: derivedFrom.manifest_sha256,
      seal_sha256: derivedFrom.seal_sha256,
      evidence_sha256: derivedFrom.evidence_sha256,
      chain_head: derivedFrom.chain_head,
      record_count: derivedFrom.record_count
    },
    note:
      'Removed values are not retained in this receipt or in the derived pack. The hash action is a salted ' +
      'HMAC-SHA-256 pseudonym; the per-pack salt is stored here. The source pack was not modified.'
  }
  const redactionText = `${JSON.stringify(redactionReceipt, null, 2)}\n`
  const coverageText = `${JSON.stringify(newCoverage, null, 2)}\n`

  const artifacts = {
    'evidence.jsonl': { sha256: sha256Prefixed(evidenceText), bytes: Buffer.byteLength(evidenceText) },
    'redaction.json': { sha256: sha256Prefixed(redactionText), bytes: Buffer.byteLength(redactionText) },
    'coverage.json': { sha256: sha256Prefixed(coverageText), bytes: Buffer.byteLength(coverageText) }
  }
  const extraFiles = {}
  if ('ecs.jsonl' in (sourceManifestValue.artifacts ?? {})) {
    const ecsText = buildEcsJsonl(sealed)
    extraFiles['ecs.jsonl'] = ecsText
    artifacts['ecs.jsonl'] = { sha256: sha256Prefixed(ecsText), bytes: Buffer.byteLength(ecsText) }
  }
  if ('otel.jsonl' in (sourceManifestValue.artifacts ?? {})) {
    const otelText = buildOtelJsonl(sealed)
    extraFiles['otel.jsonl'] = otelText
    artifacts['otel.jsonl'] = { sha256: sha256Prefixed(otelText), bytes: Buffer.byteLength(otelText) }
  }
  manifest.artifacts = artifacts
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`
  const manifestSha = sha256Prefixed(manifestText)
  const sealFields = {
    pack_id: newPackId,
    schema_version: SCHEMA_VERSION,
    record_count: sealed.length,
    chain_head: newChainHead,
    manifest_sha256: manifestSha,
    created_at: generatedAt
  }
  const payloadText = canonicalize(sealSigningPayload(sealFields))
  const seal = {
    schema_version: SCHEMA_VERSION,
    pack_id: newPackId,
    record_count: sealed.length,
    chain_head: newChainHead,
    merkle_root: merkleRoot(sealed.map((record) => record.hash)),
    manifest_sha256: manifestSha,
    created_at: generatedAt,
    signature: {
      alg: signingKey.alg,
      key_id: signingKey.keyId,
      fingerprint: signingKey.fingerprint,
      signed_fields: SEAL_SIGNED_FIELDS,
      signed_payload: sha256Prefixed(payloadText),
      value: signCanonical(signingKey, payloadText),
      note:
        'Signature covers the canonical seal payload. It shows possession of the local signing key at signing time; it does not establish signer identity or non-repudiation.'
    }
  }
  const sealText = `${JSON.stringify(seal, null, 2)}\n`

  mkdirSync(outDir, { recursive: true })
  const files = {
    'evidence.jsonl': evidenceText,
    'redaction.json': redactionText,
    'coverage.json': coverageText,
    ...extraFiles,
    'manifest.json': manifestText,
    'seal.json': sealText
  }
  for (const [name, text] of Object.entries(files)) writeFileSync(join(outDir, name), text, 'utf8')

  const derivedVerification = verifyPack(outDir, { cwd, key: signingKey })
  if (!derivedVerification.ok) {
    throw new HaeError(
      `Derived pack failed self-verification (${derivedVerification.issues?.[0]?.code ?? 'unknown'}). Files were written for inspection: ${outDir}`,
      1
    )
  }

  return {
    outDir,
    packId: newPackId,
    recordCount: sealed.length,
    chainHead: newChainHead,
    manifestSha256: manifestSha,
    policy: policy.id,
    counts,
    source: {
      packDir: sourceDir,
      packId: sourceManifestValue.pack_id,
      manifestSha256: derivedFrom.manifest_sha256,
      sealSha256: derivedFrom.seal_sha256,
      chainHead: derivedFrom.chain_head
    },
    files: Object.keys(files),
    warnings: sourceVerification.warnings,
    verification: { ok: true, exitCode: derivedVerification.exitCode, warnings: derivedVerification.warnings }
  }
}
