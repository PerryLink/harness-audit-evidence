import { readFileSync, readdirSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { canonicalize, sha256Prefixed } from './canonical.mjs'
import {
  SEAL_SIGNED_FIELDS,
  merkleRoot,
  sealSigningPayload,
  verifyChain
} from './chain.mjs'
import {
  loadKeyFile,
  loadPublicKeyPem,
  loadVerificationKeyFromConfig,
  verifyCanonical
} from './keys.mjs'
import { decodeSourceBuffer } from './source-encoding.mjs'
import {
  KINDS,
  SCHEMA_VERSION,
  SIGNING_ALGS,
  SOURCE_TYPES
} from './version.mjs'
import { dirExists, isRecord, isSha256Ref } from './util.mjs'

const RECORD_FIELDS = new Set([
  'v',
  'seq',
  'ts',
  'observed_at',
  'source',
  'source_ref',
  'kind',
  'action',
  'outcome',
  'actor',
  'session_id',
  'tool',
  'approval',
  'sandbox',
  'plugin',
  'credential',
  'upload',
  'command',
  'source_seq',
  'detail_sha256',
  'target_sha256',
  'labels',
  'redactions',
  'prev',
  'hash'
])
const SOURCE_REF_FIELDS = new Set(['path', 'line', 'pointer', 'sha256'])
const ACTOR_FIELDS = new Set(['id', 'name', 'via'])
const TOOL_FIELDS = new Set(['name', 'call_id'])
const APPROVAL_FIELDS = new Set(['asked_id', 'policy'])
const SANDBOX_FIELDS = new Set(['mode', 'denied', 'confidence'])
const PLUGIN_FIELDS = new Set(['name', 'version', 'digest'])
const CREDENTIAL_FIELDS = new Set(['ref', 'provider'])
const UPLOAD_FIELDS = new Set(['channel', 'host', 'through_seq', 'enabled', 'otel_mode'])
const COMMAND_FIELDS = new Set(['shell', 'exit_code', 'name', 'source', 'command_id'])
const MANIFEST_SOURCE_FIELDS = new Set([
  'type',
  'path',
  'sha256',
  'range',
  'records',
  'chain_head',
  'source_records',
  'status',
  'source_chain',
  'encoding'
])
const SEAL_FIELDS = new Set([
  'schema_version',
  'pack_id',
  'record_count',
  'chain_head',
  'merkle_root',
  'manifest_sha256',
  'created_at',
  'signature'
])
const SIGNATURE_FIELDS = new Set([
  'alg',
  'key_id',
  'fingerprint',
  'signed_fields',
  'signed_payload',
  'value',
  'note'
])
const DERIVED_FROM_FIELDS = new Set([
  'pack_id',
  'generated_at',
  'manifest_sha256',
  'seal_sha256',
  'evidence_sha256',
  'chain_head',
  'record_count',
  'redaction',
  'note'
])
const ARTIFACT_NAME = /^[A-Za-z0-9._-]+$/u
const KNOWN_ARTIFACTS = new Set(['evidence.jsonl', 'redaction.json', 'coverage.json', 'ecs.jsonl', 'otel.jsonl'])

function timestampOk(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}

function unknownFields(value, allowed, path) {
  if (!isRecord(value)) return []
  return Object.keys(value)
    .filter((key) => !allowed.has(key))
    .map((key) => ({ code: 'schema-unknown-field', message: `${path} contains an unknown field "${key}"` }))
}

function validateRecord(record) {
  const issues = []
  const add = (code, message) => issues.push({ code, message })
  if (!isRecord(record)) {
    add('schema-record', 'evidence record must be a JSON object')
    return issues
  }
  for (const key of Object.keys(record)) {
    if (!RECORD_FIELDS.has(key)) add('schema-unknown-field', `record contains an unknown field "${key}"`)
  }
  const required = ['v', 'seq', 'ts', 'observed_at', 'source', 'source_ref', 'kind', 'action', 'labels', 'redactions', 'prev', 'hash']
  for (const key of required) {
    if (!(key in record)) add('schema-required-field', `record is missing required field "${key}"`)
  }
  if (record.v !== SCHEMA_VERSION) add('schema-version', `record v must be "${SCHEMA_VERSION}"`)
  if (!Number.isInteger(record.seq) || record.seq < 1) add('schema-seq', 'record seq must be a positive integer')
  if (!timestampOk(record.ts)) add('schema-ts', 'record ts must be an ISO-8601 timestamp')
  if (!timestampOk(record.observed_at)) add('schema-observed-at', 'record observed_at must be an ISO-8601 timestamp')
  if (!SOURCE_TYPES.includes(record.source)) add('schema-source', `record source must be one of ${SOURCE_TYPES.join(', ')}`)
  if (!KINDS.includes(record.kind)) add('schema-kind', `record kind must be one of ${KINDS.join(', ')}`)
  if (typeof record.action !== 'string' || record.action === '') add('schema-action', 'record action must be a non-empty string')
  if (record.outcome !== undefined && typeof record.outcome !== 'string') add('schema-outcome', 'record outcome must be a string')
  if (record.session_id !== undefined && typeof record.session_id !== 'string') add('schema-session-id', 'session_id must be a string')
  if (record.source_seq !== undefined && (!Number.isInteger(record.source_seq) || record.source_seq < 0)) {
    add('schema-source-seq', 'source_seq must be a non-negative integer when present')
  }
  if (record.actor !== undefined) {
    if (!isRecord(record.actor)) add('schema-actor', 'actor must be an object')
    else {
      issues.push(...unknownFields(record.actor, ACTOR_FIELDS, 'actor'))
      for (const field of ['id', 'name']) {
        if (record.actor[field] !== undefined && typeof record.actor[field] !== 'string') {
          add('schema-actor', `actor.${field} must be a string`)
        }
      }
      if (record.actor.via !== undefined && !['web', 'token', 'agent', 'system'].includes(record.actor.via)) {
        add('schema-actor-via', 'actor.via must be web, token, agent or system')
      }
    }
  }
  if (record.source_ref !== undefined) {
    if (!isRecord(record.source_ref)) add('schema-source-ref', 'source_ref must be an object')
    else {
      issues.push(...unknownFields(record.source_ref, SOURCE_REF_FIELDS, 'source_ref'))
      if (!isSha256Ref(record.source_ref.sha256)) add('schema-source-ref-hash', 'source_ref.sha256 must be a sha256 reference')
      if (record.source_ref.path !== undefined && typeof record.source_ref.path !== 'string') {
        add('schema-source-ref-path', 'source_ref.path must be a string when present')
      }
      if (record.source_ref.line !== undefined && (!Number.isInteger(record.source_ref.line) || record.source_ref.line < 1)) {
        add('schema-source-ref-line', 'source_ref.line must be a positive integer when present')
      }
      if (record.source_ref.pointer !== undefined && typeof record.source_ref.pointer !== 'string') {
        add('schema-source-ref-pointer', 'source_ref.pointer must be a string when present')
      }
    }
  }
  if (record.tool !== undefined) {
    if (!isRecord(record.tool)) add('schema-tool', 'tool must be an object')
    else {
      issues.push(...unknownFields(record.tool, TOOL_FIELDS, 'tool'))
      for (const field of ['name', 'call_id']) {
        if (record.tool[field] !== undefined && typeof record.tool[field] !== 'string') add('schema-tool', `tool.${field} must be a string`)
      }
    }
  }
  if (record.approval !== undefined) {
    if (!isRecord(record.approval)) add('schema-approval', 'approval must be an object')
    else {
      issues.push(...unknownFields(record.approval, APPROVAL_FIELDS, 'approval'))
      for (const field of ['asked_id', 'policy']) {
        if (record.approval[field] !== undefined && typeof record.approval[field] !== 'string') add('schema-approval', `approval.${field} must be a string`)
      }
    }
  }
  if (record.sandbox !== undefined) {
    if (!isRecord(record.sandbox)) add('schema-sandbox', 'sandbox must be an object')
    else {
      issues.push(...unknownFields(record.sandbox, SANDBOX_FIELDS, 'sandbox'))
      if (record.sandbox.mode !== undefined && typeof record.sandbox.mode !== 'string') add('schema-sandbox', 'sandbox.mode must be a string')
      if (record.sandbox.denied !== undefined && typeof record.sandbox.denied !== 'boolean') add('schema-sandbox', 'sandbox.denied must be a boolean')
      if (record.sandbox.confidence !== undefined && !['native', 'derived'].includes(record.sandbox.confidence)) {
        add('schema-sandbox-confidence', 'sandbox.confidence must be native or derived')
      }
    }
  }
  if (record.plugin !== undefined) {
    if (!isRecord(record.plugin)) add('schema-plugin', 'plugin must be an object')
    else {
      issues.push(...unknownFields(record.plugin, PLUGIN_FIELDS, 'plugin'))
      for (const field of ['name', 'version', 'digest']) {
        if (record.plugin[field] !== undefined && typeof record.plugin[field] !== 'string') add('schema-plugin', `plugin.${field} must be a string`)
      }
    }
  }
  if (record.credential !== undefined) {
    if (!isRecord(record.credential)) add('schema-credential', 'credential must be an object')
    else {
      issues.push(...unknownFields(record.credential, CREDENTIAL_FIELDS, 'credential'))
      for (const field of ['ref', 'provider']) {
        if (record.credential[field] !== undefined && typeof record.credential[field] !== 'string') add('schema-credential', `credential.${field} must be a string`)
      }
    }
  }
  if (record.upload !== undefined) {
    if (!isRecord(record.upload)) add('schema-upload', 'upload must be an object')
    else {
      issues.push(...unknownFields(record.upload, UPLOAD_FIELDS, 'upload'))
      for (const field of ['channel', 'host', 'otel_mode']) {
        if (record.upload[field] !== undefined && typeof record.upload[field] !== 'string') add('schema-upload', `upload.${field} must be a string`)
      }
      if (record.upload.enabled !== undefined && typeof record.upload.enabled !== 'boolean') add('schema-upload', 'upload.enabled must be a boolean')
      if (record.upload.through_seq !== undefined && !Number.isInteger(record.upload.through_seq)) add('schema-upload', 'upload.through_seq must be an integer')
    }
  }
  if (record.command !== undefined) {
    if (!isRecord(record.command)) add('schema-command', 'command must be an object')
    else {
      issues.push(...unknownFields(record.command, COMMAND_FIELDS, 'command'))
      for (const field of ['shell', 'name', 'source', 'command_id']) {
        if (record.command[field] !== undefined && typeof record.command[field] !== 'string') {
          add('schema-command', `command.${field} must be a string`)
        }
      }
      if (record.command.exit_code !== undefined && !Number.isInteger(record.command.exit_code)) add('schema-command', 'command.exit_code must be an integer')
    }
  }
  for (const field of ['detail_sha256', 'target_sha256']) {
    if (record[field] !== undefined && !isSha256Ref(record[field])) add('schema-hash-field', `${field} must be a sha256 reference`)
  }
  if (!Array.isArray(record.labels) || record.labels.some((label) => typeof label !== 'string')) {
    add('schema-labels', 'labels must be an array of strings')
  }
  if (!Array.isArray(record.redactions) || record.redactions.some((item) => typeof item !== 'string')) {
    add('schema-redactions', 'redactions must be an array of strings')
  }
  if (record.prev !== null && !isSha256Ref(record.prev)) add('schema-prev', 'prev must be null or a sha256 reference')
  if (!isSha256Ref(record.hash)) add('schema-hash', 'hash must be a sha256 reference')
  return issues
}

function parseEvidenceText(text) {
  const lines = text.split('\n')
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  const records = []
  const issues = []
  for (let index = 0; index < lines.length; index += 1) {
    const rawLine = lines[index]
    if (rawLine.trim() === '') {
      issues.push({ code: 'record-parse', index, message: `evidence line ${index + 1} is empty` })
      records.push(null)
      continue
    }
    try {
      const value = JSON.parse(rawLine)
      if (!isRecord(value)) throw new Error('not a JSON object')
      records.push(value)
    } catch (error) {
      issues.push({
        code: 'record-parse',
        index,
        message: `evidence line ${index + 1} is not valid JSON: ${error.message}`
      })
      records.push(null)
    }
  }
  return { records, issues }
}

function resolveJsonPointer(root, pointer) {
  if (typeof pointer !== 'string' || !pointer.startsWith('/')) return undefined
  const tokens = pointer
    .slice(1)
    .split('/')
    .map((token) => token.replace(/~1/gu, '/').replace(/~0/gu, '~'))
  let current = root
  for (const token of tokens) {
    if (Array.isArray(current)) {
      if (!/^\d+$/u.test(token)) return undefined
      current = current[Number(token)]
    } else if (isRecord(current) && Object.prototype.hasOwnProperty.call(current, token)) {
      current = current[token]
    } else {
      return undefined
    }
    if (current === undefined) return undefined
  }
  return current
}

function inspectSources({ manifest, records, sourceBase }) {
  const issues = []
  const warnings = []
  const results = []
  const sources = Array.isArray(manifest.sources) ? manifest.sources : []
  for (const source of sources) {
    const result = {
      type: source.type,
      path: source.path ?? null,
      skipped: false,
      sha256_checked: false,
      records_checked: 0,
      mismatches: 0
    }
    results.push(result)
    if (source.status === 'missing' || source.sha256 === null) {
      result.skipped = true
      warnings.push({
        code: 'source-missing-at-pack-time',
        message: `Source ${source.type} was recorded as missing at pack time and was not checked.`
      })
      continue
    }
    if (typeof source.path !== 'string') {
      result.skipped = true
      warnings.push({
        code: 'source-path-redacted',
        message: `Source ${source.type} has no path (redacted), so its source chain could not be re-read.`
      })
      continue
    }
    const resolved = isAbsolute(source.path) ? source.path : resolve(sourceBase, source.path)
    let buffer
    try {
      buffer = readFileSync(resolved)
    } catch (error) {
      issues.push({
        code: 'source-file-missing',
        message: `Source file for ${source.type} could not be read: ${resolved}`
      })
      continue
    }
    const actualSha = sha256Prefixed(buffer)
    result.sha256_checked = true
    if (source.sha256 !== undefined && source.sha256 !== null && source.sha256 !== actualSha) {
      result.mismatches += 1
      issues.push({
        code: 'source-sha-mismatch',
        message: `Source file hash for ${source.type} no longer matches the manifest.`
      })
    }
    let decoded
    try {
      decoded = decodeSourceBuffer(buffer, source.type)
    } catch (error) {
      issues.push({ code: 'source-decode', message: error.message })
      continue
    }
    const text = decoded.text
    let lineHashes = null
    let parsed = null
    if (source.type === 'dsh-session' || source.type === 'dsh-audit-log') {
      lineHashes = new Map()
      const lines = text.split(/\r?\n/u)
      for (let index = 0; index < lines.length; index += 1) {
        if (lines[index].trim() === '') continue
        lineHashes.set(index + 1, sha256Prefixed(lines[index]))
      }
    } else {
      try {
        parsed = JSON.parse(text)
      } catch (error) {
        issues.push({
          code: 'source-parse',
          message: `Source file for ${source.type} is no longer valid JSON: ${error.message}`
        })
        continue
      }
    }
    let pathMatchedAny = false
    for (let index = 0; index < records.length; index += 1) {
      const record = records[index]
      if (!record || record.source !== source.type) continue
      if (record.source_ref?.path !== source.path) continue
      pathMatchedAny = true
      const ref = record.source_ref
      let expected
      if (lineHashes !== null) {
        if (Number.isInteger(ref.line)) expected = lineHashes.get(ref.line)
      } else if (typeof ref.pointer === 'string') {
        const value = resolveJsonPointer(parsed, ref.pointer)
        if (value !== undefined) expected = sha256Prefixed(canonicalize(value))
      }
      if (expected === undefined) {
        issues.push({
          code: 'source-ref-unresolved',
          index,
          seq: record.seq,
          message: `Record ${record.seq} source_ref could not be resolved in the current source file.`
        })
        continue
      }
      result.records_checked += 1
      if (ref.sha256 !== expected) {
        result.mismatches += 1
        issues.push({
          code: 'source-ref-hash-mismatch',
          index,
          seq: record.seq,
          message: `Record ${record.seq} source_ref.sha256 does not match the current source record.`
        })
      }
    }
    if (!pathMatchedAny) {
      const hasTypeRecords = records.some((record) => record && record.source === source.type)
      if (hasTypeRecords) {
        warnings.push({
          code: 'source-ref-paths-missing',
          message: `No ${source.type} records matched this source path (path may be redacted), so source_ref hashes were not re-checked for it.`
        })
      }
    }
  }
  return { issues, warnings, results }
}

function manifestProblems(manifest) {
  const issues = []
  const add = (code, message) => issues.push({ code, message })
  if (!isRecord(manifest)) {
    add('manifest-object', 'manifest.json must contain a JSON object')
    return issues
  }
  if (manifest.schema_version !== SCHEMA_VERSION) add('manifest-schema-version', `manifest schema_version must be "${SCHEMA_VERSION}"`)
  if (typeof manifest.pack_id !== 'string' || manifest.pack_id === '') add('manifest-pack-id', 'manifest pack_id must be a non-empty string')
  if (!timestampOk(manifest.generated_at)) add('manifest-generated-at', 'manifest generated_at must be an ISO-8601 timestamp')
  if (!isRecord(manifest.tool) || typeof manifest.tool.name !== 'string' || typeof manifest.tool.version !== 'string') {
    add('manifest-tool', 'manifest tool must have name and version')
  }
  if (!isRecord(manifest.policy)) add('manifest-policy', 'manifest policy must be an object')
  else {
    if (manifest.policy.content !== 'none') add('manifest-policy-content', 'manifest policy.content must be "none" for v0.1')
    if (manifest.policy.zero_content !== true) add('manifest-policy-zero-content', 'manifest policy.zero_content must be true')
    if (!Number.isInteger(manifest.policy.retention_days) || manifest.policy.retention_days < 1) {
      add('manifest-policy-retention', 'manifest policy.retention_days must be a positive integer')
    }
    if (manifest.policy.network !== undefined && manifest.policy.network !== 'offline') {
      add('manifest-policy-network', 'manifest policy.network must be "offline" for the v0.1 core')
    }
  }
  if (manifest.signer !== null && manifest.signer !== undefined) {
    if (!isRecord(manifest.signer)) add('manifest-signer', 'manifest signer must be an object or null')
    else {
      if (!SIGNING_ALGS.includes(manifest.signer.alg)) add('manifest-signer-alg', 'manifest signer.alg is unsupported')
      if (typeof manifest.signer.key_id !== 'string') add('manifest-signer-key-id', 'manifest signer.key_id must be a string')
      if (!isSha256Ref(manifest.signer.fingerprint)) add('manifest-signer-fingerprint', 'manifest signer.fingerprint must be a sha256 reference')
    }
  }
  if (!Array.isArray(manifest.sources)) add('manifest-sources', 'manifest sources must be an array')
  else {
    for (const [index, source] of manifest.sources.entries()) {
      if (!isRecord(source)) {
        add('manifest-source', `manifest source ${index} must be an object`)
        continue
      }
      for (const key of Object.keys(source)) {
        if (!MANIFEST_SOURCE_FIELDS.has(key)) add('manifest-source-field', `manifest source ${index} contains unknown field "${key}"`)
      }
      if (!SOURCE_TYPES.includes(source.type)) add('manifest-source-type', `manifest source ${index} has unsupported type`)
      if (source.path !== undefined && typeof source.path !== 'string') add('manifest-source-path', `manifest source ${index} path must be a string`)
      if (source.sha256 !== null && !isSha256Ref(source.sha256)) add('manifest-source-sha256', `manifest source ${index} sha256 is invalid`)
      if (!Number.isInteger(source.records) || source.records < 0) add('manifest-source-records', `manifest source ${index} records must be a non-negative integer`)
      if (source.chain_head !== null && !isSha256Ref(source.chain_head)) add('manifest-source-chain-head', `manifest source ${index} chain_head is invalid`)
      if (source.status !== undefined && !['included', 'missing'].includes(source.status)) {
        add('manifest-source-status', `manifest source ${index} status must be included or missing`)
      }
      if (source.encoding !== undefined && source.encoding !== null && !['utf8', 'zstd'].includes(source.encoding)) {
        add('manifest-source-encoding', `manifest source ${index} encoding must be utf8, zstd or null`)
      }
    }
  }
  if (!isRecord(manifest.artifacts)) add('manifest-artifacts', 'manifest artifacts must be an object')
  if (manifest.derived_from !== null && manifest.derived_from !== undefined) {
    if (!isRecord(manifest.derived_from)) add('manifest-derived-from', 'manifest derived_from must be an object or null')
    else {
      for (const key of Object.keys(manifest.derived_from)) {
        if (!DERIVED_FROM_FIELDS.has(key)) add('manifest-derived-from-field', `derived_from contains unknown field "${key}"`)
      }
      for (const field of ['pack_id', 'manifest_sha256', 'seal_sha256', 'evidence_sha256', 'chain_head']) {
        if (typeof manifest.derived_from[field] !== 'string') add('manifest-derived-from', `derived_from.${field} must be a string`)
      }
      if (!Number.isInteger(manifest.derived_from.record_count)) add('manifest-derived-from', 'derived_from.record_count must be an integer')
    }
  }
  return issues
}

function sealProblems(seal) {
  const issues = []
  const add = (code, message) => issues.push({ code, message })
  if (!isRecord(seal)) {
    add('seal-object', 'seal.json must contain a JSON object')
    return issues
  }
  for (const key of Object.keys(seal)) {
    if (!SEAL_FIELDS.has(key)) add('seal-unknown-field', `seal contains unknown field "${key}"`)
  }
  if (seal.schema_version !== SCHEMA_VERSION) add('seal-schema-version', `seal schema_version must be "${SCHEMA_VERSION}"`)
  if (typeof seal.pack_id !== 'string') add('seal-pack-id', 'seal pack_id must be a string')
  if (!Number.isInteger(seal.record_count) || seal.record_count < 0) add('seal-record-count', 'seal record_count must be a non-negative integer')
  if (seal.chain_head !== null && !isSha256Ref(seal.chain_head)) add('seal-chain-head', 'seal chain_head must be null or a sha256 reference')
  if (!isSha256Ref(seal.merkle_root)) add('seal-merkle-root', 'seal merkle_root must be a sha256 reference')
  if (!isSha256Ref(seal.manifest_sha256)) add('seal-manifest-sha256', 'seal manifest_sha256 must be a sha256 reference')
  if (!timestampOk(seal.created_at)) add('seal-created-at', 'seal created_at must be an ISO-8601 timestamp')
  if (seal.signature !== null && seal.signature !== undefined) {
    if (!isRecord(seal.signature)) add('seal-signature', 'seal signature must be an object or null')
    else {
      for (const key of Object.keys(seal.signature)) {
        if (!SIGNATURE_FIELDS.has(key)) add('seal-signature-field', `seal signature contains unknown field "${key}"`)
      }
      if (!SIGNING_ALGS.includes(seal.signature.alg)) add('seal-signature-alg', 'seal signature alg is unsupported')
      if (typeof seal.signature.key_id !== 'string') add('seal-signature-key-id', 'seal signature key_id must be a string')
      if (!isSha256Ref(seal.signature.fingerprint)) add('seal-signature-fingerprint', 'seal signature fingerprint is invalid')
      if (!Array.isArray(seal.signature.signed_fields)) add('seal-signature-fields', 'seal signature signed_fields must be an array')
      if (!isSha256Ref(seal.signature.signed_payload)) add('seal-signature-payload', 'seal signature signed_payload is invalid')
      if (typeof seal.signature.value !== 'string' || seal.signature.value === '') add('seal-signature-value', 'seal signature value must be a non-empty string')
    }
  }
  return issues
}

/**
 * Offline verification. Integrity failures are reported as data (never thrown).
 * Usage/IO problems carry exitCode 2; record or seal problems carry exitCode 1.
 */
export function verifyPack(packDirInput, options = {}) {
  const cwd = options.cwd ?? process.cwd()
  const packDir = resolve(cwd, packDirInput)
  const checks = {
    manifest: true,
    seal: true,
    evidence: true,
    chain: true,
    schema: true,
    artifacts: true,
    redaction: true,
    coverage: true,
    sources: options.checkSources ? true : null,
    signature: true
  }
  const issues = []
  const warnings = []
  let firstBad = null
  let usageFailure = false
  const addError = (section, code, message, extra = {}) => {
    const issue = { severity: 'error', code, message, ...extra }
    issues.push(issue)
    checks[section] = false
    if (typeof extra.index === 'number') {
      if (firstBad === null || extra.index < firstBad.index) {
        firstBad = { index: extra.index, seq: extra.seq ?? null, code, message }
      }
    }
    return issue
  }
  const addWarning = (section, code, message, extra = {}) => {
    warnings.push({ severity: 'warning', code, message, ...extra })
    return { section }
  }
  const baseResult = () => ({
    ok: false,
    exitCode: 1,
    packDir,
    pack: null,
    seal: null,
    evidence: null,
    signature: { present: false, verified: null, trust: 'not-present', note: null },
    checks,
    issues,
    warnings,
    firstBad,
    sources: null
  })

  if (!dirExists(packDir)) {
    const result = baseResult()
    result.exitCode = 2
    result.issues.push({ severity: 'error', code: 'pack-not-found', message: `Pack directory not found: ${packDir}` })
    return result
  }

  const readPackFile = (name) => {
    try {
      return { ok: true, bytes: readFileSync(join(packDir, name)) }
    } catch (error) {
      return { ok: false, error }
    }
  }
  const manifestRead = readPackFile('manifest.json')
  if (!manifestRead.ok) {
    addError('manifest', 'manifest-missing', `manifest.json could not be read: ${manifestRead.error.message}`)
    const result = baseResult()
    result.exitCode = 1
    return result
  }
  let manifest
  try {
    manifest = JSON.parse(manifestRead.bytes.toString('utf8'))
  } catch (error) {
    addError('manifest', 'manifest-parse', `manifest.json is not valid JSON: ${error.message}`)
    const result = baseResult()
    result.exitCode = 1
    return result
  }
  for (const problem of manifestProblems(manifest)) addError('manifest', problem.code, problem.message)

  const sealRead = readPackFile('seal.json')
  let seal = null
  if (!sealRead.ok) {
    addError('seal', 'seal-missing', `seal.json could not be read: ${sealRead.error.message}`)
  } else {
    try {
      seal = JSON.parse(sealRead.bytes.toString('utf8'))
    } catch (error) {
      addError('seal', 'seal-parse', `seal.json is not valid JSON: ${error.message}`)
    }
  }
  if (seal !== null) {
    for (const problem of sealProblems(seal)) addError('seal', problem.code, problem.message)
    if (seal.manifest_sha256 !== sha256Prefixed(manifestRead.bytes)) {
      addError('seal', 'manifest-sha-mismatch', 'seal.manifest_sha256 does not match the manifest.json bytes')
    }
    if (seal.pack_id !== manifest.pack_id) addError('seal', 'seal-pack-id-mismatch', 'seal.pack_id does not match manifest.pack_id')
    if (seal.schema_version !== manifest.schema_version) {
      addError('seal', 'seal-schema-version-mismatch', 'seal.schema_version does not match manifest.schema_version')
    }
    if (seal.created_at !== manifest.generated_at) {
      addError('seal', 'seal-created-at-mismatch', 'seal.created_at does not match manifest.generated_at')
    }
  }

  const evidenceRead = readPackFile('evidence.jsonl')
  let parsedEvidence = { records: [], issues: [] }
  let evidenceBytes = null
  if (!evidenceRead.ok) {
    addError('evidence', 'evidence-missing', `evidence.jsonl could not be read: ${evidenceRead.error.message}`)
  } else {
    evidenceBytes = evidenceRead.bytes
    parsedEvidence = parseEvidenceText(evidenceBytes.toString('utf8'))
    for (const issue of parsedEvidence.issues) addError('evidence', issue.code, issue.message, { index: issue.index })
  }
  const records = parsedEvidence.records
  const allRecordsParsed = records.length > 0 && records.every((record) => record !== null)
  const recordCount = records.length

  if (allRecordsParsed) {
    const chainIssues = verifyChain(records)
    for (const issue of chainIssues) {
      addError('chain', issue.code, issue.message, {
        index: issue.index,
        seq: issue.seq
      })
    }
    for (let index = 0; index < records.length; index += 1) {
      const record = records[index]
      for (const problem of validateRecord(record)) {
        addError('schema', problem.code, `record ${index + 1}: ${problem.message}`, {
          index,
          seq: record?.seq ?? null
        })
      }
    }
    const actualChainHead = records.length > 0 ? records[records.length - 1].hash : null
    const actualMerkleRoot = merkleRoot(records.map((record) => record.hash))
    if (seal !== null) {
      if (seal.record_count !== recordCount) {
        addError('chain', 'record-count-mismatch', `seal.record_count is ${seal.record_count}, evidence has ${recordCount} records`)
      }
      if (seal.chain_head !== actualChainHead) {
        addError('chain', 'chain-head-mismatch', 'seal.chain_head does not match the last evidence record hash')
      }
      if (seal.merkle_root !== actualMerkleRoot) {
        addError('chain', 'merkle-root-mismatch', 'seal.merkle_root does not match the evidence record hashes')
      }
    }
    const manifestSources = Array.isArray(manifest.sources) ? manifest.sources : []
    const recordsBySource = new Map()
    for (const record of records) {
      if (!recordsBySource.has(record.source)) recordsBySource.set(record.source, [])
      recordsBySource.get(record.source).push(record)
    }
    for (const source of manifestSources) {
      if (!isRecord(source)) continue
      const ofType = recordsBySource.get(source.type) ?? []
      const allPathsPresent = ofType.every((record) => typeof record.source_ref?.path === 'string')
      if (typeof source.path !== 'string' || !allPathsPresent) continue
      const matching = ofType.filter((record) => record.source_ref?.path === source.path)
      if (matching.length !== source.records) {
        addError('manifest', 'source-record-count-mismatch', `manifest source ${source.type} records count (${source.records}) does not match evidence (${matching.length})`)
      }
      const actualHead = matching.length > 0 ? matching[matching.length - 1].hash : null
      if (source.chain_head !== actualHead) {
        addError('manifest', 'source-chain-head-mismatch', `manifest source ${source.type} chain_head does not match its last evidence record`)
      }
    }
  } else if (records.length > 0) {
    // Chain and schema checks need every line to be readable. Parse errors above are enough to fail.
    addWarning('chain', 'chain-skipped', 'Chain verification was skipped because one or more evidence lines could not be parsed.')
  }

  const artifactBytes = new Map()
  if (evidenceBytes !== null) artifactBytes.set('evidence.jsonl', evidenceBytes)
  for (const name of Object.keys(manifest.artifacts && typeof manifest.artifacts === 'object' ? manifest.artifacts : {})) {
    if (!ARTIFACT_NAME.test(name) || name === '.' || name === '..') {
      addError('artifacts', 'artifact-name-invalid', `Artifact name is not safe to read: ${name}`)
    }
  }
  const redactionRead = readPackFile('redaction.json')
  let redaction = null
  if (!redactionRead.ok) addError('artifacts', 'redaction-missing', `redaction.json could not be read: ${redactionRead.error.message}`)
  else {
    artifactBytes.set('redaction.json', redactionRead.bytes)
    try {
      redaction = JSON.parse(redactionRead.bytes.toString('utf8'))
    } catch (error) {
      addError('redaction', 'redaction-parse', `redaction.json is not valid JSON: ${error.message}`)
    }
  }
  const coverageRead = readPackFile('coverage.json')
  let coverage = null
  if (!coverageRead.ok) addError('artifacts', 'coverage-missing', `coverage.json could not be read: ${coverageRead.error.message}`)
  else {
    artifactBytes.set('coverage.json', coverageRead.bytes)
    try {
      coverage = JSON.parse(coverageRead.bytes.toString('utf8'))
    } catch (error) {
      addError('coverage', 'coverage-parse', `coverage.json is not valid JSON: ${error.message}`)
    }
  }
  if (isRecord(manifest.artifacts)) {
    for (const required of ['evidence.jsonl', 'redaction.json', 'coverage.json']) {
      if (!(required in manifest.artifacts)) {
        addError('artifacts', 'artifact-unlisted', `manifest artifacts is missing required entry: ${required}`)
      }
    }
    for (const [name, meta] of Object.entries(manifest.artifacts)) {
      if (!ARTIFACT_NAME.test(name) || name === '.' || name === '..') continue
      if (!isRecord(meta) || !isSha256Ref(meta.sha256) || !Number.isInteger(meta.bytes)) {
        addError('artifacts', 'artifact-entry-invalid', `manifest artifact entry is invalid: ${name}`)
        continue
      }
      let bytes = artifactBytes.get(name)
      if (bytes === undefined) {
        const read = readPackFile(name)
        if (!read.ok) {
          addError('artifacts', 'artifact-file-missing', `listed artifact could not be read: ${name}`)
          continue
        }
        bytes = read.bytes
      }
      if (sha256Prefixed(bytes) !== meta.sha256) {
        addError('artifacts', 'artifact-hash-mismatch', `hash mismatch for ${name}`)
      }
      if (bytes.length !== meta.bytes) {
        addError('artifacts', 'artifact-size-mismatch', `byte length mismatch for ${name}`)
      }
    }
  }
  if (redaction !== null) {
    if (redaction.schema_version !== SCHEMA_VERSION) addError('redaction', 'redaction-schema-version', 'redaction.json schema_version is not supported')
    if (redaction.pack_id !== manifest.pack_id) addError('redaction', 'redaction-pack-id-mismatch', 'redaction.json pack_id does not match manifest.pack_id')
    if (!isRecord(redaction.counts) || redaction.counts.records !== recordCount) {
      addError('redaction', 'redaction-count-mismatch', 'redaction.json counts.records does not match the evidence record count')
    }
  }
  if (coverage !== null) {
    if (coverage.schema_version !== SCHEMA_VERSION) addError('coverage', 'coverage-schema-version', 'coverage.json schema_version is not supported')
    if (coverage.pack_id !== manifest.pack_id) addError('coverage', 'coverage-pack-id-mismatch', 'coverage.json pack_id does not match manifest.pack_id')
    if (!isRecord(coverage.counts) || coverage.counts.records !== recordCount) {
      addError('coverage', 'coverage-count-mismatch', 'coverage.json counts.records does not match the evidence record count')
    }
    if (allRecordsParsed) {
      const actualKinds = {}
      for (const record of records) actualKinds[record.kind] = (actualKinds[record.kind] ?? 0) + 1
      const declaredKinds = isRecord(coverage.kinds) ? coverage.kinds : {}
      const same =
        Object.keys(actualKinds).length === Object.keys(declaredKinds).length &&
        Object.keys(actualKinds).every((key) => declaredKinds[key] === actualKinds[key])
      if (!same) addError('coverage', 'coverage-kinds-mismatch', 'coverage.json kinds do not match the evidence records')
    }
  }

  // Signature and signer checks.
  const signer = manifest.signer ?? null
  const sealSignature = seal && isRecord(seal) && isRecord(seal.signature) ? seal.signature : null
  const signed = sealSignature !== null
  let signatureResult = {
    present: signed,
    alg: signed ? sealSignature.alg ?? null : null,
    key_id: signed ? sealSignature.key_id ?? null : null,
    fingerprint: signed ? sealSignature.fingerprint ?? null : null,
    verified: null,
    trust: 'not-present',
    note: null
  }
  let suppliedKey = null
  let suppliedKeySource = null
  if (options.key) {
    suppliedKey = options.key
    suppliedKeySource = 'provided-key'
  } else if (options.keyPath) {
    try {
      suppliedKey = loadKeyFile(resolve(cwd, options.keyPath), { role: 'any' })
      suppliedKeySource = 'provided-key'
    } catch (error) {
      usageFailure = true
      addError('signature', 'key-load-failed', `Could not load verification key: ${error.message}`)
    }
  } else if (options.keyConfig) {
    try {
      suppliedKey = loadVerificationKeyFromConfig(options.keyConfig, options.keyBaseDir ?? cwd)
      suppliedKeySource = 'provided-key'
    } catch (error) {
      usageFailure = true
      addError('signature', 'key-load-failed', `Could not load configured verification key: ${error.message}`)
    }
  }
  if (options.fingerprint !== undefined) {
    if (signer === null || signer.fingerprint !== options.fingerprint) {
      addError('signature', 'signer-key-mismatch', 'The pinned signer fingerprint does not match manifest.signer.fingerprint')
    }
  }
  const signedFieldList = Array.isArray(sealSignature?.signed_fields) ? sealSignature.signed_fields : null
  if (signed && signer !== null) {
    if (signer.alg !== sealSignature.alg) addError('signature', 'signer-alg-mismatch', 'manifest signer alg does not match seal signature alg')
    if (signer.key_id !== sealSignature.key_id) addError('signature', 'signer-key-id-mismatch', 'manifest signer key_id does not match seal signature key_id')
    if (signer.fingerprint !== sealSignature.fingerprint) {
      addError('signature', 'signer-fingerprint-mismatch', 'manifest signer fingerprint does not match seal signature fingerprint')
    }
    if (signedFieldList === null || signedFieldList.length !== SEAL_SIGNED_FIELDS.length ||
        SEAL_SIGNED_FIELDS.some((field, index) => signedFieldList[index] !== field)) {
      addError('signature', 'signature-fields-mismatch', 'seal signature signed_fields are not the documented v0.1 fields')
    }
    if (seal !== null) {
      const payloadText = canonicalize(
        sealSigningPayload({
          pack_id: seal.pack_id,
          schema_version: seal.schema_version,
          record_count: seal.record_count,
          chain_head: seal.chain_head,
          manifest_sha256: seal.manifest_sha256,
          created_at: seal.created_at
        })
      )
      if (sealSignature.signed_payload !== sha256Prefixed(payloadText)) {
        addError('signature', 'signature-payload-mismatch', 'seal signature signed_payload does not match the seal fields')
      }
      if (suppliedKey !== null) {
        if (suppliedKey.alg !== sealSignature.alg) {
          addError('signature', 'signing-key-alg-mismatch', `verification key alg ${suppliedKey.alg} does not match signature alg ${sealSignature.alg}`)
          signatureResult.verified = false
        } else if (suppliedKey.fingerprint !== signer.fingerprint) {
          addError('signature', 'signer-key-mismatch', 'verification key fingerprint does not match manifest.signer.fingerprint')
          signatureResult.verified = false
        } else {
          try {
            signatureResult.verified = verifyCanonical(suppliedKey, payloadText, sealSignature.value)
          } catch (error) {
            addError('signature', 'signature-verify-error', `Signature verification failed: ${error.message}`)
            signatureResult.verified = false
          }
          if (signatureResult.verified === false) {
            addError('signature', 'signature-invalid', 'The seal signature is not valid for the signing key')
          } else if (signatureResult.verified === true) {
            signatureResult.trust = suppliedKeySource ?? 'provided-key'
          }
        }
      } else if (sealSignature.alg === 'ed25519') {
        if (typeof signer.public_key !== 'string' || signer.public_key === '') {
          addError('signature', 'signer-public-key-missing', 'Ed25519 signature has no embedded public key; pass --key')
          signatureResult.verified = false
        } else {
          let publicKey
          try {
            publicKey = loadPublicKeyPem(signer.public_key, 'manifest signer public key')
          } catch (error) {
            addError('signature', 'signer-public-key-invalid', error.message)
            signatureResult.verified = false
          }
          if (publicKey) {
            if (publicKey.fingerprint !== signer.fingerprint) {
              addError('signature', 'signer-fingerprint-mismatch', 'Embedded public key fingerprint does not match manifest signer fingerprint')
              signatureResult.verified = false
            } else {
              try {
                signatureResult.verified = verifyCanonical(publicKey, payloadText, sealSignature.value)
              } catch (error) {
                addError('signature', 'signature-verify-error', `Signature verification failed: ${error.message}`)
                signatureResult.verified = false
              }
              if (signatureResult.verified === false) {
                addError('signature', 'signature-invalid', 'The seal signature is not valid for the embedded public key')
              } else if (signatureResult.verified === true) {
                if (options.fingerprint !== undefined) {
                  signatureResult.trust = 'fingerprint-pinned'
                } else {
                  signatureResult.trust = 'embedded-public-key'
                  addWarning(
                    'signature',
                    'embedded-public-key',
                    'The signature was checked against the public key embedded in the pack. Signer identity is not established; pass --key or pin --fingerprint.'
                  )
                }
              }
            }
          }
        }
      } else if (sealSignature.alg === 'hmac-sha256') {
        if (options.requireSignature === false) {
          signatureResult.verified = null
          signatureResult.trust = 'unverifiable'
          addWarning(
            'signature',
            'hmac-signature-unverifiable',
            'No HMAC key was supplied; the signature could not be verified.'
          )
        } else {
          usageFailure = true
          addError('signature', 'hmac-key-required', 'This pack uses an HMAC signature; pass --key with the shared key file to verify it.')
          signatureResult.verified = null
          signatureResult.trust = 'unverifiable'
        }
      } else {
        addError('signature', 'signature-alg-unsupported', 'Unsupported seal signature algorithm')
      }
    }
  } else if (signed) {
    addError('signature', 'signer-metadata-missing', 'seal.json has a signature but manifest.signer is null')
  } else {
    const allowUnsigned = options.allowUnsigned === true
    const requireSignature = options.requireSignature !== false
    if (!requireSignature || allowUnsigned) {
      addWarning(
        'signature',
        'unsigned-pack',
        'The pack is unsigned; signature verification is limited to integrity checks.'
      )
      signatureResult.trust = 'not-present'
    } else {
      addError('signature', 'signature-missing', 'The pack has no seal signature; pass --allow-unsigned to inspect it anyway.')
    }
  }
  signatureResult.note = signed
    ? 'A valid signature shows key possession at signing time, not signer identity, non-repudiation or source completeness.'
    : 'No signature is present. The hash chain still detects edits after this pack was produced.'
  if (signer !== null && signer.identity_established !== false && signer.identity_established !== undefined) {
    addWarning('signature', 'signer-identity-claim', 'manifest.signer.identity_established is not false; v0.1 does not establish signer identity.')
  }

  const sourceBase = options.sourceBase ? resolve(cwd, options.sourceBase) : cwd
  let sourceResults = null
  if (options.checkSources) {
    const inspected = inspectSources({
      manifest,
      records: records.filter((record) => record !== null),
      sourceBase
    })
    for (const issue of inspected.issues) {
      addError('sources', issue.code, issue.message, {
        ...(issue.index !== undefined ? { index: issue.index } : {}),
        ...(issue.seq !== undefined ? { seq: issue.seq } : {})
      })
    }
    for (const warning of inspected.warnings) addWarning('sources', warning.code, warning.message)
    sourceResults = inspected.results
  }

  // Unlisted files in the pack directory are not covered by the manifest/seal.
  try {
    for (const entry of readdirSync(packDir, { withFileTypes: true })) {
      if (!entry.isFile()) continue
      if (entry.name === 'manifest.json' || entry.name === 'seal.json') continue
      if (isRecord(manifest.artifacts) && entry.name in manifest.artifacts) continue
      addWarning('pack', 'unlisted-pack-file', `File is not listed in manifest.artifacts and is not covered by the seal: ${entry.name}`)
    }
  } catch {
    // Directory listing is best-effort; a read error is reported by file checks.
  }

  const hasError = issues.some((issue) => issue.severity === 'error')
  const exitCode = usageFailure ? 2 : hasError ? 1 : 0
  const recordsForSummary = records.filter((record) => record !== null)
  const result = {
    ok: exitCode === 0,
    exitCode,
    packDir,
    pack: {
      pack_id: manifest.pack_id ?? null,
      generated_at: manifest.generated_at ?? null,
      schema_version: manifest.schema_version ?? null,
      tool: manifest.tool ?? null,
      policy: manifest.policy ?? null,
      derived_from: manifest.derived_from ?? null
    },
    seal: seal === null
      ? null
      : {
          record_count: seal.record_count ?? null,
          chain_head: seal.chain_head ?? null,
          merkle_root: seal.merkle_root ?? null,
          manifest_sha256: seal.manifest_sha256 ?? null,
          created_at: seal.created_at ?? null
        },
    evidence: {
      records: recordCount,
      parsed_records: recordsForSummary.length,
      chain_head: allRecordsParsed && records.length > 0 ? records[records.length - 1].hash : null,
      merkle_root: allRecordsParsed ? merkleRoot(records.map((record) => record.hash)) : null,
      kinds: allRecordsParsed
        ? records.reduce((counts, record) => {
            counts[record.kind] = (counts[record.kind] ?? 0) + 1
            return counts
          }, {})
        : null
    },
    signature: signatureResult,
    checks,
    issues,
    warnings,
    firstBad,
    sources: sourceResults
  }
  return result
}

// Expose the helper for tests and future CLI flags without changing verifyPack's contract.
export { inspectSources }
