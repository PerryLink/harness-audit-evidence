import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { canonicalize, sha256Prefixed } from './canonical.mjs'
import {
  SEAL_SIGNED_FIELDS,
  chainHead,
  merkleRoot,
  sealRecords,
  sealSigningPayload
} from './chain.mjs'
import { loadConfig, resolvePackSources } from './config.mjs'
import { buildEcsJsonl, buildOtelJsonl } from './exports.mjs'
import {
  generateEd25519KeyPair,
  generateHmacKey,
  loadKeyFile,
  loadSigningKeyFromConfig,
  signCanonical,
  signerMetadataForKey
} from './keys.mjs'
import { DEFAULT_REDACTION_POLICY } from './policies.mjs'
import { findPairingGaps, loadSource } from './sources.mjs'
import { SCHEMA_VERSION, VERSION, ZERO_CONTENT_MARK } from './version.mjs'
import {
  HaeError,
  ensureAbsent,
  fileExists,
  makePackId,
  nowIso,
  parseIsoTimestamp
} from './util.mjs'

const DEFAULT_LIMITATIONS = [
  'The dsh-ee audit source covers the control plane only; host activity needs DSH session logs or a host audit log source.',
  'dsh-audit-log covers only code that appends to that log; it is not a complete host audit by itself.',
  'DSH session logs may not contain plugin-installation or per-credential-use events; those gaps are not inferred.',
  'There is no dedicated sandbox-denial event in the session source; sandbox.denied is derived from a tool/result text marker and is marked confidence "derived".',
  'OS-level egress, endpoint telemetry and IdP evidence are outside v0.1.',
  'Host snapshot records are point-in-time observations; v0.1 does not compute a snapshot diff.',
  'The dsh-ee adapter reads a saved audit.view response file in this preview; it does not perform live HTTP pagination or token handling.',
  'DSH session logs must be format generation 4 JSONL, plain or concatenated Zstandard frames; older generations are rejected rather than reinterpreted.',
  'Only the documented audit-oriented session event types are mapped; other event types are counted as coverage gaps.',
  'Daily retention segments, tombstones and external anchors are described in docs/RETENTION.md but are not implemented in the v0.1 pack format.',
  'No WORM storage or external anchor is provided. Retention is operator policy; truncation of the evidence file is reported as a verification failure.',
  'A local signature shows key possession at signing time only. Signer identity needs a customer PKI/process or a pinned public key.',
  'Redaction and hashing are best-effort metadata policies, not data-loss-prevention products.',
  'Control mapping reports evidence coverage only; they are not audit opinions, certifications, or compliance determinations.'
]

const NOT_COLLECTED = [
  'user and assistant message text',
  'prompt and request bodies',
  'tool arguments and tool result text',
  'command text and slash-command arguments',
  'approval reasons (only a SHA-256 digest is recorded when present)',
  'DSH session header cwd and agentPreset fields',
  'dsh-ee detail values and target values',
  'credential values and secret material',
  'IP address and client strings from dsh-ee audit pages',
  'raw source files and their paths (only configured path references are recorded)'
]

function countLabels(records) {
  const counts = {}
  for (const record of records) {
    for (const label of record.labels ?? []) {
      counts[label] = (counts[label] ?? 0) + 1
    }
  }
  return counts
}

function countBy(records, selector) {
  const counts = {}
  for (const record of records) {
    const key = selector(record)
    if (key === undefined) continue
    counts[key] = (counts[key] ?? 0) + 1
  }
  return counts
}

function mergeSourceCoverage(meta, entry) {
  const source = {
    type: meta.type,
    path: meta.path,
    status: meta.sha256 === null ? 'missing' : 'included',
    sha256: meta.sha256,
    labels: meta.labels,
    records: entry ? entry.records : 0,
    source_records: meta.raw_records,
    chain_head: entry ? entry.chain_head : null,
    source_chain: meta.source_chain ?? 'not-applicable'
  }
  for (const field of [
    'encoding',
    'notes',
    'skipped_event_types',
    'unmapped_actions',
    'unmapped_kinds',
    'source_anchor',
    'session_header'
  ]) {
    if (meta[field] !== undefined) source[field] = meta[field]
  }
  return source
}

function makeRedactionReceipt(packId, records, generatedAt) {
  return {
    schema_version: SCHEMA_VERSION,
    pack_id: packId,
    generated_at: generatedAt,
    policy: {
      id: ZERO_CONTENT_MARK,
      description:
        'Ingest-time zero-content policy: only metadata, status fields and SHA-256 digests are collected.'
    },
    content: 'none',
    zero_content: true,
    labels: countLabels(records),
    counts: {
      records: records.length,
      redacted_records: 0,
      fields_removed: 0,
      fields_hashed: 0,
      policy_markers_added: records.length
    },
    applied_rules: [],
    salt: null,
    note:
      'This receipt records policy application metadata and counts only. It contains no removed values. ' +
      'Post-hoc redaction is a separate operation that creates a new pack and does not modify this pack.'
  }
}

function makeCoverage({
  packId,
  generatedAt,
  range,
  sources,
  coverageEntries,
  events,
  gaps,
  confidence
}) {
  const kinds = countBy(events, (event) => event.kind)
  const sourcesIncluded = coverageEntries.filter((entry) => entry.status === 'included').length
  const missingSources = coverageEntries.filter((entry) => entry.status === 'missing').length
  return {
    schema_version: SCHEMA_VERSION,
    pack_id: packId,
    generated_at: generatedAt,
    range,
    counts: {
      records: events.length,
      sources: sources.length,
      included_sources: sourcesIncluded,
      missing_sources: missingSources,
      gaps: gaps.length
    },
    kinds,
    confidence: {
      native: confidence.native,
      derived: confidence.derived,
      note: 'Derived means a field was inferred from a documented source pattern and is labelled confidence "derived".'
    },
    sources: coverageEntries,
    gaps,
    not_collected: NOT_COLLECTED,
    limitations: DEFAULT_LIMITATIONS,
    note:
      'Coverage describes what this pack contains and what it does not. It is not a completeness score ' +
      'and does not establish that all activity was captured.'
  }
}

/**
 * Build a fresh, sealed evidence pack. No network access is performed.
 */
export function buildPack(options = {}) {
  const cwd = options.cwd ?? process.cwd()
  const generatedAt = parseIsoTimestamp(options.now ?? nowIso(), 'generated_at')
  const { config, configPath, baseDir } = loadConfig(options.configPath, cwd)
  const packId = makePackId(generatedAt, options.packId ?? options.id)
  const sources = resolvePackSources(config, baseDir, options.sourceOptions ?? [], cwd)
  if (sources.length === 0) {
    throw new HaeError(
      'No sources are configured. Add sources to hae.config.json or pass --source <type>=<path>.'
    )
  }
  const from = options.from ? parseIsoTimestamp(options.from, '--from') : null
  const to = options.to ? parseIsoTimestamp(options.to, '--to') : null
  if (from && to && from > to) throw new HaeError('--from must not be later than --to')
  const retentionDays = options.retentionDays ?? config.retention?.days ?? 180
  if (!Number.isInteger(retentionDays) || retentionDays < 1) {
    throw new HaeError('retention days must be a positive integer')
  }

  let signingKey = null
  if (!options.noSign) {
    if (options.keyPath) {
      signingKey = loadKeyFile(resolve(cwd, options.keyPath), { role: 'sign' })
    } else if (config.key) {
      signingKey = loadSigningKeyFromConfig(config.key, baseDir)
    } else {
      throw new HaeError('No signing key. Use init, --key <path>, or --no-sign for an unsigned debug pack.')
    }
  }

  const sourceGaps = []
  const sourceMetas = []
  const entries = []
  let order = 0
  for (let sourceIndex = 0; sourceIndex < sources.length; sourceIndex += 1) {
    const source = sources[sourceIndex]
    if (!fileExists(source.resolvedPath)) {
      if (!options.allowMissingSource) {
        throw new HaeError(
          `Source file not found: ${source.path} (${source.resolvedPath}). ` +
            'Pass --allow-missing-source to record a coverage gap instead of failing.'
        )
      }
      const meta = {
        type: source.type,
        path: source.path,
        resolvedPath: source.resolvedPath,
        sha256: null,
        labels: [...source.labels],
        origin: source.origin,
        raw_records: 0,
        source_chain: 'not-applicable',
        missing: true,
        notes: ['Configured source file was not found. No records were fabricated for it.']
      }
      sourceMetas.push(meta)
      sourceGaps.push({
        code: 'source-missing',
        source: source.type,
        count: 1,
        detail: 'Configured source file was not found; no records were fabricated.'
      })
      continue
    }
    const loaded = loadSource(source, { observedAt: generatedAt })
    sourceMetas.push(loaded.meta)
    sourceGaps.push(...loaded.gaps)
    for (const event of loaded.events) {
      const ts = Date.parse(event.ts)
      if (from && ts < Date.parse(from)) continue
      if (to && ts > Date.parse(to)) continue
      entries.push({ event, sourceIndex, order })
      order += 1
    }
  }
  entries.sort((a, b) => {
    const diff = Date.parse(a.event.ts) - Date.parse(b.event.ts)
    return diff !== 0 ? diff : a.order - b.order
  })
  if (entries.length === 0) {
    throw new HaeError('No source records remain after filtering; refusing to create an empty pack.')
  }
  const sealed = sealRecords(entries.map((entry) => entry.event))
  const events = sealed
  for (let index = 0; index < entries.length; index += 1) entries[index].event = events[index]
  const evidenceText = `${events.map((event) => canonicalize(event)).join('\n')}\n`

  const perSource = sourceMetas.map((meta, index) => ({
    meta,
    index,
    records: 0,
    chain_head: null
  }))
  for (const entry of entries) {
    const target = perSource[entry.sourceIndex]
    target.records += 1
    target.chain_head = entry.event.hash
  }
  const manifestSources = perSource.map(({ meta, records, chain_head }) => ({
    type: meta.type,
    path: meta.path,
    sha256: meta.sha256,
    range: { from, to },
    records,
    chain_head,
    source_records: meta.raw_records,
    status: meta.sha256 === null ? 'missing' : 'included',
    source_chain: meta.source_chain ?? 'not-applicable',
    encoding: meta.encoding ?? null
  }))

  const pairingGaps = findPairingGaps(events)
  const gaps = [...sourceGaps, ...pairingGaps]
  const coverageEntries = perSource.map(({ meta, records, chain_head }) =>
    mergeSourceCoverage(meta, { records, chain_head })
  )
  const confidence = {
    native: events.filter((event) => (event.sandbox?.confidence ?? 'native') !== 'derived').length,
    derived: events.filter((event) => event.sandbox?.confidence === 'derived').length
  }
  const coverage = makeCoverage({
    packId,
    generatedAt,
    range: { from, to },
    sources,
    coverageEntries,
    events,
    gaps,
    confidence
  })
  const redactionReceipt = makeRedactionReceipt(packId, events, generatedAt)

  const artifacts = {}
  artifacts['evidence.jsonl'] = {
    sha256: sha256Prefixed(evidenceText),
    bytes: Buffer.byteLength(evidenceText)
  }
  const redactionText = `${JSON.stringify(redactionReceipt, null, 2)}\n`
  artifacts['redaction.json'] = {
    sha256: sha256Prefixed(redactionText),
    bytes: Buffer.byteLength(redactionText)
  }
  const coverageText = `${JSON.stringify(coverage, null, 2)}\n`
  artifacts['coverage.json'] = {
    sha256: sha256Prefixed(coverageText),
    bytes: Buffer.byteLength(coverageText)
  }

  const extraFiles = {}
  if (options.ecs) {
    const ecsText = buildEcsJsonl(events)
    extraFiles['ecs.jsonl'] = ecsText
    artifacts['ecs.jsonl'] = { sha256: sha256Prefixed(ecsText), bytes: Buffer.byteLength(ecsText) }
  }
  if (options.otel) {
    const otelText = buildOtelJsonl(events)
    extraFiles['otel.jsonl'] = otelText
    artifacts['otel.jsonl'] = { sha256: sha256Prefixed(otelText), bytes: Buffer.byteLength(otelText) }
  }

  const signer = signingKey ? signerMetadataForKey(signingKey) : null
  const manifest = {
    schema_version: SCHEMA_VERSION,
    pack_id: packId,
    generated_at: generatedAt,
    tool: { name: 'harness-audit-evidence', version: VERSION },
    policy: {
      content: 'none',
      zero_content: true,
      content_statement:
        'Only metadata, status fields and SHA-256 digests are collected. Prompts, message bodies, tool arguments/results, command text, credential values and dsh-ee detail values are not copied.',
      redaction_policy: ZERO_CONTENT_MARK,
      retention_days: retentionDays,
      network: 'offline'
    },
    signer,
    sources: manifestSources,
    artifacts,
    derived_from: null
  }
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`
  const manifestSha = sha256Prefixed(manifestText)
  const sealPayloadFields = {
    pack_id: packId,
    schema_version: SCHEMA_VERSION,
    record_count: events.length,
    chain_head: chainHead(events),
    manifest_sha256: manifestSha,
    created_at: generatedAt
  }
  const sealPayload = sealSigningPayload(sealPayloadFields)
  const sealPayloadText = canonicalize(sealPayload)
  const seal = {
    schema_version: SCHEMA_VERSION,
    pack_id: packId,
    record_count: events.length,
    chain_head: sealPayloadFields.chain_head,
    merkle_root: merkleRoot(events.map((event) => event.hash)),
    manifest_sha256: manifestSha,
    created_at: generatedAt,
    signature: signingKey
      ? {
          alg: signingKey.alg,
          key_id: signingKey.keyId,
          fingerprint: signingKey.fingerprint,
          signed_fields: SEAL_SIGNED_FIELDS,
          signed_payload: sha256Prefixed(sealPayloadText),
          value: signCanonical(signingKey, sealPayloadText),
          note:
            'Signature covers the canonical seal payload. It shows possession of the local signing key at signing time; it does not establish signer identity or non-repudiation.'
        }
      : null
  }
  const sealText = `${JSON.stringify(seal, null, 2)}\n`

  const outDir = options.outDir
    ? resolve(cwd, options.outDir)
    : resolve(baseDir, config.pack_dir ?? 'pack')
  ensureAbsent(outDir, 'Output pack directory')
  mkdirSync(outDir, { recursive: true })
  const files = {
    'evidence.jsonl': evidenceText,
    'redaction.json': redactionText,
    'coverage.json': coverageText,
    ...extraFiles,
    'manifest.json': manifestText,
    'seal.json': sealText
  }
  for (const [name, text] of Object.entries(files)) {
    writeFileSync(resolve(outDir, name), text, 'utf8')
  }

  return {
    packDir: outDir,
    packId,
    recordCount: events.length,
    chainHead: chainHead(events),
    manifestSha256: manifestSha,
    signer,
    unsigned: !signingKey,
    artifacts,
    kinds: countBy(events, (event) => event.kind),
    sources: manifestSources,
    gaps,
    configPath,
    files: Object.keys(files)
  }
}

function writePem(path, text, mode = 0o600) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text, { encoding: 'utf8', mode })
}

/**
 * Create a workspace with a config, default redaction policy and a local key.
 * Existing config files are never overwritten.
 */
export function initWorkspace(options = {}) {
  const cwd = options.cwd ?? process.cwd()
  const dir = resolve(cwd, options.dir ?? '.')
  const keyType = options.keyType ?? 'ed25519'
  if (!['ed25519', 'hmac-sha256'].includes(keyType)) {
    throw new HaeError('--key-type must be "ed25519" or "hmac-sha256"')
  }
  const configPath = resolve(dir, 'hae.config.json')
  ensureAbsent(configPath, 'Config file')
  mkdirSync(dir, { recursive: true })
  const keysDir = resolve(dir, '.hae', 'keys')
  if (existsSync(keysDir)) {
    const existing = resolve(keysDir, keyType === 'ed25519' ? 'ed25519.private.pem' : 'hmac.json')
    if (existsSync(existing)) {
      throw new HaeError(`Key file already exists; refusing to overwrite: ${existing}`)
    }
  }
  mkdirSync(keysDir, { recursive: true })
  let keyConfig
  let publicKeyPem = null
  let fingerprint
  let keyId
  if (keyType === 'ed25519') {
    const pair = generateEd25519KeyPair()
    const privatePath = resolve(keysDir, 'ed25519.private.pem')
    const publicPath = resolve(keysDir, 'ed25519.public.pem')
    const metadataPath = resolve(keysDir, 'key.json')
    writePem(privatePath, pair.privateKeyPem, 0o600)
    writePem(publicPath, pair.publicKeyPem, 0o644)
    writeFileSync(
      metadataPath,
      `${JSON.stringify(
        {
          alg: 'ed25519',
          key_id: pair.keyId,
          fingerprint: pair.fingerprint,
          private_key: 'ed25519.private.pem',
          public_key: 'ed25519.public.pem',
          note: 'Local Ed25519 key generated by Harness Audit Evidence init. Keep the private key out of version control.'
        },
        null,
        2
      )}\n`,
      'utf8'
    )
    keyConfig = {
      alg: 'ed25519',
      private_key: '.hae/keys/ed25519.private.pem',
      public_key: '.hae/keys/ed25519.public.pem',
      key_id: pair.keyId,
      fingerprint: pair.fingerprint
    }
    publicKeyPem = pair.publicKeyPem
    fingerprint = pair.fingerprint
    keyId = pair.keyId
  } else {
    const key = generateHmacKey()
    const hmacPath = resolve(keysDir, 'hmac.json')
    writeFileSync(
      hmacPath,
      `${JSON.stringify(
        {
          alg: 'hmac-sha256',
          key: key.secretBase64,
          key_id: key.keyId,
          fingerprint: key.fingerprint,
          note: 'Local HMAC key generated by Harness Audit Evidence init. Keep this file out of version control.'
        },
        null,
        2
      )}\n`,
      { encoding: 'utf8', mode: 0o600 }
    )
    keyConfig = {
      alg: 'hmac-sha256',
      key_file: '.hae/keys/hmac.json',
      key_id: key.keyId,
      fingerprint: key.fingerprint
    }
    fingerprint = key.fingerprint
    keyId = key.keyId
  }
  writeFileSync(resolve(dir, '.hae', '.gitignore'), 'keys/\n', 'utf8')
  mkdirSync(resolve(dir, 'policy'), { recursive: true })
  writeFileSync(
    resolve(dir, 'policy', 'redaction-default.json'),
    `${JSON.stringify(DEFAULT_REDACTION_POLICY, null, 2)}\n`,
    { encoding: 'utf8' }
  )
  const config = {
    schema_version: SCHEMA_VERSION,
    pack_dir: 'pack',
    sources: [],
    key: keyConfig,
    retention: { days: 180 },
    redaction: { policy: 'default', policy_file: 'policy/redaction-default.json' },
    network: 'offline'
  }
  writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, 'utf8')
  return {
    dir,
    configPath,
    keyType,
    keyId,
    fingerprint,
    publicKeyPem,
    keyConfig
  }
}
