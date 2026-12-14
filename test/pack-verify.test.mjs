import test from 'node:test'
import assert from 'node:assert/strict'
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync
} from 'node:fs'
import { join } from 'node:path'
import { zstdCompressSync } from 'node:zlib'
import { buildPack, initWorkspace, sha256Prefixed, verifyPack } from '../src/index.mjs'
import { HaeError } from '../src/util.mjs'
import {
  CONTENT_SENTINELS,
  NOW,
  buildSamplePack,
  inputsDir,
  makeTempDir,
  readEvidence,
  root,
  sampleConfig,
  samplePublicKey,
  samplesDir
} from './helpers.mjs'

test('init creates an Ed25519 workspace and refuses to overwrite it', (t) => {
  const dir = makeTempDir(t)
  const workspace = initWorkspace({ cwd: dir, dir: 'ws' })
  assert.equal(workspace.keyType, 'ed25519')
  assert.match(workspace.fingerprint, /^sha256:[0-9a-f]{64}$/u)
  assert.match(workspace.publicKeyPem, /BEGIN PUBLIC KEY/u)
  assert.ok(existsSync(workspace.configPath))
  const config = JSON.parse(readFileSync(workspace.configPath, 'utf8'))
  assert.equal(config.key.alg, 'ed25519')
  assert.equal(config.sources.length, 0)
  assert.equal(config.redaction.policy, 'default')
  if (process.platform !== 'win32') {
    assert.equal(statSync(join(dir, 'ws', '.hae', 'keys', 'ed25519.private.pem')).mode & 0o777, 0o600)
  }
  assert.throws(
    () => initWorkspace({ cwd: dir, dir: 'ws' }),
    (error) => error instanceof HaeError && /refusing to overwrite/iu.test(error.message)
  )
})

test('pack covers all eight kinds and verifies offline, including source re-read', (t) => {
  const { outDir } = buildSamplePack(t, 'mini', { ecs: true, otel: true })
  const result = verifyPack(outDir, {
    cwd: root,
    sourceBase: samplesDir,
    checkSources: true
  })
  assert.equal(result.exitCode, 0, JSON.stringify(result.issues))
  assert.equal(result.ok, true)
  assert.equal(result.issues.length, 0)
  assert.equal(result.signature.verified, true)
  assert.equal(result.signature.trust, 'embedded-public-key')
  assert.ok(result.warnings.some((warning) => warning.code === 'embedded-public-key'))
  const records = readEvidence(outDir)
  const kinds = new Set(records.map((record) => record.kind))
  for (const kind of ['session', 'approval', 'tool', 'sandbox', 'plugin', 'credential', 'upload', 'config']) {
    assert.ok(kinds.has(kind), `missing kind ${kind}`)
  }
  assert.equal(result.seal.record_count, records.length)
  assert.ok(records.every((record) => record.v === '0.1'))
  const manifest = JSON.parse(readFileSync(join(outDir, 'manifest.json'), 'utf8'))
  assert.equal(manifest.policy.content, 'none')
  assert.equal(manifest.policy.zero_content, true)
  assert.equal(manifest.policy.retention_days, 180)
  assert.ok(existsSync(join(outDir, 'ecs.jsonl')))
  assert.ok(existsSync(join(outDir, 'otel.jsonl')))
})

test('DSH session logs with concatenated Zstandard frames are decoded read-only', (t) => {
  const dir = makeTempDir(t)
  const text = readFileSync(join(inputsDir, 'dsh-session.jsonl'), 'utf8')
  const firstNewline = text.indexOf('\n')
  const headerLine = `${text.slice(0, firstNewline)}\n`
  const eventLines = text.slice(firstNewline + 1)
  const compressed = Buffer.concat([
    zstdCompressSync(Buffer.from(headerLine)),
    zstdCompressSync(Buffer.from(eventLines))
  ])
  const compressedPath = join(dir, 'session.jsonl.zstd')
  writeFileSync(compressedPath, compressed)
  const packDir = join(dir, 'pack')
  buildPack({
    cwd: root,
    configPath: sampleConfig,
    sourceOptions: [`dsh-session=${compressedPath}`],
    outDir: packDir,
    packId: 'hae-test-zstd',
    now: NOW
  })
  const verification = verifyPack(packDir, { cwd: root, checkSources: true })
  assert.equal(verification.exitCode, 0, JSON.stringify(verification.issues))
  const records = readEvidence(packDir)
  assert.ok(records.some((record) => record.source === 'dsh-session' && record.source_seq === 1))
  const coverage = JSON.parse(readFileSync(join(packDir, 'coverage.json'), 'utf8'))
  assert.equal(coverage.sources[0].encoding, 'zstd')
  const manifest = JSON.parse(readFileSync(join(packDir, 'manifest.json'), 'utf8'))
  assert.equal(manifest.sources[0].sha256, sha256Prefixed(compressed))
})

test('zero-content claim holds: no synthetic prompt, result, detail, credential, IP or profile text leaks', (t) => {
  const { outDir } = buildSamplePack(t, 'zero', { ecs: true, otel: true })
  for (const file of readdirSync(outDir)) {
    const text = readFileSync(join(outDir, file), 'utf8')
    for (const sentinel of CONTENT_SENTINELS) {
      assert.ok(!text.includes(sentinel), `${file} leaked ${sentinel}`)
    }
    assert.ok(!text.includes('203.0.113.10'), `${file} leaked an IP address`)
  }
  const records = readEvidence(outDir)
  for (const record of records) {
    assert.equal('detail' in record, false)
    assert.equal('prompt' in record, false)
    assert.equal('result' in record, false)
    assert.equal('arguments' in record, false)
  }
  const derived = records.find((record) => record.action === 'sandbox.denied')
  assert.ok(derived)
  assert.equal(derived.sandbox.denied, true)
  assert.equal(derived.sandbox.confidence, 'derived')
  const coverage = JSON.parse(readFileSync(join(outDir, 'coverage.json'), 'utf8'))
  assert.equal(coverage.confidence.derived, 1)
  assert.ok(coverage.gaps.some((gap) => gap.code === 'unsupported-session-event-type'))
  const receipt = JSON.parse(readFileSync(join(outDir, 'redaction.json'), 'utf8'))
  assert.equal(receipt.zero_content, true)
  assert.equal(receipt.counts.fields_removed, 0)
  assert.equal(receipt.counts.fields_hashed, 0)
})

test('a changed evidence record is rejected and firstBad points at the record', (t) => {
  const { outDir } = buildSamplePack(t, 'tamper')
  const path = join(outDir, 'evidence.jsonl')
  const lines = readFileSync(path, 'utf8').split('\n')
  const record = JSON.parse(lines[1])
  record.action = 'tampered.action'
  lines[1] = JSON.stringify(record)
  writeFileSync(path, lines.join('\n'), 'utf8')
  const result = verifyPack(outDir, { cwd: root })
  assert.equal(result.exitCode, 1)
  assert.equal(result.ok, false)
  assert.equal(result.firstBad.index, 1)
  assert.equal(result.firstBad.seq, 2)
  assert.ok(result.issues.some((issue) => issue.code === 'hash-mismatch'))
  assert.ok(result.issues.some((issue) => issue.code === 'artifact-hash-mismatch'))
})

test('reordered evidence lines are rejected at the first out-of-order position', (t) => {
  const { outDir } = buildSamplePack(t, 'order')
  const path = join(outDir, 'evidence.jsonl')
  const lines = readFileSync(path, 'utf8').split('\n')
  const first = lines[0]
  lines[0] = lines[1]
  lines[1] = first
  writeFileSync(path, lines.join('\n'), 'utf8')
  const result = verifyPack(outDir, { cwd: root })
  assert.equal(result.exitCode, 1)
  assert.equal(result.firstBad.index, 0)
  assert.equal(result.firstBad.code, 'sequence-mismatch')
})

test('seal signature tamper and manifest tamper are both detected', (t) => {
  const sealPack = buildSamplePack(t, 'seal-tamper')
  const sealPath = join(sealPack.outDir, 'seal.json')
  const seal = JSON.parse(readFileSync(sealPath, 'utf8'))
  seal.signature.value = Buffer.alloc(64, 7).toString('base64')
  writeFileSync(sealPath, `${JSON.stringify(seal, null, 2)}\n`, 'utf8')
  const sealResult = verifyPack(sealPack.outDir, { cwd: root })
  assert.equal(sealResult.exitCode, 1)
  assert.ok(sealResult.issues.some((issue) => issue.code === 'signature-invalid'))
  assert.equal(sealResult.firstBad, null)

  const manifestPack = buildSamplePack(t, 'manifest-tamper')
  const manifestPath = join(manifestPack.outDir, 'manifest.json')
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
  manifest.pack_id = 'hae-tampered-manifest'
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
  const manifestResult = verifyPack(manifestPack.outDir, { cwd: root })
  assert.equal(manifestResult.exitCode, 1)
  assert.ok(manifestResult.issues.some((issue) => issue.code === 'manifest-sha-mismatch'))
})

test('a changed source file is caught only by --check-sources, including record source hashes', (t) => {
  const dir = makeTempDir(t)
  const sourceDir = join(dir, 'inputs')
  mkdirSync(sourceDir)
  for (const name of ['dsh-ee-audit.json', 'dsh-session.jsonl', 'dsh-audit-log.jsonl', 'host-snapshot.json']) {
    cpSync(join(inputsDir, name), join(sourceDir, name))
  }
  const packDir = join(dir, 'pack')
  buildPack({
    cwd: root,
    configPath: sampleConfig,
    sourceOptions: [
      `dsh-ee=${join(sourceDir, 'dsh-ee-audit.json')}`,
      `dsh-session=${join(sourceDir, 'dsh-session.jsonl')}`,
      `dsh-audit-log=${join(sourceDir, 'dsh-audit-log.jsonl')}`,
      `host-snapshot=${join(sourceDir, 'host-snapshot.json')}`
    ],
    outDir: packDir,
    packId: 'hae-test-source-check',
    now: NOW
  })
  assert.equal(verifyPack(packDir, { cwd: root, checkSources: true }).exitCode, 0)
  const sessionPath = join(sourceDir, 'dsh-session.jsonl')
  const text = readFileSync(sessionPath, 'utf8')
  assert.ok(text.includes('SYNTHETIC-CWD-DO-NOT-COPY'))
  writeFileSync(
    sessionPath,
    text.replace('SYNTHETIC-CWD-DO-NOT-COPY', 'SYNTHETIC-CWD-DO-NOT-COPY CHANGED'),
    'utf8'
  )
  const checked = verifyPack(packDir, { cwd: root, checkSources: true })
  assert.equal(checked.exitCode, 1)
  assert.ok(checked.issues.some((issue) => issue.code === 'source-sha-mismatch'))
  assert.ok(checked.issues.some((issue) => issue.code === 'source-ref-hash-mismatch'))
  const unchecked = verifyPack(packDir, { cwd: root })
  assert.equal(unchecked.exitCode, 0)
})

test('missing source fails without --allow-missing-source, and becomes a declared gap when allowed', (t) => {
  const dir = makeTempDir(t)
  const sourceOptions = [
    `dsh-session=${join(inputsDir, 'dsh-session.jsonl')}`,
    `host-snapshot=${join(dir, 'missing-source.json')}`
  ]
  const failedOut = join(dir, 'failed')
  assert.throws(
    () =>
      buildPack({
        cwd: root,
        configPath: sampleConfig,
        sourceOptions,
        outDir: failedOut,
        packId: 'hae-test-missing-fail',
        now: NOW
      }),
    (error) => error instanceof HaeError && /Source file not found/u.test(error.message)
  )
  assert.equal(existsSync(failedOut), false)
  const allowedOut = join(dir, 'allowed')
  buildPack({
    cwd: root,
    configPath: sampleConfig,
    sourceOptions,
    outDir: allowedOut,
    packId: 'hae-test-missing-gap',
    now: NOW,
    allowMissingSource: true
  })
  const verification = verifyPack(allowedOut, { cwd: root })
  assert.equal(verification.exitCode, 0, JSON.stringify(verification.issues))
  const coverage = JSON.parse(readFileSync(join(allowedOut, 'coverage.json'), 'utf8'))
  assert.ok(coverage.gaps.some((gap) => gap.code === 'source-missing'))
  assert.equal(coverage.counts.missing_sources, 1)
  const manifest = JSON.parse(readFileSync(join(allowedOut, 'manifest.json'), 'utf8'))
  const missing = manifest.sources.find((source) => source.status === 'missing')
  assert.ok(missing)
  assert.equal(missing.records, 0)
  assert.equal(missing.sha256, null)
})

test('missing paired events are reported as gaps and are not fabricated', (t) => {
  const dir = makeTempDir(t)
  const packDir = join(dir, 'unpaired')
  buildPack({
    cwd: root,
    configPath: sampleConfig,
    sourceOptions: [`dsh-session=${join(inputsDir, 'dsh-session-unpaired.jsonl')}`],
    outDir: packDir,
    packId: 'hae-test-unpaired',
    now: NOW
  })
  const verification = verifyPack(packDir, { cwd: root })
  assert.equal(verification.exitCode, 0, JSON.stringify(verification.issues))
  const coverage = JSON.parse(readFileSync(join(packDir, 'coverage.json'), 'utf8'))
  const codes = coverage.gaps.map((gap) => gap.code)
  assert.ok(codes.includes('approval-without-decision'))
  assert.ok(codes.includes('approval-decision-without-ask'))
  assert.ok(codes.includes('tool-call-without-result'))
  const records = readEvidence(packDir)
  assert.equal(
    records.filter((record) => record.action === 'approval.asked' && record.approval?.asked_id === 'ask-unpaired-1').length,
    1
  )
  assert.equal(
    records.filter((record) => record.action === 'approval.decided' && record.approval?.asked_id === 'ask-unpaired-1').length,
    0
  )
  assert.equal(
    records.filter((record) => record.action === 'approval.decided' && record.approval?.asked_id === 'ask-unpaired-2').length,
    1
  )
  assert.equal(records.filter((record) => record.action === 'tool.result').length, 0)
})

test('dsh-audit-log source-chain break is rejected before a pack is produced', (t) => {
  const dir = makeTempDir(t)
  const copied = join(dir, 'dsh-audit-log.jsonl')
  const lines = readFileSync(join(inputsDir, 'dsh-audit-log.jsonl'), 'utf8').split('\n')
  const record = JSON.parse(lines[0])
  record.action = 'tool.call.changed'
  lines[0] = JSON.stringify(record)
  writeFileSync(copied, lines.join('\n'), 'utf8')
  assert.throws(
    () =>
      buildPack({
        cwd: root,
        configPath: sampleConfig,
        sourceOptions: [`dsh-audit-log=${copied}`],
        outDir: join(dir, 'pack'),
        now: NOW
      }),
    (error) => error instanceof HaeError && /source-chain/u.test(error.message)
  )
  assert.equal(existsSync(join(dir, 'pack')), false)
})

test('HMAC packs need the shared key, and a wrong key is rejected', (t) => {
  const dir = makeTempDir(t)
  const first = initWorkspace({ cwd: dir, dir: 'ws1', keyType: 'hmac-sha256' })
  const packDir = join(dir, 'pack')
  buildPack({
    cwd: dir,
    configPath: first.configPath,
    sourceOptions: [`dsh-session=${join(inputsDir, 'dsh-session.jsonl')}`],
    outDir: packDir,
    packId: 'hae-test-hmac',
    now: NOW
  })
  const hmacKeyPath = join(dir, 'ws1', '.hae', 'keys', 'hmac.json')
  const ok = verifyPack(packDir, { cwd: dir, keyPath: hmacKeyPath })
  assert.equal(ok.exitCode, 0, JSON.stringify(ok.issues))
  assert.equal(ok.signature.alg, 'hmac-sha256')
  assert.equal(ok.signature.verified, true)
  assert.equal(ok.signature.trust, 'provided-key')
  assert.equal(ok.checks.signature, true)

  const missingKey = verifyPack(packDir, { cwd: dir })
  assert.equal(missingKey.exitCode, 2)
  assert.equal(missingKey.ok, false)
  assert.ok(missingKey.issues.some((issue) => issue.code === 'hmac-key-required'))

  initWorkspace({ cwd: dir, dir: 'ws2', keyType: 'hmac-sha256' })
  const wrongKey = verifyPack(packDir, {
    cwd: dir,
    keyPath: join(dir, 'ws2', '.hae', 'keys', 'hmac.json')
  })
  assert.equal(wrongKey.exitCode, 1)
  assert.ok(wrongKey.issues.some((issue) => issue.code === 'signer-key-mismatch'))
})

test('unsigned packs fail default verification and can be inspected only with --allow-unsigned', (t) => {
  const { outDir } = buildSamplePack(t, 'unsigned', { noSign: true })
  const manifest = JSON.parse(readFileSync(join(outDir, 'manifest.json'), 'utf8'))
  const seal = JSON.parse(readFileSync(join(outDir, 'seal.json'), 'utf8'))
  assert.equal(manifest.signer, null)
  assert.equal(seal.signature, null)
  const result = verifyPack(outDir, { cwd: root })
  assert.equal(result.exitCode, 1)
  assert.ok(result.issues.some((issue) => issue.code === 'signature-missing'))
  const allowed = verifyPack(outDir, { cwd: root, allowUnsigned: true })
  assert.equal(allowed.exitCode, 0)
  assert.ok(allowed.warnings.some((warning) => warning.code === 'unsigned-pack'))
})

test('Ed25519 verification supports a supplied public key, fingerprint pinning and rejects another key', (t) => {
  const { outDir } = buildSamplePack(t, 'pinned')
  const manifest = JSON.parse(readFileSync(join(outDir, 'manifest.json'), 'utf8'))
  const withKey = verifyPack(outDir, { cwd: root, keyPath: samplePublicKey })
  assert.equal(withKey.exitCode, 0, JSON.stringify(withKey.issues))
  assert.equal(withKey.signature.trust, 'provided-key')
  assert.equal(withKey.warnings.length, 0)
  const pinned = verifyPack(outDir, { cwd: root, fingerprint: manifest.signer.fingerprint })
  assert.equal(pinned.exitCode, 0)
  assert.equal(pinned.signature.trust, 'fingerprint-pinned')
  const wrongPin = verifyPack(outDir, { cwd: root, fingerprint: `sha256:${'0'.repeat(64)}` })
  assert.equal(wrongPin.exitCode, 1)
  assert.ok(wrongPin.issues.some((issue) => issue.code === 'signer-key-mismatch'))

  const dir = makeTempDir(t)
  const other = initWorkspace({ cwd: dir, dir: 'other' })
  const wrongKey = verifyPack(outDir, { cwd: root, keyPath: join(dir, 'other', '.hae', 'keys', 'ed25519.public.pem') })
  assert.equal(wrongKey.exitCode, 1)
  assert.ok(wrongKey.issues.some((issue) => issue.code === 'signer-key-mismatch'))
  assert.ok(other.fingerprint.startsWith('sha256:'))
})

test('shipped synthetic mini-pack and negative fixtures behave as documented', () => {
  const mini = verifyPack(join(samplesDir, 'mini-pack'), {
    cwd: root,
    sourceBase: samplesDir,
    checkSources: true
  })
  assert.equal(mini.exitCode, 0, JSON.stringify(mini.issues))
  const broken = verifyPack(join(samplesDir, 'negative', 'broken-chain'), { cwd: root })
  assert.equal(broken.exitCode, 1)
  assert.equal(broken.firstBad.code, 'prev-mismatch')
  const changed = verifyPack(join(samplesDir, 'negative', 'changed-source-hash'), { cwd: root })
  assert.equal(changed.exitCode, 1)
  assert.ok(changed.issues.some((issue) => issue.code === 'manifest-sha-mismatch'))
  const missingSource = verifyPack(join(samplesDir, 'negative', 'missing-source'), { cwd: root })
  assert.equal(missingSource.exitCode, 0)
  const missingSourceCoverage = JSON.parse(
    readFileSync(join(samplesDir, 'negative', 'missing-source', 'coverage.json'), 'utf8')
  )
  assert.ok(missingSourceCoverage.gaps.some((gap) => gap.code === 'source-missing'))
  const missingEvents = verifyPack(join(samplesDir, 'negative', 'missing-events'), { cwd: root })
  assert.equal(missingEvents.exitCode, 0)
  const missingEventsCoverage = JSON.parse(
    readFileSync(join(samplesDir, 'negative', 'missing-events', 'coverage.json'), 'utf8')
  )
  assert.ok(missingEventsCoverage.gaps.some((gap) => gap.code === 'approval-without-decision'))
})
