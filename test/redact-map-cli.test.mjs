import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  mapPack,
  redactPack,
  validateRedactionPolicy,
  verifyPack
} from '../src/index.mjs'
import { sha256Prefixed } from '../src/canonical.mjs'
import { HaeError } from '../src/util.mjs'
import {
  FORBIDDEN_CLAIM_WORDS,
  NOW,
  buildSamplePack,
  inputsDir,
  makeTempDir,
  readEvidence,
  root,
  sampleConfig,
  samplePrivateKey,
  samplePublicKey,
  samplesDir
} from './helpers.mjs'

const cliPath = join(root, 'src', 'cli.js')

function runCli(args, cwd) {
  return spawnSync(process.execPath, [cliPath, ...args], { cwd, encoding: 'utf8' })
}

test('redact creates a separately sealed pack and leaves the source pack byte-for-byte unchanged', (t) => {
  const { dir, outDir } = buildSamplePack(t, 'redact-source', { ecs: true, otel: true })
  const originalFiles = new Map()
  for (const name of readdirSync(outDir)) originalFiles.set(name, readFileSync(join(outDir, name)))
  const sourceManifest = JSON.parse(readFileSync(join(outDir, 'manifest.json'), 'utf8'))
  const sourceSeal = JSON.parse(readFileSync(join(outDir, 'seal.json'), 'utf8'))
  const derivedDir = join(dir, 'derived')
  const result = redactPack({
    cwd: root,
    sourceDir: outDir,
    outDir: derivedDir,
    keyPath: samplePrivateKey,
    packId: 'hae-test-derived',
    now: NOW
  })
  assert.equal(result.packId, 'hae-test-derived')
  assert.equal(result.source.packId, sourceManifest.pack_id)
  assert.ok(result.counts.fields_removed > 0)
  assert.ok(result.counts.fields_hashed > 0)
  for (const [name, bytes] of originalFiles.entries()) {
    assert.deepEqual(readFileSync(join(outDir, name)), bytes, `source file changed: ${name}`)
  }
  const derived = verifyPack(derivedDir, { cwd: root, keyPath: samplePublicKey })
  assert.equal(derived.exitCode, 0, JSON.stringify(derived.issues))
  assert.equal(derived.ok, true)
  const derivedManifest = JSON.parse(readFileSync(join(derivedDir, 'manifest.json'), 'utf8'))
  const derivedSeal = JSON.parse(readFileSync(join(derivedDir, 'seal.json'), 'utf8'))
  assert.equal(derivedManifest.pack_id, 'hae-test-derived')
  assert.notEqual(derivedManifest.pack_id, sourceManifest.pack_id)
  assert.equal(derivedManifest.derived_from.pack_id, sourceManifest.pack_id)
  assert.equal(
    derivedManifest.derived_from.manifest_sha256,
    sha256Prefixed(readFileSync(join(outDir, 'manifest.json')))
  )
  assert.equal(derivedManifest.derived_from.seal_sha256, sha256Prefixed(readFileSync(join(outDir, 'seal.json'))))
  assert.equal(derivedManifest.derived_from.chain_head, sourceSeal.chain_head)
  assert.equal(derivedManifest.derived_from.record_count, sourceSeal.record_count)
  assert.notEqual(derivedSeal.signature.value, sourceSeal.signature.value)
  assert.ok(derivedManifest.sources.every((source) => source.path === undefined))
  const receipt = JSON.parse(readFileSync(join(derivedDir, 'redaction.json'), 'utf8'))
  assert.equal(receipt.policy.id, 'default')
  assert.match(receipt.salt, /^base64:/u)
  assert.ok(receipt.applied_rules.some((rule) => rule.field === 'actor.name' && rule.removed > 0))
  for (const record of readEvidence(derivedDir)) {
    assert.equal('name' in (record.actor ?? {}), false)
    assert.equal(record.source_ref.path, undefined)
    if (record.session_id !== undefined) assert.match(record.session_id, /^hmac-sha256:/u)
    assert.ok(record.redactions.includes('policy:default'))
  }
  assert.ok(existsSync(join(derivedDir, 'ecs.jsonl')))
  assert.ok(existsSync(join(derivedDir, 'otel.jsonl')))
  assert.equal(verifyPack(outDir, { cwd: root, keyPath: samplePublicKey }).exitCode, 0)
  assert.throws(
    () =>
      redactPack({
        cwd: root,
        sourceDir: outDir,
        outDir: derivedDir,
        keyPath: samplePrivateKey
      }),
    (error) => error instanceof HaeError
  )
  assert.throws(
    () =>
      redactPack({
        cwd: root,
        sourceDir: outDir,
        outDir: join(outDir, 'nested'),
        keyPath: samplePrivateKey
      }),
    (error) => error instanceof HaeError
  )
})

test('redaction policies cannot remove structural records fields and custom policies work', (t) => {
  assert.throws(
    () =>
      validateRedactionPolicy({
        id: 'bad',
        rules: [{ scope: 'record', field: 'hash', action: 'remove' }]
      }),
    /protected record field/u
  )
  assert.throws(
    () =>
      validateRedactionPolicy({
        id: 'bad',
        rules: [{ scope: 'manifest', field: 'pack_id', action: 'remove' }]
      }),
    /unsupported manifest field/u
  )
  const { dir, outDir } = buildSamplePack(t, 'custom-policy')
  const policyPath = join(dir, 'names-only.json')
  writeFileSync(
    policyPath,
    `${JSON.stringify({
      id: 'names-only',
      description: 'Remove only actor names.',
      rules: [{ scope: 'record', field: 'actor.name', action: 'remove' }]
    }, null, 2)}\n`,
    'utf8'
  )
  const derivedDir = join(dir, 'derived')
  redactPack({
    cwd: root,
    sourceDir: outDir,
    outDir: derivedDir,
    keyPath: samplePrivateKey,
    policy: policyPath,
    now: NOW
  })
  const derived = verifyPack(derivedDir, {
    cwd: root,
    keyPath: samplePublicKey,
    sourceBase: samplesDir,
    checkSources: true
  })
  assert.equal(derived.exitCode, 0, JSON.stringify(derived.issues))
  const records = readEvidence(derivedDir)
  const withActor = records.find((record) => record.actor)
  assert.ok(withActor)
  assert.equal(withActor.actor.name, undefined)
  assert.ok(withActor.actor.id !== undefined)
  const receipts = JSON.parse(readFileSync(join(derivedDir, 'redaction.json'), 'utf8'))
  assert.equal(receipts.policy.id, 'names-only')
  assert.match(receipts.salt, /^base64:/u)
})

test('redact refuses a tampered source pack and a derived pack still detects tampering', (t) => {
  const tampered = buildSamplePack(t, 'tampered-source')
  const evidencePath = join(tampered.outDir, 'evidence.jsonl')
  const lines = readFileSync(evidencePath, 'utf8').split('\n')
  const record = JSON.parse(lines[0])
  record.action = 'changed.action'
  lines[0] = JSON.stringify(record)
  writeFileSync(evidencePath, lines.join('\n'), 'utf8')
  const refusedOut = join(tampered.dir, 'refused')
  assert.throws(
    () =>
      redactPack({
        cwd: root,
        sourceDir: tampered.outDir,
        outDir: refusedOut,
        keyPath: samplePrivateKey
      }),
    (error) => error instanceof HaeError && error.exitCode === 1
  )
  assert.equal(existsSync(refusedOut), false)

  const clean = buildSamplePack(t, 'redact-tamper')
  const derivedDir = join(clean.dir, 'derived')
  redactPack({
    cwd: root,
    sourceDir: clean.outDir,
    outDir: derivedDir,
    keyPath: samplePrivateKey,
    now: NOW
  })
  const derivedEvidencePath = join(derivedDir, 'evidence.jsonl')
  const derivedLines = readFileSync(derivedEvidencePath, 'utf8').split('\n')
  const derivedRecord = JSON.parse(derivedLines[1])
  derivedRecord.action = 'changed.after.redaction'
  derivedLines[1] = JSON.stringify(derivedRecord)
  writeFileSync(derivedEvidencePath, derivedLines.join('\n'), 'utf8')
  const verification = verifyPack(derivedDir, { cwd: root, keyPath: samplePublicKey })
  assert.equal(verification.exitCode, 1)
  assert.equal(verification.firstBad.index, 1)
})

test('map writes derived outputs for all bundled standards without claim wording', (t) => {
  const { dir, outDir } = buildSamplePack(t, 'map-standards')
  for (const standard of ['ens-l3', 'iso27001', 'soc2']) {
    const mappingDir = join(dir, `map-${standard}`)
    const result = mapPack({
      cwd: root,
      packDir: outDir,
      standard,
      outDir: mappingDir,
      now: NOW
    })
    assert.ok(result.summary.controls > 0)
    for (const name of ['controls.csv', 'report.html', 'map.json']) {
      assert.ok(existsSync(join(mappingDir, name)), `missing ${name}`)
    }
    for (const name of ['controls.csv', 'report.html', 'map.json']) {
      const text = readFileSync(join(mappingDir, name), 'utf8')
      assert.ok(!FORBIDDEN_CLAIM_WORDS.test(text), `${name} contains claim wording`)
    }
    const map = JSON.parse(readFileSync(join(mappingDir, 'map.json'), 'utf8'))
    assert.equal(map.caveat.includes('not an audit opinion'), true)
    assert.equal(map.verification.ok, true)
    for (const row of map.controls) {
      assert.ok(['satisfied', 'partial', 'not-covered'].includes(row.coverage))
    }
  }
})

test('map supports a custom template and emits satisfied, partial and not-covered evidence coverage', (t) => {
  const { dir, outDir } = buildSamplePack(t, 'map-custom')
  const templatePath = join(dir, 'custom.yaml')
  writeFileSync(
    templatePath,
    `standard: "custom-test"
title: "Custom evidence template"
version: "0.1"
note: "Local test template."
controls:
  - id: "C1"
    title: "Approval evidence"
    citation: "local test"
    evidence_status: "supported"
    gap: "none"
    selectors:
      - "kind:approval"
  - id: "C2"
    title: "Partial evidence"
    citation: "local test"
    evidence_status: "supported"
    gap: "none"
    selectors:
      - "kind:approval"
      - "kind:not-present"
  - id: "C3"
    title: "Missing evidence"
    citation: "local test"
    evidence_status: "supported"
    gap: "none"
    selectors:
      - "kind:not-present"
`,
    'utf8'
  )
  const mappingDir = join(dir, 'mapping')
  mapPack({
    cwd: root,
    packDir: outDir,
    templatePath,
    outDir: mappingDir,
    now: NOW
  })
  const map = JSON.parse(readFileSync(join(mappingDir, 'map.json'), 'utf8'))
  const byId = Object.fromEntries(map.controls.map((control) => [control.id, control]))
  assert.equal(byId.C1.coverage, 'satisfied')
  assert.equal(byId.C2.coverage, 'partial')
  assert.equal(byId.C3.coverage, 'not-covered')
  assert.ok(byId.C1.matched_records > 0)
  assert.equal(byId.C3.matched_records, 0)
  const report = readFileSync(join(mappingDir, 'report.html'), 'utf8')
  assert.match(report, /not an audit opinion/u)
  assert.ok(!FORBIDDEN_CLAIM_WORDS.test(report))
})

test('map refuses unsigned and tampered packs', (t) => {
  const unsigned = buildSamplePack(t, 'map-unsigned', { noSign: true })
  assert.throws(
    () =>
      mapPack({
        cwd: root,
        packDir: unsigned.outDir,
        standard: 'ens-l3',
        outDir: join(unsigned.dir, 'mapping')
      }),
    (error) => error instanceof HaeError
  )
  const tampered = buildSamplePack(t, 'map-tampered')
  const evidencePath = join(tampered.outDir, 'evidence.jsonl')
  const lines = readFileSync(evidencePath, 'utf8').split('\n')
  const record = JSON.parse(lines[0])
  record.action = 'changed.action'
  lines[0] = JSON.stringify(record)
  writeFileSync(evidencePath, lines.join('\n'), 'utf8')
  assert.throws(
    () =>
      mapPack({
        cwd: root,
        packDir: tampered.outDir,
        standard: 'soc2',
        outDir: join(tampered.dir, 'mapping')
      }),
    (error) => error instanceof HaeError && error.exitCode === 1
  )
})

test('CLI init, pack, verify, redact and map run end to end with exit codes', (t) => {
  const dir = makeTempDir(t)
  const workspaceDir = join(dir, 'ws')
  const init = runCli(['init', workspaceDir], dir)
  assert.equal(init.status, 0, init.stderr)
  assert.match(init.stdout, /Key fingerprint: sha256:/u)
  assert.match(init.stdout, /Public key:/u)
  assert.ok(!init.stdout.includes('PRIVATE KEY'))
  const configPath = join(workspaceDir, 'hae.config.json')
  assert.ok(existsSync(configPath))

  const packDir = join(dir, 'pack')
  const pack = runCli(
    [
      'pack',
      '--config',
      configPath,
      '--source',
      `dsh-session=${join(inputsDir, 'dsh-session.jsonl')}`,
      '--out',
      packDir,
      '--id',
      'hae-cli-test',
      '--now',
      NOW
    ],
    dir
  )
  assert.equal(pack.status, 0, pack.stderr)
  assert.match(pack.stdout, /Pack written:/u)

  const verify = runCli(['verify', packDir, '--config', configPath, '--json'], dir)
  assert.equal(verify.status, 0, verify.stderr)
  const verified = JSON.parse(verify.stdout)
  assert.equal(verified.ok, true)
  assert.equal(verified.signature.trust, 'provided-key')

  const derivedDir = join(dir, 'derived')
  const redact = runCli(
    ['redact', packDir, '--out', derivedDir, '--config', configPath, '--id', 'hae-cli-derived', '--now', NOW],
    dir
  )
  assert.equal(redact.status, 0, redact.stderr)
  assert.match(redact.stdout, /The source pack still exists/u)

  const mappingDir = join(dir, 'mapping')
  const map = runCli(
    ['map', '--pack', derivedDir, '--standard', 'soc2', '--out', mappingDir, '--config', configPath, '--now', NOW],
    dir
  )
  assert.equal(map.status, 0, map.stderr)
  assert.ok(existsSync(join(mappingDir, 'controls.csv')))
  assert.ok(existsSync(join(mappingDir, 'report.html')))

  // The derived pack was signed by the workspace key, not the sample key.
  const wrongSampleKey = verifyPack(derivedDir, { cwd: root, keyPath: samplePublicKey })
  assert.equal(wrongSampleKey.exitCode, 1)

  const tamperedDir = join(dir, 'tampered')
  cpSync(derivedDir, tamperedDir, { recursive: true })
  const evidencePath = join(tamperedDir, 'evidence.jsonl')
  const lines = readFileSync(evidencePath, 'utf8').split('\n')
  const record = JSON.parse(lines[1])
  record.action = 'changed.cli.action'
  lines[1] = JSON.stringify(record)
  writeFileSync(evidencePath, lines.join('\n'), 'utf8')
  const badVerify = runCli(['verify', tamperedDir, '--config', configPath, '--json'], dir)
  assert.equal(badVerify.status, 1)
  const badResult = JSON.parse(badVerify.stdout)
  assert.equal(badResult.firstBad.index, 1)
  assert.equal(badResult.ok, false)
})

test('CLI exits 2 on usage errors and 0 for help', () => {
  const missingArg = runCli(['verify'], root)
  assert.equal(missingArg.status, 2)
  const version = runCli(['--version'], root)
  assert.equal(version.status, 0)
  assert.match(version.stdout, /^0\.1\.0/u)
  const help = runCli(['--help'], root)
  assert.equal(help.status, 0)
  assert.match(help.stdout, /Harness Audit Evidence/u)
  assert.match(help.stdout, /not an audit opinion/u)
})
