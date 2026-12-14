#!/usr/bin/env node
/**
 * Build the synthetic sample pack, its mapping outputs and negative fixtures.
 * This script refuses to overwrite existing generated directories. Remove those
 * directories deliberately if you want to rebuild them.
 */
import { cpSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { canonicalize, sha256Prefixed } from '../src/canonical.mjs'
import { sourceRecordHash } from '../src/chain.mjs'
import { buildPack } from '../src/pack.mjs'
import { mapPack } from '../src/map.mjs'
import { verifyPack } from '../src/verify.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const samples = join(root, 'samples')
const now = '2026-12-14T00:00:00.000Z'

function rechainAuditLog() {
  const path = join(samples, 'inputs', 'dsh-audit-log.jsonl')
  const records = readFileSync(path, 'utf8')
    .split(/\r?\n/u)
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line))
  let prev = null
  const lines = []
  for (const original of records) {
    const record = JSON.parse(JSON.stringify(original))
    if (record.detail !== undefined) {
      record.detailHash = sha256Prefixed(canonicalize(record.detail))
    }
    delete record.hash
    record.prev = prev
    const hash = sourceRecordHash(record)
    const final = { ...record, hash }
    prev = hash
    lines.push(JSON.stringify(final))
  }
  writeFileSync(path, `${lines.join('\n')}\n`, 'utf8')
}

const generated = [
  ['mini-pack', join(samples, 'mini-pack')],
  ['mini-pack-mapping', join(samples, 'mini-pack-mapping')],
  ['negative/missing-source', join(samples, 'negative', 'missing-source')],
  ['negative/missing-events', join(samples, 'negative', 'missing-events')],
  ['negative/broken-chain', join(samples, 'negative', 'broken-chain')],
  ['negative/changed-source-hash', join(samples, 'negative', 'changed-source-hash')]
]
for (const [, path] of generated) {
  if (existsSync(path)) {
    throw new Error(`Refusing to overwrite existing generated sample directory: ${path}`)
  }
}

rechainAuditLog()

const mini = buildPack({
  cwd: root,
  configPath: join(samples, 'pack.config.json'),
  outDir: join(samples, 'mini-pack'),
  packId: 'hae-synthetic-mini-0001',
  now,
  ecs: true,
  otel: true
})
const miniVerification = verifyPack(join(samples, 'mini-pack'), {
  cwd: root,
  sourceBase: samples,
  checkSources: true
})
if (!miniVerification.ok) {
  throw new Error(`Synthetic mini-pack failed verification: ${JSON.stringify(miniVerification.issues)}`)
}

mapPack({
  cwd: root,
  packDir: join(samples, 'mini-pack'),
  standard: 'ens-l3',
  outDir: join(samples, 'mini-pack-mapping'),
  now
})

const missingSource = buildPack({
  cwd: root,
  configPath: join(samples, 'negative', 'missing-source.config.json'),
  outDir: join(samples, 'negative', 'missing-source'),
  packId: 'hae-synthetic-missing-source-0001',
  now,
  allowMissingSource: true
})
const missingSourceVerification = verifyPack(join(samples, 'negative', 'missing-source'), { cwd: root })
if (!missingSourceVerification.ok) {
  throw new Error('Missing-source fixture did not verify as a gap-bearing pack')
}

buildPack({
  cwd: root,
  configPath: join(samples, 'negative', 'missing-events.config.json'),
  outDir: join(samples, 'negative', 'missing-events'),
  packId: 'hae-synthetic-missing-events-0001',
  now
})

const miniDir = join(samples, 'mini-pack')
const brokenChainDir = join(samples, 'negative', 'broken-chain')
cpSync(miniDir, brokenChainDir, { recursive: true })
{
  const path = join(brokenChainDir, 'evidence.jsonl')
  const lines = readFileSync(path, 'utf8').split('\n')
  const record = JSON.parse(lines[1])
  record.prev = 'sha256:0000000000000000000000000000000000000000000000000000000000000000'
  lines[1] = canonicalize(record)
  writeFileSync(path, lines.join('\n'), 'utf8')
}

const changedSourceHashDir = join(samples, 'negative', 'changed-source-hash')
cpSync(miniDir, changedSourceHashDir, { recursive: true })
{
  const path = join(changedSourceHashDir, 'manifest.json')
  const manifest = JSON.parse(readFileSync(path, 'utf8'))
  manifest.sources[0].sha256 = 'sha256:0000000000000000000000000000000000000000000000000000000000000000'
  writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
}

console.log(
  JSON.stringify(
    {
      miniPack: {
        dir: mini.packDir,
        packId: mini.packId,
        records: mini.recordCount,
        kinds: mini.kinds,
        chainHead: mini.chainHead,
        gaps: mini.gaps.length
      },
      missingSource: { dir: missingSource.packDir, records: missingSource.recordCount },
      mapping: join(samples, 'mini-pack-mapping')
    },
    null,
    2
  )
)
