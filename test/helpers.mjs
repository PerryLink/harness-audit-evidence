import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import { buildPack } from '../src/pack.mjs'

export const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const samplesDir = join(root, 'samples')
export const inputsDir = join(samplesDir, 'inputs')
export const sampleConfig = join(samplesDir, 'pack.config.json')
export const samplePrivateKey = join(samplesDir, 'example-keys', 'ed25519.private.pem')
export const samplePublicKey = join(samplesDir, 'example-keys', 'ed25519.public.pem')
export const NOW = '2026-12-14T00:00:00.000Z'

export function makeTempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'hae-test-'))
  t.after(() => {
    assert.ok(dir.startsWith(tmpdir()), 'temp directory cleanup guard')
    rmSync(dir, { recursive: true, force: true })
  })
  return dir
}

export function buildSamplePack(t, name, extra = {}) {
  const dir = makeTempDir(t)
  const outDir = join(dir, name)
  const result = buildPack({
    cwd: root,
    configPath: sampleConfig,
    outDir,
    packId: `hae-test-${name}`,
    now: NOW,
    ...extra
  })
  return { dir, outDir, result }
}

export function readEvidence(packDir) {
  return readFileSync(join(packDir, 'evidence.jsonl'), 'utf8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line))
}

export const CONTENT_SENTINELS = [
  'SYNTHETIC-DETAIL-SECRET-DO-NOT-COPY',
  'SYNTHETIC-TOKEN-DO-NOT-COPY',
  'SYNTHETIC-CLIENT-DO-NOT-COPY',
  'SYNTHETIC-TARGET-DO-NOT-COPY',
  'SYNTHETIC-REVIEW-REASON-DO-NOT-COPY',
  'SYNTHETIC-CREDENTIAL-SECRET-DO-NOT-COPY',
  'SYNTHETIC-FAILURE-REASON-DO-NOT-COPY',
  'SYNTHETIC-EMAIL-DO-NOT-COPY',
  'SYNTHETIC-PROMPT-DO-NOT-COPY',
  'SYNTHETIC-ARGUMENTS-DO-NOT-COPY',
  'SYNTHETIC-RESULT-DO-NOT-COPY',
  'SYNTHETIC-COMMAND-DO-NOT-COPY',
  'SYNTHETIC-APPROVAL-REASON-DO-NOT-COPY',
  'SYNTHETIC-CWD-DO-NOT-COPY',
  'SYNTHETIC-AGENT-PRESET-DO-NOT-COPY',
  'SYNTHETIC-PROFILE-DO-NOT-COPY',
  'SYNTHETIC-AUDIT-LOG-CONTENT-DO-NOT-COPY',
  'SYNTHETIC-AUDIT-LOG-RESULT-DO-NOT-COPY',
  'SYNTHETIC-AUDIT-LOG-REASON-DO-NOT-COPY'
]

export const FORBIDDEN_CLAIM_WORDS = /\b(certified|compliant|approved)\b/iu
