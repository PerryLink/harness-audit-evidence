import { canonicalize, sha256Hex, sha256Prefixed } from './canonical.mjs'

export const CHAIN_LABEL = 'hae/v1'
export const SOURCE_CHAIN_LABEL = 'hae-source-chain/v1'

/**
 * Event hash:
 *   SHA-256("hae/v1\n" + prev + "\n" + JCS(record without hash))
 * The genesis record has prev === null, rendered as the string "null".
 */
export function recordHash(record) {
  const { hash: _hash, ...rest } = record
  const prev = rest.prev === null || rest.prev === undefined ? 'null' : String(rest.prev)
  return sha256Prefixed(`${CHAIN_LABEL}\n${prev}\n${canonicalize(rest)}`)
}

/**
 * Assign sequence numbers, previous-hash pointers and hashes in the supplied order.
 * The input array must already be in the intended evidence order.
 */
export function sealRecords(inputRecords) {
  const events = []
  let prev = null
  for (let index = 0; index < inputRecords.length; index += 1) {
    const base = { ...inputRecords[index], seq: index + 1, prev }
    const hash = recordHash(base)
    events.push({ ...base, hash })
    prev = hash
  }
  return events
}

/**
 * Verify sequence continuity, prev pointers and recomputed hashes.
 * Returns issues with the earliest problem first; it does not throw on bad data.
 */
export function verifyChain(records) {
  const issues = []
  let expectedSeq = 1
  let expectedPrev = null
  for (let index = 0; index < records.length; index += 1) {
    const record = records[index]
    const seq = record && typeof record === 'object' ? record.seq : undefined
    if (seq !== expectedSeq) {
      issues.push({
        code: 'sequence-mismatch',
        index,
        seq,
        message: `record ${index} has seq ${String(seq)}, expected ${expectedSeq}`
      })
    }
    if (!record || record.prev !== expectedPrev) {
      issues.push({
        code: 'prev-mismatch',
        index,
        seq,
        message: `record ${index} prev does not match the preceding record hash`
      })
    }
    let expectedHash
    try {
      expectedHash = recordHash(record)
    } catch (error) {
      issues.push({
        code: 'hash-uncomputable',
        index,
        seq,
        message: `record ${index} could not be hashed: ${error.message}`
      })
      expectedHash = undefined
    }
    if (expectedHash !== undefined && record.hash !== expectedHash) {
      issues.push({
        code: 'hash-mismatch',
        index,
        seq,
        message: `record ${index} hash does not match its content`
      })
    }
    expectedSeq += 1
    // Follow the actual previous hash so one altered record does not make every
    // later prev pointer look wrong; the altered record itself is already reported.
    expectedPrev = record && typeof record.hash === 'string' ? record.hash : expectedHash
  }
  return issues
}

/**
 * Merkle root over record hashes (in chain order). Leaves are the hex digests of
 * record hashes. An odd level duplicates its last node. Internal nodes are
 * SHA-256(hex(left) concatenated with hex(right)). A single record's root equals
 * that record's hash. An empty pack hashes the empty string.
 */
export function merkleRoot(recordHashes) {
  let level = recordHashes.map((hash) => String(hash).replace(/^sha256:/u, ''))
  if (level.length === 0) return sha256Prefixed('')
  while (level.length > 1) {
    if (level.length % 2 === 1) level = [...level, level[level.length - 1]]
    const next = []
    for (let index = 0; index < level.length; index += 2) {
      next.push(sha256Hex(`${level[index]}${level[index + 1]}`))
    }
    level = next
  }
  return `sha256:${level[0]}`
}

export function chainHead(records) {
  return records.length === 0 ? null : records[records.length - 1].hash
}

/** The canonical payload signed by seal.json. */
export function sealSigningPayload(fields) {
  return {
    pack_id: fields.pack_id,
    schema_version: fields.schema_version,
    record_count: fields.record_count,
    chain_head: fields.chain_head,
    manifest_sha256: fields.manifest_sha256,
    created_at: fields.created_at
  }
}

export const SEAL_SIGNED_FIELDS = [
  'pack_id',
  'schema_version',
  'record_count',
  'chain_head',
  'manifest_sha256',
  'created_at'
]

/**
 * Source-chain helper for the synthetic dsh-audit-log fixture format.
 * The production dsh-audit-log chain algorithm must be confirmed against the
 * selected release before connecting a real log; see docs/SPEC.md.
 */
export function sourceRecordHash(record) {
  const { hash: _hash, ...rest } = record
  const prev = rest.prev === null || rest.prev === undefined ? 'null' : String(rest.prev)
  return sha256Prefixed(`${SOURCE_CHAIN_LABEL}\n${prev}\n${canonicalize(rest)}`)
}
