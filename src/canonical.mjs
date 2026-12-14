import { createHash } from 'node:crypto'

/**
 * Deterministic JSON canonicalization for the value types used by Harness Audit Evidence records.
 *
 * Object keys are sorted by UTF-16 code units (the ECMAScript default), values are
 * encoded with JSON.stringify, and no whitespace is emitted. For the supported value
 * types (null, booleans, strings, finite numbers, arrays and plain objects) this
 * matches the output shape of RFC 8785 (JCS). Undefined object properties are
 * omitted, as JSON.stringify does; undefined array entries become null.
 *
 * This function deliberately rejects non-JSON value types instead of guessing.
 */
export function canonicalize(value) {
  if (value === null) return 'null'
  const type = typeof value
  if (type === 'string') return JSON.stringify(value)
  if (type === 'number') return Number.isFinite(value) ? JSON.stringify(value) : 'null'
  if (type === 'boolean') return value ? 'true' : 'false'
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item === undefined ? null : item)).join(',')}]`
  }
  if (type === 'object') {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`
  }
  throw new TypeError(`Cannot canonicalize a value of type ${type}`)
}

export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex')
}

/** Prefix a SHA-256 digest as used in Harness Audit Evidence records and manifests. */
export function sha256Prefixed(data) {
  return `sha256:${sha256Hex(data)}`
}

/** Hash arbitrary bytes, buffers or strings (strings are UTF-8 encoded). */
export function sha256(data) {
  return sha256Prefixed(data)
}

export function bytesOf(data) {
  return Buffer.isBuffer(data) ? data.length : Buffer.byteLength(data)
}
