import { zstdDecompressSync } from 'node:zlib'
import { HaeError } from './util.mjs'

const ZSTD_MAGIC = [0x28, 0xb5, 0x2f, 0xfd]

export function isZstdBuffer(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < ZSTD_MAGIC.length) return false
  return ZSTD_MAGIC.every((byte, index) => buffer[index] === byte)
}

/**
 * Decode a source file read-only. DSH session persistence writes the current
 * generation as a concatenation of checksummed Zstandard frames by default.
 * Node 24 decodes concatenated frames in one call. The manifest/file SHA-256 is
 * always computed over the original file bytes, not over decoded content.
 */
export function decodeSourceBuffer(buffer, label) {
  if (!isZstdBuffer(buffer)) {
    return { text: buffer.toString('utf8'), encoding: 'utf8' }
  }
  try {
    return { text: zstdDecompressSync(buffer).toString('utf8'), encoding: 'zstd' }
  } catch (error) {
    throw new HaeError(`Cannot decode Zstandard source ${label}: ${error.message}`)
  }
}
