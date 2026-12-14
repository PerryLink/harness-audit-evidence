import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { createHash, randomBytes } from 'node:crypto'
import { dirname, isAbsolute, relative, resolve } from 'node:path'

export class HaeError extends Error {
  constructor(message, exitCode = 2) {
    super(message)
    this.name = 'HaeError'
    this.exitCode = exitCode
  }
}

export function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export function nowIso() {
  return new Date().toISOString()
}

export function makePackId(now, explicitId) {
  if (explicitId !== undefined) {
    if (typeof explicitId !== 'string' || explicitId.trim() === '') {
      throw new HaeError('--id must be a non-empty string')
    }
    return explicitId
  }
  const stamp = now.replace(/[-:T]/gu, '').replace(/\.\d+Z$/u, 'Z').slice(0, 16)
  return `hae-${stamp}-${randomBytes(4).toString('hex')}`
}

export function parseIsoTimestamp(value, label = 'timestamp') {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new HaeError(`${label} is not a finite epoch-ms number`)
    return new Date(value).toISOString()
  }
  if (typeof value !== 'string' || value.trim() === '') {
    throw new HaeError(`${label} must be an ISO-8601 string or an epoch-ms number`)
  }
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) {
    throw new HaeError(`${label} is not a parseable ISO-8601 timestamp: ${value}`)
  }
  return new Date(ms).toISOString()
}

export function isSha256Ref(value) {
  return typeof value === 'string' && /^sha256:[0-9a-f]{64}$/u.test(value)
}

export function sha256File(path) {
  return `sha256:${createHash('sha256').update(readFileSync(path)).digest('hex')}`
}

export function sha256Text(text) {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`
}

export function resolvePath(baseDir, path) {
  return isAbsolute(path) ? path : resolve(baseDir, path)
}

export function fileExists(path) {
  try {
    return existsSync(path) && statSync(path).isFile()
  } catch {
    return false
  }
}

export function dirExists(path) {
  try {
    return existsSync(path) && statSync(path).isDirectory()
  } catch {
    return false
  }
}

export function readText(path, label = path) {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    throw new HaeError(`Cannot read ${label}: ${error.message}`)
  }
}

export function readJson(path, label = path) {
  const text = readText(path, label)
  try {
    return JSON.parse(text)
  } catch (error) {
    throw new HaeError(`Cannot parse JSON in ${label}: ${error.message}`)
  }
}

export function writeText(path, text) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text, 'utf8')
}

export function writeJson(path, value) {
  writeText(path, `${JSON.stringify(value, null, 2)}\n`)
}

/** Remove undefined properties recursively, leaving arrays intact. */
export function compact(value) {
  if (Array.isArray(value)) return value.map((item) => compact(item))
  if (isRecord(value)) {
    const out = {}
    for (const [key, entry] of Object.entries(value)) {
      if (entry === undefined) continue
      out[key] = compact(entry)
    }
    return out
  }
  return value
}

/**
 * Resolve a dotted path with optional `[]` array wildcards against a value.
 * Returns a list of { parent, key, value } leaves. Missing paths yield [].
 */
export function collectPath(target, field) {
  const segments = field.split('.')
  const roots = [{ parent: null, key: null, value: target }]
  let current = roots
  for (const segment of segments) {
    const isArray = segment.endsWith('[]')
    const key = isArray ? segment.slice(0, -2) : segment
    const next = []
    for (const item of current) {
      const value = item.value
      if (value === null || typeof value !== 'object' || !(key in value)) continue
      const child = value[key]
      if (isArray) {
        if (!Array.isArray(child)) continue
        for (let index = 0; index < child.length; index += 1) {
          next.push({ parent: child, key: index, value: child[index] })
        }
      } else {
        next.push({ parent: value, key, value: child })
      }
    }
    current = next
  }
  return current
}

export function deletePath(target, field) {
  const matches = collectPath(target, field)
  let removed = 0
  for (const match of matches) {
    if (match.parent === null) continue
    if (Array.isArray(match.parent)) {
      match.parent[match.key] = null
    } else {
      delete match.parent[match.key]
    }
    removed += 1
  }
  return removed
}

export function setPath(target, field, transform) {
  const matches = collectPath(target, field)
  let changed = 0
  for (const match of matches) {
    if (match.parent === null) continue
    const next = transform(match.value)
    match.parent[match.key] = next
    changed += 1
  }
  return changed
}

export function ensureAbsent(path, label = path) {
  if (existsSync(path)) {
    throw new HaeError(`${label} already exists; refusing to overwrite: ${path}`, 2)
  }
}

export function assertInside(base, candidate, label = 'path') {
  const baseResolved = resolve(base)
  const candidateResolved = resolve(candidate)
  const rel = relative(baseResolved, candidateResolved)
  if (rel !== '' && (rel.startsWith('..') || isAbsolute(rel))) {
    throw new HaeError(`${label} escapes the expected directory: ${candidateResolved}`, 2)
  }
}

export function stableJson(value) {
  return `${JSON.stringify(value, null, 2)}\n`
}
