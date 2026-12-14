import { dirname, resolve } from 'node:path'
import { fileExists, HaeError, isRecord, readJson, resolvePath } from './util.mjs'
import { SCHEMA_VERSION, SOURCE_TYPES } from './version.mjs'

export function defaultConfig() {
  return {
    schema_version: SCHEMA_VERSION,
    pack_dir: 'pack',
    sources: [],
    key: null,
    retention: { days: 180 },
    redaction: { policy: 'default' },
    network: 'offline'
  }
}

export function findConfigPath(explicit, cwd = process.cwd()) {
  if (explicit) {
    const path = resolve(cwd, explicit)
    if (!fileExists(path)) throw new HaeError(`Config file not found: ${path}`)
    return path
  }
  const candidate = resolve(cwd, 'hae.config.json')
  return fileExists(candidate) ? candidate : null
}

export function validateConfig(config, label = 'hae.config.json') {
  if (!isRecord(config)) throw new HaeError(`${label} must contain a JSON object`)
  if (config.schema_version !== undefined && config.schema_version !== SCHEMA_VERSION) {
    throw new HaeError(`${label} schema_version must be "${SCHEMA_VERSION}"`)
  }
  if (config.sources !== undefined && !Array.isArray(config.sources)) {
    throw new HaeError(`${label} sources must be an array`)
  }
  for (const [index, source] of (config.sources ?? []).entries()) {
    if (!isRecord(source)) throw new HaeError(`${label} source ${index} must be an object`)
    if (!SOURCE_TYPES.includes(source.type)) {
      throw new HaeError(`${label} source ${index} has unsupported type: ${String(source.type)}`)
    }
    if (typeof source.path !== 'string' || source.path === '') {
      throw new HaeError(`${label} source ${index} must have a path`)
    }
    if (source.labels !== undefined) {
      if (!Array.isArray(source.labels) || source.labels.some((item) => typeof item !== 'string')) {
        throw new HaeError(`${label} source ${index} labels must be an array of strings`)
      }
    }
  }
  const days = config.retention?.days
  if (days !== undefined && (!Number.isInteger(days) || days < 1)) {
    throw new HaeError(`${label} retention.days must be a positive integer`)
  }
  if (config.redaction?.policy !== undefined && typeof config.redaction.policy !== 'string') {
    throw new HaeError(`${label} redaction.policy must be a string`)
  }
  if (config.redaction?.policy_file !== undefined && typeof config.redaction.policy_file !== 'string') {
    throw new HaeError(`${label} redaction.policy_file must be a string`)
  }
  return config
}

/**
 * Load the config file if one is named explicitly or present in cwd.
 * Without a config file, pack still works if sources are given on the command line,
 * but a signing key is then required from --key (or --no-sign must be used).
 */
export function loadConfig(explicitPath, cwd = process.cwd()) {
  const configPath = findConfigPath(explicitPath, cwd)
  if (!configPath) {
    return {
      config: defaultConfig(),
      configPath: null,
      baseDir: cwd
    }
  }
  const config = validateConfig(readJson(configPath), configPath)
  return {
    config: { ...defaultConfig(), ...config },
    configPath,
    baseDir: dirname(configPath)
  }
}

export function configuredSources(config, baseDir) {
  return (config.sources ?? []).map((source) => ({
    type: source.type,
    path: source.path,
    resolvedPath: resolvePath(baseDir, source.path),
    labels: [...(source.labels ?? [])],
    origin: 'config'
  }))
}

export function parseSourceOption(option, cwd = process.cwd()) {
  if (typeof option !== 'string' || option === '') {
    throw new HaeError('--source expects "<type>" or "<type>=<path>"')
  }
  const equals = option.indexOf('=')
  if (equals === -1) {
    if (!SOURCE_TYPES.includes(option)) {
      throw new HaeError(`Unsupported source type: ${option}`)
    }
    return { kind: 'filter', type: option }
  }
  const type = option.slice(0, equals)
  const path = option.slice(equals + 1)
  if (!SOURCE_TYPES.includes(type)) throw new HaeError(`Unsupported source type: ${type}`)
  if (path === '') throw new HaeError(`--source ${type}= requires a path`)
  return {
    kind: 'definition',
    source: {
      type,
      path,
      resolvedPath: resolvePath(cwd, path),
      labels: [],
      origin: 'command-line'
    }
  }
}

/**
 * Resolve the sources used by a pack.
 * - No --source: configured sources.
 * - Only --source <type>: configured sources filtered to those types.
 * - Any --source <type>=<path>: those explicit sources, then optional type filters.
 */
export function resolvePackSources(config, baseDir, sourceOptions = [], cwd = process.cwd()) {
  const parsed = sourceOptions.map((option) => parseSourceOption(option, cwd))
  const filters = parsed.filter((entry) => entry.kind === 'filter').map((entry) => entry.type)
  const definitions = parsed.filter((entry) => entry.kind === 'definition').map((entry) => entry.source)
  let sources
  if (definitions.length > 0) {
    sources = definitions
  } else {
    sources = configuredSources(config, baseDir)
  }
  if (filters.length > 0) {
    sources = sources.filter((source) => filters.includes(source.type))
  }
  return sources
}
