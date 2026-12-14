#!/usr/bin/env node
import { loadConfig } from './config.mjs'
import { buildPack, initWorkspace } from './pack.mjs'
import { redactPack } from './redact.mjs'
import { mapPack } from './map.mjs'
import { verifyPack } from './verify.mjs'
import { VERSION } from './version.mjs'
import { HaeError } from './util.mjs'

const BOOLEAN_OPTIONS = new Set([
  'help',
  'version',
  'json',
  'ecs',
  'otel',
  'no-sign',
  'allow-missing-source',
  'allow-unsigned',
  'check-sources'
])
const VALUE_OPTIONS = new Set([
  'config',
  'out',
  'source',
  'from',
  'to',
  'key',
  'id',
  'now',
  'generated-at',
  'key-type',
  'policy',
  'standard',
  'template',
  'fingerprint',
  'source-base',
  'retention-days',
  'pack'
])

function usage() {
  console.log(`Harness Audit Evidence ${VERSION}

Usage:
  hae init [dir] [--key-type ed25519|hmac-sha256]
  hae pack [--config <file>] [--source <type>[=<path>]]... [--from <iso>] [--to <iso>]
           [--out <dir>] [--ecs] [--otel] [--key <file>] [--no-sign]
           [--allow-missing-source] [--id <id>] [--now <iso>] [--retention-days <n>]
  hae verify <pack-dir> [--json] [--key <file>] [--config <file>]
             [--fingerprint <sha256:...>] [--allow-unsigned]
             [--check-sources] [--source-base <dir>]
  hae redact <pack-dir> --out <new-dir> [--policy <id|file>] [--key <file>]
              [--config <file>] [--id <id>] [--now <iso>]
  hae map --pack <pack-dir> (--standard ens-l3|iso27001|soc2 | --template <file>)
          [--out <dir>] [--key <file>] [--config <file>] [--fingerprint <sha256:...>]
          [--allow-unsigned] [--now <iso>]
  hae --version

Exit codes for verify/map: 0 ok, 1 integrity failure, 2 usage or unverifiable.
This is an RFC and CLI preview. It is not an audit opinion, certification or
compliance determination, and it does not collect prompts, tool results or
credential values. It is independent and unofficial, not affiliated with,
sponsored by, or endorsed by DeepSeek.`)
}

function parseArgs(argv) {
  const out = { _: [], source: [] }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === '--') {
      out._.push(...argv.slice(index + 1))
      break
    }
    if (arg === '-h') {
      out.help = true
      continue
    }
    if (arg.startsWith('--')) {
      const body = arg.slice(2)
      const equals = body.indexOf('=')
      const name = equals === -1 ? body : body.slice(0, equals)
      let value = equals === -1 ? undefined : body.slice(equals + 1)
      if (!BOOLEAN_OPTIONS.has(name) && !VALUE_OPTIONS.has(name)) {
        throw new HaeError(`Unknown option: --${name}`)
      }
      if (BOOLEAN_OPTIONS.has(name)) {
        if (value === undefined) value = true
        else if (value === 'true' || value === 'false') value = value === 'true'
        else throw new HaeError(`Option --${name} expects true or false`)
      } else if (value === undefined) {
        index += 1
        if (index >= argv.length) throw new HaeError(`Option --${name} expects a value`)
        value = argv[index]
      }
      if (name === 'source') out.source.push(value)
      else out[name] = value
      continue
    }
    if (arg.startsWith('-') && arg !== '-') throw new HaeError(`Unknown option: ${arg}`)
    out._.push(arg)
  }
  return out
}

function parseIntegerOption(value, name) {
  if (value === undefined) return undefined
  const number = Number(value)
  if (!Number.isInteger(number)) throw new HaeError(`--${name} expects an integer`)
  return number
}

function requireOption(args, name) {
  const value = args[name]
  if (value === undefined || value === '') throw new HaeError(`Missing --${name}`)
  return value
}

function printInit(result) {
  console.log(`Initialized Harness Audit Evidence workspace: ${result.dir}`)
  console.log(`Config: ${result.configPath}`)
  console.log(`Key type: ${result.keyType}`)
  console.log(`Key fingerprint: ${result.fingerprint}`)
  if (result.publicKeyPem) {
    console.log('Public key:')
    console.log(result.publicKeyPem.trimEnd())
  }
  console.log('Key files were written with mode 0600 where the platform supports it.')
  console.log('Keep private/secret key files out of version control. Never use the published sample keys for real packs.')
  console.log('Add read-only synthetic or real sources to hae.config.json before running pack.')
}

function printPack(result) {
  console.log(`Pack written: ${result.packDir}`)
  console.log(`Pack id: ${result.packId}`)
  console.log(`Records: ${result.recordCount}`)
  console.log(`Chain head: ${result.chainHead}`)
  if (result.unsigned) {
    console.log('Signature: none (debug pack created with --no-sign)')
  } else {
    console.log(`Signature: ${result.signer.alg} / ${result.signer.fingerprint}`)
  }
  console.log(`Kinds: ${Object.entries(result.kinds).map(([kind, count]) => `${kind}=${count}`).join(', ')}`)
  console.log(`Coverage gaps recorded: ${result.gaps.length}`)
  console.log(`Files: ${result.files.join(', ')}`)
}

function printVerifyReport(result) {
  console.log('Harness Audit Evidence - offline verification')
  console.log(`Pack directory: ${result.packDir}`)
  if (result.pack) {
    console.log(`Pack: ${result.pack.pack_id} (schema ${result.pack.schema_version})`)
    console.log(`Generated: ${result.pack.generated_at}`)
  }
  console.log(`Evidence records: ${result.evidence?.records ?? 0}`)
  console.log(`Chain head: ${result.evidence?.chain_head ?? 'n/a'}`)
  console.log(`Merkle root: ${result.evidence?.merkle_root ?? 'n/a'}`)
  const checkNames = ['manifest', 'seal', 'evidence', 'chain', 'schema', 'artifacts', 'redaction', 'coverage', 'sources', 'signature']
  for (const name of checkNames) {
    const value = result.checks?.[name]
    console.log(`Check ${name}: ${value === null || value === undefined ? 'not run' : value ? 'ok' : 'fail'}`)
  }
  const signature = result.signature
  if (signature?.present) {
    console.log(
      `Signature: ${signature.alg} key ${signature.key_id} - ${
        signature.verified === true ? 'valid' : signature.verified === false ? 'invalid' : 'not verified'
      } (trust: ${signature.trust})`
    )
  } else {
    console.log('Signature: none')
  }
  if (result.firstBad) {
    console.log(
      `First bad record: index ${result.firstBad.index + 1}, seq ${String(result.firstBad.seq)}, ${result.firstBad.code} - ${result.firstBad.message}`
    )
  }
  const errors = result.issues.filter((issue) => issue.severity === 'error')
  const warnings = result.warnings ?? []
  if (errors.length > 0) {
    console.log(`Errors (${errors.length}):`)
    for (const issue of errors.slice(0, 20)) console.log(`  - ${issue.code}: ${issue.message}`)
    if (errors.length > 20) console.log(`  ... ${errors.length - 20} more`)
  }
  if (warnings.length > 0) {
    console.log(`Warnings (${warnings.length}):`)
    for (const warning of warnings.slice(0, 20)) console.log(`  - ${warning.code}: ${warning.message}`)
    if (warnings.length > 20) console.log(`  ... ${warnings.length - 20} more`)
  }
  console.log(
    `Result: ${
      result.exitCode === 0
        ? 'ok'
        : result.exitCode === 1
          ? 'verification failed (exit 1)'
          : 'could not complete verification (exit 2)'
    }`
  )
}

function loadVerifyKeyArgs(args, cwd) {
  if (args.key) return { keyPath: args.key }
  if (args.config) {
    const loaded = loadConfig(args.config, cwd)
    return { keyConfig: loaded.config.key, keyBaseDir: loaded.baseDir }
  }
  return {}
}

function main(argv) {
  let args
  try {
    args = parseArgs(argv)
  } catch (error) {
    console.error(error.message)
    return error.exitCode ?? 2
  }
  if (args.version) {
    console.log(VERSION)
    return 0
  }
  if (args.help || argv.length === 0) {
    usage()
    return 0
  }
  const command = args._[0]
  const cwd = process.cwd()
  if (!command) {
    usage()
    return 2
  }
  try {
    if (command === 'version') {
      console.log(VERSION)
      return 0
    }
    if (command === 'init') {
      const dir = args._[1] ?? '.'
      const keyType = args['key-type'] === 'hmac' ? 'hmac-sha256' : args['key-type'] ?? 'ed25519'
      const result = initWorkspace({ cwd, dir, keyType })
      printInit(result)
      return 0
    }
    if (command === 'pack') {
      const retentionDays = parseIntegerOption(args['retention-days'], 'retention-days')
      const result = buildPack({
        cwd,
        configPath: args.config,
        outDir: args.out,
        sourceOptions: args.source,
        from: args.from,
        to: args.to,
        ecs: args.ecs === true,
        otel: args.otel === true,
        noSign: args['no-sign'] === true,
        keyPath: args.key,
        packId: args.id,
        now: args.now ?? args['generated-at'],
        retentionDays,
        allowMissingSource: args['allow-missing-source'] === true
      })
      printPack(result)
      return 0
    }
    if (command === 'verify') {
      const packDir = args._[1] ?? args.pack
      if (!packDir) throw new HaeError('verify requires a pack directory')
      const keyArgs = loadVerifyKeyArgs(args, cwd)
      const result = verifyPack(packDir, {
        cwd,
        ...keyArgs,
        fingerprint: args.fingerprint,
        allowUnsigned: args['allow-unsigned'] === true,
        checkSources: args['check-sources'] === true,
        sourceBase: args['source-base'] ?? cwd
      })
      if (args.json) console.log(JSON.stringify(result, null, 2))
      else printVerifyReport(result)
      return result.exitCode
    }
    if (command === 'redact') {
      const sourceDir = args._[1] ?? args.pack
      if (!sourceDir) throw new HaeError('redact requires a source pack directory')
      const outDir = requireOption(args, 'out')
      const result = redactPack({
        cwd,
        sourceDir,
        outDir,
        policy: args.policy,
        keyPath: args.key,
        configPath: args.config,
        packId: args.id,
        now: args.now ?? args['generated-at']
      })
      console.log(`Derived pack written: ${result.outDir}`)
      console.log(`New pack id: ${result.packId}`)
      console.log(`Source pack id: ${result.source.packId}`)
      console.log(`Policy: ${result.policy}`)
      console.log(`Records: ${result.recordCount}`)
      console.log(
        `Redaction: ${result.counts.redacted_records} record(s) touched, ${result.counts.fields_removed} field(s) removed, ` +
          `${result.counts.fields_hashed} field(s) pseudonymized`
      )
      console.log('The source pack was not modified and its old signature was not reused.')
      console.log('The source pack still exists; handle it with your own retention and deletion process.')
      return 0
    }
    if (command === 'map') {
      const packDir = args.pack ?? args._[1]
      if (!packDir) throw new HaeError('map requires --pack <pack-dir>')
      if (!args.standard && !args.template) throw new HaeError('map requires --standard or --template')
      let keyArgs = loadVerifyKeyArgs(args, cwd)
      if (args.key) keyArgs = { keyPath: args.key }
      const result = mapPack({
        cwd,
        packDir,
        standard: args.standard,
        templatePath: args.template,
        outDir: args.out,
        now: args.now ?? args['generated-at'],
        ...keyArgs,
        fingerprint: args.fingerprint,
        allowUnsigned: args['allow-unsigned'] === true
      })
      console.log(`Mapping outputs written: ${result.outDir}`)
      console.log(`Standard: ${result.standard}`)
      console.log(
        `Controls: ${result.summary.controls} (satisfied ${result.summary.satisfied}, partial ${result.summary.partial}, not-covered ${result.summary.not_covered})`
      )
      console.log('These are derived artifacts, not part of the sealed pack. Evidence coverage is not a compliance result.')
      return 0
    }
    throw new HaeError(`Unknown command: ${command}`)
  } catch (error) {
    if (error instanceof HaeError) {
      console.error(`Error: ${error.message}`)
      return error.exitCode
    }
    console.error(`Error: ${error.message}`)
    return 2
  }
}

process.exitCode = main(process.argv.slice(2))
