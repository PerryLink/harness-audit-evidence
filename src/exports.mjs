import { canonicalize } from './canonical.mjs'
import { VERSION } from './version.mjs'
import { compact } from './util.mjs'

const ECS_CATEGORY = {
  session: 'session',
  approval: 'iam',
  tool: 'process',
  sandbox: 'process',
  plugin: 'package',
  credential: 'iam',
  upload: 'network',
  config: 'configuration'
}

/**
 * Approximate Elastic Common Schema 8.x mapping. The category mapping is
 * approximate; validate against the target ECS release before shipping to a SIEM.
 */
export function toEcs(record) {
  const event = {
    category: ECS_CATEGORY[record.kind] ?? 'configuration',
    action: record.action,
    dataset: 'harness_audit_evidence',
    module: 'harness-audit-evidence',
    sequence: record.seq,
    kind: 'event'
  }
  if (record.outcome !== undefined) event.outcome = record.outcome
  const user = compact({
    id: record.actor?.id,
    name: record.actor?.name
  })
  const hae = compact({
    kind: record.kind,
    source: record.source,
    source_sha256: record.source_ref?.sha256,
    source_path: record.source_ref?.path,
    source_line: record.source_ref?.line,
    source_pointer: record.source_ref?.pointer,
    seq: record.seq,
    source_seq: record.source_seq,
    hash: record.hash,
    prev: record.prev,
    labels: record.labels,
    redactions: record.redactions,
    via: record.actor?.via,
    outcome: record.outcome,
    approval_id: record.approval?.asked_id,
    approval_policy: record.approval?.policy,
    sandbox_mode: record.sandbox?.mode,
    sandbox_denied: record.sandbox?.denied,
    sandbox_confidence: record.sandbox?.confidence,
    plugin_name: record.plugin?.name,
    plugin_version: record.plugin?.version,
    plugin_digest: record.plugin?.digest,
    credential_ref: record.credential?.ref,
    credential_provider: record.credential?.provider,
    upload_channel: record.upload?.channel,
    upload_host: record.upload?.host,
    upload_through_seq: record.upload?.through_seq,
    upload_enabled: record.upload?.enabled,
    otel_mode: record.upload?.otel_mode,
    command_shell: record.command?.shell,
    command_exit_code: record.command?.exit_code
  })
  return compact({
    '@timestamp': record.ts,
    event,
    user: Object.keys(user).length > 0 ? user : undefined,
    session: record.session_id === undefined ? undefined : { id: record.session_id },
    process: record.tool?.name === undefined ? undefined : { name: record.tool.name },
    hae
  })
}

function otelValue(value) {
  if (typeof value === 'boolean') return { boolValue: value }
  if (typeof value === 'number' && Number.isInteger(value)) return { intValue: String(value) }
  if (typeof value === 'number') return { doubleValue: value }
  return { stringValue: String(value) }
}

function otelAttribute(key, value) {
  return value === undefined ? null : { key, value: otelValue(value) }
}

function compactAttributes(entries) {
  return entries.filter((entry) => entry !== null)
}

function unixNanos(iso) {
  return (BigInt(Date.parse(iso)) * 1_000_000n).toString()
}

/**
 * OTLP-style LogRecord JSONL shape for export only. v0.1 does not push over the
 * network and does not treat DSH's own FEEDBACK_ONLY OTel uploader as a source.
 */
export function toOtelLogRecord(record) {
  const attributes = compactAttributes([
    otelAttribute('event.name', record.action),
    otelAttribute('event.category', ECS_CATEGORY[record.kind] ?? 'configuration'),
    otelAttribute('user.id', record.actor?.id),
    otelAttribute('user.name', record.actor?.name),
    otelAttribute('session.id', record.session_id),
    otelAttribute('gen_ai.tool.name', record.tool?.name),
    otelAttribute('hae.kind', record.kind),
    otelAttribute('hae.source', record.source),
    otelAttribute('hae.outcome', record.outcome),
    otelAttribute('hae.approval_id', record.approval?.asked_id),
    otelAttribute('hae.sandbox_mode', record.sandbox?.mode),
    otelAttribute('hae.sandbox_denied', record.sandbox?.denied),
    otelAttribute('hae.sandbox_confidence', record.sandbox?.confidence),
    otelAttribute('hae.source_sha256', record.source_ref?.sha256),
    otelAttribute('hae.seq', record.seq),
    otelAttribute('hae.source_seq', record.source_seq),
    otelAttribute('hae.hash', record.hash),
    otelAttribute('hae.plugin_name', record.plugin?.name),
    otelAttribute('hae.credential_ref', record.credential?.ref),
    otelAttribute('hae.upload_channel', record.upload?.channel)
  ])
  const resourceAttributes = [
    otelAttribute('service.name', 'harness-audit-evidence'),
    otelAttribute('service.version', VERSION)
  ]
  return {
    timeUnixNano: unixNanos(record.ts),
    observedTimeUnixNano: unixNanos(record.observed_at),
    severityNumber: 9,
    severityText: 'INFO',
    body: { stringValue: record.action },
    attributes,
    resource: { attributes: resourceAttributes }
  }
}

export function buildEcsJsonl(records) {
  return `${records.map((record) => canonicalize(toEcs(record))).join('\n')}\n`
}

export function buildOtelJsonl(records) {
  return `${records.map((record) => canonicalize(toOtelLogRecord(record))).join('\n')}\n`
}
