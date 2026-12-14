import { readFileSync } from 'node:fs'
import { canonicalize, sha256, sha256Prefixed } from './canonical.mjs'
import { sourceRecordHash } from './chain.mjs'
import { decodeSourceBuffer } from './source-encoding.mjs'
import { APPROVAL_OUTCOMES, KINDS, SCHEMA_VERSION, ZERO_CONTENT_MARK } from './version.mjs'
import { HaeError, compact, isRecord, isSha256Ref, parseIsoTimestamp } from './util.mjs'

const VIA_VALUES = new Set(['web', 'token', 'agent', 'system'])
const HEADER_TYPES = new Set(['session/header', 'session.header', 'header'])
const SESSION_TYPES = new Set([
  'approval/asked',
  'approval/decided',
  'approval/policy',
  'tool/call',
  'tool/result',
  'sandbox/mode',
  'command/run',
  'session-log-deepseek/delivery-accepted'
])

const CONTENT_KEYS = {
  'approval/asked': ['reason', 'prompt', 'request', 'message', 'arguments', 'content', 'input'],
  'approval/decided': ['reason', 'prompt', 'message', 'content'],
  'tool/call': ['arguments', 'input', 'command', 'content'],
  'tool/result': ['message', 'error', 'meta', 'result', 'output', 'content', 'text'],
  'command/run': ['args', 'command', 'input', 'content'],
  'session-log-deepseek/delivery-accepted': ['body', 'content']
}

function optionalString(value) {
  if (typeof value === 'string' && value !== '') return value
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  return undefined
}

function actorObject(value) {
  if (!isRecord(value)) return undefined
  const actor = {}
  const id = optionalString(value.id)
  const name = optionalString(value.name)
  if (id !== undefined) actor.id = id
  if (name !== undefined) actor.name = name
  if (typeof value.via === 'string' && VIA_VALUES.has(value.via)) actor.via = value.via
  return Object.keys(actor).length > 0 ? actor : undefined
}

function actorFields(record) {
  const fromFields = actorObject({
    id: record.actor_id,
    name: record.actor_name,
    via: record.via
  })
  const direct = actorObject(record.actor)
  if (direct) return direct
  if (fromFields) return fromFields
  if (
    typeof record.decided_by === 'string' &&
    typeof record.via === 'string' &&
    VIA_VALUES.has(record.via)
  ) {
    return { id: record.decided_by, via: record.via }
  }
  return undefined
}

function toolObject(value) {
  if (!isRecord(value)) return undefined
  const tool = {}
  const name = optionalString(value.name)
  const callId = optionalString(value.call_id ?? value.callId)
  if (name !== undefined) tool.name = name
  if (callId !== undefined) tool.call_id = callId
  return Object.keys(tool).length > 0 ? tool : undefined
}

function approvalObject(askedId, policy) {
  const approval = {}
  if (askedId !== undefined) approval.asked_id = askedId
  if (policy !== undefined) approval.policy = policy
  return Object.keys(approval).length > 0 ? approval : undefined
}

function sandboxObject(mode, denied, confidence) {
  const sandbox = {}
  if (mode !== undefined) sandbox.mode = mode
  if (denied !== undefined) sandbox.denied = denied
  if (confidence !== undefined) sandbox.confidence = confidence
  return Object.keys(sandbox).length > 0 ? sandbox : undefined
}

function pluginObject(value) {
  if (!isRecord(value)) return undefined
  const plugin = {}
  for (const field of ['name', 'version', 'digest']) {
    if (typeof value[field] === 'string' && value[field] !== '') plugin[field] = value[field]
  }
  return plugin.name || plugin.version || plugin.digest ? plugin : undefined
}

function credentialObject(value) {
  if (!isRecord(value)) return undefined
  const credential = {}
  for (const field of ['ref', 'provider']) {
    if (typeof value[field] === 'string' && value[field] !== '') credential[field] = value[field]
  }
  return credential.ref || credential.provider ? credential : undefined
}

function uploadObject(value) {
  if (!isRecord(value)) return undefined
  const upload = {}
  for (const field of ['channel', 'host', 'enabled', 'otel_mode']) {
    if (typeof value[field] === 'string' || typeof value[field] === 'boolean') upload[field] = value[field]
  }
  if (Number.isInteger(value.through_seq)) upload.through_seq = value.through_seq
  return Object.keys(upload).length > 0 ? upload : undefined
}

function contentHash(record, keys) {
  if (!keys) return undefined
  const content = {}
  for (const key of keys) {
    if (record[key] !== undefined) content[key] = record[key]
  }
  return Object.keys(content).length > 0 ? sha256Prefixed(canonicalize(content)) : undefined
}

function makeEvent({ sourceType, sourcePath, sourceRef, kind, action, ts, observedAt, labels, extra }) {
  return compact({
    v: SCHEMA_VERSION,
    ts,
    observed_at: observedAt,
    source: sourceType,
    source_ref: sourceRef,
    kind,
    action,
    ...extra,
    labels: [...labels],
    redactions: [ZERO_CONTENT_MARK]
  })
}

function makeRef(sourcePath, sha256Value, location) {
  const ref = { path: sourcePath, sha256: sha256Value }
  if (location.line !== undefined) ref.line = location.line
  if (location.pointer !== undefined) ref.pointer = location.pointer
  return ref
}

function readJsonLines(text, label) {
  const entries = []
  const lines = text.split(/\r?\n/u)
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index]
    if (raw.trim() === '') continue
    let value
    try {
      value = JSON.parse(raw)
    } catch (error) {
      throw new HaeError(`Cannot parse ${label} line ${index + 1}: ${error.message}`)
    }
    if (!isRecord(value)) {
      throw new HaeError(`${label} line ${index + 1} is not a JSON object`)
    }
    entries.push({ line: index + 1, raw, value })
  }
  return entries
}

function inferKindFromAction(action) {
  if (/^approval[./]/u.test(action) || /^review\./u.test(action)) return { kind: 'approval', mapped: true }
  if (/^tool[./]/u.test(action) || /^command\./u.test(action)) return { kind: 'tool', mapped: true }
  if (/^sandbox\./u.test(action)) return { kind: 'sandbox', mapped: true }
  if (/^(plugin|package)\./u.test(action)) return { kind: 'plugin', mapped: true }
  if (/^credential\./u.test(action) || /^connection\.(shared_)?credential_/u.test(action)) {
    return { kind: 'credential', mapped: true }
  }
  if (/^upload\./u.test(action) || /^data\.upload/u.test(action)) return { kind: 'upload', mapped: true }
  if (/^auth\./u.test(action) || /^session[./]/u.test(action)) return { kind: 'session', mapped: true }
  if (/^(settings|user|role|token|config)\./u.test(action)) return { kind: 'config', mapped: true }
  return { kind: 'config', mapped: false }
}

function increment(map, key) {
  map.set(key, (map.get(key) ?? 0) + 1)
}

function mapToObject(map) {
  return Object.fromEntries([...map.entries()].sort(([a], [b]) => a.localeCompare(b)))
}

function parseSourceTime(record, label) {
  const raw = record.ts ?? record.created_at ?? record.createdAt ?? record.timestamp ?? record.time
  if (raw === undefined) throw new HaeError(`${label} is missing a timestamp (ts/created_at)`)
  return parseIsoTimestamp(raw, `${label} timestamp`)
}

function adaptDshEe(text, source, observedAt) {
  let data
  try {
    data = JSON.parse(text)
  } catch (error) {
    throw new HaeError(`Cannot parse ${source.path}: ${error.message}`)
  }
  const logs = Array.isArray(data) ? data : data?.logs
  if (!Array.isArray(logs)) {
    throw new HaeError(`${source.path} must contain an array or an object with a "logs" array`)
  }
  const pointerBase = Array.isArray(data) ? '' : '/logs'
  const events = []
  const unmappedActions = new Map()
  const labels = source.labels
  for (let index = 0; index < logs.length; index += 1) {
    const record = logs[index]
    if (!isRecord(record)) {
      throw new HaeError(`${source.path} log entry ${index} is not an object`)
    }
    if (typeof record.action !== 'string' || record.action === '') {
      throw new HaeError(`${source.path} log entry ${index} is missing a string action`)
    }
    const mapping = inferKindFromAction(record.action)
    if (!mapping.mapped) increment(unmappedActions, record.action)
    const ts = parseSourceTime(record, `${source.path} log entry ${index}`)
    const extra = {}
    const actor = actorFields(record)
    if (actor) extra.actor = actor
    if (typeof record.outcome === 'string' && record.outcome !== '') extra.outcome = record.outcome
    else if (/(_failed|\.failed|_denied|_rejected)$/iu.test(record.action)) extra.outcome = 'failed'
    if (record.detail !== undefined) extra.detail_sha256 = sha256Prefixed(canonicalize(record.detail))
    if (record.target !== undefined) extra.target_sha256 = sha256Prefixed(canonicalize(record.target))
    if (Number.isInteger(record.id)) extra.source_seq = record.id
    const sourceRef = makeRef(source.path, sha256Prefixed(canonicalize(record)), {
      pointer: `${pointerBase}/${index}`
    })
    events.push(
      makeEvent({
        sourceType: 'dsh-ee',
        sourcePath: source.path,
        sourceRef,
        kind: mapping.kind,
        action: record.action,
        ts,
        observedAt,
        labels,
        extra
      })
    )
  }
  return {
    events,
    gaps: [],
    meta: {
      raw_records: logs.length,
      source_chain: 'not-applicable',
      unmapped_actions: mapToObject(unmappedActions),
      notes: [
        'The dsh-ee control-plane audit adapter reads only the documented HTTP API shape; it never connects to the database.',
        'IP address, client string, token id, target value and detail values are not copied into records; target and detail are hashed.'
      ]
    }
  }
}

function messageTextFromContent(content) {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  const pieces = []
  for (const block of content) {
    if (typeof block === 'string') pieces.push(block)
    else if (isRecord(block) && typeof block.text === 'string') pieces.push(block.text)
  }
  return pieces.join('\n')
}

function resultText(payload) {
  const pieces = []
  if (typeof payload.result === 'string') pieces.push(payload.result)
  if (isRecord(payload.result) && typeof payload.result.text === 'string') pieces.push(payload.result.text)
  if (typeof payload.output === 'string') pieces.push(payload.output)
  if (typeof payload.text === 'string') pieces.push(payload.text)
  if (typeof payload.content === 'string') pieces.push(payload.content)
  if (isRecord(payload.message)) {
    if (typeof payload.message.text === 'string') pieces.push(payload.message.text)
    if (payload.message.content !== undefined) pieces.push(messageTextFromContent(payload.message.content))
  }
  return pieces.join('\n')
}

function isSessionHeaderRecord(record) {
  if (!isRecord(record) || typeof record.type !== 'string') return false
  if (HEADER_TYPES.has(record.type)) return true
  return record.type === 'session' && typeof record.id === 'string'
}

function adaptDshSession(text, source, observedAt) {
  const entries = readJsonLines(text, source.path)
  let header = null
  for (const entry of entries) {
    if (isSessionHeaderRecord(entry.value)) {
      header = entry
      break
    }
  }
  if (header === null) {
    throw new HaeError(`${source.path} is missing a DSH session header line (type "session")`)
  }
  const headerRecord = header.value
  const headerVersion = headerRecord.version
  if (headerVersion !== undefined && headerVersion !== 4) {
    throw new HaeError(
      `${source.path} uses DSH session format version ${String(headerVersion)}; this preview reads version 4 logs only`
    )
  }
  const defaultSessionId = optionalString(headerRecord.id ?? headerRecord.session_id ?? headerRecord.sessionId)
  const events = []
  const gaps = []
  const skipped = new Map()
  const labels = source.labels
  const toolNames = new Map()
  for (const entry of entries) {
    const record = entry.value
    const type = record.type
    if (typeof type !== 'string' || type === '') {
      throw new HaeError(`${source.path} line ${entry.line} is missing a string "type"`)
    }
    if (isSessionHeaderRecord(record)) {
      if (entry !== header) continue
      const ts = parseIsoTimestamp(
        headerRecord.createdAt ?? headerRecord.created_at ?? headerRecord.ts ?? headerRecord.timestamp,
        `${source.path} line ${entry.line} header timestamp`
      )
      events.push(
        makeEvent({
          sourceType: 'dsh-session',
          sourcePath: source.path,
          sourceRef: makeRef(source.path, sha256Prefixed(entry.raw), { line: entry.line }),
          kind: 'session',
          action: 'session.header',
          ts,
          observedAt,
          labels,
          extra: compact({ session_id: defaultSessionId })
        })
      )
      continue
    }
    if (!SESSION_TYPES.has(type)) {
      increment(skipped, type)
      continue
    }
    const payload = isRecord(record.data) ? record.data : record
    const ts = parseIsoTimestamp(
      record.time ?? record.ts ?? record.timestamp ?? record.created_at,
      `${source.path} line ${entry.line} timestamp`
    )
    const sessionId = optionalString(record.session_id ?? record.sessionId) ?? defaultSessionId
    const sourceSeq = Number.isInteger(record.seq) ? record.seq : undefined
    const ref = makeRef(source.path, sha256Prefixed(entry.raw), { line: entry.line })
    const actor = actorFields(record)
    let tool = toolObject(payload.tool)
    const extra = {}
    let kind
    let action
    let derivedSandbox = null
    let derivedTool
    let eventSessionId = sessionId

    if (type === 'approval/asked') {
      kind = 'approval'
      action = 'approval.asked'
      tool = tool ?? toolObject({ name: payload.toolName, call_id: payload.callId })
      if (tool?.call_id && tool.name) toolNames.set(tool.call_id, tool.name)
      const askedId = optionalString(payload.id ?? payload.asked_id ?? record.asked_id)
      const approval = approvalObject(askedId, optionalString(payload.policy))
      if (approval) extra.approval = approval
      if (tool) extra.tool = tool
      const detail = contentHash(payload, CONTENT_KEYS[type])
      if (detail) extra.detail_sha256 = detail
    } else if (type === 'approval/decided') {
      kind = 'approval'
      action = 'approval.decided'
      if (tool) extra.tool = tool
      const askedId = optionalString(payload.id ?? payload.asked_id ?? record.asked_id)
      const approval = approvalObject(askedId, optionalString(payload.policy))
      if (approval) extra.approval = approval
      const outcome = optionalString(payload.outcome ?? record.outcome)
      if (outcome !== undefined) extra.outcome = outcome
      const detail = contentHash(payload, CONTENT_KEYS[type])
      if (detail) extra.detail_sha256 = detail
    } else if (type === 'approval/policy') {
      kind = 'approval'
      action = 'approval.policy'
      const policy = optionalString(payload.policy ?? record.policy ?? payload.value)
      const approval = approvalObject(undefined, policy)
      if (approval) extra.approval = approval
      if (tool) extra.tool = tool
    } else if (type === 'tool/call') {
      kind = 'tool'
      action = 'tool.call'
      tool = tool ?? toolObject({ name: payload.name, call_id: payload.callId })
      if (tool) {
        extra.tool = tool
        if (tool.call_id && tool.name) toolNames.set(tool.call_id, tool.name)
      }
      const detail = contentHash(payload, CONTENT_KEYS[type])
      if (detail) extra.detail_sha256 = detail
    } else if (type === 'tool/result') {
      kind = 'tool'
      action = 'tool.result'
      const toolCallId = optionalString(
        payload.message?.toolCallId ?? payload.message?.source?.callId ?? payload.toolCallId ?? payload.call_id
      )
      if (!tool && toolCallId) {
        tool = toolObject({ name: toolNames.get(toolCallId), call_id: toolCallId })
      }
      if (tool) {
        extra.tool = tool
        if (tool.call_id && tool.name) toolNames.set(tool.call_id, tool.name)
      }
      const detail = contentHash(payload, CONTENT_KEYS[type])
      if (detail) extra.detail_sha256 = detail
      const match = /\[sandbox:[^\]]*\bdenied\b[^\]]*\bunder\s+([A-Za-z0-9._-]+)\s+mode\]/iu.exec(resultText(payload))
      if (match) {
        derivedSandbox = { mode: match[1], denied: true }
        derivedTool = tool
      }
    } else if (type === 'sandbox/mode') {
      kind = 'sandbox'
      action = 'sandbox.mode'
      const mode = optionalString(payload.mode ?? record.mode)
      if (mode === undefined) {
        gaps.push({
          code: 'sandbox-mode-missing',
          source: 'dsh-session',
          count: 1,
          lines: [entry.line],
          detail: 'sandbox/mode event has no mode value'
        })
      } else {
        extra.sandbox = sandboxObject(mode, undefined, 'native')
      }
    } else if (type === 'command/run') {
      kind = 'tool'
      action = 'command.run'
      const command = {}
      if (typeof payload.shell === 'string' && payload.shell !== '') command.shell = payload.shell
      if (Number.isInteger(payload.exit_code)) command.exit_code = payload.exit_code
      if (typeof payload.name === 'string' && payload.name !== '') command.name = payload.name
      if (typeof payload.source === 'string' && payload.source !== '') command.source = payload.source
      else if (isRecord(payload.source) && typeof payload.source.kind === 'string') command.source = payload.source.kind
      if (typeof payload.commandId === 'string' && payload.commandId !== '') command.command_id = payload.commandId
      if (tool) extra.tool = tool
      if (Object.keys(command).length > 0) extra.command = command
      const detail = contentHash(payload, CONTENT_KEYS[type])
      if (detail) extra.detail_sha256 = detail
    } else if (type === 'session-log-deepseek/delivery-accepted') {
      kind = 'upload'
      action = 'upload.delivery-accepted'
      const throughSeq = Number.isInteger(payload.throughSeq)
        ? payload.throughSeq
        : Number.isInteger(payload.through_seq)
          ? payload.through_seq
          : undefined
      const upload = uploadObject({
        channel: optionalString(payload.channel ?? record.channel) ?? 'session-log-deepseek',
        host: optionalString(payload.host ?? record.host),
        through_seq: throughSeq,
        enabled: typeof payload.enabled === 'boolean' ? payload.enabled : undefined
      })
      if (upload) extra.upload = upload
      if (tool) extra.tool = tool
      eventSessionId =
        optionalString(payload.sessionId ?? record.session_id ?? record.sessionId) ?? defaultSessionId
    }
    if (actor) extra.actor = actor
    if (eventSessionId !== undefined) extra.session_id = eventSessionId
    const outcome = optionalString(payload.outcome ?? record.outcome)
    if (outcome !== undefined && type !== 'approval/decided') extra.outcome = outcome
    if (sourceSeq !== undefined) extra.source_seq = sourceSeq
    events.push(
      makeEvent({
        sourceType: 'dsh-session',
        sourcePath: source.path,
        sourceRef: ref,
        kind,
        action,
        ts,
        observedAt,
        labels,
        extra
      })
    )
    if (derivedSandbox) {
      events.push(
        makeEvent({
          sourceType: 'dsh-session',
          sourcePath: source.path,
          sourceRef: { ...ref },
          kind: 'sandbox',
          action: 'sandbox.denied',
          ts,
          observedAt,
          labels,
          extra: compact({
            session_id: eventSessionId,
            tool: derivedTool,
            source_seq: sourceSeq,
            sandbox: sandboxObject(derivedSandbox.mode, true, 'derived')
          })
        })
      )
    }
  }

  const unexpectedOutcomes = []
  for (const event of events) {
    if (
      event.action === 'approval.decided' &&
      event.outcome !== undefined &&
      !APPROVAL_OUTCOMES.includes(event.outcome)
    ) {
      unexpectedOutcomes.push(event.outcome)
    }
  }
  for (const [type, count] of [...skipped.entries()]) {
    gaps.push({
      code: 'unsupported-session-event-type',
      source: 'dsh-session',
      event_type: type,
      count,
      detail:
        'This session event type is not part of the v0.1 audit event mapping; its content was not copied.'
    })
  }
  if (unexpectedOutcomes.length > 0) {
    gaps.push({
      code: 'unexpected-approval-outcome',
      source: 'dsh-session',
      count: unexpectedOutcomes.length,
      detail: 'Approval decided events use an outcome value outside the documented four-value set.'
    })
  }
  return {
    events,
    gaps,
    meta: {
      raw_records: entries.length,
      source_chain: 'not-applicable',
      skipped_event_types: mapToObject(skipped),
      session_header: {
        line: header.line,
        version: headerVersion ?? null,
        session_id: defaultSessionId ?? null
      },
      notes: [
        'DSH session format generation 4 is required. Events use the type/seq/time/data envelope; top-level legacy fields are accepted only as a fallback.',
        'Only the audit-oriented DSH session event types are normalized. Other event types are counted and not copied.',
        'Approval reasons, tool arguments, tool results, command arguments and message content are never copied; only their SHA-256 digest is recorded where present.',
        'sandbox.denied records are derived from a tool/result text marker and carry confidence "derived".'
      ]
    }
  }
}

function adaptDshAuditLog(text, source, observedAt) {
  const entries = readJsonLines(text, source.path)
  if (entries.length === 0) {
    return {
      events: [],
      gaps: [],
      meta: { raw_records: 0, source_chain: 'empty', notes: [] }
    }
  }
  for (let index = 0; index < entries.length; index += 1) {
    const record = entries[index].value
    if (!('prev' in record) || typeof record.hash !== 'string') {
      throw new HaeError(
        `${source.path} line ${entries[index].line} lacks the prev/hash source-chain fields required for a dsh-audit-log import`
      )
    }
    if (record.prev !== null && !isSha256Ref(record.prev)) {
      throw new HaeError(`${source.path} line ${entries[index].line} has an invalid prev hash`)
    }
    if (!isSha256Ref(record.hash)) {
      throw new HaeError(`${source.path} line ${entries[index].line} has an invalid hash`)
    }
    if (index > 0 && record.prev !== entries[index - 1].value.hash) {
      throw new HaeError(
        `${source.path} line ${entries[index].line} does not link to the previous source record`
      )
    }
    const computed = sourceRecordHash(record)
    if (computed !== record.hash) {
      throw new HaeError(`${source.path} line ${entries[index].line} failed source-chain hash verification`)
    }
  }
  const firstAnchor = entries[0].value.prev
  const events = []
  const labels = source.labels
  const unmappedKinds = new Map()
  for (const entry of entries) {
    const record = entry.value
    if (typeof record.action !== 'string' || record.action === '') {
      throw new HaeError(`${source.path} line ${entry.line} is missing a string action`)
    }
    let kind
    if (typeof record.kind === 'string' && KINDS.includes(record.kind)) {
      kind = record.kind
    } else {
      const inferred = inferKindFromAction(record.action)
      kind = inferred.kind
      if (typeof record.kind === 'string' || !inferred.mapped) increment(unmappedKinds, String(record.kind ?? record.action))
    }
    const ts = parseIsoTimestamp(
      record.ts ?? record.created_at ?? record.timestamp,
      `${source.path} line ${entry.line} timestamp`
    )
    const extra = {}
    const actor = actorObject(record.actor)
    if (actor) extra.actor = actor
    const sessionId = optionalString(record.session_id)
    if (sessionId !== undefined) extra.session_id = sessionId
    const tool = toolObject(record.tool)
    if (tool) extra.tool = tool
    if (isRecord(record.approval)) {
      const approval = approvalObject(
        optionalString(record.approval.asked_id),
        optionalString(record.approval.policy)
      )
      if (approval) extra.approval = approval
    }
    if (isRecord(record.sandbox)) {
      const sandbox = sandboxObject(
        optionalString(record.sandbox.mode),
        typeof record.sandbox.denied === 'boolean' ? record.sandbox.denied : undefined,
        record.sandbox.confidence === 'derived' ? 'derived' : 'native'
      )
      if (sandbox) extra.sandbox = sandbox
    }
    const plugin = pluginObject(record.plugin)
    if (plugin) extra.plugin = plugin
    const credential = credentialObject(record.credential)
    if (credential) extra.credential = credential
    const upload = uploadObject(record.upload)
    if (upload) extra.upload = upload
    if (typeof record.outcome === 'string' && record.outcome !== '') extra.outcome = record.outcome
    if (isSha256Ref(record.detailHash)) extra.detail_sha256 = record.detailHash
    else if (record.detailHash !== undefined) extra.detail_sha256 = sha256Prefixed(canonicalize(record.detailHash))
    else if (record.detail !== undefined) extra.detail_sha256 = sha256Prefixed(canonicalize(record.detail))
    if (record.target !== undefined) extra.target_sha256 = sha256Prefixed(canonicalize(record.target))
    if (Number.isInteger(record.seq)) extra.source_seq = record.seq
    if (Number.isInteger(record.id) && !Number.isInteger(record.seq)) extra.source_seq = record.id
    const recordLabels = Array.isArray(record.labels)
      ? record.labels.filter((label) => typeof label === 'string')
      : []
    const mergedLabels = [...new Set([...labels, ...recordLabels])]
    events.push(
      makeEvent({
        sourceType: 'dsh-audit-log',
        sourcePath: source.path,
        sourceRef: makeRef(source.path, sha256Prefixed(entry.raw), { line: entry.line }),
        kind,
        action: record.action,
        ts,
        observedAt,
        labels: mergedLabels,
        extra
      })
    )
  }
  return {
    events,
    gaps: [],
    meta: {
      raw_records: entries.length,
      source_chain: firstAnchor === null ? 'verified' : 'verified-links',
      source_anchor: firstAnchor,
      unmapped_kinds: mapToObject(unmappedKinds),
      notes: [
        'Source-chain verification follows the documented synthetic v1 fixture format (hae-source-chain/v1). Confirm the hash algorithm against the chosen dsh-audit-log release before connecting real logs.',
        firstAnchor === null
          ? 'The source chain starts at a null genesis pointer.'
          : 'The source chain starts at a non-null anchor; links and hashes were verified, but the anchor itself was not.'
      ]
    }
  }
}

function adaptHostSnapshot(text, source, observedAt) {
  let snapshot
  try {
    snapshot = JSON.parse(text)
  } catch (error) {
    throw new HaeError(`Cannot parse ${source.path}: ${error.message}`)
  }
  if (!isRecord(snapshot)) throw new HaeError(`${source.path} must contain a JSON object`)
  const capturedAt = parseIsoTimestamp(
    snapshot.captured_at ?? snapshot.capturedAt ?? snapshot.ts,
    `${source.path} snapshot timestamp`
  )
  const labels = source.labels
  const events = []
  const gaps = []
  const refFor = (pointer, value) =>
    makeRef(source.path, sha256Prefixed(canonicalize(value)), { pointer })
  const push = ({ pointer, value, kind, action, extra }) => {
    events.push(
      makeEvent({
        sourceType: 'host-snapshot',
        sourcePath: source.path,
        sourceRef: refFor(pointer, value),
        kind,
        action,
        ts: capturedAt,
        observedAt,
        labels,
        extra
      })
    )
  }
  const config = isRecord(snapshot.config) ? snapshot.config : {}
  const plugins = Array.isArray(snapshot.plugins)
    ? snapshot.plugins
    : Array.isArray(config.plugins)
      ? config.plugins
      : []
  for (let index = 0; index < plugins.length; index += 1) {
    const item = plugins[index]
    if (!isRecord(item)) continue
    const plugin = pluginObject(item)
    if (!plugin) {
      gaps.push({
        code: 'host-snapshot-plugin-incomplete',
        source: 'host-snapshot',
        count: 1,
        detail: 'A plugin entry lacked name, version and digest.'
      })
      continue
    }
    const pointer = Array.isArray(snapshot.plugins) ? `/plugins/${index}` : `/config/plugins/${index}`
    push({
      pointer,
      value: item,
      kind: 'plugin',
      action: 'plugin.present',
      extra: { plugin }
    })
  }
  const credentials = Array.isArray(snapshot.credentials)
    ? snapshot.credentials
    : Array.isArray(config.credentials)
      ? config.credentials
      : []
  for (let index = 0; index < credentials.length; index += 1) {
    const item = credentials[index]
    if (!isRecord(item)) continue
    const credential = credentialObject(item)
    if (!credential) {
      gaps.push({
        code: 'host-snapshot-credential-incomplete',
        source: 'host-snapshot',
        count: 1,
        detail: 'A credential entry lacked a reference or provider.'
      })
      continue
    }
    const pointer = Array.isArray(snapshot.credentials)
      ? `/credentials/${index}`
      : `/config/credentials/${index}`
    push({
      pointer,
      value: item,
      kind: 'credential',
      action: 'credential.ref',
      extra: { credential }
    })
  }
  const upload = isRecord(snapshot.upload)
    ? snapshot.upload
    : isRecord(config.upload)
      ? config.upload
      : null
  if (upload !== null) {
    const telemetry = isRecord(snapshot.telemetry) ? snapshot.telemetry : null
    const otelMode =
      optionalString(upload.otel_mode ?? upload.otel?.mode ?? telemetry?.otel_mode ?? telemetry?.mode)
    const channels = Array.isArray(upload.channels) ? upload.channels : null
    let uploadEvents = 0
    if (channels !== null) {
      for (let index = 0; index < channels.length; index += 1) {
        const item = channels[index]
        if (!isRecord(item)) continue
        const channel = optionalString(item.channel)
        if (channel === undefined) {
          gaps.push({
            code: 'host-snapshot-upload-channel-missing',
            source: 'host-snapshot',
            count: 1,
            detail: 'An upload channel entry had no channel name.'
          })
          continue
        }
        const uploadValue = uploadObject({
          channel,
          host: optionalString(item.host),
          enabled: typeof item.enabled === 'boolean' ? item.enabled : undefined,
          otel_mode: otelMode
        })
        const pointerBase = isRecord(snapshot.upload) ? '/upload' : '/config/upload'
        push({
          pointer: `${pointerBase}/channels/${index}`,
          value: item,
          kind: 'upload',
          action: 'upload.config',
          extra: { upload: uploadValue }
        })
        uploadEvents += 1
      }
    } else if (optionalString(upload.channel) !== undefined) {
      const pointerBase = isRecord(snapshot.upload) ? '/upload' : '/config/upload'
      push({
        pointer: pointerBase,
        value: upload,
        kind: 'upload',
        action: 'upload.config',
        extra: {
          upload: uploadObject({
            channel: optionalString(upload.channel),
            host: optionalString(upload.host),
            enabled: typeof upload.enabled === 'boolean' ? upload.enabled : undefined,
            otel_mode: otelMode
          })
        }
      })
      uploadEvents += 1
    }
    if (uploadEvents === 0 && otelMode !== undefined) {
      const pointerBase = isRecord(snapshot.upload) ? '/upload' : '/config/upload'
      push({
        pointer: pointerBase,
        value: upload,
        kind: 'upload',
        action: 'upload.config',
        extra: { upload: uploadObject({ channel: 'otel', otel_mode: otelMode }) }
      })
      uploadEvents += 1
    }
  }
  const sandboxConfig = isRecord(snapshot.sandbox)
    ? snapshot.sandbox
    : isRecord(config.sandbox)
      ? config.sandbox
      : null
  const defaultMode = sandboxConfig === null ? undefined : optionalString(sandboxConfig.default_mode)
  if (defaultMode !== undefined) {
    const pointerBase = isRecord(snapshot.sandbox) ? '/sandbox' : '/config/sandbox'
    push({
      pointer: pointerBase,
      value: sandboxConfig,
      kind: 'sandbox',
      action: 'sandbox.policy',
      extra: { sandbox: sandboxObject(defaultMode, undefined, 'native') }
    })
  }
  return {
    events,
    gaps,
    meta: {
      raw_records: events.length,
      source_chain: 'not-applicable',
      notes: [
        'Host snapshot records are point-in-time configuration observations, not installation or credential-use events.',
        'Only plugin name/version/digest, credential references, upload switches and sandbox defaults are copied. No credential value or file content is read.',
        snapshot.previous !== undefined
          ? 'The snapshot contains a previous value, but v0.1 does not compute a diff; the previous value was not copied.'
          : 'No snapshot diff is computed in v0.1.'
      ]
    }
  }
}

/**
 * Detect unpaired approval and tool events after any --from/--to filtering.
 * Missing pairs are reported as coverage gaps; no missing event is fabricated.
 */
export function findPairingGaps(events) {
  const groups = new Map()
  for (const event of events) {
    if (event.source !== 'dsh-session') continue
    const scope = event.session_id ?? ''
    if (!groups.has(scope)) groups.set(scope, [])
    groups.get(scope).push(event)
  }
  const gaps = []
  const add = (code, missing, detail) => {
    if (missing.length === 0) return
    const lines = missing
      .map((item) => item.line)
      .filter((line) => Number.isInteger(line))
      .sort((a, b) => a - b)
    gaps.push({
      code,
      source: 'dsh-session',
      count: missing.length,
      ...(lines.length > 0 ? { lines: lines.slice(0, 20) } : {}),
      detail
    })
  }
  for (const [scope, group] of groups.entries()) {
    const asked = new Map()
    const decided = new Map()
    const calls = new Map()
    const results = new Map()
    for (const event of group) {
      const line = event.source_ref?.line
      if (event.action === 'approval.asked' && event.approval?.asked_id !== undefined) {
        asked.set(event.approval.asked_id, { line })
      }
      if (event.action === 'approval.decided' && event.approval?.asked_id !== undefined) {
        decided.set(event.approval.asked_id, { line })
      }
      if (event.action === 'tool.call' && event.tool?.call_id !== undefined) {
        calls.set(event.tool.call_id, { line })
      }
      if (event.action === 'tool.result' && event.tool?.call_id !== undefined) {
        results.set(event.tool.call_id, { line })
      }
    }
    add(
      'approval-without-decision',
      [...asked.entries()].filter(([key]) => !decided.has(key)).map(([, value]) => value),
      'Approval asked event without a matching approval/decided record in the same session.'
    )
    add(
      'approval-decision-without-ask',
      [...decided.entries()].filter(([key]) => !asked.has(key)).map(([, value]) => value),
      'Approval decided event without a matching approval/asked record in the same session.'
    )
    add(
      'tool-call-without-result',
      [...calls.entries()].filter(([key]) => !results.has(key)).map(([, value]) => value),
      'Tool call without a matching tool/result record in the same session.'
    )
    add(
      'tool-result-without-call',
      [...results.entries()].filter(([key]) => !calls.has(key)).map(([, value]) => value),
      'Tool result without a matching tool/call record in the same session.'
    )
  }
  return gaps
}

/**
 * Read and normalize one configured source. Throws HaeError on malformed input;
 * the caller decides whether a missing file is a gap or a hard failure.
 */
export function loadSource(source, { observedAt }) {
  let buffer
  try {
    buffer = readFileSync(source.resolvedPath)
  } catch (error) {
    throw new HaeError(`Cannot read source ${source.path}: ${error.message}`)
  }
  const decoded = decodeSourceBuffer(buffer, source.path)
  const text = decoded.text
  const digest = sha256(buffer)
  const base = {
    type: source.type,
    path: source.path,
    resolvedPath: source.resolvedPath,
    sha256: digest,
    encoding: decoded.encoding,
    labels: [...source.labels],
    origin: source.origin
  }
  let adapted
  if (source.type === 'dsh-ee') adapted = adaptDshEe(text, source, observedAt)
  else if (source.type === 'dsh-session') adapted = adaptDshSession(text, source, observedAt)
  else if (source.type === 'dsh-audit-log') adapted = adaptDshAuditLog(text, source, observedAt)
  else if (source.type === 'host-snapshot') adapted = adaptHostSnapshot(text, source, observedAt)
  else throw new HaeError(`Unsupported source type: ${source.type}`)
  const notes = [...(adapted.meta.notes ?? [])]
  if (decoded.encoding === 'zstd') {
    notes.push(
      'The source file was a concatenation of Zstandard frames. It was decoded read-only; manifest sha256 covers the original file bytes and source_ref.line numbers refer to decoded JSONL lines.'
    )
  }
  return {
    events: adapted.events,
    gaps: adapted.gaps,
    meta: { ...base, ...adapted.meta, encoding: decoded.encoding, notes }
  }
}
