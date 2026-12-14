export const DEFAULT_REDACTION_POLICY = {
  id: 'default',
  version: '0.1',
  description:
    'Removes direct identifiers and pseudonymizes session/source paths. It is a best-effort ' +
    'metadata policy, not a data-loss-prevention product.',
  note:
    'The original pack is never modified. A redacted pack is a new, separately sealed and signed pack.',
  rules: [
    { scope: 'record', field: 'actor.name', action: 'remove' },
    { scope: 'record', field: 'actor.id', action: 'hash' },
    { scope: 'record', field: 'session_id', action: 'hash' },
    { scope: 'record', field: 'source_ref.path', action: 'remove' },
    { scope: 'record', field: 'upload.host', action: 'remove' },
    { scope: 'manifest', field: 'sources[].path', action: 'remove' },
    { scope: 'manifest', field: 'sources[].source_chain', action: 'remove' },
    { scope: 'coverage', field: 'sources[].path', action: 'remove' }
  ]
}

export const REDACTION_POLICY_SCOPES = ['record', 'manifest', 'coverage']
export const REDACTION_POLICY_ACTIONS = ['remove', 'hash']

/** Fields that must not be removed by a redaction policy. */
export const PROTECTED_RECORD_FIELDS = new Set([
  'v',
  'seq',
  'ts',
  'observed_at',
  'source',
  'kind',
  'action',
  'prev',
  'hash',
  'labels',
  'redactions',
  'source_ref',
  'source_ref.sha256'
])

/** The only manifest and coverage fields a v0.1 policy may touch. */
export const ALLOWED_MANIFEST_FIELDS = new Set(['sources[].path', 'sources[].source_chain'])
export const ALLOWED_COVERAGE_FIELDS = new Set(['sources[].path'])

export function validateRedactionPolicy(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new Error('Redaction policy must be a JSON object')
  }
  if (typeof policy.id !== 'string' || policy.id.trim() === '') {
    throw new Error('Redaction policy must have a non-empty id')
  }
  if (!Array.isArray(policy.rules)) {
    throw new Error('Redaction policy must contain a rules array')
  }
  for (const [index, rule] of policy.rules.entries()) {
    if (!rule || typeof rule !== 'object') {
      throw new Error(`Redaction rule ${index} must be an object`)
    }
    if (!REDACTION_POLICY_SCOPES.includes(rule.scope)) {
      throw new Error(`Redaction rule ${index} has unsupported scope: ${String(rule.scope)}`)
    }
    if (typeof rule.field !== 'string' || rule.field === '') {
      throw new Error(`Redaction rule ${index} must have a field`)
    }
    if (!REDACTION_POLICY_ACTIONS.includes(rule.action)) {
      throw new Error(`Redaction rule ${index} has unsupported action: ${String(rule.action)}`)
    }
    if (rule.scope === 'record' && PROTECTED_RECORD_FIELDS.has(rule.field)) {
      throw new Error(`Redaction rule ${index} targets protected record field: ${rule.field}`)
    }
    if (rule.scope === 'manifest' && !ALLOWED_MANIFEST_FIELDS.has(rule.field)) {
      throw new Error(`Redaction rule ${index} targets unsupported manifest field: ${rule.field}`)
    }
    if (rule.scope === 'coverage' && !ALLOWED_COVERAGE_FIELDS.has(rule.field)) {
      throw new Error(`Redaction rule ${index} targets unsupported coverage field: ${rule.field}`)
    }
  }
  return policy
}
