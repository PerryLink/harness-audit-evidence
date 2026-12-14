import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { sha256Prefixed } from './canonical.mjs'
import { verifyPack } from './verify.mjs'
import { parseYamlSubset } from './yaml.mjs'
import { HaeError, ensureAbsent, fileExists, isRecord, nowIso, parseIsoTimestamp } from './util.mjs'
import { SCHEMA_VERSION } from './version.mjs'

const TEMPLATE_ALIASES = {
  'ens-l3': 'ens-l3.yaml',
  ens: 'ens-l3.yaml',
  iso27001: 'iso27001-2022.yaml',
  'iso27001-2022': 'iso27001-2022.yaml',
  soc2: 'soc2-tsc.yaml',
  'soc2-tsc': 'soc2-tsc.yaml'
}

const CAVEAT =
  'This report maps pack records to template rows. It is evidence coverage only and is not an audit opinion, ' +
  'certification, or compliance determination. A row labelled "satisfied" only means that matching evidence ' +
  'records were found for the template row; it is not a compliance result.'

const CAVEAT_SHORT = 'Evidence coverage mapping only; not an audit opinion.'

function validateTemplate(template, fileLabel) {
  if (!isRecord(template)) throw new HaeError(`Mapping template ${fileLabel} must be an object`)
  if (typeof template.standard !== 'string' || template.standard === '') {
    throw new HaeError(`Mapping template ${fileLabel} is missing a standard`)
  }
  if (!Array.isArray(template.controls) || template.controls.length === 0) {
    throw new HaeError(`Mapping template ${fileLabel} must have a non-empty controls list`)
  }
  const ids = new Set()
  for (const [index, control] of template.controls.entries()) {
    if (!isRecord(control)) throw new HaeError(`Mapping template control ${index} must be an object`)
    for (const field of ['id', 'title', 'citation', 'evidence_status', 'gap']) {
      if (typeof control[field] !== 'string' || control[field] === '') {
        throw new HaeError(`Mapping template control ${index} is missing ${field}`)
      }
    }
    if (ids.has(control.id)) throw new HaeError(`Mapping template has duplicate control id: ${control.id}`)
    ids.add(control.id)
    if (!['supported', 'partial', 'gap'].includes(control.evidence_status)) {
      throw new HaeError(`Mapping template control ${control.id} has invalid evidence_status`)
    }
    if (!Array.isArray(control.selectors) || control.selectors.length === 0 ||
        control.selectors.some((selector) => typeof selector !== 'string' || selector.trim() === '')) {
      throw new HaeError(`Mapping template control ${control.id} must have selectors`)
    }
    for (const field of ['test', 'expected']) {
      if (control[field] !== undefined && typeof control[field] !== 'string') {
        throw new HaeError(`Mapping template control ${control.id} ${field} must be a string`)
      }
    }
  }
  return template
}

function loadTemplate(standard, templatePath, cwd) {
  if (templatePath) {
    const path = resolve(cwd, templatePath)
    if (!fileExists(path)) throw new HaeError(`Mapping template not found: ${templatePath}`)
    let template
    try {
      template = parseYamlSubset(readFileSync(path, 'utf8'))
    } catch (error) {
      throw new HaeError(`Cannot parse mapping template ${templatePath}: ${error.message}`)
    }
    return { template: validateTemplate(template, templatePath), templateFile: templatePath }
  }
  const file = TEMPLATE_ALIASES[standard]
  if (!file) {
    throw new HaeError(`Unsupported standard: ${String(standard)}. Use ens-l3, iso27001 or soc2, or pass --template.`)
  }
  const path = fileURLToPath(new URL(`../mappings/${file}`, import.meta.url))
  if (!fileExists(path)) throw new HaeError(`Bundled mapping template not found: mappings/${file}`)
  let template
  try {
    template = parseYamlSubset(readFileSync(path, 'utf8'))
  } catch (error) {
    throw new HaeError(`Cannot parse bundled mapping template mappings/${file}: ${error.message}`)
  }
  return { template: validateTemplate(template, `mappings/${file}`), templateFile: `mappings/${file}` }
}

function readEvidence(path) {
  const text = readFileSync(path, 'utf8')
  const lines = text.split('\n')
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop()
  return lines.map((line) => JSON.parse(line))
}

function matchesRecordCondition(record, type, value) {
  if (type === 'kind') return record.kind === value
  if (type === 'action') return record.action === value
  if (type === 'action_prefix') return typeof record.action === 'string' && record.action.startsWith(value)
  if (type === 'source') return record.source === value
  if (type === 'outcome') return record.outcome === value
  if (type === 'label') return Array.isArray(record.labels) && record.labels.includes(value)
  if (type === 'session') return record.session_id === value
  if (type === 'confidence') return record.sandbox?.confidence === value
  throw new HaeError(`Unsupported mapping selector condition: ${type}:${value}`)
}

function matchPackCondition(type, value, context) {
  if (type !== 'pack') throw new HaeError(`Unsupported pack selector: ${type}:${value}`)
  if (value === 'signed') {
    return { ok: context.verification.signature.present === true, ref: 'seal.json#signature' }
  }
  if (value === 'verified') return { ok: context.verification.ok === true, ref: 'seal.json' }
  if (value === 'chain') return { ok: context.verification.checks.chain === true, ref: 'seal.json#chain_head' }
  if (value === 'coverage') {
    return { ok: Boolean(context.manifest.artifacts?.['coverage.json']), ref: 'coverage.json' }
  }
  if (value === 'redaction') {
    return { ok: Boolean(context.manifest.artifacts?.['redaction.json']), ref: 'redaction.json' }
  }
  if (value === 'retention') {
    return {
      ok: Number.isInteger(context.manifest.policy?.retention_days),
      ref: 'manifest.json#policy.retention_days'
    }
  }
  if (value === 'zero_content') {
    return {
      ok: context.manifest.policy?.content === 'none' && context.manifest.policy?.zero_content === true,
      ref: 'manifest.json#policy'
    }
  }
  if (value === 'derived') {
    return { ok: context.manifest.derived_from !== null && context.manifest.derived_from !== undefined, ref: 'manifest.json#derived_from' }
  }
  throw new HaeError(`Unsupported pack selector value: ${value}`)
}

function evaluateSelector(selector, records, context) {
  const alternatives = selector.split('|').map((part) => part.trim()).filter(Boolean)
  if (alternatives.length === 0) throw new HaeError(`Empty mapping selector: ${selector}`)
  const matchedSeqs = new Set()
  const packRefs = new Set()
  for (const alternative of alternatives) {
    const conditions = alternative.split('&').map((part) => part.trim()).filter(Boolean)
    if (conditions.length === 0) continue
    let group = null
    let packMatches = []
    let ok = true
    for (const condition of conditions) {
      const colon = condition.indexOf(':')
      if (colon <= 0) throw new HaeError(`Invalid mapping selector condition: ${condition}`)
      const type = condition.slice(0, colon)
      const value = condition.slice(colon + 1)
      if (type === 'pack') {
        const match = matchPackCondition(type, value, context)
        if (!match.ok) {
          ok = false
          break
        }
        packMatches.push(match.ref)
      } else {
        const current = group === null ? records : group
        const filtered = current.filter((record) => matchesRecordCondition(record, type, value))
        group = filtered
        if (group.length === 0) {
          ok = false
          break
        }
      }
    }
    if (!ok) continue
    if (group !== null) for (const record of group) matchedSeqs.add(record.seq)
    for (const ref of packMatches) packRefs.add(ref)
  }
  return {
    matched: matchedSeqs.size > 0 || packRefs.size > 0,
    seqs: [...matchedSeqs].sort((a, b) => a - b),
    packRefs: [...packRefs]
  }
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/gu, (char) => {
    if (char === '&') return '&amp;'
    if (char === '<') return '&lt;'
    if (char === '>') return '&gt;'
    if (char === '"') return '&quot;'
    return '&#39;'
  })
}

function csvCell(value) {
  const text = String(value ?? '')
  return /[",\r\n]/u.test(text) ? `"${text.replace(/"/gu, '""')}"` : text
}

function coverageStatus(control, selectorResults) {
  const anyMatched = selectorResults.some((result) => result.matched)
  if (!anyMatched) return 'not-covered'
  const allMatched = selectorResults.every((result) => result.matched)
  if (allMatched && control.evidence_status === 'supported') return 'satisfied'
  return 'partial'
}

function controlRefs(control, records, context, maxRefs = 10) {
  const selectorResults = control.selectors.map((selector) => evaluateSelector(selector, records, context))
  const allSeqs = new Set()
  const packRefs = new Set()
  for (const result of selectorResults) {
    for (const seq of result.seqs) allSeqs.add(seq)
    for (const ref of result.packRefs) packRefs.add(ref)
  }
  const recordBySeq = new Map(records.map((record) => [record.seq, record]))
  const seqs = [...allSeqs].sort((a, b) => a - b)
  const shown = seqs.slice(0, maxRefs)
  const evidenceRefs = shown.map((seq) => {
    const record = recordBySeq.get(seq)
    return {
      seq,
      hash: record?.hash ?? null,
      kind: record?.kind ?? null,
      action: record?.action ?? null,
      source: record?.source ?? null
    }
  })
  return {
    coverage: coverageStatus(control, selectorResults),
    selectorResults,
    matched_records: seqs.length,
    evidence_refs: evidenceRefs,
    evidence_refs_truncated: seqs.length > shown.length,
    pack_evidence: [...packRefs]
  }
}

function renderControlsCsv(rows, template) {
  const header = [
    'standard',
    'control_id',
    'title',
    'citation',
    'template_evidence_status',
    'coverage',
    'matched_records',
    'evidence_refs',
    'pack_evidence',
    'gap',
    'caveat'
  ]
  const lines = [header.join(',')]
  for (const row of rows) {
    const refs = row.evidence_refs.map((ref) => `#${ref.seq} ${ref.source ?? ''}:${ref.kind ?? ''}:${ref.action ?? ''}`.trim())
    lines.push(
      [
        template.standard,
        row.id,
        row.title,
        row.citation,
        row.evidence_status,
        row.coverage,
        row.matched_records,
        refs.join('; '),
        row.pack_evidence.join('; '),
        row.gap,
        CAVEAT_SHORT
      ]
        .map(csvCell)
        .join(',')
    )
  }
  return `${lines.join('\n')}\n`
}

function renderReportHtml({ template, templateFile, rows, summary, packInfo, verification, generatedAt }) {
  const coverageClass = (status) => `status coverage-${status.replace(/[^a-z-]/gu, '')}`
  const rowsHtml = rows
    .map((row) => {
      const refs = row.evidence_refs
        .map((ref) => `<code>#${escapeHtml(ref.seq)}</code> ${escapeHtml(ref.kind)} / ${escapeHtml(ref.action)}`)
        .join('<br>')
      const packRefs = row.pack_evidence.map((ref) => `<code>${escapeHtml(ref)}</code>`).join('<br>')
      return `<tr>
        <td><code>${escapeHtml(row.id)}</code><div class="title">${escapeHtml(row.title)}</div></td>
        <td>${escapeHtml(row.citation)}</td>
        <td><span class="status">${escapeHtml(row.evidence_status)}</span></td>
        <td><span class="${coverageClass(row.coverage)}">${escapeHtml(row.coverage)}</span></td>
        <td>${escapeHtml(row.matched_records)}${row.evidence_refs_truncated ? '+' : ''}<div class="refs">${refs}</div><div class="refs">${packRefs}</div></td>
        <td>${escapeHtml(row.gap)}</td>
      </tr>`
    })
    .join('\n')
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Harness Audit Evidence — control mapping</title>
<style>
:root { color-scheme: light; --ink:#17212b; --muted:#586575; --line:#d9e0e8; --bg:#f5f7fa; --card:#ffffff; --accent:#1f5f8b; --warn:#7a4a00; --warnbg:#fff5df; }
body { margin:0; background:var(--bg); color:var(--ink); font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
main { max-width:1180px; margin:0 auto; padding:32px 20px 56px; }
h1 { margin:4px 0 6px; font-size:30px; letter-spacing:-0.02em; }
h2 { margin:32px 0 10px; font-size:19px; }
.kicker { margin:0; color:var(--accent); font-weight:700; font-size:13px; letter-spacing:0.08em; text-transform:uppercase; }
.sub { margin:0 0 20px; color:var(--muted); }
.caveat { background:var(--warnbg); border:1px solid #e5c382; color:var(--warn); padding:14px 16px; border-radius:8px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:18px 0 6px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
.card .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.06em; }
.card .value { font-size:24px; font-weight:700; margin-top:2px; }
dl { display:grid; grid-template-columns:max-content 1fr; gap:6px 18px; background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px 16px; }
dt { color:var(--muted); }
dd { margin:0; overflow-wrap:anywhere; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:8px; overflow:hidden; }
th, td { text-align:left; vertical-align:top; padding:10px 12px; border-bottom:1px solid var(--line); font-size:13px; }
th { background:#eef2f6; font-size:12px; text-transform:uppercase; letter-spacing:0.04em; }
tr:last-child td { border-bottom:none; }
.title { margin-top:4px; font-weight:600; }
.refs { margin-top:6px; color:var(--muted); font-size:12px; overflow-wrap:anywhere; }
code { font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace; }
.status { display:inline-block; border:1px solid var(--line); border-radius:999px; padding:1px 8px; font-size:12px; white-space:nowrap; }
.coverage-satisfied { border-color:#9cc7a3; background:#edf8ef; }
.coverage-partial { border-color:#e5c382; background:#fff5df; }
.coverage-not-covered { border-color:#e0a3a3; background:#fdf0f0; }
footer { margin-top:28px; color:var(--muted); font-size:12px; }
a { color:var(--accent); }
</style>
</head>
<body>
<main>
<header>
<p class="kicker">Harness Audit Evidence</p>
<h1>Control mapping report</h1>
<p class="sub">${escapeHtml(template.title ?? template.standard)} · template <code>${escapeHtml(templateFile)}</code> · generated ${escapeHtml(generatedAt)}</p>
</header>
<section class="caveat">
<strong>Evidence coverage only.</strong> ${escapeHtml(CAVEAT)}
</section>
<section>
<h2>Pack and verification</h2>
<dl>
<dt>Pack</dt><dd><code>${escapeHtml(packInfo.pack_id)}</code></dd>
<dt>Records</dt><dd>${escapeHtml(packInfo.record_count)}</dd>
<dt>Manifest sha256</dt><dd><code>${escapeHtml(packInfo.manifest_sha256)}</code></dd>
<dt>Chain head</dt><dd><code>${escapeHtml(packInfo.chain_head)}</code></dd>
<dt>Verification</dt><dd>${verification.ok ? 'ok' : 'failed'} (exit ${escapeHtml(verification.exitCode)})</dd>
<dt>Signature</dt><dd>${escapeHtml(verification.signature.present ? `${verification.signature.alg} / ${verification.signature.trust}` : 'not present')}</dd>
</dl>
</section>
<section>
<h2>Summary</h2>
<div class="cards">
<div class="card"><div class="label">Controls</div><div class="value">${escapeHtml(summary.controls)}</div></div>
<div class="card"><div class="label">Evidence satisfied</div><div class="value">${escapeHtml(summary.satisfied)}</div></div>
<div class="card"><div class="label">Partial</div><div class="value">${escapeHtml(summary.partial)}</div></div>
<div class="card"><div class="label">Not covered</div><div class="value">${escapeHtml(summary.not_covered)}</div></div>
</div>
</section>
<section>
<h2>Control rows</h2>
<table>
<thead><tr><th>Control</th><th>Citation</th><th>Template evidence</th><th>Coverage</th><th>Matched evidence</th><th>Gap</th></tr></thead>
<tbody>
${rowsHtml}
</tbody>
</table>
</section>
<footer>
<p>Template: ${escapeHtml(template.version ?? '')} · ${escapeHtml(template.license ?? '')} · ${escapeHtml(template.attribution ?? '')}</p>
<p>${escapeHtml(template.note ?? '')}</p>
<p>This HTML report and controls.csv are derived artifacts; they are not part of the sealed evidence pack. The pack remains the authoritative evidence. Source pack: <code>${escapeHtml(packInfo.pack_id)}</code>.</p>
</footer>
</main>
</body>
</html>
`
}

function insideDirectory(parent, child) {
  const rel = relative(parent, child)
  if (rel === '') return true
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false
  return true
}

/**
 * Evaluate a mapping template against a verified pack and write derived outputs
 * to a separate directory. The pack itself is never modified.
 */
export function mapPack(options = {}) {
  const cwd = options.cwd ?? process.cwd()
  if (!options.packDir) throw new HaeError('map requires --pack <pack-dir>')
  const packDir = resolve(cwd, options.packDir)
  const generatedAt = parseIsoTimestamp(options.now ?? nowIso(), 'generated_at')
  const verification = verifyPack(packDir, {
    cwd,
    requireSignature: true,
    allowUnsigned: options.allowUnsigned === true,
    keyPath: options.keyPath,
    fingerprint: options.fingerprint,
    keyConfig: options.keyConfig,
    keyBaseDir: options.keyBaseDir
  })
  if (!verification.ok) {
    const detail = verification.firstBad
      ? `first bad record ${verification.firstBad.index + 1}: ${verification.firstBad.code}`
      : verification.issues?.[0]?.code ?? 'unknown issue'
    throw new HaeError(`Pack failed verification (${detail}); refusing to map it.`, verification.exitCode || 1)
  }
  const { template, templateFile } = loadTemplate(options.standard, options.templatePath, cwd)
  const manifestBytes = readFileSync(join(packDir, 'manifest.json'))
  const sealBytes = readFileSync(join(packDir, 'seal.json'))
  const manifest = JSON.parse(manifestBytes.toString('utf8'))
  const seal = JSON.parse(sealBytes.toString('utf8'))
  const records = readEvidence(join(packDir, 'evidence.jsonl'))
  const context = { manifest, verification }
  const rows = template.controls.map((control) => {
    const evaluated = controlRefs(control, records, context)
    return {
      ...control,
      coverage: evaluated.coverage,
      matched_records: evaluated.matched_records,
      evidence_refs: evaluated.evidence_refs,
      evidence_refs_truncated: evaluated.evidence_refs_truncated,
      pack_evidence: evaluated.pack_evidence
    }
  })
  const summary = {
    controls: rows.length,
    satisfied: rows.filter((row) => row.coverage === 'satisfied').length,
    partial: rows.filter((row) => row.coverage === 'partial').length,
    not_covered: rows.filter((row) => row.coverage === 'not-covered').length,
    record_references: rows.reduce((sum, row) => sum + row.matched_records, 0),
    pack_evidence_references: rows.reduce((sum, row) => sum + row.pack_evidence.length, 0)
  }
  const packInfo = {
    pack_id: manifest.pack_id,
    record_count: seal.record_count,
    manifest_sha256: sha256Prefixed(manifestBytes),
    seal_sha256: sha256Prefixed(sealBytes),
    evidence_sha256: manifest.artifacts?.['evidence.jsonl']?.sha256 ?? null,
    chain_head: seal.chain_head,
    generated_at: manifest.generated_at
  }
  const controlsCsv = renderControlsCsv(rows, template)
  const reportHtml = renderReportHtml({
    template,
    templateFile,
    rows,
    summary,
    packInfo,
    verification,
    generatedAt
  })
  const mapJson = {
    schema_version: SCHEMA_VERSION,
    standard: template.standard,
    generated_at: generatedAt,
    template: {
      file: templateFile,
      title: template.title ?? null,
      version: template.version ?? null,
      license: template.license ?? null,
      attribution: template.attribution ?? null,
      note: template.note ?? null
    },
    derived_from: {
      pack_id: packInfo.pack_id,
      generated_at: manifest.generated_at,
      manifest_sha256: packInfo.manifest_sha256,
      seal_sha256: packInfo.seal_sha256,
      evidence_sha256: packInfo.evidence_sha256,
      chain_head: packInfo.chain_head,
      record_count: packInfo.record_count
    },
    verification: {
      ok: verification.ok,
      exitCode: verification.exitCode,
      checks: verification.checks,
      signature: verification.signature,
      warnings: verification.warnings
    },
    caveat: CAVEAT,
    summary,
    controls: rows,
    artifacts: {
      'controls.csv': { sha256: sha256Prefixed(controlsCsv), bytes: Buffer.byteLength(controlsCsv) },
      'report.html': { sha256: sha256Prefixed(reportHtml), bytes: Buffer.byteLength(reportHtml) }
    },
    note:
      'These are derived artifacts and are not covered by the pack seal. The sealed pack remains authoritative. ' +
      'Mapping rows are evidence coverage labels, not compliance results.'
  }
  const outDir = options.outDir
    ? resolve(cwd, options.outDir)
    : resolve(cwd, `${basename(packDir)}-mapping-${options.standard ?? template.standard}`)
  if (insideDirectory(packDir, outDir) || insideDirectory(outDir, packDir)) {
    throw new HaeError('Mapping output must not be inside the pack directory.')
  }
  ensureAbsent(outDir, 'Mapping output directory')
  mkdirSync(outDir, { recursive: true })
  const files = {
    'controls.csv': controlsCsv,
    'report.html': reportHtml,
    'map.json': `${JSON.stringify(mapJson, null, 2)}\n`
  }
  for (const [name, text] of Object.entries(files)) writeFileSync(join(outDir, name), text, 'utf8')
  return {
    outDir,
    standard: template.standard,
    files: Object.keys(files),
    summary,
    pack: packInfo,
    templateFile
  }
}
