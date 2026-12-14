/**
 * Tiny YAML subset reader for the mapping templates in mappings/*.yaml.
 * It intentionally supports only the shapes those files use: nested maps, block
 * lists of scalars and lists of maps, plus JSON-style double-quoted scalars.
 * Full YAML is out of scope; mapping templates are reviewed in this repository.
 */
function tokenize(text) {
  const lines = []
  for (const [index, raw] of text.split(/\r?\n/u).entries()) {
    if (raw.trim() === '' || raw.trimStart().startsWith('#')) continue
    if (/^\t/u.test(raw)) throw new Error(`line ${index + 1}: tabs are not supported for indentation`)
    const indent = raw.match(/^ */u)[0].length
    const content = raw.slice(indent).trimEnd()
    lines.push({ indent, text: content, line: index + 1 })
  }
  return lines
}

function splitPair(text) {
  let quote = null
  let escaped = false
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]
    if (quote !== null) {
      if (quote === '"' && escaped) {
        escaped = false
        continue
      }
      if (quote === '"' && char === '\\') {
        escaped = true
        continue
      }
      if (char === quote) quote = null
      continue
    }
    if (char === '"' || char === "'") {
      quote = char
      continue
    }
    if (char === ':') {
      const key = text.slice(0, index).trim()
      const raw = text.slice(index + 1).trim()
      if (key === '') return null
      return { key, raw }
    }
  }
  return null
}

function parseScalar(raw) {
  const value = raw.trim()
  if (value === '') return null
  if (value.startsWith('"')) {
    if (!value.endsWith('"')) throw new Error(`unterminated double-quoted scalar: ${value}`)
    return JSON.parse(value)
  }
  if (value.startsWith("'")) {
    if (!value.endsWith("'")) throw new Error(`unterminated single-quoted scalar: ${value}`)
    return value.slice(1, -1).replace(/''/gu, "'")
  }
  if (value === '[]') return []
  if (value === '{}') return {}
  if (value === 'true') return true
  if (value === 'false') return false
  if (value === 'null' || value === '~') return null
  if (/^-?\d+$/u.test(value)) return Number(value)
  return value
}

function isListItem(text) {
  return text === '-' || text.startsWith('- ')
}

export function parseYamlSubset(text) {
  const lines = tokenize(text)
  let index = 0

  const parseValue = (raw, indent, lineNo) => {
    if (raw.trim() !== '') return parseScalar(raw)
    if (index >= lines.length || lines[index].indent <= indent) return null
    return parseBlock(lines[index].indent)
  }

  const parseMap = (indent) => {
    const out = {}
    while (index < lines.length && lines[index].indent === indent && !isListItem(lines[index].text)) {
      const current = lines[index]
      const pair = splitPair(current.text)
      if (pair === null) throw new Error(`line ${current.line}: expected "key: value"`)
      index += 1
      out[pair.key] = parseValue(pair.raw, indent, current.line)
    }
    return out
  }

  const parseList = (indent) => {
    const out = []
    while (index < lines.length && lines[index].indent === indent && isListItem(lines[index].text)) {
      const current = lines[index]
      const rest = current.text === '-' ? '' : current.text.slice(2).trim()
      index += 1
      if (rest === '') {
        if (index < lines.length && lines[index].indent > indent) out.push(parseBlock(lines[index].indent))
        else out.push(null)
        continue
      }
      const pair = splitPair(rest)
      if (pair === null) {
        out.push(parseScalar(rest))
        continue
      }
      const itemIndent = indent + 2
      const item = {}
      item[pair.key] = parseValue(pair.raw, itemIndent, current.line)
      while (index < lines.length && lines[index].indent === itemIndent && !isListItem(lines[index].text)) {
        const continuation = lines[index]
        const nextPair = splitPair(continuation.text)
        if (nextPair === null) throw new Error(`line ${continuation.line}: expected "key: value"`)
        index += 1
        item[nextPair.key] = parseValue(nextPair.raw, itemIndent, continuation.line)
      }
      out.push(item)
    }
    return out
  }

  const parseBlock = (indent) => {
    if (index >= lines.length) return null
    if (lines[index].indent !== indent) {
      throw new Error(`line ${lines[index].line}: unexpected indentation`)
    }
    if (isListItem(lines[index].text)) return parseList(indent)
    return parseMap(indent)
  }

  if (lines.length === 0) return null
  const value = parseBlock(lines[0].indent)
  if (index !== lines.length) {
    throw new Error(`line ${lines[index].line}: unexpected trailing content`)
  }
  return value
}
