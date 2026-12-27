// Runs the report page's inline <script> under node with a stub DOM, so the UI logic can be
// tested without a browser. Usage: node run_page.js <path-to-index.html> <scenario>
//
// Scenarios print one line starting with RESULT followed by JSON. A thrown error prints
// PAGE_ERROR and exits non-zero, which is what the tests assert against.

const fs = require('fs')
const vm = require('vm')

const [, , htmlPath, scenario] = process.argv
const html = fs.readFileSync(htmlPath, 'utf8')
const script = html.split('<script>')[1].split('</script>')[0]

// --- stub DOM: enough of the element API for the page's rendering code -------------------------
const store = {}
const mk = (tag) => ({
  tag, nodeType: 1, dataset: {}, style: {}, hidden: false, kids: [], textContent: '',
  classList: { add() {}, remove() {}, toggle() {} },
  setAttribute() {}, removeAttribute() {},
  appendChild(k) { this.kids.push(k) }, append(...k) { this.kids.push(...k) },
  replaceChildren(...k) { this.kids = k }, addEventListener() {}, focus() {},
  querySelector: () => mk('q'), querySelectorAll: () => [],
})

global.document = {
  getElementById: (id) => (store[id] ||= mk('#' + id)),
  createElement: (t) => mk(t),
  createElementNS: (ns, t) => mk(t),
  querySelectorAll: () => [], addEventListener() {},
  documentElement: mk('html'), activeElement: mk('a'), body: mk('body'),
}
global.localStorage = { getItem: () => null, setItem() {} }
global.matchMedia = () => ({ matches: false })
global.history = { replaceState() {} }
global.location = { hash: '', pathname: '/' }
global.navigator = { clipboard: { writeText: async () => {} } }
global.fetch = () => new Promise(() => {})   // never resolves: scenarios drive render() by hand

// Flatten every string drawn inside a stubbed element, in document order.
function textOf(node) {
  if (node == null) return []
  if (typeof node === 'string' || typeof node === 'number') return [String(node)]
  if (Array.isArray(node)) return node.flatMap(textOf)
  const own = node.textContent ? [node.textContent] : []
  return own.concat((node.kids || []).flatMap(textOf))
}

// --- the page's own code ---------------------------------------------------------------------
vm.runInThisContext(script)

const findings = [
  { rule_id: 'py-eval', cwe: 'CWE-95', severity: 'high', confidence: 0.9, source: 'builtin',
    file: 'b.py', start_line: 1, title: 't1', verdict: 'untriaged', code: [], fingerprint: 'f1' },
  { rule_id: 'js-eval', cwe: 'CWE-95', severity: 'critical', confidence: 0.8, source: 'llm-review',
    file: 'a.js', start_line: 2, title: 't2', verdict: 'true_positive', code: [], fingerprint: 'f2' },
  { rule_id: 'py-shell', cwe: 'CWE-78', severity: 'low', confidence: 0.95, source: 'builtin',
    file: 'c.py', start_line: 3, title: 't3', verdict: 'untriaged', code: [], fingerprint: 'f3' },
]

const baseStats = {
  files: 3, files_with_findings: 2, candidates: 4, reviewed: 1, seconds: 12,
  tokens: { total: 12345, limit: 1000000, fraction_of_limit: 0.012, calls: 3 },
  scanned: [
    { path: 'a.js', language: 'javascript', findings: 1, reviewed: true },
    { path: 'b.py', language: 'python', findings: 1, reviewed: false },
    { path: 'c.py', language: 'python', findings: 1, reviewed: false },
  ],
}

function data(extra = {}) {
  return { target: '/repo', model: 'm', error: '', findings, stats: { ...baseStats }, ...extra }
}

function result(obj) {
  console.log('RESULT' + JSON.stringify(obj))
}

try {
  if (scenario === 'render') {
    // Regression: a scoped variable used out of scope must not blank the header/meta row.
    state.data = data()
    render()
    result({ totals: textOf(store['totals']).length, subline: textOf(store['subline']).join(' | ') })

  } else if (scenario === 'filters') {
    state.data = data()
    const out = {}
    out.all = filtered().length
    state.vuln = new Set(['CWE-95']); out.cwe95 = filtered().length
    state.vuln.add('CWE-78'); out.union = filtered().length
    state.vuln.clear(); out.afterAll = filtered().length
    state.source = 'ai'; out.aiOnly = filtered().map((f) => f.fingerprint); state.source = 'all'
    state.sort = 'confidence'; out.confFirst = filtered()[0].fingerprint
    state.sort = 'file'; out.fileFirst = filtered()[0].fingerprint
    state.sort = 'severity'; out.sevFirst = filtered()[0].fingerprint
    state.sev = new Set(['critical']); state.vuln = new Set(['CWE-95'])
    out.combined = filtered().map((f) => f.fingerprint)

    // Stat cards are stable under filtering; the match count next to the list reacts.
    state.sev = new Set(); state.vuln = new Set()
    renderTotals(state.data); renderControls(state.data)
    out.cardsAll = textOf(store['totals'])
    out.countAll = textOf(store['active-filters']).join(' ')
    state.vuln = new Set(['CWE-78'])
    renderTotals(state.data); renderControls(state.data)
    out.cardsFiltered = textOf(store['totals'])
    out.countFiltered = textOf(store['active-filters']).join(' ')

    // Select-all checkbox clears the type filter.
    state.vuln = new Set(['CWE-78'])
    renderControls(state.data)
    out.vulnOptions = textOf(store['vuln-chips'])
    result(out)

  } else if (scenario === 'files') {
    state.data = data()
    renderFiles(state.data)
    const out = {
      summary: store['files-count'].textContent,
      shown: store['files-shown'].textContent,
      rows: store['files-body'].kids.length,
      rowText: textOf(store['files-body']),
    }
    // Older reports carry no file index: fall back to the files that have findings.
    state.data.stats = { files: 2 }
    state.fileQ = ''
    state.fileShow = 'all'
    renderFiles(state.data)
    out.fallbackRows = store['files-body'].kids.length
    result(out)

  } else {
    throw new Error('unknown scenario: ' + scenario)
  }
} catch (err) {
  console.error('PAGE_ERROR ' + (err && err.stack || err))
  process.exit(1)
}
