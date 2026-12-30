// ai-sast Studio renderer: the approved enterprise UI. All scanner work goes through
// the `ai-sast rpc` sidecar exposed by preload.js; the renderer never scans by itself.
'use strict'

const $ = (id) => document.getElementById(id)
const $$ = (sel) => Array.from(document.querySelectorAll(sel))
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
const STAGES = ['discover', 'rules', 'triage', 'review', 'report']
const STAGE_WEIGHTS = { discover: 0.08, rules: 0.07, triage: 0.35, review: 0.42, report: 0.08 }
const NAV_ORDER = ['scan', 'results', 'history', 'rules', 'model']
const VIEW_TITLES = { scan: 'New scan', results: 'Results', history: 'History', rules: 'Rules', model: 'Model server' }
const DEFAULT_TOKEN_LIMIT = 1000000
const EXPORT_FORMAT_KEY = 'studio.exportFormat'
const EXPORT_FORMATS = ['md', 'json', 'sarif', 'html', 'pdf']

const state = {
  view: 'scan',
  scanning: false,
  backgroundScan: false,
  scanStart: 0,
  elapsedTimer: null,
  logFollow: true,
  logText: [],
  progress: { stage: 'discover', done: 0, total: 0, tokens: null, findings: [], queue: [], files: 0, candidates: 0, triageTokens: 0, reviewTokens: 0 },
  report: null,
  reportMeta: {},
  selectedFinding: null,
  resultsFilter: '',
  sevFilter: new Set(),
  sourceFilter: 'all',
  dismissed: new Set(),
  history: [],
  historySelection: new Set(),
  rulesText: '',
  rulesFile: '',
  rulesStatus: [],
  ruleSelection: null,
  settings: {},
  savedModel: null,
  modelChecked: false,
  effectiveModel: null,
  searchItems: [],
  searchIndex: -1,
  reportServerUrl: null,
  reportServerFile: null,
  detailWidth: 360,
  pendingVerify: null,
  verifyMode: false,
  suppressScanExtras: false,
}

// ---------------------------------------------------------------------------
// Small helpers

function h(tag, props, ...kids) {
  const el = document.createElement(tag)
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue
    if (k === 'class') el.className = v
    else if (k === 'text') el.textContent = v
    else if (k === 'html') el.innerHTML = v
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v)
    else if (k === 'checked') el.checked = !!v
    else el.setAttribute(k, v === true ? '' : v)
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)))
  }
  return el
}

const fmtNum = (n) => Number(n || 0).toLocaleString()
const fmtPct = (n) => `${Math.round(Number(n) || 0)}%`
const shortPath = (p) => {
  if (!p) return '—'
  const parts = String(p).replace(/\/+$/, '').split(/[\\/]/).filter(Boolean)
  return parts.slice(-2).join('/')
}
const baseName = (p) => String(p || '').replace(/[\\/]+$/, '').split(/[\\/]/).pop() || '—'
const fmtWhen = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return String(iso)
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })
}
const fmtDuration = (seconds) => {
  const s = Number(seconds)
  if (!Number.isFinite(s)) return '—'
  return s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`
}
const nowClock = () => new Date().toTimeString().slice(0, 8)
const isAI = (f) => f.source === 'llm-review'
const fingerprintOf = (f) => f.fingerprint || `${f.file}:${f.start_line}:${f.title}`
const severityClass = (sev) => SEVERITIES.includes(sev) ? sev : 'info'
const modelLabel = (model) => (!model || model === 'none') ? 'Rules only' : model

function severityCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const f of findings || []) if (counts[f.severity] !== undefined) counts[f.severity]++
  return counts
}
function filesAffected(findings) {
  return new Set((findings || []).map((f) => f.file)).size
}

// ---------------------------------------------------------------------------
// RPC plumbing

let nextRid = 1
let zoomFactor = 1
const pending = new Map()

function rpc(cmd, params, onEvent) {
  const rid = `r${nextRid++}`
  pending.set(rid, { onEvent, onDone: () => pending.delete(rid) })
  window.studio.rpc(rid, cmd, params)
  return rid
}

window.studio.onEvent((msg) => {
  if (msg.event === 'menu') {
    if (msg.action === 'open-folder') pickTarget()
    return
  }
  if (msg.event === 'zoom') { updateZoomLabel(msg.factor); return }
  if (msg.event === 'sidecar-status') {
    if (msg.status === 'error') {
      setSidecar('err', 'Scanner unavailable', 'check AI_SAST_BIN')
      showBanner(msg.message, 'error')
    } else {
      setSidecar('warn', 'Scanner exited', `code ${msg.code}`)
      showBanner(`scanner exited (code ${msg.code})`, 'error')
    }
    if (state.scanning) {
      state.pendingVerify = null
      state.verifyMode = false
      state.suppressScanExtras = false
      finishScan(false)
    }
    return
  }
  const handler = msg.rid && pending.get(msg.rid)
  if (!handler) return
  handler.onEvent && handler.onEvent(msg)
  if (['result', 'error', 'interrupted'].includes(msg.event)) handler.onDone()
})

// ---------------------------------------------------------------------------
// Toast and sidebar status

let bannerTimer = null
function showBanner(text, kind) {
  clearTimeout(bannerTimer)
  $('banner-text').textContent = text
  const el = $('banner')
  el.className = `toast ${kind || 'info'}`
  el.hidden = false
  if (kind !== 'error') bannerTimer = setTimeout(hideBanner, 6000)
}
function hideBanner() {
  clearTimeout(bannerTimer)
  $('banner').hidden = true
}
$('banner-close').addEventListener('click', hideBanner)

function setSidecar(kind, label, sub) {
  $('sidecar-dot').className = `status-dot ${kind || ''}`
  $('sidecar-label').textContent = label
  if (sub) $('sidecar-sub').textContent = sub
}

// ---------------------------------------------------------------------------
// Navigation

for (const btn of $$('.nav-btn')) {
  btn.addEventListener('click', () => showView(btn.dataset.view))
}

function showView(name) {
  if (!Object.prototype.hasOwnProperty.call(VIEW_TITLES, name)) return
  state.view = name
  for (const v of Object.keys(VIEW_TITLES)) $(`view-${v}`).hidden = v !== name
  for (const btn of $$('.nav-btn')) btn.classList.toggle('active', btn.dataset.view === name)
  $('view-title').textContent = name === 'scan' && state.scanning ? 'Scan in progress' : VIEW_TITLES[name]
  closeSearch()
  if (name === 'scan') {
    $('scan-head').hidden = state.scanning
    $('scan-form').hidden = state.scanning
    $('scan-progress').hidden = !state.scanning
  }
  if (name === 'results') {
    if (state.report) renderResults()
    else if (state.history.length && state.history[0].report) openHistory(state.history[0])
    else {
      $('results-empty').hidden = false
      $('results-layout').hidden = true
      loadHistory().then(() => {
        if (!state.report && state.history.length && state.history[0].report) openHistory(state.history[0])
      })
    }
  }
  if (name === 'history') loadHistory().then(renderHistory)
  if (name === 'rules' && !state.rulesText) loadRules({ quiet: true })
  if (name === 'model' && !state.modelChecked) setTimeout(() => checkModelConnection(true), 140)
}

// ---------------------------------------------------------------------------
// Zoom

function updateZoomLabel(factor) {
  const n = Number(factor)
  zoomFactor = Number.isFinite(n) ? n : 1
  $('zoom-label').textContent = fmtPct(zoomFactor * 100)
}
function setZoom(factor) {
  const next = Math.min(2, Math.max(0.5, Math.round(Number(factor) * 10) / 10))
  updateZoomLabel(next)
  window.studio.zoomSet(next).then(updateZoomLabel).catch(() => {})
}
$('zoom-in').addEventListener('click', () => setZoom(zoomFactor + 0.1))
$('zoom-out').addEventListener('click', () => setZoom(zoomFactor - 0.1))
$('zoom-label').addEventListener('click', () => setZoom(1))
window.studio.zoomGet().then(updateZoomLabel).catch(() => {})

// ---------------------------------------------------------------------------
// Global search

const searchInput = $('global-search')
const searchResults = $('search-results')

function openSearch() {
  renderSearch()
  searchResults.hidden = false
}
function closeSearch() {
  searchResults.hidden = true
  state.searchItems = []
  state.searchIndex = -1
}
function searchMatches(text, query) {
  return String(text || '').toLowerCase().includes(query)
}

function renderSearch() {
  const q = searchInput.value.trim().toLowerCase()
  const items = []
  for (const view of NAV_ORDER) {
    const label = `Go to ${VIEW_TITLES[view]}`
    if (!q || searchMatches(label, q)) items.push({ group: 'Navigation', label, hint: view, run: () => showView(view) })
  }
  if (state.report) {
    const findings = state.report.findings.filter((f) => !state.dismissed.has(fingerprintOf(f)))
    for (const f of findings) {
      if (!q || searchMatches(`${f.title} ${f.file} ${f.cwe} ${f.rule_id}`, q)) {
        items.push({
          group: 'Findings', label: f.title,
          hint: `${f.file}:${f.start_line}`,
          run: () => { showView('results'); selectFinding(f) },
        })
      }
      if (items.filter((i) => i.group === 'Findings').length >= 6) break
    }
  }
  if (state.history.length) {
    for (const entry of state.history) {
      if (!q || searchMatches(`${entry.path} ${entry.model}`, q)) {
        items.push({
          group: 'History', label: shortPath(entry.path),
          hint: fmtWhen(entry.when),
          run: () => openHistory(entry),
        })
      }
      if (items.filter((i) => i.group === 'History').length >= 4) break
    }
  }
  if (state.rulesText) {
    for (const rule of parseRules(state.rulesText)) {
      if (!q || searchMatches(rule.title, q)) {
        items.push({
          group: 'Rules', label: rule.title,
          hint: rule.severity || 'rule',
          run: () => { showView('rules'); selectRule(rule.title) },
        })
      }
      if (items.filter((i) => i.group === 'Rules').length >= 4) break
    }
  }
  state.searchItems = items
  state.searchIndex = items.length ? 0 : -1
  searchResults.textContent = ''
  if (!items.length) {
    searchResults.append(h('div', { class: 'search-empty', text: 'No matches.' }))
    return
  }
  let group = null
  let groupEl = null
  items.forEach((item, index) => {
    if (item.group !== group) {
      group = item.group
      groupEl = h('div', { class: 'search-group' }, h('div', { class: 'cap search-group-label', text: group }))
      searchResults.append(groupEl)
    }
    const btn = h('button', {
      class: `search-item${index === state.searchIndex ? ' active' : ''}`,
      type: 'button',
      onmousedown: (e) => e.preventDefault(),
      onclick: () => { closeSearch(); item.run() },
    }, h('span', { class: 'si-main', text: item.label }), h('span', { class: 'si-hint', text: item.hint }))
    groupEl.append(btn)
  })
}

function moveSearch(delta) {
  if (!state.searchItems.length) return
  state.searchIndex = (state.searchIndex + delta + state.searchItems.length) % state.searchItems.length
  const nodes = $$('#search-results .search-item')
  nodes.forEach((n, i) => n.classList.toggle('active', i === state.searchIndex))
  if (nodes[state.searchIndex]) nodes[state.searchIndex].scrollIntoView({ block: 'nearest' })
}
function chooseSearch() {
  const item = state.searchItems[state.searchIndex]
  if (!item) return
  closeSearch()
  item.run()
}
searchInput.addEventListener('focus', openSearch)
searchInput.addEventListener('input', openSearch)
searchInput.addEventListener('keydown', (e) => {
  if (e.key === 'ArrowDown') { e.preventDefault(); moveSearch(1) }
  else if (e.key === 'ArrowUp') { e.preventDefault(); moveSearch(-1) }
  else if (e.key === 'Enter') { e.preventDefault(); chooseSearch() }
  else if (e.key === 'Escape') { e.preventDefault(); closeSearch(); searchInput.blur() }
})
document.addEventListener('mousedown', (e) => {
  if (!searchResults.contains(e.target) && e.target !== searchInput) closeSearch()
})

// ---------------------------------------------------------------------------
// Model settings

function applyProvider(provider) {
  $('m-provider').value = provider === 'openai' ? 'openai' : 'ollama'
  for (const btn of $$('.provider-btn')) btn.classList.toggle('active', btn.dataset.provider === $('m-provider').value)
}
for (const btn of $$('.provider-btn')) btn.addEventListener('click', () => { applyProvider(btn.dataset.provider); modelEdited() })

function modelDraft() {
  return {
    provider: $('m-provider').value,
    model: $('m-model').value.trim() || null,
    base_url: $('m-base-url').value.trim() || null,
    api_key: $('m-api-key').value || null,
    num_ctx: Number($('m-num-ctx').value) || null,
    think: $('m-think').checked,
    allow_remote: $('m-allow-remote').checked,
  }
}

function modelForScan() {
  return { ...(state.savedModel || modelDraft()) }
}

function updateModelChip(model) {
  const draft = model || modelDraft()
  const provider = draft.provider === 'openai' ? 'OpenAI-compatible' : 'Ollama'
  const name = draft.model || state.effectiveModel || 'default model'
  $('model-provider-label').textContent = provider
  $('model-summary').textContent = name
  $('sum-model').textContent = name
  $('model-dot').className = 'status-dot ok'
}

async function loadModelSettings() {
  const s = (await window.studio.settingsGet()) || {}
  state.settings = s
  state.dismissed = new Set(Array.isArray(s.dismissed) ? s.dismissed : [])
  $('m-model').value = s.model || ''
  $('m-base-url').value = s.base_url || ''
  $('m-api-key').value = s.api_key || ''
  $('m-num-ctx').value = s.num_ctx || 16384
  $('m-think').checked = !!s.think
  $('m-allow-remote').checked = !!s.allow_remote
  applyProvider(s.provider || 'ollama')
  state.savedModel = modelDraft()
  state.modelChecked = false
  state.effectiveModel = null
  updateModelChip(state.savedModel)
  setModelBanner('idle', 'Not checked yet', '—', '')
}

async function saveModelSettings(quiet = false) {
  const draft = modelDraft()
  state.settings = await window.studio.settingsSet(draft)
  state.savedModel = draft
  updateModelChip(draft)
  if (!quiet) showBanner('Model settings saved.', 'info')
}

function modelEdited() {
  state.modelChecked = false
  updateModelChip()
  setModelBanner('idle', 'Settings changed', 'Check the connection again', '')
}

for (const id of ['m-model', 'm-base-url', 'm-api-key', 'm-num-ctx', 'm-think', 'm-allow-remote']) {
  $(id).addEventListener('input', modelEdited)
  $(id).addEventListener('change', modelEdited)
}

function setModelBanner(kind, title, text, checkedAt) {
  const el = $('model-connection')
  el.className = `status-banner ${kind}`
  $('model-connection-title').textContent = title
  $('model-connection-text').textContent = text
  $('model-checked-at').textContent = checkedAt
}

function checkModelConnection(auto = false) {
  setModelBanner('idle', 'Checking…', 'contacting the model server', '')
  rpc('check', modelDraft(), (msg) => {
    if (msg.event === 'status') {
      $('model-connection-text').textContent = msg.message
    } else if (msg.event === 'result') {
      state.modelChecked = true
      const match = String(msg.result.status || '').match(/model\s+([^\s,]+)/)
      if (match && !$('m-model').value.trim()) {
        state.effectiveModel = match[1]
        $('m-model').placeholder = match[1]
        updateModelChip()
      }
      setModelBanner('ok', 'Connected', msg.result.status, `Checked ${nowClock()}`)
    } else if (msg.event === 'error') {
      setModelBanner('error', 'Connection failed', msg.error, '')
      if (auto) showBanner(`Model server not reachable: ${msg.error}`, 'error')
    }
  })
}
$('model-check').addEventListener('click', () => checkModelConnection(false))
$('model-save').addEventListener('click', () => saveModelSettings())
$('model-discard').addEventListener('click', () => { loadModelSettings().then(() => showBanner('Changes discarded.', 'info')) })

// ---------------------------------------------------------------------------
// Scan form

const FORM_KEY = 'studio.scanForm.v2'
const PERSIST_IDS = [
  'f-path', 'f-triage', 'f-review', 'f-redact', 'f-max-review-files', 'f-min-confidence',
  'f-workers', 'f-token-limit', 'f-focus', 'f-focus-file', 'f-include-tests',
  'f-include-untriaged', 'f-include-fp', 'f-rules-md', 'f-semgrep-config',
  'f-use-semgrep', 'f-diff', 'f-exclude', 'f-baseline', 'f-write-baseline', 'f-format',
  'f-output', 'f-fail-on', 'f-verbose', 'rules-file',
]
const ANALYSIS_IDS = ['f-triage', 'f-review', 'f-max-review-files', 'f-min-confidence', 'f-workers', 'f-token-limit']

function saveFormState() {
  const data = {}
  for (const id of PERSIST_IDS) {
    const el = $(id)
    if (!el) continue
    data[id] = el.type === 'checkbox' ? el.checked : el.value
  }
  try { localStorage.setItem(FORM_KEY, JSON.stringify(data)) } catch {}
}
function restoreFormState() {
  try {
    const data = JSON.parse(localStorage.getItem(FORM_KEY) || '{}')
    for (const id of PERSIST_IDS) {
      const el = $(id)
      if (!el || !(id in data)) continue
      if (el.type === 'checkbox') el.checked = !!data[id]
      else el.value = data[id]
    }
  } catch {}
}

async function pickTarget() {
  const dir = await window.studio.chooseDirectory()
  if (dir) {
    $('f-path').value = dir
    $('rules-file').value = ''
    saveFormState()
    updateSummary()
  }
}
$('pick-path').addEventListener('click', pickTarget)

function reportExtension(format) {
  return format === 'sarif' ? 'sarif' : (format || 'md')
}
function joinTargetPath(root, name) {
  if (!root) return name
  return `${root.replace(/[\\/]+$/, '')}/${name}`
}
function defaultReportPath(format, root = '') {
  const base = root
    || (state.report && state.report.stats && state.report.stats.root)
    || state.reportMeta.path
    || ''
  return joinTargetPath(base, `ai-sast-report.${reportExtension(format)}`)
}
function defaultBaselinePath(root = '') {
  const base = root
    || (state.report && state.report.stats && state.report.stats.root)
    || state.reportMeta.path
    || ''
  return joinTargetPath(base, '.ai-sast-baseline.json')
}
function syncOutputPlaceholder() {
  const format = $('f-format').value
  $('f-output').placeholder = format ? defaultReportPath(format, $('f-path').value.trim()) : 'Ask when empty'
}

$('pick-output').addEventListener('click', async () => {
  const format = $('f-format').value || 'md'
  const ext = reportExtension(format)
  const file = await window.studio.chooseSave(
    [{ name: 'Report', extensions: [ext] }],
    defaultReportPath(format, $('f-path').value.trim()))
  if (file) { $('f-output').value = file; saveFormState() }
})
$('f-format').addEventListener('change', syncOutputPlaceholder)
$('f-path').addEventListener('input', syncOutputPlaceholder)
$('pick-baseline').addEventListener('click', async () => {
  const file = await window.studio.chooseFile([{ name: 'Baseline', extensions: ['json'] }])
  if (file) { $('f-baseline').value = file; saveFormState(); updateSummary() }
})
$('pick-focus-file').addEventListener('click', async () => {
  const file = await window.studio.chooseFile([{ name: 'Focus', extensions: ['md', 'txt'] }])
  if (file) { $('f-focus-file').value = file; saveFormState() }
})
$('pick-rules-md').addEventListener('click', async () => {
  const file = await window.studio.chooseFile([{ name: 'Rules', extensions: ['md'] }])
  if (file) { $('f-rules-md').value = file; $('rules-file').value = file; saveFormState() }
})

window.addEventListener('dragover', (e) => e.preventDefault())
window.addEventListener('drop', (e) => {
  e.preventDefault()
  const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]
  const path = file && window.studio.getPathForFile(file)
  if (path) { $('f-path').value = path; saveFormState(); updateSummary() }
})

function analysisMode() {
  const triage = $('f-triage').checked
  const review = $('f-review').checked
  if (!triage && !review) return 'Rules only'
  if (!review) return 'Triage only'
  if (!triage) return 'Review only'
  return 'Triage + AI review'
}

function scopeLabel() {
  const diff = $('f-diff').value.trim()
  const baseline = $('f-baseline').value.trim()
  if (diff) return `Changed vs ${diff}`
  if (baseline) return 'Baseline filtered'
  return 'Whole project'
}

function updateSummary() {
  const path = $('f-path').value.trim()
  $('sum-target').textContent = path ? shortPath(path) : 'Not selected'
  $('sum-target').title = path
  const mode = analysisMode()
  $('sum-mode').textContent = mode
  $('analysis-badge').textContent = mode
  $('sum-scope').textContent = scopeLabel()
  updateModelChip()
  const limit = Number(String($('f-token-limit').value).replace(/[^\d]/g, '')) || 0
  $('sum-tokens').textContent = limit > 0 ? fmtNum(limit) : 'No limit'

  const triage = $('f-triage').checked
  const review = $('f-review').checked
  const triagePct = triage ? (review ? 40 : 100) : 0
  const reviewPct = review ? (triage ? 60 : 100) : 0
  const split = $('token-split')
  split.children[0].style.width = `${triagePct}%`
  split.children[1].style.width = `${reviewPct}%`
  const labels = $('token-split-labels')
  if (triage && review) {
    labels.children[0].textContent = `Triage ≤ ${fmtNum(Math.floor(limit * 0.4))}`
    labels.children[1].textContent = `Review ${fmtNum(Math.ceil(limit * 0.6))}`
  } else if (triage) {
    labels.children[0].textContent = `Triage ≤ ${fmtNum(limit)}`
    labels.children[1].textContent = 'Review 0'
  } else if (review) {
    labels.children[0].textContent = 'Triage 0'
    labels.children[1].textContent = `Review ${fmtNum(limit)}`
  } else {
    labels.children[0].textContent = 'Rules only'
    labels.children[1].textContent = 'No model calls'
  }

  $('target-badge').textContent = path ? 'Git repository' : 'No target'
  $('target-badge').className = path ? 'badge ok' : 'badge'
  const reportRoot = state.report && state.report.stats ? state.report.stats.root : ''
  const sameTarget = path && reportRoot && path.replace(/[\\/]+$/, '') === reportRoot.replace(/[\\/]+$/, '')
  $('target-help').textContent = path
    ? (sameTarget && state.report.stats.files
        ? `${fmtNum(state.report.stats.files)} files found · tests excluded by default.`
        : 'Selected · tests excluded by default.')
    : 'Nothing selected yet.'

  const command = $('equiv-command')
  command.textContent = buildCommand(true)
  command.dataset.copy = buildCommand(false)
}

/** The --exclude patterns typed in the form, separated by spaces. */
function excludePatterns() {
  return $('f-exclude').value.trim().split(/\s+/).filter(Boolean)
}

function shellQuote(value) {
  const s = String(value || '')
  return /\s/.test(s) ? `"${s.replace(/"/g, '\\"')}"` : s
}

function buildCommand(short = false) {
  const target = $('f-path').value.trim() || '.'
  const shown = short && target.length > 44 ? `~/…/${baseName(target)}` : target
  const args = ['ai-sast scan', shellQuote(shown)]
  const model = modelDraft()
  if (model.model) args.push(`--model ${model.model}`)
  if (model.provider === 'openai') args.push('--provider openai')
  if (model.base_url) args.push(`--base-url ${model.base_url}`)
  if (model.num_ctx && model.num_ctx !== 16384) args.push(`--num-ctx ${model.num_ctx}`)
  if (model.think) args.push('--think')
  if (model.allow_remote) args.push('--allow-remote')
  if (!$('f-triage').checked && !$('f-review').checked) args.push('--rules-only')
  else {
    if (!$('f-triage').checked) args.push('--no-triage')
    if (!$('f-review').checked) args.push('--no-review')
  }
  if (!$('f-redact').checked) args.push('--no-redact')
  if (!$('f-use-semgrep').checked) args.push('--no-semgrep')
  args.push(`--max-review-files ${Number($('f-max-review-files').value) || 20}`)
  args.push(`--min-confidence ${Number($('f-min-confidence').value) || 0.5}`)
  args.push(`--workers ${Number($('f-workers').value) || 1}`)
  const limit = Number(String($('f-token-limit').value).replace(/[^\d]/g, '')) || 0
  if (limit > 0) args.push(`--token-limit ${limit}`)
  if ($('f-focus').value.trim()) args.push(`--focus ${shellQuote($('f-focus').value.trim())}`)
  if ($('f-focus-file').value.trim()) args.push(`--focus-file ${shellQuote($('f-focus-file').value.trim())}`)
  if ($('f-include-tests').checked) args.push('--include-tests')
  if ($('f-include-untriaged').checked) args.push('--include-untriaged')
  if ($('f-include-fp').checked) args.push('--include-false-positives')
  if ($('f-verbose').checked) args.push('-v')
  if ($('f-diff').value.trim()) args.push(`--diff ${shellQuote($('f-diff').value.trim())}`)
  excludePatterns().forEach(pattern => args.push(`--exclude ${shellQuote(pattern)}`))
  if ($('f-baseline').value.trim()) args.push(`--baseline ${shellQuote($('f-baseline').value.trim())}`)
  if ($('f-write-baseline').checked) args.push('--write-baseline')
  if ($('f-rules-md').value.trim()) args.push(`--rules ${shellQuote($('f-rules-md').value.trim())}`)
  if ($('f-semgrep-config').value.trim() && $('f-semgrep-config').value.trim() !== 'p/default') {
    args.push(`--semgrep-config ${shellQuote($('f-semgrep-config').value.trim())}`)
  }
  if ($('f-format').value) args.push(`--format ${$('f-format').value}`)
  if ($('f-output').value.trim()) args.push(`-o ${shellQuote($('f-output').value.trim())}`)
  if ($('f-fail-on').value) args.push(`--fail-on ${$('f-fail-on').value}`)
  return args.join(' \\\n  ')
}

$('copy-command').addEventListener('click', async () => {
  const el = $('equiv-command')
  try { await window.studio.copyText(el.dataset.copy || el.textContent) } catch {}
  showBanner('Command copied.', 'info')
})

const PRESETS = {
  quick: { triage: false, review: false, redact: true, files: 20, confidence: 0.5, workers: 1, limit: 1000000 },
  balanced: { triage: true, review: true, redact: true, files: 20, confidence: 0.5, workers: 1, limit: 1000000 },
  deep: { triage: true, review: true, redact: true, files: 60, confidence: 0.3, workers: 2, limit: 2000000 },
}
let applyingPreset = false
function applyPreset(name) {
  if (state.scanning) return
  const p = PRESETS[name]
  if (!p) return
  applyingPreset = true
  $('f-triage').checked = p.triage
  $('f-review').checked = p.review
  $('f-redact').checked = p.redact
  $('f-max-review-files').value = p.files
  $('f-min-confidence').value = p.confidence
  $('f-workers').value = p.workers
  $('f-token-limit').value = p.limit
  for (const seg of $$('.seg[data-preset]')) seg.classList.toggle('active', seg.dataset.preset === name)
  applyingPreset = false
  saveFormState()
  updateSummary()
}
for (const seg of $$('.seg[data-preset]')) seg.addEventListener('click', () => applyPreset(seg.dataset.preset))
$('reset-preset').addEventListener('click', () => {
  const active = document.querySelector('.seg[data-preset].active')
  applyPreset(active ? active.dataset.preset : 'balanced')
})

for (const el of $$('#scan-form input, #scan-form select, #scan-form textarea')) {
  el.addEventListener('input', () => {
    saveFormState()
    updateSummary()
    if (!applyingPreset && ANALYSIS_IDS.includes(el.id)) {
      for (const seg of $$('.seg[data-preset]')) seg.classList.remove('active')
    }
  })
  el.addEventListener('change', saveFormState)
}

function scanConfig() {
  const model = modelDraft()
  return {
    ...model,
    triage: $('f-triage').checked,
    review: $('f-review').checked,
    redact: $('f-redact').checked,
    use_semgrep: $('f-use-semgrep').checked,
    include_false_positives: $('f-include-fp').checked,
    verbose: $('f-verbose').checked,
    max_review_files: Number($('f-max-review-files').value) || 20,
    min_confidence: Number($('f-min-confidence').value),
    workers: Number($('f-workers').value) || 1,
    semgrep_config: $('f-semgrep-config').value.trim() || 'p/default',
  }
}

function scanOptions() {
  const limit = Number(String($('f-token-limit').value).replace(/[^\d]/g, '')) || 0
  const rulesOnly = !$('f-triage').checked && !$('f-review').checked
  return {
    diff_base: $('f-diff').value.trim() || null,
    // A verification scan must not hide the finding behind an old baseline.
    baseline: state.verifyMode ? null : ($('f-baseline').value.trim() || null),
    rules_md: $('f-rules-md').value.trim() || null,
    token_limit: limit,
    focus: $('f-focus').value || '',
    focus_file: $('f-focus-file').value.trim() || null,
    include_tests: $('f-include-tests').checked,
    include_untriaged: rulesOnly || $('f-include-untriaged').checked,
    exclude: excludePatterns(),
  }
}

// ---------------------------------------------------------------------------
// Scan run + live progress

async function startScan(verify = false) {
  if (state.scanning) return
  if (!verify) {
    state.pendingVerify = null
    state.verifyMode = false
    state.suppressScanExtras = false
  }
  const path = $('f-path').value.trim()
  if (!path) { showBanner('Choose a folder to scan first.', 'error'); return }
  saveFormState()
  await saveModelSettings(true)
  state.scanning = true
  state.backgroundScan = false
  state.scanStart = Date.now()
  state.logText = []
  state.progress = { stage: 'discover', done: 0, total: 0, tokens: null, findings: [], queue: [], files: 0, candidates: 0, triageTokens: 0, reviewTokens: 0 }
  $('scan-log').textContent = ''
  $('review-queue').textContent = ''
  $('queue-count').textContent = '0 / 0'
  $('stat-findings').textContent = '0'
  $('progress-sev').textContent = ''
  const tokenLimit = Number(String($('f-token-limit').value).replace(/[^\d]/g, '')) || 0
  $('stat-tokens').textContent = '0'
  $('token-help').textContent = `of ${fmtNum(tokenLimit)}`
  $('stat-pipeline').textContent = '0%'
  $('pipeline-bar').style.width = '0%'
  setTokenSplit(0, 0, tokenLimit)
  setElapsed(0)
  $('progress-title').textContent = shortPath(path)
  $('progress-sub').textContent = `Started ${nowClock()} · ${modelDraft().model || 'default model'} · ${Number($('f-workers').value) || 1} worker${(Number($('f-workers').value) || 1) === 1 ? '' : 's'}`
  $('progress-status').textContent = ''
  $('progress-status').append(h('span', { class: 'status-dot accent' }), 'Running · starting')
  markStage('discover')
  for (const stage of STAGES) setStageHelp(stage, '—')
  for (const seg of $$('.seg')) seg.disabled = true
  $('start-scan').disabled = true
  $('start-scan-top').disabled = true
  $('scan-head').hidden = true
  $('scan-form').hidden = true
  $('scan-progress').hidden = false
  showView('scan')
  state.elapsedTimer = setInterval(() => setElapsed(Math.floor((Date.now() - state.scanStart) / 1000)), 1000)
  setSidecar('warn', 'Scanning', 'model + rules')
  addLog('scan', `scan ${shortPath(path)}`)

  rpc('scan', { path, config: scanConfig(), options: scanOptions() }, (msg) => {
    if (msg.event === 'status') {
      addLog(inferTag(msg.message), msg.message)
      noteStatus(msg.message)
    } else if (msg.event === 'progress') {
      updateProgress(msg.stage, msg.done, msg.total)
    } else if (msg.event === 'tokens') {
      updateTokens(msg)
    } else if (msg.event === 'finding') {
      addProgressFinding(msg.finding)
    } else if (msg.event === 'review_queue') {
      state.progress.queue = msg.files || []
      renderQueue()
      addLog('review', `selecting ${msg.total || msg.files.length} riskiest files`)
    } else if (msg.event === 'interrupted') {
      state.pendingVerify = null
      state.verifyMode = false
      state.suppressScanExtras = false
      addLog('scan', `cancelled: ${msg.error}`)
      finishScan(false)
      showBanner('Scan cancelled.', 'info')
    } else if (msg.event === 'error') {
      state.pendingVerify = null
      state.verifyMode = false
      state.suppressScanExtras = false
      addLog('scan', `error: ${msg.error}`)
      finishScan(false)
      showBanner(msg.error, 'error')
    } else if (msg.event === 'result') {
      completeStages()
      addLog('scan', 'scan finished')
      onScanResult(msg.result, { path, opts: scanOptions(), config: scanConfig() })
    }
  })
}
$('start-scan').addEventListener('click', () => startScan())
$('start-scan-top').addEventListener('click', () => startScan())

function finishScan(showForm = true) {
  state.scanning = false
  clearInterval(state.elapsedTimer)
  state.elapsedTimer = null
  for (const seg of $$('.seg')) seg.disabled = false
  $('start-scan').disabled = false
  $('start-scan-top').disabled = false
  setSidecar('ok', 'Scanner ready', 'stdio sidecar · local only')
  if (showForm) {
    $('scan-progress').hidden = true
    $('scan-form').hidden = false
    $('scan-head').hidden = false
    if (state.view === 'scan') $('view-title').textContent = 'New scan'
  }
}

function setElapsed(seconds) {
  const m = Math.floor(seconds / 60)
  const s = seconds % 60
  $('stat-elapsed').textContent = `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

function addLog(tag, message) {
  const time = nowClock()
  const line = h('div', { class: 'log-line' },
    h('span', { class: 'log-time', text: time }),
    h('span', { class: 'log-tag', text: tag }),
    h('span', { class: 'log-msg', text: message }))
  $('scan-log').append(line)
  state.logText.push(`${time}  ${tag.padEnd(9)}  ${message}`)
  if (state.logFollow) $('scan-log').scrollTop = $('scan-log').scrollHeight
}

function inferTag(message) {
  const m = String(message).toLowerCase()
  if (m.includes('candidate') || m.includes('semgrep') || m.includes('rules')) return 'rules'
  if (m.includes('triage')) return 'triage'
  if (m.includes('review')) return 'review'
  if (m.includes('file')) return 'discover'
  if (m.includes('warning') || m.includes('limit')) return 'warn'
  return 'scan'
}

function noteStatus(message) {
  const text = String(message)
  const files = text.match(/(\d+) source files in scope/)
  if (files) { state.progress.files = Number(files[1]); setStageHelp('discover', `${files[1]} files`); markStage('rules') }
  const candidates = text.match(/(\d+) rule candidates/)
  if (candidates) { state.progress.candidates = Number(candidates[1]); setStageHelp('rules', `${candidates[1]} candidates`); markStage('triage') }
  if (/plain-English rules/i.test(text)) markStage('rules')
  if (/reviewing .*high-risk files/i.test(text)) markStage('review')
  if (/scan finished/i.test(text)) markStage('report')
}

function setStageHelp(stage, text) {
  const el = $(`stage-${stage}`)
  if (el) el.querySelector('.stage-help').textContent = text
}

function markStage(stage) {
  const index = STAGES.indexOf(stage)
  if (index < 0) return
  state.progress.stage = stage
  STAGES.forEach((key, i) => {
    const el = $(`stage-${key}`)
    if (!el) return
    el.className = `stage ${i < index ? 'done' : i === index ? 'active' : 'pending'}`
    const cap = el.querySelector('.stage-cap')
    const label = String(i + 1).padStart(2, '0')
    cap.textContent = i < index ? `${label} · Done` : i === index ? `${label} · In progress` : `${label} · Pending`
  })
  if (stage === 'review') state.progress.triageTokens = state.progress.tokens ? state.progress.tokens.total || 0 : 0
  $('progress-status').textContent = ''
  $('progress-status').append(h('span', { class: 'status-dot accent' }), `Running · ${stage === 'review' ? 'AI review' : stage}`)
  updatePipeline()
}

function completeStages() {
  STAGES.forEach((key, i) => {
    const el = $(`stage-${key}`)
    if (!el) return
    el.className = 'stage done'
    el.querySelector('.stage-cap').textContent = `${String(i + 1).padStart(2, '0')} · Done`
  })
  state.progress.stage = 'report'
  $('stat-pipeline').textContent = '100%'
  $('pipeline-bar').style.width = '100%'
  $('progress-status').textContent = 'Complete · report ready'
  const el = $('progress-status')
  el.className = 'cap'
}

function updateProgress(stage, done, total) {
  markStage(stage)
  state.progress.done = done
  state.progress.total = total
  if (stage === 'triage') setStageHelp('triage', `${done} of ${total} checked`)
  else if (stage === 'review') setStageHelp('review', `${done} of ${total} files`)
  else if (stage === 'discover') setStageHelp('discover', `${done} of ${total}`)
  updatePipeline()
  if (stage === 'review') {
    renderQueue(done)
    if (state.progress.tokens) {
      state.progress.reviewTokens = Math.max(0, (state.progress.tokens.total || 0) - state.progress.triageTokens)
      updateTokens(state.progress.tokens)
    }
  }
}

function updatePipeline() {
  const stage = state.progress.stage
  const index = STAGES.indexOf(stage)
  let pct = 0
  for (let i = 0; i < index; i++) pct += STAGE_WEIGHTS[STAGES[i]]
  const weight = STAGE_WEIGHTS[stage] || 0
  const local = state.progress.total ? state.progress.done / state.progress.total : 0
  pct += weight * Math.min(1, local)
  const value = Math.min(100, Math.round(pct * 100))
  $('stat-pipeline').textContent = `${value}%`
  $('pipeline-bar').style.width = `${value}%`
}

function updateTokens(summary) {
  state.progress.tokens = summary
  const total = summary.total || 0
  const limit = summary.limit || 0
  $('stat-tokens').textContent = fmtNum(total)
  if (state.progress.stage === 'review' && state.progress.triageTokens) {
    state.progress.reviewTokens = Math.max(0, total - state.progress.triageTokens)
  } else {
    state.progress.triageTokens = total
    state.progress.reviewTokens = 0
  }
  setTokenSplit(state.progress.triageTokens, state.progress.reviewTokens, limit)
  $('token-help').textContent = limit
    ? `of ${fmtNum(limit)} · triage ${fmtNum(state.progress.triageTokens)} · review ${fmtNum(state.progress.reviewTokens)}${summary.limit_reached ? ' · limit reached' : ''}`
    : `${fmtNum(total)} tokens · no limit`
}

function setTokenSplit(triage, review, limit = 0) {
  const el = $('token-split-progress')
  if (limit) {
    el.children[0].style.width = `${Math.min(100, (triage / limit) * 100)}%`
    el.children[1].style.width = `${Math.min(100, (review / limit) * 100)}%`
    return
  }
  const total = triage + review
  el.children[0].style.width = total ? `${(triage / total) * 100}%` : '0%'
  el.children[1].style.width = total ? `${(review / total) * 100}%` : '0%'
}

function addProgressFinding(finding) {
  state.progress.findings.push(finding)
  $('stat-findings').textContent = fmtNum(state.progress.findings.length)
  const counts = severityCounts(state.progress.findings)
  $('progress-sev').textContent = ''
  for (const sev of ['critical', 'high', 'medium', 'low']) {
    if (counts[sev]) $('progress-sev').append(h('span', { class: `chip-${sev}`, text: `${counts[sev]} ${sev === 'medium' ? 'medium' : sev}` }))
  }
  addLog(isAI(finding) ? 'review' : 'triage', `${finding.rule_id}  ${finding.file}:${finding.start_line}  ${finding.severity} ${Math.round((finding.confidence || 0) * 100)}%`)
}

function renderQueue(done = 0) {
  const el = $('review-queue')
  el.textContent = ''
  const queue = state.progress.queue
  $('queue-count').textContent = `${Math.min(done, queue.length)} / ${queue.length}`
  if (!queue.length) {
    el.append(h('li', { class: 'help pad', text: 'Waiting for the review stage.' }))
    return
  }
  for (let i = 0; i < queue.length; i++) {
    const status = i < done ? 'done' : i === done ? 'reading' : 'queued'
    el.append(h('li', { class: `queue-row ${status}` },
      h('span', { class: 'q-path', text: queue[i], title: queue[i] }),
      h('span', { class: 'q-state', text: status === 'done' ? 'done' : status === 'reading' ? 'reading' : 'queued' })))
  }
}

$('log-follow').addEventListener('click', () => {
  state.logFollow = !state.logFollow
  $('log-follow').setAttribute('aria-pressed', String(state.logFollow))
  $('log-follow').classList.toggle('active', state.logFollow)
  if (state.logFollow) $('scan-log').scrollTop = $('scan-log').scrollHeight
})
$('log-copy').addEventListener('click', async () => {
  try { await window.studio.copyText(state.logText.join('\n')) } catch {}
  showBanner('Activity log copied.', 'info')
})
$('run-background').addEventListener('click', () => {
  if (!state.scanning) return
  state.backgroundScan = true
  showBanner('Scan continues in the background.', 'info')
  showView(state.report ? 'results' : 'history')
})
$('cancel-scan-top').addEventListener('click', () => rpc('cancel', {}, () => {}))
window.addEventListener('beforeunload', () => { if (state.scanning) rpc('cancel', {}, () => {}) })

// ---------------------------------------------------------------------------
// Results

async function onScanResult(result, context) {
  const background = state.backgroundScan
  const pendingVerify = state.pendingVerify
  const suppressExtras = state.suppressScanExtras
  state.backgroundScan = false
  state.pendingVerify = null
  state.verifyMode = false
  state.suppressScanExtras = false
  state.report = { findings: result.findings || [], stats: result.stats || {} }
  state.reportMeta = {
    path: context.path,
    opts: context.opts || {},
    config: context.config || {},
    when: result.stats && result.stats.finished_at ? result.stats.finished_at : new Date().toISOString(),
    reportFile: null,
  }
  state.selectedFinding = firstVisibleFinding()
  renderResults()
  finishScan(true)
  if (!background) showView('results')
  if (pendingVerify) {
    const findings = state.report.findings
    const still = findings.find((f) => fingerprintOf(f) === pendingVerify.fingerprint)
      || findings.find((f) => f.file === pendingVerify.file &&
        ((pendingVerify.cwe && f.cwe === pendingVerify.cwe) ||
         (pendingVerify.rule_id && f.rule_id === pendingVerify.rule_id)))
    if (still) {
      selectFinding(still)
      showBanner(`Still reported after re-scan: ${pendingVerify.title}`, 'error')
    } else {
      showBanner(`No longer reported after re-scan: ${pendingVerify.title}`, 'info')
    }
  } else {
    const suffix = background ? ' in background' : ''
    showBanner(`Scan finished${suffix} · ${state.report.findings.length} finding${state.report.findings.length === 1 ? '' : 's'}`, 'info')
  }
  setSidecar('ok', 'Scanner ready', 'stdio sidecar · local only')

  rpc('render', { format: 'json', findings: state.report.findings, stats: state.report.stats }, async (msg) => {
    if (msg.event !== 'result') { showBanner(String(msg.error || 'could not render the report'), 'error'); return }
    const reportFile = await window.studio.storeReport(msg.result.text)
    state.reportMeta.reportFile = reportFile
    await saveHistoryEntry(context)
    renderRecent()
    if (state.view === 'history') renderHistory()
  })

  const format = $('f-format').value
  if (format && !suppressExtras) {
    let out = $('f-output').value.trim()
    // Nothing found and no path was asked for: don't pop a save dialog for an empty report.
    if (!out && state.report.findings.length) {
      out = await window.studio.chooseSave(
        [{ name: 'Report', extensions: [reportExtension(format)] }],
        defaultReportPath(format, context.path))
    }
    if (out) {
      rpc('render', { format, findings: state.report.findings, stats: state.report.stats, path: out }, (m) => {
        if (m.event === 'result') addLog('scan', `wrote ${m.result.path}`)
        else if (m.event === 'error') showBanner(m.error, 'error')
      })
    }
  }
  if (!suppressExtras && $('f-baseline').value.trim() && $('f-write-baseline').checked) {
    rpc('baseline-write', { path: $('f-baseline').value.trim(), findings: state.report.findings }, (m) => {
      if (m.event === 'result') addLog('scan', `baselined ${m.result.total} findings in ${m.result.path}`)
    })
  }
}

async function saveHistoryEntry(context) {
  const stats = state.report.stats || {}
  const counts = severityCounts(state.report.findings)
  const safeConfig = { ...(context.config || {}) }
  delete safeConfig.api_key
  const entry = {
    id: String(Date.now()),
    when: stats.finished_at || new Date().toISOString(),
    path: context.path,
    root: stats.root || context.path,
    report: state.reportMeta.reportFile,
    findings: state.report.findings.length,
    counts,
    files: stats.files || 0,
    affected: stats.files_with_findings || filesAffected(state.report.findings),
    model: modelLabel(stats.model),
    duration: stats.seconds || 0,
    tokens: stats.tokens ? stats.tokens.total || 0 : null,
    candidates: stats.candidates || 0,
    reviewed: stats.reviewed || 0,
    hidden_in_tests: stats.hidden_in_tests || 0,
    hidden_untriaged: stats.hidden_untriaged || 0,
    gate: $('f-fail-on').value || null,
    gateHit: $('f-fail-on').value
      ? state.report.findings.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[$('f-fail-on').value])
      : false,
    focus: context.opts && context.opts.focus ? context.opts.focus : '',
    opts: context.opts || {},
    config: safeConfig,
    baseline: context.opts && context.opts.baseline ? context.opts.baseline : null,
  }
  await window.studio.historyAdd(entry)
}

function visibleFindings() {
  if (!state.report) return []
  const q = state.resultsFilter.trim().toLowerCase()
  const findings = state.report.findings.filter((f) => {
    if (state.dismissed.has(fingerprintOf(f))) return false
    if (state.sevFilter.size && !state.sevFilter.has(f.severity)) return false
    if (state.sourceFilter === 'rules' && isAI(f)) return false
    if (state.sourceFilter === 'ai' && !isAI(f)) return false
    if (q && !`${f.title} ${f.file} ${f.cwe} ${f.rule_id} ${f.explanation}`.toLowerCase().includes(q)) return false
    return true
  })
  return findings.sort((a, b) =>
    (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) ||
    ((b.confidence || 0) - (a.confidence || 0)) ||
    a.file.localeCompare(b.file) || (a.start_line - b.start_line))
}

function firstVisibleFinding() {
  const list = visibleFindings()
  return list.length ? list[0] : null
}

const DETAIL_WIDTH_KEY = 'studio.detailWidth'

function clampDetailWidth(px) {
  const layout = document.querySelector('.results-layout')
  const total = layout ? layout.clientWidth : 0
  const min = 280
  const max = total
    ? Math.max(min, Math.min(total - 460, Math.round(total * 0.64)))
    : Math.max(min, Number(px) || 360)
  return Math.min(max, Math.max(min, Math.round(Number(px) || 360)))
}

function applyDetailWidth(px = state.detailWidth, persist = false) {
  state.detailWidth = clampDetailWidth(px)
  const layout = document.querySelector('.results-layout')
  if (layout) layout.style.setProperty('--detail-width', `${state.detailWidth}px`)
  if (persist) {
    try { localStorage.setItem(DETAIL_WIDTH_KEY, String(state.detailWidth)) } catch {}
  }
}

function renderResults() {
  const report = state.report
  if (!report) {
    $('results-empty').hidden = false
    $('results-layout').hidden = true
    return
  }
  $('results-empty').hidden = true
  $('results-layout').hidden = false
  const stats = report.stats || {}
  const all = report.findings || []
  const visible = all.filter((f) => !state.dismissed.has(fingerprintOf(f)))
  const counts = severityCounts(visible)
  const total = visible.length
  const criticalHigh = counts.critical + counts.high
  const ai = visible.filter(isAI).length
  const affected = stats.files_with_findings || filesAffected(visible)
  const files = stats.files || 0

  $('results-eyebrow').textContent = `Assessment · ${fmtWhen(state.reportMeta.when || stats.finished_at)}`
  $('results-target').textContent = shortPath(stats.root || state.reportMeta.path)
  $('results-sub').textContent = [
    modelLabel(stats.model),
    `${fmtNum(files)} files`,
    `${fmtNum(stats.candidates || 0)} rule candidates`,
    `${fmtNum(stats.reviewed || 0)} files reviewed`,
    fmtDuration(stats.seconds),
  ].join(' · ')

  $('res-total').textContent = fmtNum(total)
  $('res-critical-high').textContent = fmtNum(criticalHigh)
  $('res-ai').textContent = fmtNum(ai)
  $('res-files').textContent = ''
  $('res-files').append(fmtNum(affected))
  if (files) $('res-files').append(h('small', { text: ` / ${fmtNum(files)}` }))
  const mix = $('res-sevmix')
  mix.textContent = ''
  for (const sev of SEVERITIES) {
    if (!counts[sev]) continue
    const seg = h('span', { class: sev })
    seg.style.flex = String(counts[sev])
    seg.title = `${counts[sev]} ${sev}`
    mix.append(seg)
  }
  $('res-sevlegend').textContent = SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(' · ') || 'No findings'

  renderSeverityChips(counts)
  renderFindingsTable(visible)
  renderDetail(state.selectedFinding)
  updateNavBadge(total)

  const hiddenT = stats.hidden_in_tests || 0
  const hiddenU = stats.hidden_untriaged || 0
  const dismissed = state.dismissed.size
  $('findings-foot').textContent =
    `Showing ${fmtNum(visible.length)} of ${fmtNum(total)} · ${fmtNum(hiddenT)} hidden in tests · ${fmtNum(hiddenU)} untriaged` +
    (dismissed ? ` · ${fmtNum(dismissed)} dismissed` : '')
  $('findings-sort-label').textContent = 'Sorted by severity'
  requestAnimationFrame(() => applyDetailWidth(state.detailWidth))
}

function renderSeverityChips(counts) {
  const el = $('sev-chips')
  el.textContent = ''
  for (const sev of SEVERITIES) {
    if (!counts[sev] && !state.sevFilter.has(sev)) continue
    const chip = h('button', {
      class: `sev-chip${state.sevFilter.has(sev) ? ' active' : ''}`,
      type: 'button',
      onclick: () => {
        if (state.sevFilter.has(sev)) state.sevFilter.delete(sev)
        else state.sevFilter.add(sev)
        renderResults()
      },
    }, sev, h('span', { class: 'n', text: counts[sev] || 0 }))
    el.append(chip)
  }
}

function renderFindingsTable(findings) {
  const body = $('findings-list')
  body.textContent = ''
  for (const f of findings) {
    const tr = h('tr', {
      class: state.selectedFinding && fingerprintOf(state.selectedFinding) === fingerprintOf(f) ? 'selected' : '',
      onclick: () => selectFinding(f),
    })
    const sev = h('td', {}, h('span', { class: `sev-badge ${severityClass(f.severity)}`, text: f.severity }))
    const title = h('td', {},
      h('div', { class: 'finding-title' },
        h('strong', { text: f.title }),
        h('span', { class: 'finding-loc', text: `${f.file}:${f.start_line}`, title: `${f.file}:${f.start_line}` })))
    const cwe = h('td', { class: 'mono', text: f.cwe || '—' })
    const conf = h('td', {},
      h('div', { class: 'conf-cell' },
        h('div', { class: 'conf-bar' }, (() => {
          const bar = h('div')
          bar.style.width = `${Math.round((f.confidence || 0) * 100)}%`
          return bar
        })()),
        h('span', { class: 'mono', text: `${Math.round((f.confidence || 0) * 100)}%` })))
    const src = h('td', { text: isAI(f) ? 'AI review' : `Rule · ${f.source}` })
    tr.append(sev, title, cwe, conf, src)
    body.append(tr)
  }
  if (!findings.length) {
    body.append(h('tr', {}, h('td', { colspan: '5', class: 'help', text: 'No findings match these filters.' })))
  }
}

function renderDetail(f) {
  if (!f) {
    $('d-sev').className = 'sev-badge info'
    $('d-sev').textContent = '—'
    $('d-cwe').textContent = '—'
    $('d-source').textContent = '—'
    $('d-title').textContent = 'Select a finding'
    $('d-loc').textContent = '—'
    $('d-exp').textContent = '—'
    $('d-flow').textContent = '—'
    $('d-fix').textContent = '—'
    $('d-code').textContent = ''
    $('copy-fix').disabled = true
    $('verify-fix').disabled = true
    return
  }
  $('d-sev').className = `sev-badge ${severityClass(f.severity)}`
  $('d-sev').textContent = f.severity
  $('d-cwe').textContent = f.cwe || '—'
  $('d-source').textContent = isAI(f) ? '· AI review' : `· Rule · ${f.source}`
  $('d-title').textContent = f.title
  $('d-loc').textContent = `${f.file}:${f.start_line}`
  $('d-loc').title = absoluteFindingPath(f)
  $('d-exp').textContent = f.explanation || '—'
  $('d-flow').textContent = f.data_flow || '—'
  const fix = String(f.fix || '').trim()
  $('d-fix').textContent = fix || `No model-generated remediation is available for this finding. Review the data flow and code above, then apply your project's secure-coding guidance${f.cwe ? ` for ${f.cwe}` : ''}.`
  $('copy-fix').disabled = !fix
  $('verify-fix').disabled = false
  const code = $('d-code')
  code.textContent = ''
  if (!f.code || !f.code.length) {
    code.append(h('div', { class: 'code-row' }, h('span', { class: 'n', text: '' }), h('span', { class: 't', text: 'No code excerpt in this report.' })))
    return
  }
  for (const [line, text] of f.code) {
    const hit = f.start_line <= line && line <= f.end_line
    code.append(h('div', { class: `code-row${hit ? ' hit' : ''}` },
      h('span', { class: 'n', text: String(line) }),
      h('span', { class: 't', text })))
  }
}

function selectFinding(f) {
  state.selectedFinding = f
  renderFindingsTable(visibleFindings())
  renderDetail(f)
}

function absoluteFindingPath(f) {
  const root = (state.report && state.report.stats && state.report.stats.root) || state.reportMeta.path || ''
  if (!root || !f.file) return f.file || ''
  return `${root.replace(/[\\/]+$/, '')}/${f.file.replace(/^[\\/]+/, '')}`
}

async function openInEditor(f) {
  if (!f) return
  const path = absoluteFindingPath(f)
  const err = await window.studio.openPath(path)
  if (err) showBanner(`Cannot open ${path}: ${err}`, 'error')
}

async function addToBaseline(findings) {
  if (!findings || !findings.length) return
  let path = state.reportMeta.opts && state.reportMeta.opts.baseline
  if (!path) {
    path = await window.studio.chooseSave(
      [{ name: 'Baseline', extensions: ['json'] }],
      defaultBaselinePath())
  }
  if (!path) return
  rpc('baseline-write', { path, findings }, (msg) => {
    if (msg.event === 'result') showBanner(`Baselined ${msg.result.total} findings in ${msg.result.path}`, 'info')
    else if (msg.event === 'error') showBanner(msg.error, 'error')
  })
}

async function markFalsePositive(f) {
  if (!f) return
  const fp = fingerprintOf(f)
  state.dismissed.add(fp)
  state.settings.dismissed = Array.from(state.dismissed)
  try { await window.studio.settingsSet({ dismissed: state.settings.dismissed }) } catch {}
  state.selectedFinding = firstVisibleFinding()
  renderResults()
  showBanner('Finding marked as a false positive for this workspace.', 'info')
}

$('open-editor').addEventListener('click', () => openInEditor(state.selectedFinding))
$('d-loc').addEventListener('click', () => openInEditor(state.selectedFinding))
$('add-baseline').addEventListener('click', () => addToBaseline(state.selectedFinding ? [state.selectedFinding] : []))
$('mark-fp').addEventListener('click', () => markFalsePositive(state.selectedFinding))
$('copy-fix').addEventListener('click', async () => {
  const fix = state.selectedFinding && String(state.selectedFinding.fix || '').trim()
  if (!fix) return
  try { await window.studio.copyText(fix) } catch {}
  showBanner('Remediation copied.', 'info')
})
$('fix-open-editor').addEventListener('click', () => openInEditor(state.selectedFinding))

function verifyFix() {
  const f = state.selectedFinding
  if (!f || state.scanning || !state.report) return
  const root = (state.report.stats && state.report.stats.root) || state.reportMeta.path
  if (!root) { showBanner('Cannot determine the scan target for this report.', 'error'); return }
  state.pendingVerify = {
    fingerprint: fingerprintOf(f),
    file: f.file,
    cwe: f.cwe || '',
    rule_id: f.rule_id || '',
    title: f.title,
  }
  state.verifyMode = true
  state.suppressScanExtras = true
  prefillScan()
  if (!$('f-path').value.trim()) $('f-path').value = root
  updateSummary()
  startScan(true)
}
$('verify-fix').addEventListener('click', verifyFix)

// Draggable split between the findings table and the detail pane.
const splitter = $('results-splitter')
let draggingDetail = false
splitter.addEventListener('pointerdown', (e) => {
  if (e.button !== 0) return
  draggingDetail = true
  splitter.setPointerCapture(e.pointerId)
  document.body.classList.add('resizing')
  e.preventDefault()
})
splitter.addEventListener('pointermove', (e) => {
  if (!draggingDetail) return
  const layout = document.querySelector('.results-layout')
  if (!layout) return
  const rect = layout.getBoundingClientRect()
  applyDetailWidth(rect.right - e.clientX - 4)
})
function endDetailDrag(e) {
  if (!draggingDetail) return
  draggingDetail = false
  document.body.classList.remove('resizing')
  applyDetailWidth(state.detailWidth, true)
  try { splitter.releasePointerCapture(e.pointerId) } catch {}
}
splitter.addEventListener('pointerup', endDetailDrag)
splitter.addEventListener('pointercancel', endDetailDrag)
splitter.addEventListener('keydown', (e) => {
  if (e.key === 'ArrowLeft') {
    e.preventDefault()
    applyDetailWidth(state.detailWidth + 24, true)
  } else if (e.key === 'ArrowRight') {
    e.preventDefault()
    applyDetailWidth(state.detailWidth - 24, true)
  } else if (e.key === 'Home') {
    e.preventDefault()
    applyDetailWidth(360, true)
  }
})
window.addEventListener('resize', () => applyDetailWidth(state.detailWidth))
$('results-filter').addEventListener('input', () => { state.resultsFilter = $('results-filter').value; state.selectedFinding = firstVisibleFinding(); renderResults() })
$('res-source').addEventListener('change', () => { state.sourceFilter = $('res-source').value; state.selectedFinding = firstVisibleFinding(); renderResults() })
$('empty-new-scan').addEventListener('click', () => showView('scan'))

$('res-again').addEventListener('click', () => {
  prefillScan()
  showView('scan')
})
$('res-baseline').addEventListener('click', () => addToBaseline(state.report ? state.report.findings : []))
$('res-browser').addEventListener('click', openReportInBrowser)
$('res-export-btn').addEventListener('click', async () => {
  if (!state.report) return
  const format = $('res-export').value || 'md'
  try { localStorage.setItem(EXPORT_FORMAT_KEY, format) } catch {}
  const out = await window.studio.chooseSave(
    [{ name: 'Report', extensions: [reportExtension(format)] }],
    defaultReportPath(format))
  if (!out) return
  rpc('render', { format, findings: state.report.findings, stats: state.report.stats, path: out }, (msg) => {
    if (msg.event === 'result') showBanner(`Wrote ${msg.result.path}`, 'info')
    else if (msg.event === 'error') showBanner(msg.error, 'error')
  })
})

function prefillScan() {
  if (!state.report) return
  const stats = state.report.stats || {}
  const root = stats.root || state.reportMeta.path
  const opts = state.reportMeta.opts || {}
  const cfg = state.reportMeta.config || {}
  if (root) $('f-path').value = root
  if (cfg.provider) applyProvider(cfg.provider)
  if (cfg.model) $('m-model').value = cfg.model
  else if (stats.model && stats.model !== 'none') $('m-model').value = stats.model
  if (cfg.base_url) $('m-base-url').value = cfg.base_url
  if (cfg.num_ctx) $('m-num-ctx').value = cfg.num_ctx
  $('m-think').checked = !!cfg.think
  $('m-allow-remote').checked = !!cfg.allow_remote
  if (typeof cfg.triage === 'boolean') $('f-triage').checked = cfg.triage
  if (typeof cfg.review === 'boolean') $('f-review').checked = cfg.review
  if (typeof cfg.redact === 'boolean') $('f-redact').checked = cfg.redact
  if (typeof cfg.use_semgrep === 'boolean') $('f-use-semgrep').checked = cfg.use_semgrep
  if (typeof cfg.include_false_positives === 'boolean') $('f-include-fp').checked = cfg.include_false_positives
  if (typeof cfg.verbose === 'boolean') $('f-verbose').checked = cfg.verbose
  if (cfg.max_review_files != null) $('f-max-review-files').value = cfg.max_review_files
  if (cfg.min_confidence != null) $('f-min-confidence').value = cfg.min_confidence
  if (cfg.workers != null) $('f-workers').value = cfg.workers
  if (cfg.semgrep_config) $('f-semgrep-config').value = cfg.semgrep_config
  if (opts.token_limit != null) $('f-token-limit').value = opts.token_limit
  if (opts.baseline) $('f-baseline').value = opts.baseline
  if (opts.diff_base) $('f-diff').value = opts.diff_base
  if (opts.rules_md) $('f-rules-md').value = opts.rules_md
  if (opts.focus) $('f-focus').value = opts.focus
  if (opts.focus_file) $('f-focus-file').value = opts.focus_file
  $('f-include-tests').checked = !!opts.include_tests
  $('f-include-untriaged').checked = !!opts.include_untriaged
  $('f-exclude').value = (opts.exclude || []).join(' ')
  saveFormState()
  updateSummary()
}

function openReportInBrowser() {
  if (!state.report) return
  const file = state.reportMeta.reportFile
  if (!file) { showBanner('The report is still being written. Try again in a moment.', 'error'); return }
  if (state.reportServerUrl && state.reportServerFile === file) {
    window.studio.openExternal(state.reportServerUrl)
    return
  }
  rpc('serve-report', { path: file }, (msg) => {
    if (msg.event === 'result') {
      state.reportServerUrl = msg.result.url
      state.reportServerFile = file
      window.studio.openExternal(msg.result.url)
    } else if (msg.event === 'error') {
      showBanner(msg.error, 'error')
    }
  })
}

async function showReport(reportFile, meta = {}) {
  const text = await window.studio.readReport(reportFile)
  if (!text) { showBanner(`Cannot read ${reportFile}`, 'error'); return }
  let data
  try { data = JSON.parse(text) } catch { showBanner('That file is not a JSON report.', 'error'); return }
  state.report = { findings: data.findings || [], stats: data.stats || {} }
  state.reportMeta = {
    path: meta.path || (data.stats && data.stats.root) || '',
    when: meta.when || (data.stats && data.stats.finished_at) || '',
    opts: meta.opts || {},
    config: meta.config || {},
    reportFile,
  }
  state.selectedFinding = firstVisibleFinding()
  state.resultsFilter = ''
  state.sevFilter.clear()
  state.sourceFilter = 'all'
  $('results-filter').value = ''
  $('res-source').value = 'all'
  renderResults()
  showView('results')
}

function updateNavBadge(total) {
  const el = $('nav-results-count')
  if (!total) { el.hidden = true; el.textContent = '0'; return }
  el.hidden = false
  el.textContent = String(total)
}

// ---------------------------------------------------------------------------
// Recent scans

async function renderRecent() {
  const list = (await window.studio.historyList()) || []
  state.history = list
  const el = $('recent-list')
  el.textContent = ''
  if (!list.length) {
    el.append(h('p', { class: 'help pad', text: 'No scans yet.' }))
    return
  }
  for (const entry of list.slice(0, 3)) {
    const counts = entry.counts || {}
    const chips = h('span', { class: 'recent-meta' })
    let any = false
    for (const sev of ['critical', 'high', 'medium', 'low']) {
      if (counts[sev]) { chips.append(h('span', { class: `chip-${sev}`, text: `${counts[sev]} ${sev === 'medium' ? 'medium' : sev}` })); any = true }
    }
    if (!any) chips.append(h('span', { class: 'chip-ok', text: 'No findings' }))
    if (entry.duration) chips.append(h('span', { class: 'help', text: fmtDuration(entry.duration) }))
    const btn = h('button', { class: 'recent-item', type: 'button', onclick: () => openHistory(entry) },
      h('span', { class: 'recent-top' },
        h('span', { class: 'recent-target', text: shortPath(entry.path), title: entry.path }),
        h('span', { class: 'recent-date', text: fmtWhen(entry.when) })),
      chips)
    el.append(btn)
  }
}
$('recent-all').addEventListener('click', () => showView('history'))

// ---------------------------------------------------------------------------
// Rules

function defaultRulesFile() {
  const explicit = $('rules-file').value.trim()
  if (explicit) return explicit
  const target = $('f-path').value.trim()
  if (target) return `${target.replace(/[\\/]+$/, '')}/ai-sast-rules.md`
  return 'ai-sast-rules.md'
}

function generatedRulesFile(file) {
  return String(file || '').replace(/\.md$/i, '') + '.generated.yml'
}

function parseRules(text) {
  const lines = String(text || '').split(/\r?\n/)
  const rules = []
  let current = null
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^##\s+(.+?)\s*$/)
    if (m) {
      if (current) rules.push(current)
      current = { title: m[1], body: [], startLine: i + 1, severity: '', languages: '' }
    } else if (current) {
      current.body.push(lines[i])
      const sev = lines[i].match(/^\s*Severity:\s*(\w+)/i)
      if (sev) current.severity = sev[1].toLowerCase()
      const langs = lines[i].match(/^\s*Languages:\s*(.+)$/i)
      if (langs) current.languages = langs[1].trim()
    }
  }
  if (current) rules.push(current)
  return rules.map((r) => ({ ...r, body: r.body.join('\n').trim() }))
}

async function loadRules(opts = {}) {
  const file = defaultRulesFile()
  $('rules-file').value = file
  rpc('rules-read', { file }, (msg) => {
    if (msg.event === 'result') {
      state.rulesFile = msg.result.file
      state.rulesText = msg.result.text
      state.rulesStatus = msg.result.status || []
      $('rules-text').value = msg.result.text
      $('rules-generated').textContent = msg.result.generated || 'Not compiled yet.'
      $('rules-yaml-name').textContent = baseName(generatedRulesFile(msg.result.file))
      const parsed = parseRules(msg.result.text)
      if (!state.ruleSelection && parsed.length) state.ruleSelection = parsed[0].title
      updateRulesMeta()
      updateRulesGutter()
      renderRulesList()
      if (!opts.quiet) showBanner(`Loaded ${baseName(msg.result.file)}`, 'info')
    } else if (msg.event === 'error') {
      state.rulesText = ''
      state.rulesStatus = []
      $('rules-text').value = ''
      $('rules-generated').textContent = 'Not compiled yet.'
      updateRulesMeta()
      updateRulesGutter()
      renderRulesList()
      if (!opts.quiet) showBanner(msg.error, 'error')
    }
  })
}

function updateRulesMeta() {
  const rules = parseRules($('rules-text').value)
  $('rules-count').textContent = `${rules.length} rule${rules.length === 1 ? '' : 's'}`
  $('rules-editor-name').textContent = baseName($('rules-file').value || state.rulesFile || 'ai-sast-rules.md')
  $('rules-yaml-name').textContent = baseName(generatedRulesFile($('rules-file').value || state.rulesFile || 'ai-sast-rules.md'))
  renderRulesList()
}

function updateRulesGutter() {
  const count = Math.max(1, $('rules-text').value.split(/\r?\n/).length)
  $('rules-gutter').textContent = Array.from({ length: count }, (_, i) => i + 1).join('\n')
  $('rules-gutter').scrollTop = $('rules-text').scrollTop
}

function renderRulesList() {
  const rules = parseRules($('rules-text').value || state.rulesText)
  const statusByTitle = new Map((state.rulesStatus || []).map((s) => [s.title, s]))
  const el = $('rules-list')
  el.textContent = ''
  if (!rules.length) {
    el.append(h('li', { class: 'rule-item' }, h('span', { class: 'help', text: 'No rules yet. Init or load a rules file.' })))
    return
  }
  for (const rule of rules) {
    const status = statusByTitle.get(rule.title)
    const chips = h('span', { class: 'rule-chips' })
    if (rule.severity) {
      const label = rule.severity.charAt(0).toUpperCase() + rule.severity.slice(1)
      chips.append(h('span', { class: `chip-${rule.severity === 'critical' ? 'critical' : severityClass(rule.severity)}`, text: label }))
    }
    if (rule.languages) chips.append(h('span', { class: 'chip-muted', text: rule.languages }))
    if (status && status.state === 'ready') chips.append(h('span', { class: 'chip-ok', text: 'Compiled · test passed' }))
    else if (status && status.state === 'failed') chips.append(h('span', { class: 'chip-err', text: 'Test failed' }))
    else chips.append(h('span', { class: 'chip-warn', text: 'Changed · not compiled' }))
    const item = h('li', {
      class: `rule-item${state.ruleSelection === rule.title ? ' selected' : ''}`,
      onclick: () => selectRule(rule.title),
    }, h('span', { class: 'rule-title', text: rule.title }), chips)
    el.append(item)
  }
}

function selectRule(title) {
  state.ruleSelection = title
  renderRulesList()
  const rules = parseRules($('rules-text').value)
  const rule = rules.find((r) => r.title === title)
  if (!rule) return
  const lines = $('rules-text').value.split(/\r?\n/)
  let start = 0
  for (let i = 0; i < rule.startLine - 1; i++) start += lines[i].length + 1
  const end = start + lines[rule.startLine - 1].length
  $('rules-text').focus()
  $('rules-text').setSelectionRange(start, end)
  const lineHeight = 22.75
  $('rules-text').scrollTop = Math.max(0, (rule.startLine - 3) * lineHeight)
  updateRulesGutter()
}

$('rules-text').addEventListener('input', () => {
  state.rulesStatus = []
  state.rulesText = $('rules-text').value
  updateRulesMeta()
  updateRulesGutter()
})
$('rules-text').addEventListener('scroll', () => { $('rules-gutter').scrollTop = $('rules-text').scrollTop })
$('rules-file').addEventListener('input', saveFormState)
$('rules-file').addEventListener('change', saveFormState)

$('rules-choose').addEventListener('click', async () => {
  const file = await window.studio.chooseFile([{ name: 'Rules', extensions: ['md'] }])
  if (file) { $('rules-file').value = file; loadRules() }
})
$('rules-init').addEventListener('click', () => {
  rpc('rules-init', { file: defaultRulesFile() }, (msg) => {
    if (msg.event === 'result') {
      $('rules-file').value = msg.result.file
      state.rulesFile = msg.result.file
      state.rulesText = msg.result.text
      state.rulesStatus = msg.result.status || []
      $('rules-text').value = msg.result.text
      $('rules-generated').textContent = 'Not compiled yet.'
      updateRulesMeta()
      updateRulesGutter()
      renderRulesList()
      showBanner(`Created ${baseName(msg.result.file)}`, 'info')
    } else if (msg.event === 'error') showBanner(msg.error, 'error')
  })
})
$('rules-load').addEventListener('click', () => loadRules())
$('rules-save').addEventListener('click', () => {
  rpc('rules-write', { file: defaultRulesFile(), text: $('rules-text').value }, (msg) => {
    if (msg.event === 'result') {
      state.rulesFile = msg.result.file
      state.rulesStatus = msg.result.status || []
      updateRulesMeta()
      renderRulesList()
      showBanner(`Saved ${msg.result.rules} rules.`, 'info')
    } else if (msg.event === 'error') showBanner(msg.error, 'error')
  })
})
$('rules-compile').addEventListener('click', () => {
  const file = defaultRulesFile()
  $('rules-compile').disabled = true
  showBanner(`Compiling ${baseName(file)}…`, 'info')
  rpc('rules-compile', { file, force: $('rules-force').checked, ...modelDraft() }, (msg) => {
    if (msg.event === 'status') showBanner(msg.message, 'info')
    else if (msg.event === 'result') {
      $('rules-compile').disabled = false
      state.rulesStatus = msg.result.status || []
      renderRulesList()
      if (msg.result.output) loadRules({ quiet: true })
      showBanner('Rules compiled.', 'info')
    } else if (msg.event === 'error') {
      $('rules-compile').disabled = false
      showBanner(msg.error, 'error')
    }
  })
})
$('rules-open-file').addEventListener('click', async () => {
  const file = generatedRulesFile($('rules-file').value || state.rulesFile)
  const err = await window.studio.openPath(file)
  if (err) showBanner(`Cannot open ${file}: ${err}`, 'error')
})

// ---------------------------------------------------------------------------
// History

async function loadHistory() {
  state.history = (await window.studio.historyList()) || []
  return state.history
}

function historyFiltered() {
  const q = $('history-search').value.trim().toLowerCase()
  const period = Number($('history-period').value) || 0
  const cutoff = period ? Date.now() - period * 86400000 : 0
  return state.history.filter((entry) => {
    if (q && !`${entry.path} ${entry.model} ${entry.root}`.toLowerCase().includes(q)) return false
    if (cutoff) {
      const t = new Date(entry.when).getTime()
      if (Number.isFinite(t) && t < cutoff) return false
    }
    return true
  })
}

function renderHistory() {
  const rows = historyFiltered()
  $('history-count').textContent = `${rows.length} scan${rows.length === 1 ? '' : 's'}`
  const body = $('history-list')
  body.textContent = ''
  if (!rows.length) {
    body.append(h('tr', { class: 'history-empty' }, h('td', { colspan: '9', text: state.history.length ? 'No scans match these filters.' : 'No scans yet.' })))
    updateHistoryCompare()
    return
  }
  for (const entry of rows) {
    const selected = state.historySelection.has(entry.id)
    const check = h('input', {
      type: 'checkbox', 'aria-label': 'Select scan',
      checked: selected,
      onchange: (e) => {
        if (e.target.checked) state.historySelection.add(entry.id)
        else state.historySelection.delete(entry.id)
        renderHistory()
      },
    })
    const counts = entry.counts || {}
    const findings = h('td', {})
    if (entry.findings) {
      const chips = h('span', { class: 'findings-chips' })
      let any = false
      for (const sev of ['critical', 'high', 'medium', 'low']) {
        if (counts[sev]) { chips.append(h('span', { class: `chip-${sev}`, text: `${counts[sev]} ${sev === 'medium' ? 'med' : sev}` })); any = true }
      }
      if (!any) chips.append(h('span', { class: 'chip-muted', text: `${entry.findings} findings` }))
      findings.append(chips)
    } else {
      findings.append(h('span', { class: 'chip-ok', text: 'No findings' }))
    }
    const files = entry.files == null ? '—' : String(entry.files)
    const duration = entry.duration == null ? '—' : fmtDuration(entry.duration)
    const tokens = entry.tokens == null || entry.tokens === 0 ? '—' : fmtNum(entry.tokens)
    const row = h('tr', { class: selected ? 'selected' : '' },
      h('td', { class: 'check-col' }, check),
      h('td', { text: fmtWhen(entry.when) }),
      h('td', { class: 'mono', text: shortPath(entry.path), title: entry.path }),
      h('td', { class: 'muted-mono', text: entry.model ? modelLabel(entry.model) : '—' }),
      h('td', { class: 'num', text: files }),
      findings,
      h('td', { class: 'num', text: duration }),
      h('td', { class: 'num', text: tokens }),
      h('td', { class: 'action-col' }, h('button', { class: 'btn small', type: 'button', onclick: () => openHistory(entry), text: 'Open' })))
    body.append(row)
  }
  const allBox = $('history-select-all')
  const visibleIds = rows.map((e) => e.id)
  const selectedVisible = visibleIds.filter((id) => state.historySelection.has(id)).length
  allBox.checked = visibleIds.length > 0 && selectedVisible === visibleIds.length
  allBox.indeterminate = selectedVisible > 0 && selectedVisible < visibleIds.length
  updateHistoryCompare()
}

function updateHistoryCompare() {
  $('history-compare').disabled = state.historySelection.size !== 2
}

async function openHistory(entry) {
  if (!entry || !entry.report) { showBanner('This scan has no saved report.', 'error'); return }
  await showReport(entry.report, {
    path: entry.path || entry.root,
    when: entry.when,
    opts: entry.opts || {},
    config: entry.config || {},
  })
}

$('history-search').addEventListener('input', renderHistory)
$('history-period').addEventListener('change', renderHistory)
$('history-select-all').addEventListener('change', (e) => {
  const rows = historyFiltered()
  if (e.target.checked) for (const entry of rows) state.historySelection.add(entry.id)
  else for (const entry of rows) state.historySelection.delete(entry.id)
  renderHistory()
})
$('history-clear').addEventListener('click', async () => {
  if (!window.confirm('Clear all scan history? Saved reports stay on disk.')) return
  await window.studio.historyClear()
  state.historySelection.clear()
  await loadHistory()
  renderHistory()
  renderRecent()
})
$('history-compare').addEventListener('click', compareSelected)
$('history-import').addEventListener('click', importReport)

async function compareSelected() {
  const ids = Array.from(state.historySelection)
  if (ids.length !== 2) return
  const entries = ids.map((id) => state.history.find((e) => e.id === id)).filter(Boolean)
  if (entries.length !== 2) return
  const texts = await Promise.all(entries.map((e) => window.studio.readReport(e.report)))
  if (texts.some((t) => !t)) { showBanner('Cannot read one of the reports.', 'error'); return }
  let reports
  try { reports = texts.map((t) => JSON.parse(t)) } catch { showBanner('One report is not valid JSON.', 'error'); return }
  const [a, b] = reports.map((r) => r.findings || [])
  const fp = (f) => fingerprintOf(f)
  const setA = new Set(a.map(fp))
  const setB = new Set(b.map(fp))
  const added = b.filter((f) => !setA.has(fp(f)))
  const fixed = a.filter((f) => !setB.has(fp(f)))
  const common = b.filter((f) => setA.has(fp(f)))
  const body = $('compare-body')
  body.textContent = ''
  body.append(h('div', { class: 'compare-grid' },
    h('div', { class: 'compare-stat' }, h('span', { class: 'cap', text: 'New in selected' }), h('span', { class: 'stat-value mono', text: String(added.length) })),
    h('div', { class: 'compare-stat' }, h('span', { class: 'cap', text: 'Fixed since first' }), h('span', { class: 'stat-value mono', text: String(fixed.length) })),
    h('div', { class: 'compare-stat' }, h('span', { class: 'cap', text: 'Still present' }), h('span', { class: 'stat-value mono', text: String(common.length) }))))
  const list = (title, items) => {
    const box = h('div', { class: 'compare-list' }, h('h3', { text: `${title} (${items.length})` }))
    if (!items.length) box.append(h('p', { class: 'help', text: 'None.' }))
    for (const f of items.slice(0, 30)) {
      box.append(h('div', { class: 'compare-item' },
        h('div', {}, h('span', { class: `sev-badge ${severityClass(f.severity)}`, text: f.severity }), ' ', f.title),
        h('div', { class: 'mono', text: `${f.file}:${f.start_line}` })))
    }
    return box
  }
  body.append(list('New findings', added), list('Fixed findings', fixed))
  $('compare-modal').hidden = false
}
$('compare-close').addEventListener('click', () => { $('compare-modal').hidden = true })
$('compare-modal').addEventListener('click', (e) => { if (e.target === $('compare-modal')) $('compare-modal').hidden = true })

async function importReport() {
  const file = await window.studio.chooseFile([{ name: 'Report', extensions: ['json'] }])
  if (!file) return
  const text = await window.studio.readReport(file)
  if (!text) { showBanner('Cannot read that file.', 'error'); return }
  let data
  try { data = JSON.parse(text) } catch { showBanner('That file is not a JSON report.', 'error'); return }
  const findings = data.findings || []
  const stats = data.stats || {}
  const stored = await window.studio.storeReport(text)
  const entry = {
    id: String(Date.now()),
    when: stats.finished_at || new Date().toISOString(),
    path: stats.root || file,
    root: stats.root || '',
    report: stored,
    findings: findings.length,
    counts: severityCounts(findings),
    files: stats.files || 0,
    affected: stats.files_with_findings || filesAffected(findings),
    model: modelLabel(stats.model),
    duration: stats.seconds || 0,
    tokens: stats.tokens ? stats.tokens.total || 0 : null,
    candidates: stats.candidates || 0,
    reviewed: stats.reviewed || 0,
    hidden_in_tests: stats.hidden_in_tests || 0,
    hidden_untriaged: stats.hidden_untriaged || 0,
    imported: true,
  }
  await window.studio.historyAdd(entry)
  await loadHistory()
  renderHistory()
  renderRecent()
  showBanner(`Imported ${baseName(file)}`, 'info')
}

// ---------------------------------------------------------------------------
// Keyboard shortcuts

document.addEventListener('keydown', (e) => {
  const mod = e.metaKey || e.ctrlKey
  if (mod && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    searchInput.focus()
    openSearch()
    return
  }
  if (mod && e.key === 'Enter' && state.view === 'scan' && !$('scan-form').hidden) {
    e.preventDefault()
    startScan()
    return
  }
  if (mod && /^[1-5]$/.test(e.key)) {
    const view = NAV_ORDER[Number(e.key) - 1]
    if (view) { e.preventDefault(); showView(view) }
    return
  }
  if (e.key === 'Escape') {
    if (!searchResults.hidden) { closeSearch(); return }
    if (state.scanning && state.view === 'scan') rpc('cancel', {}, () => {})
  }
  if (e.key === '/' && state.view === 'results' && document.activeElement !== $('results-filter')) {
    e.preventDefault()
    $('results-filter').focus()
  }
})

// ---------------------------------------------------------------------------
// Init

restoreFormState()
try {
  const storedWidth = Number(localStorage.getItem(DETAIL_WIDTH_KEY))
  if (Number.isFinite(storedWidth) && storedWidth >= 260) state.detailWidth = storedWidth
  const storedFormat = localStorage.getItem(EXPORT_FORMAT_KEY)
  if (EXPORT_FORMATS.includes(storedFormat)) $('res-export').value = storedFormat
} catch {}
syncOutputPlaceholder()
updateSummary()
updateRulesMeta()
updateRulesGutter()
loadModelSettings().then(updateSummary)
window.studio.appVersion().then((v) => { $('app-version').textContent = `v${v}` }).catch(() => {})
loadHistory().then(() => {
  renderRecent()
  if (!state.report && state.history.length) updateNavBadge(state.history[0].findings || 0)
})
showView('scan')
