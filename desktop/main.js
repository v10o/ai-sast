// ai-sast Studio: Electron main process.
//
// The app never scans anything itself. Every action is a request to the `ai-sast rpc` sidecar
// (NDJSON over stdio), spawned as a child process. Nothing listens on a socket of our own; the
// report view is served by ai-sast's existing read-only localhost server (`serve-report`).

const { app, BrowserWindow, ipcMain, dialog, shell, Menu, clipboard, screen } = require('electron')
const { spawn } = require('child_process')
const fs = require('fs')
const path = require('path')

// Quiet the GPU/VSync error spam on Linux machines without working GL acceleration
// (VMs, remote sessions). This UI renders forms and a webview; it needs no GPU.
if (process.platform === 'linux') app.disableHardwareAcceleration()

// ---------------------------------------------------------------------------
// Persistence: settings, scan history and saved report snapshots live in userData.

const store = {
  file: (name) => path.join(app.getPath('userData'), name),
  read(name, fallback) {
    try {
      return JSON.parse(fs.readFileSync(this.file(name), 'utf8'))
    } catch {
      return fallback
    }
  },
  write(name, data) {
    fs.mkdirSync(app.getPath('userData'), { recursive: true })
    fs.writeFileSync(this.file(name), JSON.stringify(data, null, 2) + '\n')
  },
}

// ---------------------------------------------------------------------------
// Sidecar: spawn `ai-sast rpc`, speak NDJSON, relay every line to the window.

function resolveSidecar() {
  // 1) explicit override, 2) this repo's venv (editable install), 3) ai-sast on PATH.
  if (process.env.AI_SAST_BIN) {
    return { cmd: process.env.AI_SAST_BIN, cwd: process.cwd() }
  }
  const repoRoot = path.join(__dirname, '..')
  const venvBin = path.join(repoRoot, '.venv', 'bin', 'ai-sast')
  if (fs.existsSync(path.join(repoRoot, 'pyproject.toml')) && fs.existsSync(venvBin)) {
    return { cmd: venvBin, cwd: repoRoot }
  }
  return { cmd: 'ai-sast', cwd: process.cwd() }
}

class Sidecar {
  constructor() {
    this.proc = null
    this.nextId = 1
    this.rids = new Map() // protocol id -> renderer request id
  }

  start(win) {
    this.send = (payload) => {
      if (!win.isDestroyed()) win.webContents.send('rpc-event', payload)
    }
    const send = this.send
    const { cmd, cwd } = resolveSidecar()
    this.proc = spawn(cmd, ['rpc'], { cwd, stdio: ['pipe', 'pipe', 'pipe'] })

    let buffer = ''
    this.proc.stdout.setEncoding('utf8')
    this.proc.stdout.on('data', (chunk) => {
      buffer += chunk
      let i
      while ((i = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, i).trim()
        buffer = buffer.slice(i + 1)
        if (!line) continue
        try {
          const msg = JSON.parse(line)
          send({ rid: msg.id === null || msg.id === undefined ? null : this.rids.get(msg.id), ...msg })
          if (['result', 'error', 'interrupted'].includes(msg.event)) this.rids.delete(msg.id)
        } catch {
          // a non-JSON line cannot happen; ignore rather than desync
        }
      }
    })
    this.proc.stderr.setEncoding('utf8')
    this.proc.stderr.on('data', (data) => {
      for (const l of data.split('\n')) if (l.trim()) send({ rid: null, event: 'log', message: l.trimEnd() })
    })
    this.proc.on('error', (err) => {
      send({ rid: null, event: 'sidecar-status', status: 'error',
             message: `cannot start the scanner (${cmd}): ${err.message}. ` +
                      'Install ai-sast (uv tool install --editable <this repo>) or set AI_SAST_BIN.' })
    })
    this.proc.on('exit', (code) => {
      send({ rid: null, event: 'sidecar-status', status: 'exited', code })
    })
  }

  request(rid, cmd, params) {
    if (!this.proc || this.proc.exitCode !== null) {
      this.send({ rid, event: 'error', error: 'the scanner is not running' })
      return
    }
    const id = this.nextId++
    this.rids.set(id, rid)
    this.proc.stdin.write(JSON.stringify({ id, cmd, params }) + '\n')
  }
}

let win = null
const sidecar = new Sidecar()

// ---------------------------------------------------------------------------
// Zoom: one factor for the Studio UI and the embedded report webview.
// Keyboard handling lives in `before-input-event` (not menu accelerators) so it also
// works when focus is inside the report guest page, without double-triggering.

const ZOOM_MIN = 0.5
const ZOOM_MAX = 2
const ZOOM_STEP = 0.1
const ZOOM_MOD = process.platform === 'darwin' ? '⌘' : 'Ctrl'

let currentZoom = 1

function normalizeZoom(value) {
  const n = Number(value)
  if (!Number.isFinite(n)) return 1
  return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Math.round(n * 10) / 10))
}

function storedZoom() {
  const stored = store.read('settings.json', {}).zoom
  return typeof stored === 'number' && Number.isFinite(stored) ? normalizeZoom(stored) : 1
}

function broadcastZoom() {
  if (win && !win.isDestroyed()) {
    win.webContents.send('rpc-event', { rid: null, event: 'zoom', factor: currentZoom })
  }
}

function applyZoom(factor, persist = true) {
  currentZoom = normalizeZoom(factor)
  if (win && !win.isDestroyed()) win.webContents.setZoomFactor(currentZoom)
  if (persist) {
    const settings = store.read('settings.json', {})
    store.write('settings.json', { ...settings, zoom: currentZoom })
  }
  broadcastZoom()
}

function changeZoom(delta) {
  applyZoom(currentZoom + delta)
}

function handleZoomKeys(event, input) {
  if (input.type !== 'keyDown') return
  if (!(input.control || input.meta)) return
  if (input.key === '=' || input.key === '+') {
    event.preventDefault()
    changeZoom(ZOOM_STEP)
  } else if (input.key === '-' || input.key === '_') {
    event.preventDefault()
    changeZoom(-ZOOM_STEP)
  } else if (input.key === '0') {
    event.preventDefault()
    applyZoom(1)
  }
}

function createWindow() {
  currentZoom = storedZoom()
  const area = screen.getPrimaryDisplay().workAreaSize
  const winWidth = Math.min(1440, Math.max(860, area.width - 80))
  const winHeight = Math.min(940, Math.max(600, area.height - 80))
  win = new BrowserWindow({
    width: winWidth,
    height: winHeight,
    minWidth: 860,
    minHeight: 600,
    show: false, // avoid a white flash before the themed renderer paints
    backgroundColor: '#0b0d11',
    title: 'ai-sast Studio',
    icon: path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  })
  win.once('ready-to-show', () => win.show())
  win.webContents.setZoomFactor(currentZoom)
  // Re-apply after navigation/reload: zoom set before the first load can be reset
  // by the new document, and the preference must survive the View > Reload command.
  win.webContents.on('did-finish-load', () => {
    if (!win.isDestroyed()) win.webContents.setZoomFactor(currentZoom)
  })
  win.webContents.on('before-input-event', handleZoomKeys)
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'))
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url) // links open in the browser, never in a new app window
    return { action: 'deny' }
  })
  sidecar.start(win)
}

// ---------------------------------------------------------------------------
// IPC: the renderer's whole surface (mirrors preload.js).

ipcMain.handle('choose-directory', async () => {
  const r = await dialog.showOpenDialog(win, { properties: ['openDirectory'] })
  return r.canceled ? null : r.filePaths[0]
})

ipcMain.handle('choose-file', async (_e, { filters }) => {
  const r = await dialog.showOpenDialog(win, { properties: ['openFile'], filters })
  return r.canceled ? null : r.filePaths[0]
})

ipcMain.handle('choose-save', async (_e, { filters, defaultPath }) => {
  const r = await dialog.showSaveDialog(win, { filters, defaultPath })
  return r.canceled ? null : r.filePath
})

ipcMain.on('rpc', (_e, { rid, cmd, params }) => sidecar.request(rid, cmd, params))

ipcMain.handle('app-version', () => app.getVersion())
ipcMain.handle('copy-text', (_e, text) => {
  clipboard.writeText(String(text == null ? '' : text))
  return true
})
ipcMain.handle('open-path', (_e, file) => {
  if (!file) return 'no path'
  return shell.openPath(String(file))
})
ipcMain.handle('zoom-get', () => currentZoom)
ipcMain.handle('zoom-set', (_e, factor) => {
  applyZoom(factor)
  return currentZoom
})
ipcMain.handle('settings-get', () => store.read('settings.json', {}))
ipcMain.handle('settings-set', (_e, patch) => {
  const next = { ...store.read('settings.json', {}), ...patch }
  store.write('settings.json', next)
  return next
})

ipcMain.handle('history-list', () => store.read('history.json', []))
ipcMain.handle('history-add', (_e, entry) => {
  const list = store.read('history.json', [])
  list.unshift(entry)
  store.write('history.json', list.slice(0, 200))
  return list.slice(0, 200)
})
ipcMain.handle('history-remove', (_e, id) => {
  const list = store.read('history.json', []).filter((h) => h.id !== id)
  store.write('history.json', list)
  return list
})
ipcMain.handle('history-clear', () => {
  store.write('history.json', [])
  return []
})

ipcMain.handle('store-report', (_e, json) => {
  const dir = path.join(app.getPath('userData'), 'reports')
  fs.mkdirSync(dir, { recursive: true })
  const file = path.join(dir, `scan-${Date.now()}.json`)
  fs.writeFileSync(file, json)
  return file
})

ipcMain.handle('read-report', (_e, file) => {
  try {
    return fs.readFileSync(file, 'utf8')
  } catch {
    return null
  }
})

ipcMain.handle('open-external', (_e, url) => {
  // The only URLs worth opening are the sidecar-served report pages on this machine.
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//.test(url)) shell.openExternal(url)
})

// ---------------------------------------------------------------------------

Menu.setApplicationMenu(Menu.buildFromTemplate([
  {
    label: 'File',
    submenu: [
      { label: 'Open Folder to Scan…', accelerator: 'CmdOrCtrl+O',
        click: () => win && win.webContents.send('rpc-event', { rid: null, event: 'menu', action: 'open-folder' }) },
      { type: 'separator' },
      { role: 'quit' },
    ],
  },
  { role: 'editMenu' },
  {
    label: 'View',
    submenu: [
      { role: 'reload' },
      { role: 'toggleDevTools' },
      { type: 'separator' },
      { label: `Zoom In (${ZOOM_MOD} +)`, click: () => changeZoom(ZOOM_STEP) },
      { label: `Zoom Out (${ZOOM_MOD} −)`, click: () => changeZoom(-ZOOM_STEP) },
      { label: `Actual Size (${ZOOM_MOD} 0)`, click: () => applyZoom(1) },
      { type: 'separator' },
      { role: 'togglefullscreen' },
    ],
  },
  { role: 'windowMenu' },
]))

app.whenReady().then(() => {
  if (process.platform === 'darwin' && app.dock) {
    app.dock.setIcon(path.join(__dirname, 'assets', 'icon.png'))
  }
  createWindow()
})
app.on('window-all-closed', () => {
  if (sidecar.proc && sidecar.proc.exitCode === null) sidecar.proc.kill()
  app.quit()
})
