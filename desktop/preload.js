// Preload: the renderer's only bridge to Node/Electron. Deliberately small surface —
// dialogs, the rpc stream, settings/history storage, and opening localhost URLs.
const { contextBridge, ipcRenderer, webUtils } = require('electron')

contextBridge.exposeInMainWorld('studio', {
  rpc(rid, cmd, params) {
    ipcRenderer.send('rpc', { rid, cmd, params })
  },
  onEvent(callback) {
    ipcRenderer.on('rpc-event', (_e, payload) => callback(payload))
  },
  appVersion: () => ipcRenderer.invoke('app-version'),
  copyText: (text) => ipcRenderer.invoke('copy-text', text),
  openPath: (file) => ipcRenderer.invoke('open-path', file),
  zoomGet: () => ipcRenderer.invoke('zoom-get'),
  zoomSet: (factor) => ipcRenderer.invoke('zoom-set', factor),
  chooseDirectory: () => ipcRenderer.invoke('choose-directory'),
  chooseFile: (filters) => ipcRenderer.invoke('choose-file', { filters }),
  chooseSave: (filters, defaultPath) => ipcRenderer.invoke('choose-save', { filters, defaultPath }),
  settingsGet: () => ipcRenderer.invoke('settings-get'),
  settingsSet: (patch) => ipcRenderer.invoke('settings-set', patch),
  historyList: () => ipcRenderer.invoke('history-list'),
  historyAdd: (entry) => ipcRenderer.invoke('history-add', entry),
  historyRemove: (id) => ipcRenderer.invoke('history-remove', id),
  historyClear: () => ipcRenderer.invoke('history-clear'),
  storeReport: (json) => ipcRenderer.invoke('store-report', json),
  readReport: (file) => ipcRenderer.invoke('read-report', file),
  openExternal: (url) => ipcRenderer.invoke('open-external', url),
  getPathForFile: (file) => webUtils.getPathForFile(file),
})
