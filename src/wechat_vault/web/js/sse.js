import { api } from './api.js';
import { state } from './state.js';
import { $ } from './utils.js';

let es = null;
let retryMs = 1500;
let handlers = {
  onDataUpdated: null,
  onJobUpdate: null,
};

export function initSSE(cbs) {
  handlers = { ...handlers, ...cbs };
  connect();
}

function setDot(online) {
  const dot = $('#sseDot');
  if (!dot) return;
  dot.classList.toggle('offline', !online);
  dot.title = online ? '实时连接已建立 (SSE)' : '实时连接断开，重连中…';
}

function connect() {
  if (es) {
    try { es.close(); } catch {}
    es = null;
  }
  es = new EventSource('/api/events');
  es.addEventListener('hello', () => {
    retryMs = 1500;
    setDot(true);
  });
  es.addEventListener('data_updated', async ev => {
    try {
      const payload = JSON.parse(ev.data || '{}');
      const idx = await api('/api/avatars/index').catch(() => null);
      if (idx && Array.isArray(idx.keys)) state.avatarKeys = new Set(idx.keys);
      if (handlers.onDataUpdated) await handlers.onDataUpdated(payload);
    } catch {}
  });
  es.addEventListener('job_update', ev => {
    try {
      const job = JSON.parse(ev.data || '{}');
      state.activeJob = job.status === 'running' ? job : null;
      if (handlers.onJobUpdate) handlers.onJobUpdate(job);
    } catch {}
  });
  es.onerror = async () => {
    setDot(false);
    try { es.close(); } catch {}
    es = null;
    try {
      const probe = await fetch('/api/accounts', { cache: 'no-store' });
      if (probe.status === 401) {
        location.href = '/login';
        return;
      }
    } catch {}
    setTimeout(connect, retryMs);
    retryMs = Math.min(30000, retryMs * 2);
  };
}
