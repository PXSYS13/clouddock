// CloudDock API & SSE Client — strict token/CSRF headers, zero external dependencies.

export class ApiError extends Error {
  constructor(message, status, code, details) {
    super(message);
    this.name = 'ApiError';
    this.status = status || 0;
    this.code = code || '';
    this.details = details || null;
  }
}

export function getBootToken() {
  const meta = document.querySelector('meta[name="clouddock-token"]');
  return meta ? (meta.getAttribute('content') || '').trim() : '';
}

export function buildHeaders(isMutating, extraHeaders) {
  const headers = {
    'X-CloudDock-Token': getBootToken(),
    'X-CloudDock-UI': '1',
    Accept: 'application/json',
  };
  if (isMutating) {
    headers['Content-Type'] = 'application/json';
  }
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers[k] = v;
    }
  }
  return headers;
}

export async function apiFetch(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const hasBody = options.body !== undefined && options.body !== null;
  const isMutating = hasBody || method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';

  const fetchOpts = {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: buildHeaders(isMutating, options.headers),
  };

  if (options.signal) {
    fetchOpts.signal = options.signal;
  }
  if (hasBody) {
    fetchOpts.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }

  let resp;
  try {
    resp = await fetch(path, fetchOpts);
  } catch (err) {
    throw new ApiError('Нет соединения с локальным сервером CloudDock', 0, 'NETWORK_ERROR', err);
  }

  const ct = (resp.headers.get('content-type') || '').toLowerCase();
  let data = null;
  if (resp.status !== 204) {
    if (ct.includes('application/json')) {
      try {
        data = await resp.json();
      } catch (err) {
        if (resp.ok) {
          throw new ApiError('Некорректный JSON-ответ сервера', resp.status, 'INVALID_JSON', err);
        }
        data = null;
      }
    } else {
      const txt = await resp.text();
      data = txt ? { message: txt } : null;
    }
  }

  if (!resp.ok) {
    const msg =
      (data && (data.error || data.message || data.detail)) ||
      `Ошибка API (HTTP ${resp.status})`;
    const code = (data && data.code) || '';
    throw new ApiError(msg, resp.status, code, data);
  }

  return data;
}

export function asList(res, ...keys) {
  if (Array.isArray(res)) {
    return res;
  }
  if (!res || typeof res !== 'object') {
    return [];
  }
  const candidates = [...keys, 'items', 'data', 'results', 'entries', 'list'];
  for (const key of candidates) {
    if (Array.isArray(res[key])) {
      return res[key];
    }
  }
  return [];
}

function qs(params) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') {
      sp.set(k, String(v));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

export const api = {
  // Health & Status
  health: () => apiFetch('/api/v1/health'),
  status: () => apiFetch('/api/v1/status'),

  // Endpoints (Clouds & NAS)
  listEndpoints: async () => asList(await apiFetch('/api/v1/endpoints'), 'endpoints'),
  createEndpoint: (payload) => apiFetch('/api/v1/endpoints', { method: 'POST', body: payload }),
  updateEndpoint: (id, payload) => apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}`, { method: 'PUT', body: payload }),
  deleteEndpoint: (id) => apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testEndpoint: (id) => apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}/test`, { method: 'POST', body: {} }),
  indexEndpoint: (id) => apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}/index`, { method: 'POST', body: {} }),
  browseEndpoint: async (id, path = '') => {
    const res = await apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}/browse${qs({ path })}`);
    return {
      path: (res && typeof res === 'object' && !Array.isArray(res) && res.path) || path,
      entries: asList(res, 'entries'),
    };
  },
  probeSftpHostKey: (host, port) =>
    apiFetch('/api/v1/endpoints/sftp/probe-hostkey', {
      method: 'POST',
      body: { host, port: Number(port) || 22 },
    }),

  // Local Filesystem (SugarSync drive & folder tree)
  listFsRoots: async () => asList(await apiFetch('/api/v1/fs/roots'), 'roots'),
  browseFs: async (path) => {
    const res = await apiFetch(`/api/v1/fs/browse${qs({ path })}`);
    return {
      path: (res && typeof res === 'object' && !Array.isArray(res) && res.path) || path,
      entries: asList(res, 'entries'),
    };
  },

  // Pinned Folders (SugarSync)
  listPinned: async () => asList(await apiFetch('/api/v1/pinned'), 'pinned', 'folders'),
  createPinned: (payload) => apiFetch('/api/v1/pinned', { method: 'POST', body: payload }),
  updatePinned: (id, payload) => apiFetch(`/api/v1/pinned/${encodeURIComponent(id)}`, { method: 'PUT', body: payload }),
  deletePinned: (id) => apiFetch(`/api/v1/pinned/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  planPinned: (id) => apiFetch(`/api/v1/pinned/${encodeURIComponent(id)}/plan`, { method: 'POST', body: {} }),
  syncPinned: (id) => apiFetch(`/api/v1/pinned/${encodeURIComponent(id)}/sync`, { method: 'POST', body: {} }),

  // Jobs, Runs & Tasks
  listJobs: async () => asList(await apiFetch('/api/v1/jobs'), 'jobs'),
  createJob: (payload) => apiFetch('/api/v1/jobs', { method: 'POST', body: payload }),
  updateJob: (id, payload) => apiFetch(`/api/v1/jobs/${encodeURIComponent(id)}`, { method: 'PUT', body: payload }),
  deleteJob: (id) => apiFetch(`/api/v1/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  planJob: (id) => apiFetch(`/api/v1/jobs/${encodeURIComponent(id)}/plan`, { method: 'POST', body: {} }),
  runJob: (id) => apiFetch(`/api/v1/jobs/${encodeURIComponent(id)}/run`, { method: 'POST', body: {} }),

  listRuns: async (limit = 50) => asList(await apiFetch(`/api/v1/runs${qs({ limit })}`), 'runs'),
  getRun: (id) => apiFetch(`/api/v1/runs/${encodeURIComponent(id)}`),

  listTasks: async () => asList(await apiFetch('/api/v1/tasks'), 'tasks'),
  cancelTask: (id) => apiFetch(`/api/v1/tasks/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: {} }),

  // 1-Click Backup Operations
  archivePull: (payload) => apiFetch('/api/v1/backup/archive-pull', { method: 'POST', body: payload }),
  fanout: (payload) => apiFetch('/api/v1/backup/fanout', { method: 'POST', body: payload }),

  // Multi-Storage Diff
  computeDiff: (payload) => apiFetch('/api/v1/diff/compute', { method: 'POST', body: payload }),
  applyDiff: (payload) => apiFetch('/api/v1/diff/apply', { method: 'POST', body: payload }),

  // Cross-Cloud Deduplication
  scanDedup: (payload) => apiFetch('/api/v1/dedup/scan', { method: 'POST', body: payload }),
  planDedupDelete: (payload) => apiFetch('/api/v1/dedup/delete-plan', { method: 'POST', body: payload }),
  executeDedupDelete: (payload) => apiFetch('/api/v1/dedup/delete-execute', { method: 'POST', body: payload }),

  // Security & NetGuard
  getSecurityStatus: () => apiFetch('/api/v1/security/status'),
  listSecurityRules: async () => asList(await apiFetch('/api/v1/security/rules'), 'rules'),
  createSecurityRule: (payload) => apiFetch('/api/v1/security/rules', { method: 'POST', body: payload }),
  deleteSecurityRule: (id) => apiFetch(`/api/v1/security/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listSecurityLogs: async (decision = 'ALL', limit = 200) => {
    const params = { limit };
    if (decision && decision !== 'ALL') {
      params.decision = decision;
    }
    return asList(await apiFetch(`/api/v1/security/logs${qs(params)}`), 'logs', 'entries');
  },

  // Presets, Settings & OAuth2 PKCE
  listPresets: async () => asList(await apiFetch('/api/v1/presets'), 'presets'),
  getSettings: () => apiFetch('/api/v1/settings'),
  updateSettings: (payload) => apiFetch('/api/v1/settings', { method: 'PATCH', body: payload }),
  startOAuth: (kind, payload) =>
    apiFetch(`/api/v1/oauth/${encodeURIComponent(kind)}/start`, { method: 'POST', body: payload }),

  // Cross-Cloud Search, Version Manager & Portable Config Backup
  searchFiles: (params = {}) => apiFetch(`/api/v1/search${qs(params)}`),
  listEndpointVersions: async (id, prefix = '') => {
    const res = await apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}/versions${qs({ prefix })}`);
    return asList(res, 'groups');
  },
  restoreEndpointVersion: (id, payload) =>
    apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}/versions/restore`, { method: 'POST', body: payload }),
  pruneEndpointVersions: (id, payload) =>
    apiFetch(`/api/v1/endpoints/${encodeURIComponent(id)}/versions/prune`, { method: 'POST', body: payload }),
  exportConfig: (passphrase) =>
    apiFetch('/api/v1/config/export', { method: 'POST', body: { passphrase } }),
  importConfig: (payload) =>
    apiFetch('/api/v1/config/import', { method: 'POST', body: payload }),
};

// Fetch-based SSE client so X-CloudDock-Token and X-CloudDock-UI are sent on every stream request.
export class EventStreamClient {
  constructor(url, { onEvent, onStatus }) {
    this.url = url;
    this.onEvent = onEvent;
    this.onStatus = onStatus;
    this.lastEventId = '';
    this.closed = false;
    this.abortCtrl = null;
    this.retryMs = 1000;
  }

  start() {
    this.closed = false;
    this._connect();
  }

  stop() {
    this.closed = true;
    if (this.abortCtrl) {
      this.abortCtrl.abort();
      this.abortCtrl = null;
    }
  }

  async _connect() {
    if (this.closed) {
      return;
    }
    this.abortCtrl = new AbortController();
    const extra = { Accept: 'text/event-stream' };
    if (this.lastEventId) {
      extra['Last-Event-ID'] = this.lastEventId;
    }

    try {
      const resp = await fetch(this.url, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: buildHeaders(false, extra),
        signal: this.abortCtrl.signal,
      });

      if (resp.status === 401 || resp.status === 403) {
        this.closed = true;
        if (this.onStatus) {
          this.onStatus('auth_error');
        }
        return;
      }

      if (!resp.ok || !resp.body) {
        throw new Error(`SSE HTTP ${resp.status}`);
      }

      this.retryMs = 1000;
      if (this.onStatus) {
        this.onStatus('connected');
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';

      while (!this.closed) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        buffer = this._drainBuffer(buffer);
      }
    } catch (_) {
      // Handled by reconnect below.
    }

    if (!this.closed) {
      if (this.onStatus) {
        this.onStatus('reconnecting');
      }
      const wait = this.retryMs;
      this.retryMs = Math.min(this.retryMs * 2, 15000);
      window.setTimeout(() => this._connect(), wait);
    }
  }

  _drainBuffer(buf) {
    const normalized = buf.replace(/\r\n/g, '\n');
    const chunks = normalized.split('\n\n');
    const remainder = chunks.pop() || '';
    for (const chunk of chunks) {
      this._parseBlock(chunk);
    }
    return remainder;
  }

  _parseBlock(block) {
    if (!block || !block.trim()) {
      return;
    }
    let eventName = '';
    let eventId = '';
    const dataLines = [];

    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) {
        continue;
      }
      const idx = line.indexOf(':');
      const field = idx >= 0 ? line.slice(0, idx) : line;
      let val = idx >= 0 ? line.slice(idx + 1) : '';
      if (val.startsWith(' ')) {
        val = val.slice(1);
      }
      if (field === 'event') {
        eventName = val;
      } else if (field === 'id') {
        eventId = val;
      } else if (field === 'data') {
        dataLines.push(val);
      }
    }

    if (eventId) {
      this.lastEventId = eventId;
    }
    if (dataLines.length === 0) {
      return;
    }

    const raw = dataLines.join('\n');
    let parsed = raw;
    try {
      parsed = JSON.parse(raw);
    } catch (_) {
      // Keep raw string payload.
    }

    let type = eventName || 'message';
    let payload = parsed;
    if (parsed && typeof parsed === 'object' && typeof parsed.type === 'string' && 'payload' in parsed) {
      type = eventName && eventName !== 'message' ? eventName : parsed.type;
      payload = parsed.payload;
      if (parsed.id && !this.lastEventId) {
        this.lastEventId = String(parsed.id);
      }
    }

    if (this.onEvent) {
      this.onEvent({ id: eventId, type, payload, raw: parsed });
    }
  }
}
