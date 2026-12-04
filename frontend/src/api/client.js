// Thin client for the analyst console API (docs/api/openapi.yaml, v0.12.0).
// Development: base URL and key come from .env.local (see .env.example).
// Docker / AWS: the bundle is built with VITE_API_BASE_URL=/api and no key; nginx adds the key server-side.

const BASE_URL = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, '');
const API_KEY = import.meta.env.VITE_API_KEY || '';

export class ApiError extends Error {
  constructor(status, message, body) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

function newKey() {
  return globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

async function request(method, path, body, extraHeaders = {}) {
  let res;
  try {
    res = await fetch(BASE_URL + path, {
      method,
      credentials: 'include',   // the login cookie (same origin behind nginx; the dev server is another origin)
      headers: {
        ...(API_KEY ? { 'X-API-Key': API_KEY } : {}),
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...extraHeaders,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, `Can't reach the server at ${BASE_URL}. Is the backend running?`);
  }
  const text = await res.text();
  const data = text ? safeJson(text) : null;
  if (!res.ok) {
    const detail = data?.detail;
    if (res.status === 401 && detail === 'Login required') {
      window.dispatchEvent(new Event('auth:required'));      // the session expired or was ended: show the login page
      throw new ApiError(401, 'Please sign in again.', data);
    }
    if (res.status === 403 && detail === 'Choose a new password first') {
      window.dispatchEvent(new Event('auth:changed'));       // signed in with a temporary password
    }
    const message =
      res.status === 401 && (path.startsWith('/auth/login') || path.startsWith('/auth/password')) && typeof detail === 'string' && detail !== 'Missing or wrong X-API-Key' ? detail
      : res.status === 401 ? (API_KEY ? 'The API key was rejected. Check VITE_API_KEY in .env.local.'
        : 'The API key was rejected. Check API_KEY in the server\'s .env.')
      : typeof detail === 'string' ? detail
      : data?.message || `Request failed (${res.status})`;
    throw new ApiError(res.status, message, data);
  }
  return data;
}

function safeJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

export const api = {
  /** Process the next window, or a given one. `reset` starts the replay over. */
  detect: ({ windowStart, reset } = {}) =>
    request('POST', '/detect', {
      ...(windowStart ? { window_start: windowStart } : {}),
      ...(reset ? { reset: true } : {}),
    }),
  /** Replay position, per-window stats and all incident summaries. */
  listIncidents: () => request('GET', '/incidents'),
  live: () => request('GET', '/live'),
  setLive: (body) => request('PUT', '/live', body),
  nextAttack: (kind = 'any') => request('POST', '/live/next-attack', { kind }),
  /** Full incident; the first call starts the explanation (status "generating"). */
  getIncident: (id, { refresh = false } = {}) =>
    request('GET', `/incidents/${encodeURIComponent(id)}${refresh ? '?refresh_explanation=true' : ''}`),
  /** Why the model flagged the incident's top edge (GNNExplainer); poll while status is "computing". */
  modelExplanation: (id) => request('GET', `/incidents/${encodeURIComponent(id)}/model-explanation`),
  /** The 5-minute window graph around the incident's source (default: its latest window). */
  incidentGraph: (id, windowStart) =>
    request('GET', `/incidents/${encodeURIComponent(id)}/graph${windowStart ? `?window_start=${encodeURIComponent(windowStart)}` : ''}`),
  /** Status, technique override, note, mitigations applied. */
  /** One key per edit: if the request is retried, the backend records the edit once. */
  updateIncident: (id, update) =>
    request('PATCH', `/incidents/${encodeURIComponent(id)}`, update, { 'Idempotency-Key': newKey() }),
  /** The incident's follow-up conversation. */
  finalReport: (id) => request('GET', `/incidents/${encodeURIComponent(id)}/final-report`),
  rewriteFinalReport: (id) => request('POST', `/incidents/${encodeURIComponent(id)}/final-report`),
  incidentChat: (id) => request('GET', `/incidents/${encodeURIComponent(id)}/chat`),
  /** Ask a follow-up question; returns the whole conversation with the answer at the end (a few seconds). */
  askIncidentChat: (id, message) => request('POST', `/incidents/${encodeURIComponent(id)}/chat`, { message }),
  clearIncidentChat: (id) => request('DELETE', `/incidents/${encodeURIComponent(id)}/chat`),
  metrics: () => request('GET', '/metrics'),
  /** Live models (GraphSAGE, HGT) and offline ones (LLMs). */
  models: () => request('GET', '/models'),
  /** Switch the live model; the backend restarts the replay. */
  setModel: (id) => request('POST', '/models/active', { model: id }),
  /** Every ATT&CK technique with the chunks the RAG pipeline can cite. */
  /** Login (only when the server sets CONSOLE_USERS). */
  me: () => request('GET', '/auth/me'),
  login: (username, password) => request('POST', '/auth/login', { username, password }),
  logout: () => request('POST', '/auth/logout'),
  changePassword: (current_password, new_password) => request('POST', '/auth/password', { current_password, new_password }),
  /** Console accounts (admins). A new or reset account comes back with a temporary password, once. */
  users: () => request('GET', '/users'),
  createUser: (name, role) => request('POST', '/users', { name, role }),
  resetUserPassword: (name) => request('POST', `/users/${encodeURIComponent(name)}/reset-password`),
  updateUser: (name, change) => request('PATCH', `/users/${encodeURIComponent(name)}`, change),
  deleteUser: (name) => request('DELETE', `/users/${encodeURIComponent(name)}`),
  /** Saved reports (snapshots). */
  reports: () => request('GET', '/reports'),
  report: (id) => request('GET', `/reports/${encodeURIComponent(id)}`),
  createReport: (body) => request('POST', '/reports', body),
  /** Your alert threshold (My account): each analyst has their own. */
  settings: () => request('GET', '/settings'),
  saveSettings: (changes) => request('PUT', '/settings', changes),
  knowledgeBase: () => request('GET', '/knowledge-base'),
  knowledgeTechnique: (id, limit = 20) => request('GET', `/knowledge-base/${encodeURIComponent(id)}?limit=${limit}`),
  documents: () => request('GET', '/knowledge-base/documents'),
  addDocument: (body) => request('POST', '/knowledge-base/documents', body),
  deleteDocument: (id) => request('DELETE', `/knowledge-base/documents/${encodeURIComponent(id)}`),
  syncKnowledge: () => request('POST', '/knowledge-base/sync'),
  graphNodes: (type, q = '', limit = 300) => request('GET', `/knowledge-base/graph/nodes?type=${encodeURIComponent(type)}&q=${encodeURIComponent(q)}&limit=${limit}`),
  graphNode: (id) => request('GET', `/knowledge-base/graph/nodes/${encodeURIComponent(id)}`),
  knowledgeGraph: (id) => request('GET', `/knowledge-base/${encodeURIComponent(id)}/graph`),
  health: () => request('GET', '/health'),
  /** System status card (admins): each part of the system and whether it is working. */
  system: () => request('GET', '/system'),
};

export const apiBaseUrl = BASE_URL;
