// Simple API client for FastAPI backend (local address)
const BASE_URL = process.env.REACT_APP_API_BASE || 'http://127.0.0.1:8000';

// Persist token across refresh
let authToken = null;
try {
  authToken = localStorage.getItem('authToken') || null;
} catch {
  authToken = null;
}

export function setAuthToken(token) {
  authToken = token || null;
  try {
    if (authToken) localStorage.setItem('authToken', authToken);
    else localStorage.removeItem('authToken');
  } catch { }
}
export function getAuthToken() { return authToken; }
export function clearAuthToken() { setAuthToken(null); }

const NO_AUTH_PATHS = new Set(['/login', '/register']);

// Global unauthorized handler subscribers
let unauthorizedHandler = null;
export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = typeof fn === 'function' ? fn : null;
}

async function request(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (!NO_AUTH_PATHS.has(path) && authToken) headers['Authorization'] = `Bearer ${authToken}`;
  let res;
  try {
    res = await fetch(`${BASE_URL}${path}`, { ...opts, headers });
  } catch (netErr) {
    const e = new Error('网络错误，请检查连接');
    e.cause = netErr;
    e.status = 0;
    throw e;
  }
  const ct = res.headers.get('content-type') || '';
  let data = null;
  try {
    data = ct.includes('application/json') ? await res.json() : await res.text();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const detail = data && typeof data === 'object' ? (data.detail || data.message) : (typeof data === 'string' ? data : null);
    const err = new Error(detail || `HTTP ${res.status}`);
    err.status = res.status;
    err.detail = detail || null;
    if (res.status === 401 && !NO_AUTH_PATHS.has(path)) {
      try { clearAuthToken(); } catch {}
      if (unauthorizedHandler) {
        try { unauthorizedHandler({ path, status: 401, detail: err.detail }); } catch {}
      }
    }
    throw err;
  }
  return data;
}


export function buildWsUrl(path = '/') {
  const wsBase = BASE_URL.replace(/^http/, 'ws');
  return wsBase + path;
}


export async function apiLogin(username, password) {
  const hashed = await hashPassword(password);
  return request('/login', { method: 'POST', body: JSON.stringify({ username:username, password:hashed }) });
}

export async function apiRegister(username, password, displayName) {
  const hashed = await hashPassword(password);
  return request('/register', { method: 'POST', body: JSON.stringify({ username:username, password:hashed, display_name: displayName }) });
}

export async function apiUserList() { return request('/user/list'); }
export async function apiGetUserProfile() {
  return request('/user/profile');
}

// STS：上报/获取用户签名公钥（PEM）。需要后端实现对应接口。
export async function apiSetSignPubKey(pem) {
  return request('/user/sign-pubkey', { method: 'POST', body: JSON.stringify({ pubkey:pem }) });
}

export async function apiGetSignPubKey(userId) {
  return request(`/user/sign-pubkey?user_id=${encodeURIComponent(userId)}`);
}


async function hashPassword(password) {
  const enc = new TextEncoder().encode(password);
  const buf = await crypto.subtle.digest('SHA-256', enc);
  const arr = Array.from(new Uint8Array(buf));
  return arr.map(b => b.toString(16).padStart(2, '0')).join('');
}
