import { auth } from './firebase.js';

export function formatMoney(cents, currency = 'USD') {
  const value = (Number(cents) || 0) / 100;
  if (currency === 'IQD') {
    return `${value.toLocaleString('en-US', {
      minimumFractionDigits: 0,
      maximumFractionDigits: 0,
    })} IQD`;
  }
  if (currency === 'EUR') {
    return `€${value.toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
  }
  const abs = Math.abs(value).toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
  return value < 0 ? `-$${abs}` : `$${abs}`;
}

export function parseDollarsToCents(input) {
  const cleaned = String(input || '').replace(/[$,\s]/g, '');
  if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) return null;
  const cents = Math.round(Number(cleaned) * 100);
  return Number.isSafeInteger(cents) && cents > 0 ? cents : null;
}

export function maskAccountNumber(accountNumber) {
  if (!accountNumber) return '•••• ••••';
  const last4 = accountNumber.slice(-4);
  return `•••• ${last4}`;
}

export function formatDateTime(isoString) {
  if (!isoString) return '';
  try {
    return new Date(isoString).toLocaleString('en-US', {
      dateStyle: 'medium',
      timeStyle: 'short',
    });
  } catch {
    return isoString;
  }
}

export function createIdempotencyKey(prefix = 'op') {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

async function apiFetch(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };

  if (options.authenticated !== false) {
    const user = auth.currentUser;
    if (!user) {
      throw new Error('You have been signed out. Please log in again.');
    }
    const token = await user.getIdToken();
    headers.Authorization = `Bearer ${token}`;
  }

  if (options.idempotencyKey) {
    headers['X-Idempotency-Key'] = options.idempotencyKey;
  }
  if (options.mfaCode) {
    headers['X-MFA-Code'] = String(options.mfaCode).trim();
  }

  const res = await fetch(`/api${path}`, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(
      data?.message || 'Something went wrong and no changes were made. Your balance is unchanged.'
    );
    err.code = data?.error || 'REQUEST_FAILED';
    err.status = res.status;
    if (data?.lockedUntil) err.lockedUntil = data.lockedUntil;
    throw err;
  }
  return data;
}

export const bankingApi = {
  getFxRates: () => apiFetch('/fx/rates', { authenticated: false }),
  getMetalPrices: () => apiFetch('/metals/prices', { authenticated: false }),

  // Security, 2FA & Session lifecycle
  getSecurityStatus: () => apiFetch('/security/status'),
  startMfaEnrollment: () => apiFetch('/security/mfa/enroll/start', { method: 'POST', body: {} }),
  confirmMfaEnrollment: (code) =>
    apiFetch('/security/mfa/enroll/confirm', { method: 'POST', body: { code } }),
  verifyMfa: (code, isStepUp = false) =>
    apiFetch('/security/mfa/verify', { method: 'POST', body: { code, isStepUp } }),
  sendHeartbeat: () => apiFetch('/security/heartbeat', { method: 'POST', body: {} }),
  revokeSession: () => apiFetch('/security/logout', { method: 'POST', body: {} }),

  getAccountDetails: (accountId) => apiFetch(`/accounts/${encodeURIComponent(accountId)}`),

  createAccount: (payload) =>
    apiFetch('/accounts', {
      method: 'POST',
      body: payload,
    }),

  deposit: (payload, idempotencyKey) =>
    apiFetch('/transactions/deposit', {
      method: 'POST',
      body: payload,
      idempotencyKey,
    }),

  withdraw: (payload, idempotencyKey, mfaCode = '') =>
    apiFetch('/transactions/withdraw', {
      method: 'POST',
      body: payload,
      idempotencyKey,
      mfaCode,
    }),

  transfer: (payload, idempotencyKey, mfaCode = '') =>
    apiFetch('/transactions/transfer', {
      method: 'POST',
      body: payload,
      idempotencyKey,
      mfaCode,
    }),

  createFxQuote: (payload) =>
    apiFetch('/fx/quotes', {
      method: 'POST',
      body: payload,
    }),

  confirmFxQuote: (quoteId, idempotencyKey, mfaCode = '') =>
    apiFetch(`/fx/quotes/${encodeURIComponent(quoteId)}/confirm`, {
      method: 'POST',
      body: {},
      idempotencyKey,
      mfaCode,
    }),

  simulateMetalTrade: (payload, idempotencyKey) =>
    apiFetch('/metals/simulate', {
      method: 'POST',
      body: payload,
      idempotencyKey,
    }),
};