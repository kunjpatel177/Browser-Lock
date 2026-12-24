/**
 * Generates a unique identifier using crypto.randomUUID when available,
 * with a crypto.getRandomValues fallback.
 */
export function generateId() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function formatTimestamp(ts) {
  if (!ts || !Number.isFinite(ts)) return '—';
  return new Date(ts).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

export function formatDurationSeconds(totalSeconds) {
  const secs = Math.max(0, Math.ceil(totalSeconds));
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  if (mins === 0) return `${rem}s`;
  if (rem === 0) return `${mins}m`;
  return `${mins}m ${rem}s`;
}

export function formatInactivityMinutes(minutes) {
  const val = Number(minutes);
  if (!Number.isFinite(val) || val <= 0) return 'Disabled';
  if (val < 1) return `${Math.round(val * 60)} seconds`;
  if (val === 1) return '1 minute';
  return `${val} minutes`;
}

export function escapeCsvCell(value) {
  const str = String(value ?? '');
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Wraps chrome callback APIs or catches chrome.runtime.lastError cleanly.
 */
export function getRuntimeLastErrorMessage() {
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.lastError) {
    return chrome.runtime.lastError.message || 'Unknown Chrome runtime error';
  }
  return null;
}

/**
 * Creates a serialized async mutex so critical operations (lock, unlock, auth updates)
 * never interleave or race with each other.
 */
export function createAsyncQueue() {
  let tail = Promise.resolve();
  return function enqueue(task) {
    const run = tail.then(() => task());
    // Ensure queue recovers even if a task throws
    tail = run.catch(() => {});
    return run;
  };
}

export function safeJsonParse(raw) {
  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch (error) {
    return { ok: false, error };
  }
}

export function getExtensionUrl(path) {
  if (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.getURL === 'function') {
    return chrome.runtime.getURL(path);
  }
  return path;
}

/**
 * Resolves a localized message string via chrome.i18n when available.
 */
export function t(key, fallback = '') {
  try {
    if (typeof chrome !== 'undefined' && chrome.i18n && typeof chrome.i18n.getMessage === 'function') {
      const msg = chrome.i18n.getMessage(key);
      if (msg) return msg;
    }
  } catch {
    // Fallback to English literal
  }
  return fallback || key;
}
