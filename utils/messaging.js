import { MESSAGE_TYPES } from './constants.js';
import { getRuntimeLastErrorMessage } from './helpers.js';

const VALID_MESSAGE_TYPE_SET = new Set(Object.values(MESSAGE_TYPES));

/**
 * Validates that a runtime message comes from this extension's own trusted context
 * and has a known message type and plain object payload.
 */
export function validateRuntimeMessage(message, sender) {
  if (typeof chrome !== 'undefined' && chrome.runtime && sender) {
    if (sender.id !== chrome.runtime.id) {
      return { valid: false, reason: 'Untrusted sender extension ID.' };
    }
    // Reject messages originating from content scripts or external web pages
    if (sender.url && !sender.url.startsWith(chrome.runtime.getURL(''))) {
      return { valid: false, reason: 'Untrusted sender origin.' };
    }
  }

  if (!message || typeof message !== 'object' || Array.isArray(message)) {
    return { valid: false, reason: 'Malformed message envelope.' };
  }

  if (typeof message.type !== 'string' || !VALID_MESSAGE_TYPE_SET.has(message.type)) {
    return { valid: false, reason: 'Unknown message type.' };
  }

  if ('payload' in message && message.payload !== undefined && (typeof message.payload !== 'object' || message.payload === null || Array.isArray(message.payload))) {
    return { valid: false, reason: 'Message payload must be an object.' };
  }

  return { valid: true };
}

/**
 * Sends a typed runtime message from trusted UI pages to the background service worker.
 */
export async function sendMessage(type, payload = {}) {
  if (!VALID_MESSAGE_TYPE_SET.has(type)) {
    throw new Error(`Unsupported message type: ${type}`);
  }

  try {
    const response = await chrome.runtime.sendMessage({ type, payload });
    const lastErr = getRuntimeLastErrorMessage();
    if (lastErr) {
      return { ok: false, error: { code: 'RUNTIME_ERROR', message: lastErr } };
    }
    if (!response || typeof response !== 'object') {
      return { ok: false, error: { code: 'EMPTY_RESPONSE', message: 'No response from background service.' } };
    }
    return response;
  } catch (error) {
    return {
      ok: false,
      error: {
        code: 'MESSAGING_FAILED',
        message: error instanceof Error ? error.message : 'Unable to reach extension background service.'
      }
    };
  }
}
