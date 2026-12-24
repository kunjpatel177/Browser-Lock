import {
  ALARMS,
  AUTH_STATES,
  LOCAL_STORAGE_KEYS,
  SENSITIVE_AUTH_TTL_MS,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { logSafeError } from '../utils/error-handler.js';
import { localGet, sessionGet, sessionSet } from '../services/storage.service.js';

export async function getSessionState() {
  const data = await sessionGet([
    SESSION_STORAGE_KEYS.LOCK_STATE,
    SESSION_STORAGE_KEYS.IS_AUTHENTICATED,
    SESSION_STORAGE_KEYS.AUTHENTICATED_AT,
    SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT,
    SESSION_STORAGE_KEYS.LOCK_REASON,
    SESSION_STORAGE_KEYS.STARTUP_HANDLED,
    SESSION_STORAGE_KEYS.OPERATION_IN_PROGRESS,
    SESSION_STORAGE_KEYS.GRACE_EXPIRES_AT,
    SESSION_STORAGE_KEYS.LAST_BROWSER_ACTIVITY_AT,
    SESSION_STORAGE_KEYS.LAST_SCHEDULE_TRIGGER_KEY
  ]);
  return {
    lockState: data[SESSION_STORAGE_KEYS.LOCK_STATE] || AUTH_STATES.LOCKED,
    isAuthenticated: Boolean(data[SESSION_STORAGE_KEYS.IS_AUTHENTICATED]),
    authenticatedAt: data[SESSION_STORAGE_KEYS.AUTHENTICATED_AT] || null,
    sensitiveVerifiedAt: data[SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT] || 0,
    lockReason: data[SESSION_STORAGE_KEYS.LOCK_REASON] || null,
    startupHandled: Boolean(data[SESSION_STORAGE_KEYS.STARTUP_HANDLED]),
    operationInProgress: Boolean(data[SESSION_STORAGE_KEYS.OPERATION_IN_PROGRESS]),
    graceExpiresAt: data[SESSION_STORAGE_KEYS.GRACE_EXPIRES_AT] || 0,
    lastBrowserActivityAt: data[SESSION_STORAGE_KEYS.LAST_BROWSER_ACTIVITY_AT] || Date.now(),
    lastScheduleTriggerKey: data[SESSION_STORAGE_KEYS.LAST_SCHEDULE_TRIGGER_KEY] || null
  };
}

export async function setLockedSession(reason) {
  await sessionSet({
    [SESSION_STORAGE_KEYS.LOCK_STATE]: AUTH_STATES.LOCKED,
    [SESSION_STORAGE_KEYS.IS_AUTHENTICATED]: false,
    [SESSION_STORAGE_KEYS.AUTHENTICATED_AT]: null,
    [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: 0,
    [SESSION_STORAGE_KEYS.GRACE_EXPIRES_AT]: 0,
    [SESSION_STORAGE_KEYS.LOCK_REASON]: reason || null
  });
}

export async function setUnlockedSession() {
  const now = Date.now();
  await sessionSet({
    [SESSION_STORAGE_KEYS.LOCK_STATE]: AUTH_STATES.UNLOCKED,
    [SESSION_STORAGE_KEYS.IS_AUTHENTICATED]: true,
    [SESSION_STORAGE_KEYS.AUTHENTICATED_AT]: now,
    [SESSION_STORAGE_KEYS.LOCK_REASON]: null,
    [SESSION_STORAGE_KEYS.GRACE_EXPIRES_AT]: 0,
    [SESSION_STORAGE_KEYS.LAST_BROWSER_ACTIVITY_AT]: now
  });
}

export async function setSensitiveVerified() {
  await sessionSet({
    [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: Date.now()
  });
}

export async function isSensitiveSessionValid(sensitiveActionAuthEnabled) {
  const state = await getSessionState();
  if (!state.isAuthenticated || state.lockState !== AUTH_STATES.UNLOCKED) {
    return false;
  }
  if (!sensitiveActionAuthEnabled) {
    return true;
  }
  return Date.now() - state.sensitiveVerifiedAt < SENSITIVE_AUTH_TTL_MS;
}

export async function markStartupHandled() {
  await sessionSet({ [SESSION_STORAGE_KEYS.STARTUP_HANDLED]: true });
}

export async function setOperationInProgress(inProgress) {
  await sessionSet({ [SESSION_STORAGE_KEYS.OPERATION_IN_PROGRESS]: Boolean(inProgress) });
}

export async function clearGraceLockTimer() {
  await sessionSet({ [SESSION_STORAGE_KEYS.GRACE_EXPIRES_AT]: 0 }).catch(() => {});
  if (typeof chrome !== 'undefined' && chrome.alarms) {
    await chrome.alarms.clear(ALARMS.GRACE_LOCK).catch(() => {});
  }
}

let lastActivityWriteAt = 0;

export async function recordBrowserActivity(force = false) {
  const now = Date.now();
  const session = await getSessionState().catch(() => null);
  if (session && session.graceExpiresAt > 0) {
    await clearGraceLockTimer();
    await updateActionBadge(AUTH_STATES.UNLOCKED);
  }
  if (!force && now - lastActivityWriteAt < 5000) {
    return;
  }
  lastActivityWriteAt = now;
  try {
    await sessionSet({ [SESSION_STORAGE_KEYS.LAST_BROWSER_ACTIVITY_AT]: now });
  } catch (error) {
    logSafeError('recordBrowserActivity', error);
  }
}

export async function updateActionBadge(effectiveState, graceActive = false) {
  if (typeof chrome === 'undefined' || !chrome.action) return;
  try {
    if (graceActive && effectiveState === AUTH_STATES.UNLOCKED) {
      await chrome.action.setBadgeText({ text: 'SOON' });
      await chrome.action.setBadgeBackgroundColor({ color: '#d97706' });
      await chrome.action.setTitle({ title: 'BrowseGuard — Auto-lock starting soon' });
      return;
    }

    if (effectiveState === AUTH_STATES.UNCONFIGURED) {
      await chrome.action.setBadgeText({ text: 'NEW' });
      await chrome.action.setBadgeBackgroundColor({ color: '#d97706' });
      await chrome.action.setTitle({ title: 'BrowseGuard — Setup Required' });
    } else if (effectiveState === AUTH_STATES.COOLDOWN) {
      await chrome.action.setBadgeText({ text: 'WAIT' });
      await chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
      await chrome.action.setTitle({ title: 'BrowseGuard — Temporary Lockout Active' });
    } else if (effectiveState === AUTH_STATES.LOCKED) {
      await chrome.action.setBadgeText({ text: 'LOCK' });
      await chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
      await chrome.action.setTitle({ title: 'BrowseGuard — Browser Locked' });
    } else {
      await chrome.action.setBadgeText({ text: '' });
      await chrome.action.setTitle({ title: 'BrowseGuard — Protected & Unlocked' });
    }
  } catch (error) {
    logSafeError('updateActionBadge', error);
  }
}

export async function syncStartupSessionState() {
  const localData = await localGet([
    LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
    LOCAL_STORAGE_KEYS.AUTH
  ]);
  const setupCompleted = Boolean(
    localData[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] && localData[LOCAL_STORAGE_KEYS.AUTH]
  );
  if (!setupCompleted) {
    await sessionSet({
      [SESSION_STORAGE_KEYS.LOCK_STATE]: AUTH_STATES.UNCONFIGURED,
      [SESSION_STORAGE_KEYS.IS_AUTHENTICATED]: false
    });
    return { setupCompleted: false };
  }
  return { setupCompleted: true };
}
