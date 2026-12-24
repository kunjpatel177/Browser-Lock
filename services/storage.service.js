import {
  AUTH_STATES,
  DEFAULT_APPEARANCE_SETTINGS,
  DEFAULT_SCHEDULES,
  DEFAULT_SECURITY_SETTINGS,
  DEFAULT_SECURITY_STATE,
  LOCAL_STORAGE_KEYS,
  SCHEMA_VERSION,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { getRuntimeLastErrorMessage } from '../utils/helpers.js';
import {
  validateAppearanceSettings,
  validateSchedules,
  validateSecuritySettings
} from '../utils/validators.js';

function getStorageApi() {
  if (typeof chrome !== 'undefined' && chrome.storage) {
    return chrome.storage;
  }
  throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Chrome storage API is unavailable.');
}

export async function configureSessionAccessLevel() {
  try {
    const storage = getStorageApi();
    if (storage.session && typeof storage.session.setAccessLevel === 'function') {
      await storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    }
  } catch {
    // Non-fatal on browsers/environments where setAccessLevel is unsupported
  }
}

export async function localGet(keys) {
  try {
    const storage = getStorageApi();
    const result = await storage.local.get(keys);
    const lastErr = getRuntimeLastErrorMessage();
    if (lastErr) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, `Failed to read local storage: ${lastErr}`);
    }
    return result || {};
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Unable to read persistent settings.', error);
  }
}

export async function localSet(items) {
  try {
    const storage = getStorageApi();
    await storage.local.set(items);
    const lastErr = getRuntimeLastErrorMessage();
    if (lastErr) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, `Failed to save local storage: ${lastErr}`);
    }
  } catch (error) {
    if (error instanceof AppError) throw error;
    const msg =
      error && typeof error.message === 'string' && error.message.toLowerCase().includes('quota')
        ? 'Extension storage quota exceeded. Try clearing old activity logs.'
        : 'Unable to save persistent settings.';
    throw new AppError(ERROR_CODES.STORAGE_ERROR, msg, error);
  }
}

export async function localRemove(keys) {
  try {
    const storage = getStorageApi();
    await storage.local.remove(keys);
    const lastErr = getRuntimeLastErrorMessage();
    if (lastErr) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, `Failed to remove local storage keys: ${lastErr}`);
    }
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Unable to update persistent storage.', error);
  }
}

export async function sessionGet(keys) {
  try {
    const storage = getStorageApi();
    if (!storage.session) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Session storage API is unavailable.');
    }
    const result = await storage.session.get(keys);
    const lastErr = getRuntimeLastErrorMessage();
    if (lastErr) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, `Failed to read session storage: ${lastErr}`);
    }
    return result || {};
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Unable to read session state.', error);
  }
}

export async function sessionSet(items) {
  try {
    const storage = getStorageApi();
    if (!storage.session) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Session storage API is unavailable.');
    }
    await storage.session.set(items);
    const lastErr = getRuntimeLastErrorMessage();
    if (lastErr) {
      throw new AppError(ERROR_CODES.STORAGE_ERROR, `Failed to save session storage: ${lastErr}`);
    }
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Unable to save session state.', error);
  }
}

export async function sessionRemove(keys) {
  try {
    const storage = getStorageApi();
    if (!storage.session) return;
    await storage.session.remove(keys);
  } catch (error) {
    throw new AppError(ERROR_CODES.STORAGE_ERROR, 'Unable to clear session keys.', error);
  }
}

export async function ensureInitializedAndMigrate() {
  await configureSessionAccessLevel();

  const existing = await localGet([
    LOCAL_STORAGE_KEYS.SCHEMA_VERSION,
    LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
    LOCAL_STORAGE_KEYS.AUTH,
    LOCAL_STORAGE_KEYS.WEBAUTHN,
    LOCAL_STORAGE_KEYS.SECURITY,
    LOCAL_STORAGE_KEYS.APPEARANCE,
    LOCAL_STORAGE_KEYS.SCHEDULES,
    LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES,
    LOCAL_STORAGE_KEYS.SECURITY_STATE,
    LOCAL_STORAGE_KEYS.ACTIVITY_LOGS
  ]);

  const updates = {};
  const storedVersion = existing[LOCAL_STORAGE_KEYS.SCHEMA_VERSION];

  if (!Number.isInteger(storedVersion) || storedVersion < SCHEMA_VERSION) {
    updates[LOCAL_STORAGE_KEYS.SCHEMA_VERSION] = SCHEMA_VERSION;
  }

  const hasValidAuth =
    existing[LOCAL_STORAGE_KEYS.AUTH] &&
    typeof existing[LOCAL_STORAGE_KEYS.AUTH].passwordHash === 'string' &&
    typeof existing[LOCAL_STORAGE_KEYS.AUTH].passwordSalt === 'string';

  if (typeof existing[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] !== 'boolean') {
    updates[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] = Boolean(hasValidAuth);
  } else if (existing[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] && !hasValidAuth) {
    updates[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] = false;
  }

  const rawSecurity = existing[LOCAL_STORAGE_KEYS.SECURITY];
  if (!rawSecurity || typeof rawSecurity !== 'object') {
    updates[LOCAL_STORAGE_KEYS.SECURITY] = { ...DEFAULT_SECURITY_SETTINGS };
  } else {
    const check = validateSecuritySettings(rawSecurity);
    const mergedSecurity = check.valid
      ? { ...DEFAULT_SECURITY_SETTINGS, ...check.value }
      : { ...DEFAULT_SECURITY_SETTINGS };
    if (!check.valid || Object.keys(mergedSecurity).length !== Object.keys(rawSecurity).length) {
      updates[LOCAL_STORAGE_KEYS.SECURITY] = mergedSecurity;
    }
  }

  const rawAppearance = existing[LOCAL_STORAGE_KEYS.APPEARANCE];
  if (!rawAppearance || typeof rawAppearance !== 'object') {
    updates[LOCAL_STORAGE_KEYS.APPEARANCE] = { ...DEFAULT_APPEARANCE_SETTINGS };
  } else {
    const check = validateAppearanceSettings(rawAppearance);
    const mergedAppearance = check.valid
      ? { ...DEFAULT_APPEARANCE_SETTINGS, ...check.value }
      : { ...DEFAULT_APPEARANCE_SETTINGS };
    if (!check.valid || Object.keys(mergedAppearance).length !== Object.keys(rawAppearance).length) {
      updates[LOCAL_STORAGE_KEYS.APPEARANCE] = mergedAppearance;
    }
  }

  const rawSchedules = existing[LOCAL_STORAGE_KEYS.SCHEDULES];
  if (!rawSchedules || typeof rawSchedules !== 'object') {
    updates[LOCAL_STORAGE_KEYS.SCHEDULES] = { ...DEFAULT_SCHEDULES };
  } else {
    const check = validateSchedules(rawSchedules);
    const mergedSchedules = check.valid
      ? { ...DEFAULT_SCHEDULES, ...check.value }
      : { ...DEFAULT_SCHEDULES };
    if (!check.valid || Object.keys(mergedSchedules).length !== Object.keys(rawSchedules).length) {
      updates[LOCAL_STORAGE_KEYS.SCHEDULES] = mergedSchedules;
    }
  }

  if (!Array.isArray(existing[LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES])) {
    updates[LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES] = [];
  }

  const rawSecState = existing[LOCAL_STORAGE_KEYS.SECURITY_STATE];
  if (
    !rawSecState ||
    typeof rawSecState !== 'object' ||
    !Number.isInteger(rawSecState.failedAttempts) ||
    !Number.isFinite(rawSecState.cooldownUntil)
  ) {
    updates[LOCAL_STORAGE_KEYS.SECURITY_STATE] = { ...DEFAULT_SECURITY_STATE };
  } else if (
    !Number.isInteger(rawSecState.pinFailedAttempts) ||
    !Number.isInteger(rawSecState.unacknowledgedFailures)
  ) {
    updates[LOCAL_STORAGE_KEYS.SECURITY_STATE] = { ...DEFAULT_SECURITY_STATE, ...rawSecState };
  }

  if (!Array.isArray(existing[LOCAL_STORAGE_KEYS.ACTIVITY_LOGS])) {
    updates[LOCAL_STORAGE_KEYS.ACTIVITY_LOGS] = [];
  }

  if (Object.keys(updates).length > 0) {
    await localSet(updates);
  }

  const sessionData = await sessionGet([
    SESSION_STORAGE_KEYS.LOCK_STATE,
    SESSION_STORAGE_KEYS.IS_AUTHENTICATED,
    SESSION_STORAGE_KEYS.LOCKED_TABS,
    SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS,
    SESSION_STORAGE_KEYS.LOCKED_WINDOWS,
    SESSION_STORAGE_KEYS.LOCK_WINDOW_ID,
    SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS,
    SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS
  ]);

  const sessionUpdates = {};
  const setupDone =
    LOCAL_STORAGE_KEYS.SETUP_COMPLETED in updates
      ? updates[LOCAL_STORAGE_KEYS.SETUP_COMPLETED]
      : existing[LOCAL_STORAGE_KEYS.SETUP_COMPLETED];

  if (!sessionData[SESSION_STORAGE_KEYS.LOCK_STATE]) {
    sessionUpdates[SESSION_STORAGE_KEYS.LOCK_STATE] = setupDone
      ? AUTH_STATES.LOCKED
      : AUTH_STATES.UNCONFIGURED;
  }
  if (typeof sessionData[SESSION_STORAGE_KEYS.IS_AUTHENTICATED] !== 'boolean') {
    sessionUpdates[SESSION_STORAGE_KEYS.IS_AUTHENTICATED] = false;
  }
  if (!sessionData[SESSION_STORAGE_KEYS.LOCKED_TABS] || typeof sessionData[SESSION_STORAGE_KEYS.LOCKED_TABS] !== 'object') {
    sessionUpdates[SESSION_STORAGE_KEYS.LOCKED_TABS] = {};
  }
  if (!sessionData[SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS] || typeof sessionData[SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS] !== 'object') {
    sessionUpdates[SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS] = {};
  }
  if (!sessionData[SESSION_STORAGE_KEYS.LOCKED_WINDOWS] || typeof sessionData[SESSION_STORAGE_KEYS.LOCKED_WINDOWS] !== 'object') {
    sessionUpdates[SESSION_STORAGE_KEYS.LOCKED_WINDOWS] = {};
  }
  if (!(SESSION_STORAGE_KEYS.LOCK_WINDOW_ID in sessionData)) {
    sessionUpdates[SESSION_STORAGE_KEYS.LOCK_WINDOW_ID] = null;
  }
  if (
    !sessionData[SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS] ||
    typeof sessionData[SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS] !== 'object'
  ) {
    sessionUpdates[SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS] = {};
  }
  if (
    !sessionData[SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS] ||
    typeof sessionData[SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS] !== 'object'
  ) {
    sessionUpdates[SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS] = {};
  }

  if (Object.keys(sessionUpdates).length > 0) {
    await sessionSet(sessionUpdates);
  }
}
