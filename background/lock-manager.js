import {
  ACTIVITY_EVENT_TYPES,
  ACTIVITY_STATUS,
  ALARMS,
  AUTH_STATES,
  LOCK_REASONS,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { createAsyncQueue } from '../utils/helpers.js';
import { logActivity } from '../services/activity.service.js';
import {
  getAuthSnapshot,
  resetBruteForceStateOnVerifiedUnlock,
  verifyMasterPassword,
  verifyQuickPin
} from '../services/auth.service.js';
import { getSecuritySettings } from '../services/settings.service.js';
import { sessionSet } from '../services/storage.service.js';
import { verifyWebAuthnAssertion } from '../services/webauthn.service.js';
import {
  clearWebsiteAuthorizations,
  getProtectedWebsites,
  grantWebsiteAuthorization,
  syncDeclarativeNetRequestRules
} from '../services/website.service.js';
import {
  clearGraceLockTimer,
  getSessionState,
  markStartupHandled,
  setLockedSession,
  setOperationInProgress,
  setUnlockedSession,
  updateActionBadge
} from './session-manager.js';
import {
  consumePendingWebsiteForTab,
  getLockWindowId,
  getPendingWebsiteForTab,
  getSingleLockedTab,
  lockAllSupportedTabs,
  lockSingleTab,
  minimizeWindowsAndOpenLockWindow,
  navigateTabToUrl,
  restoreLockedTabs,
  restoreWindowsAndCloseLockWindow,
  unlockSingleTab
} from './tab-manager.js';

const lockQueue = createAsyncQueue();

function mapReasonToActivityEvent(reason) {
  switch (reason) {
    case LOCK_REASONS.MANUAL:
    case LOCK_REASONS.SHORTCUT:
      return ACTIVITY_EVENT_TYPES.MANUAL_LOCK;
    case LOCK_REASONS.PANIC:
      return ACTIVITY_EVENT_TYPES.PANIC_LOCK;
    case LOCK_REASONS.STARTUP:
      return ACTIVITY_EVENT_TYPES.STARTUP_LOCK;
    case LOCK_REASONS.INACTIVITY:
    case LOCK_REASONS.BROWSER_INACTIVITY:
      return ACTIVITY_EVENT_TYPES.INACTIVITY_LOCK;
    case LOCK_REASONS.SYSTEM_LOCK:
      return ACTIVITY_EVENT_TYPES.SYSTEM_LOCK;
    case LOCK_REASONS.SCHEDULE:
      return ACTIVITY_EVENT_TYPES.SCHEDULE_LOCK;
    default:
      return ACTIVITY_EVENT_TYPES.AUTO_LOCK;
  }
}

function describeLockReason(reason) {
  switch (reason) {
    case LOCK_REASONS.MANUAL:
      return 'Browser locked manually by user.';
    case LOCK_REASONS.PANIC:
      return 'Panic lock executed: temporary website access revoked and browser locked.';
    case LOCK_REASONS.SHORTCUT:
      return 'Browser locked via keyboard shortcut.';
    case LOCK_REASONS.STARTUP:
      return 'Browser locked automatically on startup.';
    case LOCK_REASONS.INACTIVITY:
      return 'Browser locked automatically due to system inactivity.';
    case LOCK_REASONS.BROWSER_INACTIVITY:
      return 'Browser locked automatically due to browser inactivity.';
    case LOCK_REASONS.SYSTEM_LOCK:
      return 'Browser locked automatically on operating system lock.';
    case LOCK_REASONS.FOCUS_LOSS:
      return 'Browser locked automatically when window lost focus.';
    case LOCK_REASONS.SCHEDULE:
      return 'Browser locked automatically by configured schedule.';
    default:
      return 'Browser locked automatically.';
  }
}

export async function scheduleCooldownAlarmIfNeeded(cooldownUntil) {
  if (typeof chrome === 'undefined' || !chrome.alarms) return;
  if (typeof cooldownUntil === 'number' && cooldownUntil > Date.now()) {
    await chrome.alarms.create(ALARMS.COOLDOWN_END, { when: cooldownUntil });
  } else {
    await chrome.alarms.clear(ALARMS.COOLDOWN_END).catch(() => {});
  }
}

export async function scheduleWebsiteExpiryAlarm(authorizations) {
  if (typeof chrome === 'undefined' || !chrome.alarms) return;
  const now = Date.now();
  const futureTimes = Object.values(authorizations || {}).filter(
    (ts) => typeof ts === 'number' && ts > now
  );
  if (futureTimes.length === 0) {
    await chrome.alarms.clear(ALARMS.WEBSITE_AUTH_EXPIRY).catch(() => {});
    return;
  }
  const earliest = Math.min(...futureTimes);
  await chrome.alarms.create(ALARMS.WEBSITE_AUTH_EXPIRY, { when: earliest });
}

async function verifyCredentialByMethod(method, payload, context) {
  if (method === 'pin') {
    const res = await verifyQuickPin(payload.pin, { context });
    return {
      verified: res.verified,
      remainingAttempts: res.pinRemainingAttempts,
      pinLockedOut: res.pinLockedOut,
      cooldownUntil: 0,
      cooldownSeconds: 0
    };
  }
  if (method === 'webauthn') {
    await verifyWebAuthnAssertion(payload.assertion);
    await resetBruteForceStateOnVerifiedUnlock();
    return { verified: true, remainingAttempts: 0, cooldownUntil: 0, cooldownSeconds: 0 };
  }
  return verifyMasterPassword(payload.password, { context });
}

async function finalizeBrowserUnlock(methodLabel, onAfterTransition) {
  await setOperationInProgress(true);
  try {
    await clearGraceLockTimer();
    await setUnlockedSession();
    await scheduleCooldownAlarmIfNeeded(0);

    const security = await getSecuritySettings();
    await restoreLockedTabs(security.restoreTabsOnUnlock);
    await restoreWindowsAndCloseLockWindow();
    await syncDeclarativeNetRequestRules(false);

    const nextSnap = await getAuthSnapshot();
    await updateActionBadge(nextSnap.effectiveState);

    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.UNLOCK_SUCCESS,
      status: ACTIVITY_STATUS.SUCCESS,
      description: `Browser unlocked via ${methodLabel}.`
    });

    if (typeof onAfterTransition === 'function') {
      await onAfterTransition();
    }

    return { unlocked: true };
  } finally {
    await setOperationInProgress(false);
  }
}

export function lockBrowser(reason = LOCK_REASONS.MANUAL, onAfterTransition = null) {
  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      await updateActionBadge(AUTH_STATES.UNCONFIGURED);
      return { locked: false, reason: 'unconfigured' };
    }

    const alreadyLocked = snapshot.lockState === AUTH_STATES.LOCKED;
    await setOperationInProgress(true);

    try {
      await clearGraceLockTimer();
      const security = await getSecuritySettings();
      await setLockedSession(reason);
      await syncDeclarativeNetRequestRules(true);
      await lockAllSupportedTabs(!security.dedicatedLockWindow);
      if (security.dedicatedLockWindow) {
        await minimizeWindowsAndOpenLockWindow();
      }

      const updatedSnapshot = await getAuthSnapshot();
      await updateActionBadge(updatedSnapshot.effectiveState);

      if (!alreadyLocked) {
        await logActivity({
          eventType: mapReasonToActivityEvent(reason),
          status: reason === LOCK_REASONS.PANIC ? ACTIVITY_STATUS.WARNING : ACTIVITY_STATUS.INFO,
          description: describeLockReason(reason)
        });
      }

      if (typeof onAfterTransition === 'function') {
        await onAfterTransition();
      }

      return { locked: true, alreadyLocked };
    } finally {
      await setOperationInProgress(false);
    }
  });
}

export function panicLock(onAfterTransition = null) {
  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      return { locked: false, reason: 'unconfigured' };
    }

    await setOperationInProgress(true);
    try {
      await clearGraceLockTimer();
      await clearWebsiteAuthorizations();
      await sessionSet({
        [SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS]: {},
        [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: 0
      });

      const security = await getSecuritySettings();
      await setLockedSession(LOCK_REASONS.PANIC);
      await syncDeclarativeNetRequestRules(true);
      await lockAllSupportedTabs(!security.dedicatedLockWindow);
      if (security.dedicatedLockWindow) {
        await minimizeWindowsAndOpenLockWindow();
      }

      const updatedSnapshot = await getAuthSnapshot();
      await updateActionBadge(updatedSnapshot.effectiveState);

      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.PANIC_LOCK,
        status: ACTIVITY_STATUS.WARNING,
        description: describeLockReason(LOCK_REASONS.PANIC)
      });

      if (typeof onAfterTransition === 'function') {
        await onAfterTransition();
      }

      return { locked: true };
    } finally {
      await setOperationInProgress(false);
    }
  });
}

export function lockCurrentTab(tabId) {
  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'Complete setup first.');
    }
    if (snapshot.effectiveState !== AUTH_STATES.UNLOCKED) {
      return { locked: false };
    }
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (!tab) {
      throw new AppError(ERROR_CODES.NOT_FOUND, 'Active tab not found.');
    }
    const locked = await lockSingleTab(tab);
    if (!locked) {
      throw new AppError(
        ERROR_CODES.VALIDATION_ERROR,
        'Only supported http/https tabs can be individually locked.'
      );
    }
    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.MANUAL_LOCK,
      status: ACTIVITY_STATUS.INFO,
      description: 'Single tab locked manually.'
    });
    return { locked: true };
  });
}

export function unlockBrowser(password, onAfterTransition = null) {
  return unlockBrowserByMethod('password', { password }, onAfterTransition);
}

export function unlockBrowserByMethod(method, payload, onAfterTransition = null) {
  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'BrowseGuard setup is not configured.');
    }

    const verification = await verifyCredentialByMethod(method, payload, 'browser unlock');

    if (!verification.verified) {
      if (verification.cooldownUntil > Date.now()) {
        await scheduleCooldownAlarmIfNeeded(verification.cooldownUntil);
      }
      const nextSnap = await getAuthSnapshot();
      await updateActionBadge(nextSnap.effectiveState);
      return {
        unlocked: false,
        remainingAttempts: verification.remainingAttempts,
        pinLockedOut: Boolean(verification.pinLockedOut),
        cooldownUntil: verification.cooldownUntil,
        cooldownSeconds: verification.cooldownSeconds
      };
    }

    const label =
      method === 'pin' ? 'Quick PIN' : method === 'webauthn' ? 'Passkey / Biometrics' : 'master password';
    return finalizeBrowserUnlock(label, onAfterTransition);
  });
}

export function unlockProtectedWebsite(tabId, passwordOrMethod, maybePayload = null) {
  const method = maybePayload ? passwordOrMethod : 'password';
  const payload = maybePayload || { password: passwordOrMethod };

  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'BrowseGuard setup is not configured.');
    }

    const verification = await verifyCredentialByMethod(method, payload, 'website access');
    if (!verification.verified) {
      if (verification.cooldownUntil > Date.now()) {
        await scheduleCooldownAlarmIfNeeded(verification.cooldownUntil);
      }
      const nextSnap = await getAuthSnapshot();
      await updateActionBadge(nextSnap.effectiveState);
      return {
        unlocked: false,
        remainingAttempts: verification.remainingAttempts,
        pinLockedOut: Boolean(verification.pinLockedOut),
        cooldownUntil: verification.cooldownUntil,
        cooldownSeconds: verification.cooldownSeconds
      };
    }

    const pending = await getPendingWebsiteForTab(tabId);
    if (!pending) {
      return { unlocked: true, restored: false };
    }

    const [security, websites] = await Promise.all([
      getSecuritySettings(),
      getProtectedWebsites()
    ]);
    const rule = websites.find((w) => w.id === pending.ruleId);
    const unlockMinutes =
      rule && Number.isInteger(rule.unlockMinutes)
        ? rule.unlockMinutes
        : security.websiteUnlockMinutes;

    const { authorizations } = await grantWebsiteAuthorization(pending.ruleId, unlockMinutes);

    await syncDeclarativeNetRequestRules(false);
    await scheduleWebsiteExpiryAlarm(authorizations);

    const consumed = await consumePendingWebsiteForTab(tabId);
    let restored = false;
    if (consumed && consumed.url) {
      restored = await navigateTabToUrl(tabId, consumed.url);
    }

    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.WEBSITE_ACCESS,
      status: ACTIVITY_STATUS.SUCCESS,
      description: `Temporary access (${unlockMinutes}m) granted for protected domain rule.`
    });

    return { unlocked: true, restored };
  });
}

export function unlockSingleTabByMethod(tabId, method, payload) {
  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'BrowseGuard setup is not configured.');
    }

    const verification = await verifyCredentialByMethod(method, payload, 'single tab unlock');
    if (!verification.verified) {
      if (verification.cooldownUntil > Date.now()) {
        await scheduleCooldownAlarmIfNeeded(verification.cooldownUntil);
      }
      return {
        unlocked: false,
        remainingAttempts: verification.remainingAttempts,
        pinLockedOut: Boolean(verification.pinLockedOut),
        cooldownUntil: verification.cooldownUntil,
        cooldownSeconds: verification.cooldownSeconds
      };
    }

    const entry = await getSingleLockedTab(tabId);
    if (!entry) {
      return { unlocked: true, restored: false };
    }
    const restored = await unlockSingleTab(tabId);
    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.UNLOCK_SUCCESS,
      status: ACTIVITY_STATUS.SUCCESS,
      description: 'Locked tab unlocked.'
    });
    return { unlocked: true, restored };
  });
}

export function handleStartupLockIfRequired(onAfterTransition = null) {
  return lockQueue(async () => {
    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted) {
      await updateActionBadge(AUTH_STATES.UNCONFIGURED);
      return;
    }

    const session = await getSessionState();
    if (session.startupHandled) {
      await updateActionBadge(snapshot.effectiveState);
      return;
    }

    await markStartupHandled();
    const security = await getSecuritySettings();

    if (security.lockOnStartup) {
      await setLockedSession(LOCK_REASONS.STARTUP);
      await syncDeclarativeNetRequestRules(true);
      await lockAllSupportedTabs(!security.dedicatedLockWindow);
      if (security.dedicatedLockWindow) {
        await minimizeWindowsAndOpenLockWindow();
      }
      const updated = await getAuthSnapshot();
      await updateActionBadge(updated.effectiveState);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.STARTUP_LOCK,
        status: ACTIVITY_STATUS.INFO,
        description: 'Browser locked automatically on startup.'
      });
    } else if (!session.isAuthenticated) {
      await setUnlockedSession();
      await syncDeclarativeNetRequestRules(false);
      await updateActionBadge(AUTH_STATES.UNLOCKED);
    }

    if (typeof onAfterTransition === 'function') {
      await onAfterTransition();
    }
  });
}

export function completeRecoveryUnlock(onAfterTransition = null) {
  return lockQueue(async () => {
    const security = await getSecuritySettings();
    await restoreLockedTabs(security.restoreTabsOnUnlock);
    await restoreWindowsAndCloseLockWindow(false);
    await syncDeclarativeNetRequestRules(false);
    const updated = await getAuthSnapshot();
    await updateActionBadge(updated.effectiveState);
    if (typeof onAfterTransition === 'function') {
      await onAfterTransition();
    }
  });
}

/**
 * Closes all remaining browser windows when the user closes the standalone
 * BrowseGuard lock window without unlocking.
 */
export function handleLockWindowClosed(closedWindowId) {
  return lockQueue(async () => {
    const lockWinId = await getLockWindowId();
    if (closedWindowId !== lockWinId) return { closedBrowser: false };

    await sessionSet({ [SESSION_STORAGE_KEYS.LOCK_WINDOW_ID]: null });

    const snapshot = await getAuthSnapshot();
    if (!snapshot.setupCompleted || snapshot.effectiveState === AUTH_STATES.UNLOCKED) {
      return { closedBrowser: false };
    }

    const session = await getSessionState();
    if (session.operationInProgress) {
      return { closedBrowser: false };
    }

    const security = await getSecuritySettings();
    if (!security.dedicatedLockWindow) {
      return { closedBrowser: false };
    }

    const remaining = await chrome.windows.getAll({ populate: false }).catch(() => []);
    if (remaining.length > 0) {
      await Promise.allSettled(
        remaining.map((win) => chrome.windows.remove(win.id))
      );
    }
    return { closedBrowser: true, closedWindowCount: remaining.length };
  });
}
