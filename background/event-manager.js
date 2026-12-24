import {
  ALARMS,
  AUTH_STATES,
  LOCK_REASONS,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { logSafeError } from '../utils/error-handler.js';
import { getAuthSnapshot } from '../services/auth.service.js';
import { getActiveBrowserScheduleKey, getSchedules } from '../services/schedule.service.js';
import { getSecuritySettings } from '../services/settings.service.js';
import { sessionGet, sessionSet } from '../services/storage.service.js';
import {
  pruneExpiredWebsiteAuthorizations,
  syncDeclarativeNetRequestRules
} from '../services/website.service.js';
import {
  clearGraceLockTimer,
  getSessionState,
  recordBrowserActivity,
  updateActionBadge
} from './session-manager.js';
import {
  lockBrowser,
  scheduleCooldownAlarmIfNeeded,
  scheduleWebsiteExpiryAlarm
} from './lock-manager.js';

export async function syncAutomationTimers() {
  try {
    const [snapshot, security, schedules, session] = await Promise.all([
      getAuthSnapshot(),
      getSecuritySettings(),
      getSchedules(),
      getSessionState()
    ]);

    const graceActive = session.graceExpiresAt > Date.now();
    await updateActionBadge(snapshot.effectiveState, graceActive);
    await scheduleCooldownAlarmIfNeeded(snapshot.cooldownUntil);

    if (typeof chrome !== 'undefined' && chrome.idle && typeof chrome.idle.setDetectionInterval === 'function') {
      const intervalSeconds =
        security.autoLockEnabled && security.inactivityTimeoutMinutes > 0
          ? Math.max(15, Math.min(4 * 3600, Math.round(security.inactivityTimeoutMinutes * 60)))
          : 60;
      chrome.idle.setDetectionInterval(intervalSeconds);
    }

    if (typeof chrome !== 'undefined' && chrome.alarms) {
      if (
        snapshot.effectiveState === AUTH_STATES.UNLOCKED &&
        security.autoLockEnabled &&
        security.inactivityTimeoutMinutes > 0
      ) {
        const periodMinutes = Math.max(0.5, Math.min(5, security.inactivityTimeoutMinutes / 2));
        await chrome.alarms.create(ALARMS.INACTIVITY_CHECK, {
          delayInMinutes: Math.max(0.5, security.inactivityTimeoutMinutes),
          periodInMinutes: periodMinutes
        });
      } else {
        await chrome.alarms.clear(ALARMS.INACTIVITY_CHECK).catch(() => {});
      }

      if (schedules.browserScheduleEnabled || schedules.websiteScheduleEnabled) {
        await chrome.alarms.create(ALARMS.SCHEDULE_CHECK, {
          delayInMinutes: 1,
          periodInMinutes: 1
        });
      } else {
        await chrome.alarms.clear(ALARMS.SCHEDULE_CHECK).catch(() => {});
      }
    }
  } catch (error) {
    logSafeError('syncAutomationTimers', error);
  }
}

async function triggerInactivityWithGrace(reason, security) {
  const graceSeconds = Number(security.autoLockGraceSeconds) || 0;
  if (graceSeconds <= 0) {
    await lockBrowser(reason, syncAutomationTimers);
    return;
  }

  const session = await getSessionState();
  if (session.graceExpiresAt > Date.now()) {
    return;
  }

  const expiresAt = Date.now() + graceSeconds * 1000;
  await sessionSet({ [SESSION_STORAGE_KEYS.GRACE_EXPIRES_AT]: expiresAt });
  await updateActionBadge(AUTH_STATES.UNLOCKED, true);
  if (typeof chrome !== 'undefined' && chrome.alarms) {
    await chrome.alarms.create(ALARMS.GRACE_LOCK, { when: expiresAt });
  }
}

export async function handleAlarm(alarm) {
  if (!alarm || !alarm.name) return;

  if (alarm.name === ALARMS.GRACE_LOCK) {
    const snapshot = await getAuthSnapshot();
    const session = await getSessionState();
    if (snapshot.effectiveState === AUTH_STATES.UNLOCKED && session.graceExpiresAt > 0) {
      await lockBrowser(LOCK_REASONS.INACTIVITY, syncAutomationTimers);
    } else {
      await clearGraceLockTimer();
    }
    return;
  }

  if (alarm.name === ALARMS.INACTIVITY_CHECK) {
    const snapshot = await getAuthSnapshot();
    if (snapshot.effectiveState !== AUTH_STATES.UNLOCKED) return;

    const security = await getSecuritySettings();
    if (!security.autoLockEnabled || security.inactivityTimeoutMinutes <= 0) return;

    const session = await getSessionState();
    const elapsedMs = Date.now() - session.lastBrowserActivityAt;
    const timeoutMs = security.inactivityTimeoutMinutes * 60 * 1000;

    if (elapsedMs >= timeoutMs) {
      await triggerInactivityWithGrace(LOCK_REASONS.BROWSER_INACTIVITY, security);
    }
    return;
  }

  if (alarm.name === ALARMS.SCHEDULE_CHECK) {
    const [snapshot, schedules, session] = await Promise.all([
      getAuthSnapshot(),
      getSchedules(),
      getSessionState()
    ]);

    if (!snapshot.setupCompleted) return;

    if (snapshot.effectiveState === AUTH_STATES.UNLOCKED) {
      await syncDeclarativeNetRequestRules(false);
    }

    const activeKey = getActiveBrowserScheduleKey(schedules);
    if (
      activeKey &&
      snapshot.effectiveState === AUTH_STATES.UNLOCKED &&
      session.lastScheduleTriggerKey !== activeKey
    ) {
      await sessionSet({ [SESSION_STORAGE_KEYS.LAST_SCHEDULE_TRIGGER_KEY]: activeKey });
      await lockBrowser(LOCK_REASONS.SCHEDULE, syncAutomationTimers);
    }
    return;
  }

  if (alarm.name === ALARMS.COOLDOWN_END) {
    const snapshot = await getAuthSnapshot();
    await updateActionBadge(snapshot.effectiveState);
    return;
  }

  if (alarm.name === ALARMS.WEBSITE_AUTH_EXPIRY) {
    const remaining = await pruneExpiredWebsiteAuthorizations();
    const snapshot = await getAuthSnapshot();
    await syncDeclarativeNetRequestRules(snapshot.effectiveState !== AUTH_STATES.UNLOCKED);
    await scheduleWebsiteExpiryAlarm(remaining);
  }
}

export async function handleIdleStateChanged(newState) {
  const snapshot = await getAuthSnapshot();
  if (!snapshot.setupCompleted) return;

  const security = await getSecuritySettings();

  if (newState === 'locked') {
    if (security.lockOnOsLock && snapshot.effectiveState === AUTH_STATES.UNLOCKED) {
      await lockBrowser(LOCK_REASONS.SYSTEM_LOCK, syncAutomationTimers);
    }
    return;
  }

  if (newState === 'idle') {
    if (
      security.autoLockEnabled &&
      security.inactivityTimeoutMinutes > 0 &&
      snapshot.effectiveState === AUTH_STATES.UNLOCKED
    ) {
      await triggerInactivityWithGrace(LOCK_REASONS.INACTIVITY, security);
    }
  }
}

export async function handleWindowFocusChanged(windowId) {
  if (windowId !== chrome.windows.WINDOW_ID_NONE) {
    await recordBrowserActivity();
    return;
  }

  const snapshot = await getAuthSnapshot();
  if (snapshot.effectiveState !== AUTH_STATES.UNLOCKED) return;

  const security = await getSecuritySettings();
  if (!security.lockOnFocusLoss) return;

  // Do not interrupt an active Windows Hello / WebAuthn OS dialog during enrollment
  const chData = await sessionGet([SESSION_STORAGE_KEYS.WEBAUTHN_CHALLENGE]).catch(() => ({}));
  const pendingCh = chData[SESSION_STORAGE_KEYS.WEBAUTHN_CHALLENGE];
  if (pendingCh && pendingCh.expiresAt > Date.now()) {
    return;
  }

  try {
    const windows = await chrome.windows.getAll({ populate: false });
    const anyFocused = windows.some((w) => w.focused);
    if (!anyFocused) {
      await lockBrowser(LOCK_REASONS.FOCUS_LOSS, syncAutomationTimers);
    }
  } catch (error) {
    logSafeError('handleWindowFocusChanged', error);
  }
}

export async function handleInstalled(details) {
  if (!details) return;
  if (details.reason === 'install') {
    try {
      await chrome.tabs.create({ url: chrome.runtime.getURL('setup/setup.html'), active: true });
    } catch (error) {
      logSafeError('openSetupOnInstall', error);
    }
  }
}
