import {
  ACTIVITY_EVENT_TYPES,
  ACTIVITY_STATUS,
  AUTH_STATES,
  COMMANDS,
  LOCAL_STORAGE_KEYS,
  LOCK_REASONS,
  MESSAGE_TYPES,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { AppError, ERROR_CODES, logSafeError, toSafeErrorResponse } from '../utils/error-handler.js';
import { validateRuntimeMessage } from '../utils/messaging.js';
import {
  clearActivityLogs,
  exportActivityLogs,
  getActivityLogs,
  logActivity
} from '../services/activity.service.js';
import {
  changeMasterPassword,
  completeInitialSetup,
  dismissSecurityAlert,
  getAuthSnapshot,
  regenerateRecoveryKey,
  removeQuickPin,
  resetPasswordWithRecoveryKey,
  setQuickPin,
  verifyMasterPassword
} from '../services/auth.service.js';
import { benchmarkCryptoDerive } from '../services/crypto.service.js';
import { getSchedules, updateSchedules } from '../services/schedule.service.js';
import {
  exportEncryptedSettings,
  exportNonSensitiveSettings,
  getAppearanceSettings,
  getSecuritySettings,
  importEncryptedSettings,
  importNonSensitiveSettings,
  resetSettingsToDefaults,
  updateAppearanceSettings,
  updateSecuritySettings
} from '../services/settings.service.js';
import { ensureInitializedAndMigrate, sessionSet } from '../services/storage.service.js';
import {
  getWebAuthnCredential,
  issueWebAuthnChallenge,
  registerWebAuthnCredential,
  removeWebAuthnCredential
} from '../services/webauthn.service.js';
import {
  addProtectedWebsite,
  addWebsiteCategoryPack,
  clearWebsiteAuthorizations,
  deleteProtectedWebsite,
  getProtectedWebsites,
  syncDeclarativeNetRequestRules,
  updateProtectedWebsite
} from '../services/website.service.js';
import {
  handleAlarm,
  handleIdleStateChanged,
  handleInstalled,
  handleWindowFocusChanged,
  syncAutomationTimers
} from './event-manager.js';
import {
  completeRecoveryUnlock,
  handleLockWindowClosed,
  handleStartupLockIfRequired,
  lockBrowser,
  lockCurrentTab,
  panicLock,
  unlockBrowser,
  unlockBrowserByMethod,
  unlockProtectedWebsite,
  unlockSingleTabByMethod
} from './lock-manager.js';
import {
  getSessionState,
  isSensitiveSessionValid,
  recordBrowserActivity,
  setSensitiveVerified,
  updateActionBadge
} from './session-manager.js';
import {
  enforceTabAccess,
  getLockWindowId,
  getPendingWebsiteForTab,
  getSingleLockedTab,
  handleTabRemoved,
  isAllowedWhileLockedUrl,
  lockAllSupportedTabs,
  minimizeWindowsAndOpenLockWindow,
  openOrFocusLockScreen
} from './tab-manager.js';

let initPromise = null;

function ensureReady() {
  if (!initPromise) {
    initPromise = (async () => {
      await ensureInitializedAndMigrate();
      await handleStartupLockIfRequired(syncAutomationTimers);
      await syncAutomationTimers();
      const snapshot = await getAuthSnapshot();
      await syncDeclarativeNetRequestRules(snapshot.effectiveState !== AUTH_STATES.UNLOCKED);
    })().catch((error) => {
      logSafeError('ensureReady', error);
      initPromise = null;
      throw error;
    });
  }
  return initPromise;
}

async function requireUnlockedAndSensitive(requireSensitive = false) {
  const snapshot = await getAuthSnapshot();
  if (!snapshot.setupCompleted) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'Complete initial setup first.');
  }
  if (snapshot.effectiveState !== AUTH_STATES.UNLOCKED) {
    throw new AppError(ERROR_CODES.UNAUTHORIZED, 'Browser must be unlocked to perform this action.');
  }
  if (requireSensitive) {
    const security = await getSecuritySettings();
    const valid = await isSensitiveSessionValid(security.sensitiveActionAuth);
    if (!valid) {
      throw new AppError(
        ERROR_CODES.UNAUTHORIZED,
        'Please reauthenticate with your master password for sensitive security actions.'
      );
    }
  }
}

async function getShortcutDetails() {
  try {
    const commands = await chrome.commands.getAll();
    const lockCmd = commands.find((cmd) => cmd.name === COMMANDS.LOCK_BROWSER);
    const panicCmd = commands.find((cmd) => cmd.name === COMMANDS.PANIC_LOCK);
    return {
      commandName: COMMANDS.LOCK_BROWSER,
      shortcut: lockCmd && lockCmd.shortcut ? lockCmd.shortcut : '',
      panicShortcut: panicCmd && panicCmd.shortcut ? panicCmd.shortcut : '',
      description: lockCmd ? lockCmd.description : 'Lock the browser immediately'
    };
  } catch (error) {
    logSafeError('getShortcutDetails', error);
    return {
      commandName: COMMANDS.LOCK_BROWSER,
      shortcut: '',
      panicShortcut: '',
      description: 'Lock the browser immediately'
    };
  }
}

async function checkIncognitoAllowed() {
  try {
    if (chrome.extension && typeof chrome.extension.isAllowedIncognitoAccess === 'function') {
      return await chrome.extension.isAllowedIncognitoAccess();
    }
  } catch {
    // Ignore when unavailable
  }
  return false;
}

async function buildFullStatusPayload(senderTabId = null) {
  const [
    snapshot,
    security,
    appearance,
    schedules,
    websites,
    logsResult,
    shortcutInfo,
    pendingWebsite,
    singleLockedTab,
    incognitoAllowed,
    sessionState
  ] = await Promise.all([
    getAuthSnapshot(),
    getSecuritySettings(),
    getAppearanceSettings(),
    getSchedules(),
    getProtectedWebsites(),
    getActivityLogs({ page: 1, pageSize: 5 }),
    getShortcutDetails(),
    typeof senderTabId === 'number' ? getPendingWebsiteForTab(senderTabId) : Promise.resolve(null),
    typeof senderTabId === 'number' ? getSingleLockedTab(senderTabId) : Promise.resolve(null),
    checkIncognitoAllowed(),
    getSessionState()
  ]);

  return {
    auth: snapshot,
    security,
    appearance,
    schedules,
    protectedWebsitesCount: websites.length,
    enabledWebsitesCount: websites.filter((site) => site.enabled).length,
    protectedWebsites: snapshot.effectiveState === AUTH_STATES.UNLOCKED ? websites : [],
    recentLogs: logsResult.items,
    shortcutInfo,
    incognitoAllowed,
    graceExpiresAt: sessionState.graceExpiresAt || 0,
    hasPendingWebsiteAccess: Boolean(pendingWebsite),
    hasSingleLockedTab: Boolean(singleLockedTab)
  };
}

async function handleRuntimeMessage(message, sender) {
  await ensureReady();

  const check = validateRuntimeMessage(message, sender);
  if (!check.valid) {
    throw new AppError(ERROR_CODES.INVALID_MESSAGE, check.reason);
  }

  const { type, payload = {} } = message;
  const senderTabId = sender && sender.tab ? sender.tab.id : null;

  switch (type) {
    case MESSAGE_TYPES.GET_STATUS: {
      return { ok: true, data: await buildFullStatusPayload(senderTabId) };
    }

    case MESSAGE_TYPES.GET_SHORTCUT_INFO: {
      return { ok: true, data: await getShortcutDetails() };
    }

    case MESSAGE_TYPES.COMPLETE_SETUP: {
      const result = await completeInitialSetup(payload);
      await syncAutomationTimers();
      await syncDeclarativeNetRequestRules(false);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.LOCK_BROWSER: {
      const reason = payload.reason || LOCK_REASONS.MANUAL;
      const result = await lockBrowser(reason, syncAutomationTimers);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.PANIC_LOCK: {
      const result = await panicLock(syncAutomationTimers);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.LOCK_CURRENT_TAB: {
      await requireUnlockedAndSensitive(false);
      let tabId = typeof payload.tabId === 'number' ? payload.tabId : senderTabId;
      if (typeof tabId !== 'number') {
        const activeTabs = await chrome.tabs.query({ active: true, currentWindow: true });
        tabId = activeTabs[0]?.id;
      }
      const result = await lockCurrentTab(tabId);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UNLOCK_BROWSER: {
      const result = await unlockBrowser(payload.password, syncAutomationTimers);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UNLOCK_WITH_PIN: {
      const result = await unlockBrowserByMethod('pin', { pin: payload.pin }, syncAutomationTimers);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UNLOCK_WEBAUTHN: {
      const result = await unlockBrowserByMethod(
        'webauthn',
        { assertion: payload.assertion },
        syncAutomationTimers
      );
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UNLOCK_SINGLE_TAB: {
      const targetTabId = typeof senderTabId === 'number' ? senderTabId : payload.tabId;
      const method = payload.method || 'password';
      const result = await unlockSingleTabByMethod(targetTabId, method, payload);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UNLOCK_WEBSITE: {
      const targetTabId = typeof senderTabId === 'number' ? senderTabId : payload.tabId;
      const method = payload.method || 'password';
      const result = await unlockProtectedWebsite(targetTabId, method, payload);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.GET_WEBAUTHN_CHALLENGE: {
      const challenge = await issueWebAuthnChallenge();
      const cred = await getWebAuthnCredential();
      return {
        ok: true,
        data: {
          challenge,
          credentialId: cred ? cred.credentialId : null,
          rpId: cred && cred.rpId ? cred.rpId : null,
          transports: cred && Array.isArray(cred.transports) ? cred.transports : []
        }
      };
    }

    case MESSAGE_TYPES.REGISTER_WEBAUTHN: {
      await requireUnlockedAndSensitive(true);
      const verification = await verifyMasterPassword(payload.currentPassword, {
        context: 'passkey registration'
      });
      if (!verification.verified) {
        throw new AppError(
          ERROR_CODES.INVALID_CREDENTIALS,
          `Current password is incorrect. ${verification.remainingAttempts} attempt(s) remaining.`
        );
      }
      const res = await registerWebAuthnCredential(payload);
      return { ok: true, data: res };
    }

    case MESSAGE_TYPES.REMOVE_WEBAUTHN: {
      await requireUnlockedAndSensitive(true);
      const verification = await verifyMasterPassword(payload.currentPassword, {
        context: 'passkey removal'
      });
      if (!verification.verified) {
        throw new AppError(
          ERROR_CODES.INVALID_CREDENTIALS,
          `Current password is incorrect. ${verification.remainingAttempts} attempt(s) remaining.`
        );
      }
      const res = await removeWebAuthnCredential();
      return { ok: true, data: res };
    }

    case MESSAGE_TYPES.OPEN_LOCK_SCREEN: {
      const security = await getSecuritySettings();
      const mode = payload.mode === 'website' ? 'website' : payload.mode === 'tab' ? 'tab' : 'browser';
      const tabId = await openOrFocusLockScreen(mode, security.dedicatedLockWindow);
      return { ok: true, data: { tabId } };
    }

    case MESSAGE_TYPES.VERIFY_SENSITIVE_AUTH: {
      await requireUnlockedAndSensitive(false);
      const result = await verifyMasterPassword(payload.password, {
        context: 'sensitive settings authentication'
      });
      if (result.verified) {
        await setSensitiveVerified();
      } else if (result.cooldownUntil > Date.now()) {
        await syncAutomationTimers();
      }
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.CHANGE_PASSWORD: {
      await requireUnlockedAndSensitive(false);
      const result = await changeMasterPassword(payload);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.SET_PIN: {
      await requireUnlockedAndSensitive(true);
      const result = await setQuickPin(payload);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.REMOVE_PIN: {
      await requireUnlockedAndSensitive(true);
      const result = await removeQuickPin(payload);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.RECOVER_PASSWORD: {
      const result = await resetPasswordWithRecoveryKey(payload);
      await completeRecoveryUnlock(syncAutomationTimers);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.REGENERATE_RECOVERY_KEY: {
      await requireUnlockedAndSensitive(false);
      const result = await regenerateRecoveryKey(payload.currentPassword);
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.DISMISS_SECURITY_ALERT: {
      await requireUnlockedAndSensitive(false);
      const result = await dismissSecurityAlert();
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UPDATE_SECURITY_SETTINGS: {
      await requireUnlockedAndSensitive(true);
      const updated = await updateSecuritySettings(payload);
      await syncAutomationTimers();
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: 'Security preferences were updated.'
      });
      return { ok: true, data: updated };
    }

    case MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS: {
      const snapshot = await getAuthSnapshot();
      const updated = await updateAppearanceSettings(payload);
      if (snapshot.setupCompleted) {
        await logActivity({
          eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
          status: ACTIVITY_STATUS.INFO,
          description: `Appearance settings updated (theme: ${updated.theme}).`
        });
      }
      return { ok: true, data: updated };
    }

    case MESSAGE_TYPES.UPDATE_SCHEDULES: {
      await requireUnlockedAndSensitive(true);
      const updated = await updateSchedules(payload);
      await syncAutomationTimers();
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: 'Locking schedules were updated.'
      });
      return { ok: true, data: updated };
    }

    case MESSAGE_TYPES.ADD_PROTECTED_WEBSITE: {
      await requireUnlockedAndSensitive(true);
      const added = await addProtectedWebsite(payload);
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: `Added protected website rule (${added.domain}${added.pathPrefix || ''}).`
      });
      return { ok: true, data: added };
    }

    case MESSAGE_TYPES.ADD_WEBSITE_PACK: {
      await requireUnlockedAndSensitive(true);
      const result = await addWebsiteCategoryPack(payload.packKey);
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: `Added ${result.addedCount} protected domain(s) from ${result.packLabel} pack.`
      });
      return { ok: true, data: result };
    }

    case MESSAGE_TYPES.UPDATE_PROTECTED_WEBSITE: {
      await requireUnlockedAndSensitive(true);
      const updated = await updateProtectedWebsite(payload.id, payload.updates || {});
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: `Updated protected website rule (${updated.domain}).`
      });
      return { ok: true, data: updated };
    }

    case MESSAGE_TYPES.DELETE_PROTECTED_WEBSITE: {
      await requireUnlockedAndSensitive(true);
      await deleteProtectedWebsite(payload.id);
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: 'Removed a protected website rule.'
      });
      return { ok: true, data: { deleted: true } };
    }

    case MESSAGE_TYPES.CLEAR_WEBSITE_AUTHORIZATIONS: {
      await requireUnlockedAndSensitive(true);
      await clearWebsiteAuthorizations();
      await syncDeclarativeNetRequestRules(false);
      return { ok: true, data: { cleared: true } };
    }

    case MESSAGE_TYPES.GET_ACTIVITY_LOGS: {
      await requireUnlockedAndSensitive(false);
      const logs = await getActivityLogs(payload);
      return { ok: true, data: logs };
    }

    case MESSAGE_TYPES.EXPORT_ACTIVITY_LOGS: {
      await requireUnlockedAndSensitive(true);
      const exported = await exportActivityLogs(payload.format, payload.filters);
      return { ok: true, data: exported };
    }

    case MESSAGE_TYPES.CLEAR_ACTIVITY_LOGS: {
      await requireUnlockedAndSensitive(true);
      await clearActivityLogs();
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.WARNING,
        description: 'Security activity logs were cleared by authenticated user.'
      });
      return { ok: true, data: { cleared: true } };
    }

    case MESSAGE_TYPES.EXPORT_SETTINGS: {
      await requireUnlockedAndSensitive(true);
      const exported = await exportNonSensitiveSettings();
      return { ok: true, data: exported };
    }

    case MESSAGE_TYPES.EXPORT_ENCRYPTED_SETTINGS: {
      await requireUnlockedAndSensitive(true);
      const encrypted = await exportEncryptedSettings(payload.passphrase);
      return { ok: true, data: encrypted };
    }

    case MESSAGE_TYPES.IMPORT_SETTINGS: {
      await requireUnlockedAndSensitive(true);
      const imported = await importNonSensitiveSettings(payload.config);
      await syncAutomationTimers();
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: `Imported settings backup (${imported.protectedWebsitesCount} website rule(s)).`
      });
      return { ok: true, data: imported };
    }

    case MESSAGE_TYPES.IMPORT_ENCRYPTED_SETTINGS: {
      await requireUnlockedAndSensitive(true);
      const imported = await importEncryptedSettings(payload.envelope, payload.passphrase);
      await syncAutomationTimers();
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.INFO,
        description: `Imported encrypted settings backup (${imported.protectedWebsitesCount} website rule(s)).`
      });
      return { ok: true, data: imported };
    }

    case MESSAGE_TYPES.RESET_SETTINGS: {
      await requireUnlockedAndSensitive(true);
      const reset = await resetSettingsToDefaults();
      await clearWebsiteAuthorizations();
      await syncAutomationTimers();
      await syncDeclarativeNetRequestRules(false);
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.SETTINGS_CHANGED,
        status: ACTIVITY_STATUS.WARNING,
        description: 'Extension settings were reset to defaults.'
      });
      return { ok: true, data: reset };
    }

    case MESSAGE_TYPES.GET_DIAGNOSTICS: {
      await requireUnlockedAndSensitive(false);
      let bytesInUse = null;
      try {
        if (typeof chrome.storage.local.getBytesInUse === 'function') {
          bytesInUse = await chrome.storage.local.getBytesInUse(null);
        }
      } catch {
        bytesInUse = null;
      }
      let dnrRuleCount = 0;
      try {
        if (chrome.declarativeNetRequest && typeof chrome.declarativeNetRequest.getDynamicRules === 'function') {
          dnrRuleCount = (await chrome.declarativeNetRequest.getDynamicRules()).length;
        }
      } catch {
        dnrRuleCount = 0;
      }
      const deriveMs = payload.runBenchmark ? await benchmarkCryptoDerive() : null;
      const incognitoAllowed = await checkIncognitoAllowed();
      return {
        ok: true,
        data: {
          bytesInUse,
          quotaBytes: chrome.storage.local.QUOTA_BYTES || 10485760,
          dnrRuleCount,
          incognitoAllowed,
          deriveMs
        }
      };
    }

    default:
      throw new AppError(ERROR_CODES.INVALID_MESSAGE, 'Unsupported message type.');
  }
}

// Register all listeners synchronously at top level (MV3 best practice)

chrome.runtime.onInstalled.addListener((details) => {
  ensureReady()
    .then(() => handleInstalled(details))
    .catch((error) => logSafeError('onInstalled', error));
});

chrome.runtime.onStartup.addListener(() => {
  ensureReady().catch((error) => logSafeError('onStartup', error));
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleRuntimeMessage(message, sender)
    .then((response) => sendResponse(response))
    .catch((error) => {
      logSafeError('onMessage', error);
      sendResponse(toSafeErrorResponse(error));
    });
  return true;
});

chrome.commands.onCommand.addListener((command) => {
  if (command === COMMANDS.LOCK_BROWSER) {
    ensureReady()
      .then(() => lockBrowser(LOCK_REASONS.SHORTCUT, syncAutomationTimers))
      .catch((error) => logSafeError('onCommand', error));
  } else if (command === COMMANDS.PANIC_LOCK) {
    ensureReady()
      .then(() => panicLock(syncAutomationTimers))
      .catch((error) => logSafeError('onCommandPanic', error));
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  ensureReady()
    .then(() => handleAlarm(alarm))
    .catch((error) => logSafeError('onAlarm', error));
});

chrome.idle.onStateChanged.addListener((newState) => {
  ensureReady()
    .then(() => handleIdleStateChanged(newState))
    .catch((error) => logSafeError('onIdleStateChanged', error));
});

chrome.windows.onFocusChanged.addListener((windowId) => {
  ensureReady()
    .then(() => handleWindowFocusChanged(windowId))
    .catch((error) => logSafeError('onFocusChanged', error));
});

chrome.windows.onCreated.addListener((win) => {
  ensureReady()
    .then(async () => {
      if (!win || typeof win.id !== 'number') return;
      const snapshot = await getAuthSnapshot();
      if (!snapshot.setupCompleted || snapshot.effectiveState === AUTH_STATES.UNLOCKED) return;

      const session = await getSessionState();
      if (session.operationInProgress) return;

      const lockWinId = await getLockWindowId();
      if (win.id === lockWinId) return;

      const winTabs = await chrome.tabs.query({ windowId: win.id }).catch(() => []);
      const isLockPopup =
        win.type === 'popup' &&
        winTabs.some((t) => isAllowedWhileLockedUrl(t.pendingUrl || t.url || ''));
      if (isLockPopup) return;

      const security = await getSecuritySettings();
      await lockAllSupportedTabs(!security.dedicatedLockWindow);
      if (security.dedicatedLockWindow) {
        await minimizeWindowsAndOpenLockWindow();
      }
    })
    .catch((error) => logSafeError('windows.onCreated', error));
});

chrome.windows.onRemoved.addListener((windowId) => {
  ensureReady()
    .then(() => handleLockWindowClosed(windowId))
    .catch((error) => logSafeError('windows.onRemoved', error));
});

chrome.tabs.onCreated.addListener((tab) => {
  ensureReady()
    .then(async () => {
      const snapshot = await getAuthSnapshot();
      if (!snapshot.setupCompleted) return;
      const isLocked = snapshot.effectiveState !== AUTH_STATES.UNLOCKED;
      if (!isLocked) {
        await recordBrowserActivity();
      }
      const url = tab.pendingUrl || tab.url || '';
      await enforceTabAccess({
        tabId: tab.id,
        windowId: tab.windowId,
        url,
        isBrowserLocked: isLocked
      });
    })
    .catch((error) => logSafeError('tabs.onCreated', error));
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (changeInfo.status === 'loading' ? tab?.url : '');
  if (!url) return;
  ensureReady()
    .then(async () => {
      const snapshot = await getAuthSnapshot();
      if (!snapshot.setupCompleted) return;
      const isLocked = snapshot.effectiveState !== AUTH_STATES.UNLOCKED;
      if (!isLocked) {
        await recordBrowserActivity();
      }
      await enforceTabAccess({
        tabId,
        windowId: tab?.windowId,
        url,
        isBrowserLocked: isLocked
      });
    })
    .catch((error) => logSafeError('tabs.onUpdated', error));
});

chrome.tabs.onActivated.addListener((activeInfo) => {
  ensureReady()
    .then(async () => {
      const snapshot = await getAuthSnapshot();
      if (!snapshot.setupCompleted) return;
      const isLocked = snapshot.effectiveState !== AUTH_STATES.UNLOCKED;
      if (!isLocked) {
        await recordBrowserActivity();
        return;
      }
      const tab = await chrome.tabs.get(activeInfo.tabId).catch(() => null);
      if (tab) {
        await enforceTabAccess({
          tabId: tab.id,
          windowId: tab.windowId,
          url: tab.pendingUrl || tab.url || '',
          isBrowserLocked: true
        });
      }
    })
    .catch((error) => logSafeError('tabs.onActivated', error));
});

chrome.tabs.onRemoved.addListener((tabId) => {
  ensureReady()
    .then(() => handleTabRemoved(tabId))
    .catch((error) => logSafeError('tabs.onRemoved', error));
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (!details || details.frameId !== 0) return;
  ensureReady()
    .then(async () => {
      const snapshot = await getAuthSnapshot();
      if (!snapshot.setupCompleted) return;
      const isLocked = snapshot.effectiveState !== AUTH_STATES.UNLOCKED;
      await enforceTabAccess({
        tabId: details.tabId,
        windowId: undefined,
        url: details.url,
        isBrowserLocked: isLocked
      });
    })
    .catch((error) => logSafeError('webNavigation.onBeforeNavigate', error));
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'local' && (changes[LOCAL_STORAGE_KEYS.SECURITY] || changes[LOCAL_STORAGE_KEYS.SECURITY_STATE])) {
    ensureReady()
      .then(() => getAuthSnapshot())
      .then((snapshot) => updateActionBadge(snapshot.effectiveState))
      .catch((error) => logSafeError('storage.onChanged', error));
  }
});

ensureReady().catch((error) => logSafeError('bootstrap', error));
