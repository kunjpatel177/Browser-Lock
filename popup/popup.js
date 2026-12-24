import { AUTH_STATES, EXTENSION_PAGES, LOCK_REASONS, MESSAGE_TYPES } from '../utils/constants.js';
import { formatInactivityMinutes, formatTimestamp, getExtensionUrl, t } from '../utils/helpers.js';
import { sendMessage } from '../utils/messaging.js';
import { applyAppearance, showToast, watchAppearanceChanges } from '../utils/ui-helpers.js';

const els = {
  lockBadge: document.getElementById('lock-status-badge'),
  tamperAlert: document.getElementById('tamper-alert'),
  tamperAlertText: document.getElementById('tamper-alert-text'),
  btnDismissTamper: document.getElementById('btn-dismiss-tamper'),
  securityBanner: document.getElementById('security-banner'),
  securityTitle: document.getElementById('security-status-title'),
  securityDesc: document.getElementById('security-status-desc'),
  btnSetup: document.getElementById('btn-setup'),
  btnLock: document.getElementById('btn-lock'),
  unlockedSubActions: document.getElementById('unlocked-sub-actions'),
  btnLockTab: document.getElementById('btn-lock-tab'),
  btnPanicLock: document.getElementById('btn-panic-lock'),
  btnUnlock: document.getElementById('btn-unlock'),
  toggleAutoLock: document.getElementById('toggle-autolock'),
  inactivitySummary: document.getElementById('inactivity-summary'),
  protectedCount: document.getElementById('protected-count'),
  shortcutDisplay: document.getElementById('shortcut-display'),
  themeSelect: document.getElementById('theme-select'),
  lastActivityText: document.getElementById('last-activity-text'),
  lastActivityTime: document.getElementById('last-activity-time'),
  btnSettings: document.getElementById('btn-settings'),
  btnLogs: document.getElementById('btn-logs'),
  btnGuide: document.getElementById('btn-guide')
};

let currentStatus = null;

function renderStatus(data) {
  currentStatus = data;
  applyAppearance(data.appearance);

  const { auth, security, appearance, protectedWebsitesCount, enabledWebsitesCount, recentLogs, shortcutInfo, graceExpiresAt } = data;
  const state = auth.effectiveState;

  els.btnSetup.classList.add('hidden');
  els.btnLock.classList.add('hidden');
  els.unlockedSubActions.classList.add('hidden');
  els.btnUnlock.classList.add('hidden');

  if (state === AUTH_STATES.UNLOCKED && auth.unacknowledgedFailures > 0) {
    els.tamperAlertText.textContent = `${auth.unacknowledgedFailures} failed unlock attempt(s) recorded since last unlock.`;
    els.tamperAlert.classList.remove('hidden');
  } else {
    els.tamperAlert.classList.add('hidden');
  }

  els.lockBadge.className = 'badge';
  els.securityBanner.className = 'alert popup-banner';

  if (state === AUTH_STATES.UNCONFIGURED) {
    els.lockBadge.classList.add('badge-warning');
    els.lockBadge.textContent = t('statusSetupRequired', 'Setup Required');
    els.securityBanner.classList.add('alert-warning');
    els.securityTitle.textContent = 'Master password not configured';
    els.securityDesc.textContent = 'Complete first-time setup to enable browser locking.';
    els.btnSetup.classList.remove('hidden');
  } else if (state === AUTH_STATES.COOLDOWN) {
    els.lockBadge.classList.add('badge-danger');
    els.lockBadge.textContent = t('statusCooldown', 'Cooldown');
    els.securityBanner.classList.add('alert-danger');
    els.securityTitle.textContent = 'Temporary lockout active';
    els.securityDesc.textContent = `Wait ${auth.cooldownRemainingSeconds}s before trying again.`;
    els.btnUnlock.classList.remove('hidden');
  } else if (state === AUTH_STATES.LOCKED) {
    els.lockBadge.classList.add('badge-danger');
    els.lockBadge.textContent = t('statusLocked', 'Locked');
    els.securityBanner.classList.add('alert-danger');
    els.securityTitle.textContent = 'Browser is locked';
    els.securityDesc.textContent = 'Supported tabs are protected until unlocked.';
    els.btnUnlock.classList.remove('hidden');
  } else {
    els.lockBadge.classList.add('badge-success');
    els.lockBadge.textContent = t('statusUnlocked', 'Unlocked');
    const hasProtection = security.autoLockEnabled || security.lockOnStartup || enabledWebsitesCount > 0;
    const graceActive = graceExpiresAt > Date.now();
    els.securityBanner.classList.add(graceActive ? 'alert-warning' : hasProtection ? 'alert-success' : 'alert-warning');
    els.securityTitle.textContent = graceActive
      ? 'Auto-lock grace countdown active'
      : hasProtection
        ? 'Protection active'
        : 'Basic protection only';
    els.securityDesc.textContent = graceActive
      ? `Locking in ${Math.ceil((graceExpiresAt - Date.now()) / 1000)}s unless activity resumes.`
      : hasProtection
        ? 'Master password session active.'
        : 'Enable auto-lock or startup lock in Settings.';
    els.btnLock.classList.remove('hidden');
    els.unlockedSubActions.classList.remove('hidden');
  }

  els.toggleAutoLock.checked = Boolean(security.autoLockEnabled);
  els.toggleAutoLock.disabled = state !== AUTH_STATES.UNLOCKED;

  if (!security.autoLockEnabled || security.inactivityTimeoutMinutes <= 0) {
    els.inactivitySummary.textContent = 'Inactivity lock: Disabled';
  } else {
    els.inactivitySummary.textContent = `Timeout: ${formatInactivityMinutes(security.inactivityTimeoutMinutes)}`;
  }

  els.protectedCount.textContent = `${enabledWebsitesCount} active (${protectedWebsitesCount} total)`;
  els.shortcutDisplay.textContent = shortcutInfo && shortcutInfo.shortcut ? shortcutInfo.shortcut : 'Unassigned';
  els.themeSelect.value = appearance.theme || 'system';

  if (recentLogs && recentLogs.length > 0) {
    const latest = recentLogs[0];
    els.lastActivityText.textContent = latest.description;
    els.lastActivityTime.textContent = formatTimestamp(latest.timestamp);
  } else {
    els.lastActivityText.textContent = 'No activity recorded yet.';
    els.lastActivityTime.textContent = '';
  }
}

async function refreshStatus() {
  const res = await sendMessage(MESSAGE_TYPES.GET_STATUS);
  if (res.ok && res.data) {
    renderStatus(res.data);
  } else {
    showToast(res.error?.message || 'Unable to load extension status.', 'danger');
  }
}

els.btnSetup.addEventListener('click', () => {
  chrome.tabs.create({ url: getExtensionUrl(EXTENSION_PAGES.SETUP), active: true });
  window.close();
});

els.btnLock.addEventListener('click', async () => {
  els.btnLock.disabled = true;
  const res = await sendMessage(MESSAGE_TYPES.LOCK_BROWSER, { reason: LOCK_REASONS.MANUAL });
  els.btnLock.disabled = false;
  if (res.ok) {
    window.close();
  } else {
    showToast(res.error?.message || 'Unable to lock browser.', 'danger');
  }
});

els.btnLockTab.addEventListener('click', async () => {
  els.btnLockTab.disabled = true;
  const res = await sendMessage(MESSAGE_TYPES.LOCK_CURRENT_TAB);
  els.btnLockTab.disabled = false;
  if (res.ok) {
    window.close();
  } else {
    showToast(res.error?.message || 'Unable to lock current tab.', 'warning');
  }
});

els.btnPanicLock.addEventListener('click', async () => {
  els.btnPanicLock.disabled = true;
  const res = await sendMessage(MESSAGE_TYPES.PANIC_LOCK);
  els.btnPanicLock.disabled = false;
  if (res.ok) {
    window.close();
  } else {
    showToast(res.error?.message || 'Panic lock failed.', 'danger');
  }
});

els.btnUnlock.addEventListener('click', async () => {
  await sendMessage(MESSAGE_TYPES.OPEN_LOCK_SCREEN, { mode: 'browser' });
  window.close();
});

els.btnDismissTamper.addEventListener('click', async () => {
  const res = await sendMessage(MESSAGE_TYPES.DISMISS_SECURITY_ALERT);
  if (res.ok) {
    els.tamperAlert.classList.add('hidden');
  }
});

els.toggleAutoLock.addEventListener('change', async () => {
  if (!currentStatus) return;
  const nextVal = els.toggleAutoLock.checked;
  const res = await sendMessage(MESSAGE_TYPES.UPDATE_SECURITY_SETTINGS, { autoLockEnabled: nextVal });
  if (!res.ok) {
    els.toggleAutoLock.checked = !nextVal;
    showToast(res.error?.message || 'Authentication required to change settings.', 'warning');
  } else {
    await refreshStatus();
  }
});

els.themeSelect.addEventListener('change', async () => {
  const theme = els.themeSelect.value;
  const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, { theme });
  if (res.ok) {
    applyAppearance(res.data);
  } else {
    showToast(res.error?.message || 'Failed to update theme.', 'danger');
  }
});

els.btnSettings.addEventListener('click', () => {
  chrome.tabs.create({ url: getExtensionUrl(EXTENSION_PAGES.SETTINGS), active: true });
  window.close();
});

els.btnLogs.addEventListener('click', () => {
  chrome.tabs.create({ url: getExtensionUrl(`${EXTENSION_PAGES.SETTINGS}#activity-logs`), active: true });
  window.close();
});

els.btnGuide.addEventListener('click', () => {
  chrome.tabs.create({ url: getExtensionUrl(EXTENSION_PAGES.GUIDE), active: true });
  window.close();
});

watchAppearanceChanges((appearance) => {
  els.themeSelect.value = appearance.theme || 'system';
});

if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'session' && ('webauthnChallenge' in changes || 'lastBrowserActivityAt' in changes) && Object.keys(changes).length === 1) {
      return;
    }
    refreshStatus();
  });
}

refreshStatus();
