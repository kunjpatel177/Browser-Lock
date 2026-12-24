import {
  DEFAULT_SECURITY_SETTINGS,
  EXTENSION_PAGES,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { logSafeError } from '../utils/error-handler.js';
import { getExtensionUrl } from '../utils/helpers.js';
import {
  hostMatchesRule,
  isExtensionManagementUrl,
  isLockableInternalUrl,
  isNewTabUrl,
  isSupportedWebUrl
} from '../utils/validators.js';
import { getSchedules } from '../services/schedule.service.js';
import { getSecuritySettings } from '../services/settings.service.js';
import { sessionGet, sessionSet } from '../services/storage.service.js';
import {
  findMatchingUnauthorizedRule,
  getProtectedWebsites,
  getWebsiteAuthorizations,
  pruneExpiredWebsiteAuthorizations,
  revokeWebsiteAuthorization,
  syncDeclarativeNetRequestRules
} from '../services/website.service.js';

const restoringTabs = new Map();
const memoryPendingWebsiteAccess = new Map();

export function resetTabManagerCache() {
  restoringTabs.clear();
  memoryPendingWebsiteAccess.clear();
}

export function getLockUrl(mode = 'browser') {
  return getExtensionUrl(`${EXTENSION_PAGES.LOCK}?mode=${mode}`);
}

export function isOwnLockUrl(url) {
  if (typeof url !== 'string') return false;
  const lockBase = getExtensionUrl(EXTENSION_PAGES.LOCK);
  return url.startsWith(lockBase);
}

export function isAllowedWhileLockedUrl(url) {
  if (typeof url !== 'string') return false;
  const lockBase = getExtensionUrl(EXTENSION_PAGES.LOCK);
  const recoveryBase = getExtensionUrl(EXTENSION_PAGES.RECOVERY);
  const setupBase = getExtensionUrl(EXTENSION_PAGES.SETUP);
  return (
    url.startsWith(lockBase) ||
    url.startsWith(recoveryBase) ||
    url.startsWith(setupBase)
  );
}

export async function getLockedTabsMap() {
  const data = await sessionGet([SESSION_STORAGE_KEYS.LOCKED_TABS]);
  const map = data[SESSION_STORAGE_KEYS.LOCKED_TABS];
  return map && typeof map === 'object' ? { ...map } : {};
}

export async function getSingleLockedTabsMap() {
  const data = await sessionGet([SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS]);
  const map = data[SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS];
  return map && typeof map === 'object' ? { ...map } : {};
}

export async function getLockedWindowsMap() {
  const data = await sessionGet([SESSION_STORAGE_KEYS.LOCKED_WINDOWS]);
  const map = data[SESSION_STORAGE_KEYS.LOCKED_WINDOWS];
  return map && typeof map === 'object' ? { ...map } : {};
}

export async function getLockWindowId() {
  const data = await sessionGet([SESSION_STORAGE_KEYS.LOCK_WINDOW_ID]);
  const id = data[SESSION_STORAGE_KEYS.LOCK_WINDOW_ID];
  return typeof id === 'number' ? id : null;
}

export async function getPendingWebsiteAccessMap() {
  const data = await sessionGet([SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS]);
  const map = data[SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS];
  return map && typeof map === 'object' ? { ...map } : {};
}

async function safeUpdateTab(tabId, updateProps) {
  try {
    await chrome.tabs.update(tabId, updateProps);
    return true;
  } catch (error) {
    logSafeError('safeUpdateTab', error);
    return false;
  }
}

function shouldRedirectWhenLocked(url, security = DEFAULT_SECURITY_SETTINGS) {
  if (!url || isOwnLockUrl(url) || isAllowedWhileLockedUrl(url) || isExtensionManagementUrl(url)) {
    return false;
  }
  const settingsBase = getExtensionUrl(EXTENSION_PAGES.SETTINGS);
  const guideBase = getExtensionUrl(EXTENSION_PAGES.GUIDE);
  if (url.startsWith(settingsBase) || url.startsWith(guideBase)) {
    return true;
  }
  return isSupportedWebUrl(url) || isNewTabUrl(url) || isLockableInternalUrl(url, security);
}

export async function lockAllSupportedTabs(ensureVisibleLockTab = true) {
  const [tabs, lockedTabs, security] = await Promise.all([
    chrome.tabs.query({}),
    getLockedTabsMap(),
    getSecuritySettings()
  ]);
  const lockUrl = getLockUrl('browser');

  const tabsToRedirect = [];
  let hasVisibleLockTab = false;

  for (const tab of tabs) {
    if (!tab || typeof tab.id !== 'number') continue;
    const currentUrl = tab.pendingUrl || tab.url || '';

    if (isOwnLockUrl(currentUrl)) {
      hasVisibleLockTab = true;
      continue;
    }

    if (!shouldRedirectWhenLocked(currentUrl, security)) {
      continue;
    }

    if (isSupportedWebUrl(currentUrl)) {
      const key = String(tab.id);
      if (!lockedTabs[key]) {
        lockedTabs[key] = {
          tabId: tab.id,
          windowId: tab.windowId,
          url: currentUrl,
          index: tab.index,
          pinned: Boolean(tab.pinned),
          active: Boolean(tab.active)
        };
      }
    }

    tabsToRedirect.push(tab.id);
  }

  await sessionSet({ [SESSION_STORAGE_KEYS.LOCKED_TABS]: lockedTabs });

  if (tabsToRedirect.length > 0) {
    await Promise.allSettled(
      tabsToRedirect.map((tabId) => safeUpdateTab(tabId, { url: lockUrl }))
    );
    hasVisibleLockTab = true;
  }

  if (ensureVisibleLockTab && !hasVisibleLockTab) {
    try {
      await chrome.tabs.create({ url: lockUrl, active: true });
    } catch (error) {
      logSafeError('createLockTab', error);
    }
  }
}

export async function lockSingleTab(tab) {
  if (!tab || typeof tab.id !== 'number') return false;
  const currentUrl = tab.pendingUrl || tab.url || '';
  if (!isSupportedWebUrl(currentUrl)) return false;

  const singleMap = await getSingleLockedTabsMap();
  singleMap[String(tab.id)] = {
    tabId: tab.id,
    windowId: tab.windowId,
    url: currentUrl,
    lockedAt: Date.now()
  };
  await sessionSet({ [SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS]: singleMap });
  return safeUpdateTab(tab.id, { url: getLockUrl('tab') });
}

export async function getSingleLockedTab(tabId) {
  if (typeof tabId !== 'number') return null;
  const map = await getSingleLockedTabsMap();
  return map[String(tabId)] || null;
}

export async function unlockSingleTab(tabId) {
  if (typeof tabId !== 'number') return false;
  const map = await getSingleLockedTabsMap();
  const entry = map[String(tabId)];
  if (!entry) return false;

  delete map[String(tabId)];
  await sessionSet({ [SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS]: map });
  return navigateTabToUrl(tabId, entry.url);
}

export async function minimizeWindowsAndOpenLockWindow() {
  if (typeof chrome === 'undefined' || !chrome.windows || typeof chrome.windows.getAll !== 'function') {
    return null;
  }

  const lockUrl = getLockUrl('browser');
  let lockWindowId = await getLockWindowId();

  if (lockWindowId !== null) {
    const existingLockWin = await chrome.windows.get(lockWindowId).catch(() => null);
    if (!existingLockWin) {
      lockWindowId = null;
      await sessionSet({ [SESSION_STORAGE_KEYS.LOCK_WINDOW_ID]: null });
    }
  }

  const allWindows = await chrome.windows.getAll({ populate: true }).catch(() => []);
  const lockedWindows = await getLockedWindowsMap();

  for (const win of allWindows) {
    if (!win || typeof win.id !== 'number') continue;
    if (win.id === lockWindowId) continue;

    const isExistingLockPopup =
      win.type === 'popup' &&
      Array.isArray(win.tabs) &&
      win.tabs.some((t) => isAllowedWhileLockedUrl(t.pendingUrl || t.url || ''));
    if (isExistingLockPopup) {
      lockWindowId = win.id;
      await sessionSet({ [SESSION_STORAGE_KEYS.LOCK_WINDOW_ID]: lockWindowId });
      continue;
    }

    const hasExtensionsPage =
      Array.isArray(win.tabs) &&
      win.tabs.some((t) => isExtensionManagementUrl(t.pendingUrl || t.url || ''));
    if (hasExtensionsPage) continue;

    const key = String(win.id);
    if (!lockedWindows[key]) {
      lockedWindows[key] = {
        windowId: win.id,
        state: win.state === 'minimized' ? 'normal' : (win.state || 'normal'),
        focused: Boolean(win.focused)
      };
    }

    if (win.state !== 'minimized') {
      await chrome.windows.update(win.id, { state: 'minimized' }).catch((error) => {
        logSafeError('minimizeWindow', error);
      });
    }
  }

  await sessionSet({ [SESSION_STORAGE_KEYS.LOCKED_WINDOWS]: lockedWindows });

  if (lockWindowId !== null) {
    await chrome.windows.update(lockWindowId, { focused: true }).catch(() => {});
    return lockWindowId;
  }

  let createdWin = null;
  try {
    createdWin = await chrome.windows.create({
      url: lockUrl,
      type: 'popup',
      state: 'maximized',
      focused: true
    });
  } catch {
    createdWin = await chrome.windows
      .create({
        url: lockUrl,
        type: 'popup',
        width: 540,
        height: 680,
        focused: true
      })
      .catch((error) => {
        logSafeError('createLockWindow', error);
        return null;
      });
  }

  if (createdWin && typeof createdWin.id === 'number') {
    await sessionSet({ [SESSION_STORAGE_KEYS.LOCK_WINDOW_ID]: createdWin.id });
    return createdWin.id;
  }

  return null;
}

export async function restoreWindowsAndCloseLockWindow(closeLockWindow = true) {
  if (typeof chrome === 'undefined' || !chrome.windows || typeof chrome.windows.getAll !== 'function') {
    return;
  }

  const lockedWindows = await getLockedWindowsMap();
  const lockWindowId = await getLockWindowId();

  const entries = Object.values(lockedWindows);
  await Promise.allSettled(
    entries.map(async (entry) => {
      if (!entry || typeof entry.windowId !== 'number') return;
      const targetState = entry.state && entry.state !== 'minimized' ? entry.state : 'normal';
      await chrome.windows.update(entry.windowId, {
        state: targetState,
        focused: Boolean(entry.focused)
      });
    })
  );

  const remainingWindows = await chrome.windows.getAll({ populate: false }).catch(() => []);
  const hasNormalWindow = remainingWindows.some((w) => w.id !== lockWindowId && w.type === 'normal');
  if (!hasNormalWindow) {
    await chrome.windows.create({ focused: true }).catch(() => {});
  }

  await sessionSet({
    [SESSION_STORAGE_KEYS.LOCKED_WINDOWS]: {},
    [SESSION_STORAGE_KEYS.LOCK_WINDOW_ID]: closeLockWindow ? null : lockWindowId
  });

  if (closeLockWindow && typeof lockWindowId === 'number') {
    await chrome.windows.remove(lockWindowId).catch(() => {});
  }
}

export async function restoreLockedTabs(shouldRestore = true) {
  const lockedTabs = await getLockedTabsMap();
  const entries = Object.entries(lockedTabs);

  if (!shouldRestore) {
    await sessionSet({ [SESSION_STORAGE_KEYS.LOCKED_TABS]: {} });
    try {
      const allTabs = await chrome.tabs.query({});
      const lockBase = getExtensionUrl(EXTENSION_PAGES.LOCK);
      await Promise.allSettled(
        allTabs
          .filter((t) => typeof t.id === 'number' && (t.url || '').startsWith(`${lockBase}?mode=browser`))
          .map((t) => safeUpdateTab(t.id, { url: 'chrome://newtab/' }))
      );
    } catch (error) {
      logSafeError('clearLockTabs', error);
    }
    return { restoredCount: 0, failedCount: 0 };
  }

  let restoredCount = 0;
  let failedCount = 0;
  const remainingFailedTabs = {};

  for (const [key, entry] of entries) {
    if (!entry || !isSupportedWebUrl(entry.url)) {
      continue;
    }

    restoringTabs.set(entry.tabId, { url: entry.url, until: Date.now() + 2000 });
    let restored = false;

    try {
      const existingTab = await chrome.tabs.get(entry.tabId).catch(() => null);
      if (existingTab) {
        restored = await safeUpdateTab(entry.tabId, { url: entry.url });
      } else {
        try {
          const created = await chrome.tabs.create({
            windowId: entry.windowId,
            url: entry.url,
            pinned: Boolean(entry.pinned),
            active: false
          });
          if (created && typeof created.id === 'number') {
            restoringTabs.set(created.id, { url: entry.url, until: Date.now() + 2000 });
            restored = true;
          }
        } catch {
          const createdFallback = await chrome.tabs.create({
            url: entry.url,
            pinned: Boolean(entry.pinned),
            active: false
          });
          if (createdFallback && typeof createdFallback.id === 'number') {
            restoringTabs.set(createdFallback.id, { url: entry.url, until: Date.now() + 2000 });
            restored = true;
          }
        }
      }
    } catch (error) {
      logSafeError('restoreTab', error);
      restored = false;
    }

    if (restored) {
      restoredCount += 1;
    } else {
      failedCount += 1;
      remainingFailedTabs[key] = entry;
    }
  }

  await sessionSet({ [SESSION_STORAGE_KEYS.LOCKED_TABS]: remainingFailedTabs });

  try {
    const allTabs = await chrome.tabs.query({});
    const lockBrowserPrefix = getLockUrl('browser');
    const lockWindowId = await getLockWindowId();
    await Promise.allSettled(
      allTabs
        .filter(
          (t) =>
            typeof t.id === 'number' &&
            t.windowId !== lockWindowId &&
            (t.url || '').startsWith(lockBrowserPrefix) &&
            !lockedTabs[String(t.id)]
        )
        .map((t) => safeUpdateTab(t.id, { url: 'chrome://newtab/' }))
    );
  } catch (error) {
    logSafeError('cleanupExtraLockTabs', error);
  }

  return { restoredCount, failedCount };
}

export async function enforceTabAccess({ tabId, windowId, url, isBrowserLocked }) {
  if (typeof tabId !== 'number' || !url) return;
  const restoringEntry = restoringTabs.get(tabId);
  if (restoringEntry) {
    if (Date.now() < restoringEntry.until && restoringEntry.url === url) {
      restoringTabs.delete(tabId);
      return;
    }
    if (Date.now() >= restoringEntry.until) {
      restoringTabs.delete(tabId);
    }
  }
  if (isOwnLockUrl(url)) return;

  if (isBrowserLocked) {
    const security = await getSecuritySettings();
    if (!shouldRedirectWhenLocked(url, security)) return;

    if (isSupportedWebUrl(url)) {
      const lockedTabs = await getLockedTabsMap();
      const key = String(tabId);
      if (!lockedTabs[key]) {
        lockedTabs[key] = {
          tabId,
          windowId,
          url,
          index: 0,
          pinned: false,
          active: true
        };
        await sessionSet({ [SESSION_STORAGE_KEYS.LOCKED_TABS]: lockedTabs });
      }
    }

    await safeUpdateTab(tabId, { url: getLockUrl('browser') });
    return;
  }

  // Keep single-tab locks enforced if user hits Back or types another URL in that tab
  const singleMap = await getSingleLockedTabsMap();
  if (String(tabId) in singleMap) {
    await safeUpdateTab(tabId, { url: getLockUrl('tab') });
    return;
  }

  if (!isSupportedWebUrl(url)) return;

  const [websites, schedules] = await Promise.all([
    getProtectedWebsites(),
    getSchedules()
  ]);
  if (websites.length === 0) return;

  const authorizations = await pruneExpiredWebsiteAuthorizations();
  const matchedRule = findMatchingUnauthorizedRule(
    url,
    websites,
    authorizations,
    Date.now(),
    schedules
  );
  if (!matchedRule) return;

  const pendingEntry = {
    tabId,
    windowId,
    url,
    ruleId: matchedRule.id,
    domain: matchedRule.domain,
    timestamp: Date.now()
  };

  memoryPendingWebsiteAccess.set(tabId, pendingEntry);
  const pendingMap = await getPendingWebsiteAccessMap();
  pendingMap[String(tabId)] = pendingEntry;
  await sessionSet({ [SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS]: pendingMap });

  await safeUpdateTab(tabId, { url: getLockUrl('website') });
}

export async function getPendingWebsiteForTab(tabId) {
  if (typeof tabId !== 'number') return null;
  const mem = memoryPendingWebsiteAccess.get(tabId);
  if (mem) return mem;
  const map = await getPendingWebsiteAccessMap();
  return map[String(tabId)] || null;
}

export async function consumePendingWebsiteForTab(tabId) {
  const entry = await getPendingWebsiteForTab(tabId);
  memoryPendingWebsiteAccess.delete(tabId);
  const map = await getPendingWebsiteAccessMap();
  if (String(tabId) in map) {
    delete map[String(tabId)];
    await sessionSet({ [SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS]: map });
  }
  return entry;
}

export async function handleTabRemoved(tabId) {
  if (typeof tabId !== 'number') return;
  memoryPendingWebsiteAccess.delete(tabId);

  const [pendingMap, singleMap] = await Promise.all([
    getPendingWebsiteAccessMap(),
    getSingleLockedTabsMap()
  ]);

  const sessionPatch = {};
  if (String(tabId) in pendingMap) {
    delete pendingMap[String(tabId)];
    sessionPatch[SESSION_STORAGE_KEYS.PENDING_WEBSITE_ACCESS] = pendingMap;
  }
  if (String(tabId) in singleMap) {
    delete singleMap[String(tabId)];
    sessionPatch[SESSION_STORAGE_KEYS.SINGLE_LOCKED_TABS] = singleMap;
  }
  if (Object.keys(sessionPatch).length > 0) {
    await sessionSet(sessionPatch);
  }

  // Re-lock protected websites marked relockOnTabClose if no remaining open tab uses them
  try {
    const websites = await getProtectedWebsites();
    const relockRules = websites.filter((w) => w.enabled && w.relockOnTabClose);
    if (relockRules.length === 0) return;

    const authorizations = await getWebsiteAuthorizations();
    const activeRelockRules = relockRules.filter((w) => authorizations[w.id] > Date.now());
    if (activeRelockRules.length === 0) return;

    const remainingTabs = await chrome.tabs.query({});
    let revokedAny = false;

    for (const rule of activeRelockRules) {
      const stillOpen = remainingTabs.some((t) => {
        if (t.id === tabId) return false;
        const u = t.pendingUrl || t.url || '';
        if (!isSupportedWebUrl(u)) return false;
        try {
          const parsed = new URL(u);
          return hostMatchesRule(parsed.hostname, rule, parsed.pathname);
        } catch {
          return false;
        }
      });

      if (!stillOpen) {
        await revokeWebsiteAuthorization(rule.id);
        revokedAny = true;
      }
    }

    if (revokedAny) {
      await syncDeclarativeNetRequestRules(false);
    }
  } catch (error) {
    logSafeError('handleTabRemovedRelock', error);
  }
}

export async function openOrFocusLockScreen(mode = 'browser', useDedicatedWindow = false) {
  if (mode === 'browser' && useDedicatedWindow) {
    return minimizeWindowsAndOpenLockWindow();
  }
  const lockUrl = getLockUrl(mode);
  try {
    const existing = await chrome.tabs.query({ url: `${getExtensionUrl(EXTENSION_PAGES.LOCK)}*` });
    if (existing && existing.length > 0) {
      const target = existing[0];
      await chrome.tabs.update(target.id, { active: true });
      if (typeof target.windowId === 'number') {
        await chrome.windows.update(target.windowId, { focused: true }).catch(() => {});
      }
      return target.id;
    }
    const created = await chrome.tabs.create({ url: lockUrl, active: true });
    return created?.id || null;
  } catch (error) {
    logSafeError('openOrFocusLockScreen', error);
    return null;
  }
}

export async function navigateTabToUrl(tabId, url) {
  if (typeof tabId !== 'number' || !isSupportedWebUrl(url)) return false;
  restoringTabs.set(tabId, { url, until: Date.now() + 2000 });
  return safeUpdateTab(tabId, { url });
}
