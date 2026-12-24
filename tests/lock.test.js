import {
  handleLockWindowClosed,
  handleStartupLockIfRequired,
  lockBrowser,
  lockCurrentTab,
  panicLock,
  unlockBrowser,
  unlockSingleTabByMethod
} from '../background/lock-manager.js';
import { enforceTabAccess, getLockedTabsMap, getLockWindowId, resetTabManagerCache } from '../background/tab-manager.js';
import { completeInitialSetup, getAuthSnapshot } from '../services/auth.service.js';
import { getActiveBrowserScheduleKey, isWithinSchedule } from '../services/schedule.service.js';
import { updateSecuritySettings } from '../services/settings.service.js';
import { ensureInitializedAndMigrate } from '../services/storage.service.js';
import { getWebsiteAuthorizations, grantWebsiteAuthorization } from '../services/website.service.js';
import { AUTH_STATES, LOCK_REASONS, SESSION_STORAGE_KEYS } from '../utils/constants.js';
import { assert, assertEqual, createMockChrome, runSuite } from './test-harness.js';

export function runLockTests() {
  return runSuite('Browser Lock, Schedules & Tab Management', [
    ['locks supported tabs and browser history while keeping extensions page untouched', async () => {
      resetTabManagerCache();
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'LockTestPass!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      const lockRes = await lockBrowser(LOCK_REASONS.MANUAL);
      assertEqual(lockRes.locked, true);
      assertEqual(lockRes.alreadyLocked, false);

      const snap = await getAuthSnapshot();
      assertEqual(snap.effectiveState, AUTH_STATES.LOCKED);

      const tabs = mock.__inspect.getTabs();
      assert(tabs[0].url.includes('lock/lock.html?mode=browser'), 'Supported tab 1 must redirect to lock screen');
      assertEqual(tabs[1].url, 'chrome://extensions/', 'Extension management tab must remain untouched');
      assert(tabs[2].url.includes('lock/lock.html?mode=browser'), 'Supported tab 3 in window 2 must redirect');
      assert(tabs[3].url.includes('lock/lock.html?mode=browser'), 'Browser history tab must redirect when locked');

      const wins = mock.__inspect.getWindows();
      assertEqual(wins.find((w) => w.id === 2).state, 'minimized', 'Window 2 should be minimized while locked');
      assert(wins.some((w) => w.type === 'popup'), 'Dedicated popup lock window should be created');

      const saved = await getLockedTabsMap();
      assertEqual(saved['1'].url, 'https://example.com/dashboard', 'Original URL of tab 1 must be preserved');
      assertEqual(saved['3'].url, 'https://docs.example.org/guide', 'Original URL of tab 3 must be preserved');
      assert(!('2' in saved), 'Extension management URL must not be in restoration map');
      assert(!('4' in saved), 'Internal history URL must not be in restoration map');
    }],

    ['prevents duplicate lock redirects, restores tabs and windows, and closes lock popup on unlock', async () => {
      resetTabManagerCache();
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'LockTestPass!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      await lockBrowser(LOCK_REASONS.MANUAL);
      const secondLock = await lockBrowser(LOCK_REASONS.MANUAL);
      assertEqual(secondLock.alreadyLocked, true, 'Second lock call must be idempotent');

      const savedBeforeUnlock = await getLockedTabsMap();
      assertEqual(savedBeforeUnlock['1'].url, 'https://example.com/dashboard');

      mock.__inspect.setTabs(mock.__inspect.getTabs().filter((t) => t.id !== 3));

      const unlockRes = await unlockBrowser(pw);
      assertEqual(unlockRes.unlocked, true);

      const tabsAfter = mock.__inspect.getTabs();
      assertEqual(tabsAfter.find((t) => t.id === 1).url, 'https://example.com/dashboard');
      assert(tabsAfter.some((t) => t.url === 'https://docs.example.org/guide'));

      const winsAfter = mock.__inspect.getWindows();
      assertEqual(winsAfter.find((w) => w.id === 2).state, 'maximized');
      assert(!winsAfter.some((w) => w.type === 'popup'));
    }],

    ['serializes simultaneous lock and unlock calls without race conditions', async () => {
      resetTabManagerCache();
      createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'RaceTestPass!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      const [rLock, rUnlock] = await Promise.all([
        lockBrowser(LOCK_REASONS.MANUAL),
        unlockBrowser(pw)
      ]);
      assertEqual(rLock.locked, true);
      assertEqual(rUnlock.unlocked, true);
      assertEqual((await getAuthSnapshot()).effectiveState, AUTH_STATES.UNLOCKED);
    }],

    ['enforces startup lock with dedicated lock window when session begins unauthenticated', async () => {
      resetTabManagerCache();
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'StartupPass!2026';
      await completeInitialSetup({
        password: pw,
        confirmPassword: pw,
        initialPreferences: { lockOnStartup: true }
      });

      delete mock.__inspect.sessionStore[SESSION_STORAGE_KEYS.STARTUP_HANDLED];
      delete mock.__inspect.sessionStore[SESSION_STORAGE_KEYS.IS_AUTHENTICATED];
      mock.__inspect.sessionStore[SESSION_STORAGE_KEYS.LOCK_STATE] = AUTH_STATES.LOCKED;

      await handleStartupLockIfRequired();
      assertEqual((await getAuthSnapshot()).effectiveState, AUTH_STATES.LOCKED);
      assert(mock.__inspect.getTabs()[0].url.includes('lock/lock.html'));
      assert(mock.__inspect.getWindows().some((w) => w.type === 'popup'));
    }],

    ['supports single-tab locking, panic lock, and configurable internal page toggles', async () => {
      resetTabManagerCache();
      createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'TabPanicPass!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      // Single-tab lock isolates tab 1 while browser stays unlocked
      await lockCurrentTab(1);
      assert((await chrome.tabs.get(1)).url.includes('lock/lock.html?mode=tab'));
      assertEqual((await getAuthSnapshot()).effectiveState, AUTH_STATES.UNLOCKED);

      const singleUnlock = await unlockSingleTabByMethod(1, 'password', { password: pw });
      assertEqual(singleUnlock.unlocked, true);
      assertEqual((await chrome.tabs.get(1)).url, 'https://example.com/dashboard');

      // Panic lock wipes temporary website authorizations and locks browser
      await grantWebsiteAuthorization('rule-1', 30);
      assertEqual(Object.keys(await getWebsiteAuthorizations()).length, 1);
      await panicLock();
      assertEqual(Object.keys(await getWebsiteAuthorizations()).length, 0);
      assertEqual((await getAuthSnapshot()).effectiveState, AUTH_STATES.LOCKED);

      // Disabling lockInternalHistory leaves chrome://history/ untouched while locked
      await unlockBrowser(pw);
      await updateSecuritySettings({ lockInternalHistory: false });
      await lockBrowser(LOCK_REASONS.MANUAL);
      const histTab = await chrome.tabs.create({ url: 'chrome://history/' });
      await enforceTabAccess({
        tabId: histTab.id,
        windowId: histTab.windowId,
        url: 'chrome://history/',
        isBrowserLocked: true
      });
      assertEqual((await chrome.tabs.get(histTab.id)).url, 'chrome://history/');
    }],

    ['evaluates same-day and overnight schedules accurately', async () => {
      // Wednesday 2026-12-23 at 10:30 (day = 3)
      const wedMorning = new Date(2026, 11, 23, 10, 30, 0);
      assert(isWithinSchedule(wedMorning, [3], '09:00', '17:00'));
      assert(!isWithinSchedule(wedMorning, [1, 2], '09:00', '17:00'));

      // Overnight 22:00 -> 06:00 starting Tuesday (day = 2), checked Wednesday 02:00
      const wedLateNight = new Date(2026, 11, 23, 2, 0, 0);
      assert(isWithinSchedule(wedLateNight, [2], '22:00', '06:00'));
      const key = getActiveBrowserScheduleKey(
        {
          browserScheduleEnabled: true,
          browserDays: [2],
          browserStartTime: '22:00',
          browserEndTime: '06:00'
        },
        wedLateNight
      );
      assert(Boolean(key), 'Active overnight schedule should produce anchor key');
    }],

    ['closes all browser windows when user closes the standalone lock window while locked', async () => {
      resetTabManagerCache();
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'CloseWinPass!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      await lockBrowser(LOCK_REASONS.MANUAL);
      const lockWinId = await getLockWindowId();
      assert(typeof lockWinId === 'number', 'Lock popup window must be open');

      // Simulate user closing the standalone lock window (X button)
      await chrome.windows.remove(lockWinId);
      const closeRes = await handleLockWindowClosed(lockWinId);
      assertEqual(closeRes.closedBrowser, true);
      assertEqual(mock.__inspect.getWindows().length, 0, 'All remaining browser windows must close');
    }]
  ]);
}
