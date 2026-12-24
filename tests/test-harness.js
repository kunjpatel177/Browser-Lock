/**
 * Lightweight assertion & mock Chrome MV3 API harness for both Node.js and browser test-runner.html.
 */

export function assert(condition, message = 'Assertion failed') {
  if (!condition) {
    throw new Error(message);
  }
}

export function assertEqual(actual, expected, message = '') {
  if (actual !== expected) {
    throw new Error(`${message ? `${message}: ` : ''}Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

export async function assertRejects(promiseOrFn, expectedMessagePart = '') {
  let threw = false;
  try {
    const p = typeof promiseOrFn === 'function' ? promiseOrFn() : promiseOrFn;
    await p;
  } catch (err) {
    threw = true;
    if (expectedMessagePart && !String(err.message || err).includes(expectedMessagePart)) {
      throw new Error(`Expected error containing "${expectedMessagePart}", got "${err.message}"`);
    }
  }
  if (!threw) {
    throw new Error(`Expected promise to reject${expectedMessagePart ? ` (${expectedMessagePart})` : ''}, but it resolved.`);
  }
}

export function createMockChrome() {
  const localStore = {};
  const sessionStore = {};
  let dynamicRules = [];
  let nextTabId = 100;
  let nextWindowId = 10;
  let windows = [
    { id: 1, type: 'normal', state: 'normal', focused: true },
    { id: 2, type: 'normal', state: 'maximized', focused: false }
  ];
  let tabs = [
    { id: 1, windowId: 1, url: 'https://example.com/dashboard', index: 0, pinned: false, active: true },
    { id: 2, windowId: 1, url: 'chrome://extensions/', index: 1, pinned: false, active: false },
    { id: 3, windowId: 2, url: 'https://docs.example.org/guide', index: 0, pinned: true, active: true },
    { id: 4, windowId: 1, url: 'chrome://history/', index: 2, pinned: false, active: false }
  ];
  const alarms = new Map();
  let badgeText = '';
  let badgeTitle = '';

  const makeStorageArea = (backing) => ({
    async get(keys) {
      if (keys === null || keys === undefined) {
        return structuredClone(backing);
      }
      const keyList = Array.isArray(keys) ? keys : typeof keys === 'string' ? [keys] : Object.keys(keys);
      const out = {};
      for (const k of keyList) {
        if (k in backing) {
          out[k] = structuredClone(backing[k]);
        }
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        backing[k] = structuredClone(v);
      }
    },
    async remove(keys) {
      const keyList = Array.isArray(keys) ? keys : [keys];
      for (const k of keyList) {
        delete backing[k];
      }
    },
    async setAccessLevel() {}
  });

  const mock = {
    runtime: {
      id: 'mock-browseguard-id',
      lastError: null,
      getURL(path) {
        return `chrome-extension://mock-browseguard-id/${path.replace(/^\//, '')}`;
      }
    },
    storage: {
      local: makeStorageArea(localStore),
      session: makeStorageArea(sessionStore)
    },
    tabs: {
      async query(queryInfo = {}) {
        return tabs
          .filter((t) => !queryInfo.url || t.url.startsWith(queryInfo.url.replace('*', '')))
          .map((t) => ({ ...t }));
      },
      async get(tabId) {
        const found = tabs.find((t) => t.id === tabId);
        if (!found) throw new Error(`No tab with id: ${tabId}`);
        return { ...found };
      },
      async update(tabId, props) {
        const found = tabs.find((t) => t.id === tabId);
        if (!found) throw new Error(`No tab with id: ${tabId}`);
        Object.assign(found, props);
        return { ...found };
      },
      async create(props) {
        const tab = {
          id: nextTabId++,
          windowId: props.windowId || 1,
          url: props.url || 'chrome://newtab/',
          index: tabs.length,
          pinned: Boolean(props.pinned),
          active: Boolean(props.active)
        };
        tabs.push(tab);
        return { ...tab };
      }
    },
    windows: {
      WINDOW_ID_NONE: -1,
      async getAll(options = {}) {
        return windows.map((w) => ({
          ...w,
          ...(options.populate ? { tabs: tabs.filter((t) => t.windowId === w.id).map((t) => ({ ...t })) } : {})
        }));
      },
      async get(windowId) {
        const found = windows.find((w) => w.id === windowId);
        if (!found) throw new Error(`No window with id: ${windowId}`);
        return { ...found };
      },
      async update(windowId, props) {
        const found = windows.find((w) => w.id === windowId);
        if (!found) throw new Error(`No window with id: ${windowId}`);
        Object.assign(found, props);
        return { ...found };
      },
      async create(props = {}) {
        const winId = nextWindowId++;
        const win = {
          id: winId,
          type: props.type || 'normal',
          state: props.state || 'normal',
          focused: Boolean(props.focused)
        };
        windows.push(win);
        if (props.url) {
          tabs.push({
            id: nextTabId++,
            windowId: winId,
            url: props.url,
            index: 0,
            pinned: false,
            active: true
          });
        }
        return { ...win };
      },
      async remove(windowId) {
        windows = windows.filter((w) => w.id !== windowId);
        tabs = tabs.filter((t) => t.windowId !== windowId);
      }
    },
    alarms: {
      async create(name, info) {
        alarms.set(name, info);
      },
      async clear(name) {
        alarms.delete(name);
      }
    },
    idle: {
      setDetectionInterval() {}
    },
    action: {
      async setBadgeText({ text }) {
        badgeText = text;
      },
      async setBadgeBackgroundColor() {},
      async setTitle({ title }) {
        badgeTitle = title;
      }
    },
    commands: {
      async getAll() {
        return [{ name: 'lock-browser', shortcut: 'Ctrl+Shift+L', description: 'Lock the browser' }];
      }
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return structuredClone(dynamicRules);
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        const removeSet = new Set(removeRuleIds);
        dynamicRules = dynamicRules.filter((r) => !removeSet.has(r.id)).concat(structuredClone(addRules));
      }
    },
    __inspect: {
      localStore,
      sessionStore,
      getTabs: () => tabs,
      setTabs: (next) => {
        tabs = next;
      },
      getWindows: () => windows,
      getAlarms: () => alarms,
      getDynamicRules: () => dynamicRules,
      getBadge: () => ({ badgeText, badgeTitle })
    }
  };

  globalThis.chrome = mock;
  return mock;
}

export async function runSuite(suiteName, tests) {
  const results = [];
  for (const [name, fn] of tests) {
    try {
      await fn();
      results.push({ suite: suiteName, name, passed: true });
    } catch (error) {
      results.push({
        suite: suiteName,
        name,
        passed: false,
        error: error instanceof Error ? error.message : String(error)
      });
    }
  }
  return results;
}
