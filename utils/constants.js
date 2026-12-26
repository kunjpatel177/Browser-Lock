export const EXTENSION_NAME = 'BrowseGuard';
export const EXTENSION_VERSION = '1.1.0';
export const SCHEMA_VERSION = 2;

export const PBKDF2_MIN_ITERATIONS = 600000;
export const PBKDF2_DEFAULT_ITERATIONS = 600000;
export const SALT_BYTE_LENGTH = 32;
export const DERIVED_BIT_LENGTH = 256;
export const RECOVERY_KEY_BYTE_LENGTH = 20; // 160 bits (>= 128 bits required)

export const AUTH_STATES = Object.freeze({
  UNCONFIGURED: 'unconfigured',
  LOCKED: 'locked',
  UNLOCKED: 'unlocked',
  COOLDOWN: 'cooldown'
});

export const LOCK_REASONS = Object.freeze({
  MANUAL: 'manual',
  PANIC: 'panic',
  STARTUP: 'startup',
  INACTIVITY: 'inactivity',
  BROWSER_INACTIVITY: 'browser_inactivity',
  SYSTEM_LOCK: 'system_lock',
  FOCUS_LOSS: 'focus_loss',
  SHORTCUT: 'shortcut',
  SCHEDULE: 'schedule',
  WEBSITE: 'website',
  SINGLE_TAB: 'single_tab'
});

export const ACTIVITY_EVENT_TYPES = Object.freeze({
  PASSWORD_CREATED: 'PASSWORD_CREATED',
  UNLOCK_SUCCESS: 'UNLOCK_SUCCESS',
  UNLOCK_FAILED: 'UNLOCK_FAILED',
  MANUAL_LOCK: 'MANUAL_LOCK',
  PANIC_LOCK: 'PANIC_LOCK',
  AUTO_LOCK: 'AUTO_LOCK',
  STARTUP_LOCK: 'STARTUP_LOCK',
  INACTIVITY_LOCK: 'INACTIVITY_LOCK',
  SYSTEM_LOCK: 'SYSTEM_LOCK',
  SCHEDULE_LOCK: 'SCHEDULE_LOCK',
  PASSWORD_CHANGED: 'PASSWORD_CHANGED',
  PIN_UPDATED: 'PIN_UPDATED',
  WEBAUTHN_UPDATED: 'WEBAUTHN_UPDATED',
  RECOVERY_USED: 'RECOVERY_USED',
  RECOVERY_REGENERATED: 'RECOVERY_REGENERATED',
  SETTINGS_CHANGED: 'SETTINGS_CHANGED',
  WEBSITE_ACCESS: 'WEBSITE_ACCESS',
  WEBSITE_BLOCKED: 'WEBSITE_BLOCKED',
  COOLDOWN_TRIGGERED: 'COOLDOWN_TRIGGERED'
});

export const ACTIVITY_STATUS = Object.freeze({
  INFO: 'info',
  SUCCESS: 'success',
  WARNING: 'warning',
  ERROR: 'error'
});

export const THEMES = Object.freeze({
  SYSTEM: 'system',
  LIGHT: 'light',
  DARK: 'dark',
  HIGH_CONTRAST: 'high-contrast'
});

export const ACCENT_COLORS = Object.freeze({
  BLUE: 'blue',
  COBALT: 'cobalt',
  SAPPHIRE: 'sapphire',
  INDIGO: 'indigo',
  TEAL: 'teal',
  EMERALD: 'emerald',
  MINT: 'mint',
  FOREST: 'forest',
  CYAN: 'cyan',
  VIOLET: 'violet',
  PURPLE: 'purple',
  FUCHSIA: 'fuchsia',
  ROSE: 'rose',
  CRIMSON: 'crimson',
  CORAL: 'coral',
  AMBER: 'amber',
  BRONZE: 'bronze',
  SLATE: 'slate',
  CHARCOAL: 'charcoal'
});

export const INACTIVITY_PRESETS = Object.freeze([
  { label: '30 seconds', value: 0.5 },
  { label: '1 minute', value: 1 },
  { label: '2 minutes', value: 2 },
  { label: '5 minutes', value: 5 },
  { label: '10 minutes', value: 10 },
  { label: '15 minutes', value: 15 },
  { label: '30 minutes', value: 30 },
  { label: '60 minutes', value: 60 },
  { label: 'Disabled', value: 0 }
]);

export const DEFAULT_SECURITY_SETTINGS = Object.freeze({
  lockOnStartup: true,
  dedicatedLockWindow: true,
  autoLockEnabled: true,
  inactivityTimeoutMinutes: 5,
  customTimeoutMinutes: 5,
  autoLockGraceSeconds: 0,
  lockOnOsLock: true,
  lockOnFocusLoss: false,
  restoreTabsOnUnlock: true,
  maxFailedAttempts: 5,
  pinMaxAttempts: 3,
  baseCooldownSeconds: 30,
  progressiveCooldown: true,
  websiteUnlockMinutes: 15,
  sensitiveActionAuth: true,
  maxActivityLogs: 500,
  lockInternalHistory: true,
  lockInternalBookmarks: true,
  lockInternalDownloads: true,
  lockInternalSettings: true
});

export const DEFAULT_APPEARANCE_SETTINGS = Object.freeze({
  theme: THEMES.SYSTEM,
  animationsEnabled: true,
  accentColor: ACCENT_COLORS.BLUE,
  customAccentHex: '#0f62fe',
  stealthMode: false,
  lockGreeting: ''
});

export const DEFAULT_SCHEDULES = Object.freeze({
  browserScheduleEnabled: false,
  browserDays: [1, 2, 3, 4, 5],
  browserStartTime: '18:00',
  browserEndTime: '08:00',
  websiteScheduleEnabled: false,
  websiteDays: [1, 2, 3, 4, 5],
  websiteStartTime: '09:00',
  websiteEndTime: '17:00'
});

export const DEFAULT_SECURITY_STATE = Object.freeze({
  failedAttempts: 0,
  pinFailedAttempts: 0,
  cooldownLevel: 0,
  cooldownUntil: 0,
  unacknowledgedFailures: 0,
  lastFailureAt: 0
});

export const LOCAL_STORAGE_KEYS = Object.freeze({
  SCHEMA_VERSION: 'schemaVersion',
  SETUP_COMPLETED: 'setupCompleted',
  AUTH: 'auth',
  WEBAUTHN: 'webauthn',
  SECURITY: 'security',
  APPEARANCE: 'appearance',
  SCHEDULES: 'schedules',
  PROTECTED_WEBSITES: 'protectedWebsites',
  SECURITY_STATE: 'securityState',
  ACTIVITY_LOGS: 'activityLogs'
});

export const SESSION_STORAGE_KEYS = Object.freeze({
  LOCK_STATE: 'lockState',
  IS_AUTHENTICATED: 'isAuthenticated',
  AUTHENTICATED_AT: 'authenticatedAt',
  SENSITIVE_VERIFIED_AT: 'sensitiveVerifiedAt',
  LOCK_REASON: 'lockReason',
  STARTUP_HANDLED: 'startupHandled',
  OPERATION_IN_PROGRESS: 'operationInProgress',
  PIN_LOCKED_OUT_SESSION: 'pinLockedOutSession',
  GRACE_EXPIRES_AT: 'graceExpiresAt',
  WEBAUTHN_CHALLENGE: 'webauthnChallenge',
  LOCKED_TABS: 'lockedTabs',
  SINGLE_LOCKED_TABS: 'singleLockedTabs',
  LOCKED_WINDOWS: 'lockedWindows',
  LOCK_WINDOW_ID: 'lockWindowId',
  PENDING_WEBSITE_ACCESS: 'pendingWebsiteAccess',
  WEBSITE_AUTHORIZATIONS: 'websiteAuthorizations',
  LAST_BROWSER_ACTIVITY_AT: 'lastBrowserActivityAt',
  LAST_SCHEDULE_TRIGGER_KEY: 'lastScheduleTriggerKey'
});

export const ALARMS = Object.freeze({
  INACTIVITY_CHECK: 'browseguard-inactivity-check',
  GRACE_LOCK: 'browseguard-grace-lock',
  SCHEDULE_CHECK: 'browseguard-schedule-check',
  COOLDOWN_END: 'browseguard-cooldown-end',
  WEBSITE_AUTH_EXPIRY: 'browseguard-website-auth-expiry'
});

export const COMMANDS = Object.freeze({
  LOCK_BROWSER: 'lock-browser',
  PANIC_LOCK: 'panic-lock'
});

export const SENSITIVE_AUTH_TTL_MS = 5 * 60 * 1000;

export const MESSAGE_TYPES = Object.freeze({
  GET_STATUS: 'GET_STATUS',
  COMPLETE_SETUP: 'COMPLETE_SETUP',
  LOCK_BROWSER: 'LOCK_BROWSER',
  PANIC_LOCK: 'PANIC_LOCK',
  LOCK_CURRENT_TAB: 'LOCK_CURRENT_TAB',
  UNLOCK_BROWSER: 'UNLOCK_BROWSER',
  UNLOCK_WITH_PIN: 'UNLOCK_WITH_PIN',
  UNLOCK_SINGLE_TAB: 'UNLOCK_SINGLE_TAB',
  UNLOCK_WEBSITE: 'UNLOCK_WEBSITE',
  GET_WEBAUTHN_CHALLENGE: 'GET_WEBAUTHN_CHALLENGE',
  REGISTER_WEBAUTHN: 'REGISTER_WEBAUTHN',
  REMOVE_WEBAUTHN: 'REMOVE_WEBAUTHN',
  UNLOCK_WEBAUTHN: 'UNLOCK_WEBAUTHN',
  VERIFY_SENSITIVE_AUTH: 'VERIFY_SENSITIVE_AUTH',
  CHANGE_PASSWORD: 'CHANGE_PASSWORD',
  SET_PIN: 'SET_PIN',
  REMOVE_PIN: 'REMOVE_PIN',
  RECOVER_PASSWORD: 'RECOVER_PASSWORD',
  REGENERATE_RECOVERY_KEY: 'REGENERATE_RECOVERY_KEY',
  DISMISS_SECURITY_ALERT: 'DISMISS_SECURITY_ALERT',
  UPDATE_SECURITY_SETTINGS: 'UPDATE_SECURITY_SETTINGS',
  UPDATE_APPEARANCE_SETTINGS: 'UPDATE_APPEARANCE_SETTINGS',
  UPDATE_SCHEDULES: 'UPDATE_SCHEDULES',
  ADD_PROTECTED_WEBSITE: 'ADD_PROTECTED_WEBSITE',
  ADD_WEBSITE_PACK: 'ADD_WEBSITE_PACK',
  UPDATE_PROTECTED_WEBSITE: 'UPDATE_PROTECTED_WEBSITE',
  DELETE_PROTECTED_WEBSITE: 'DELETE_PROTECTED_WEBSITE',
  CLEAR_WEBSITE_AUTHORIZATIONS: 'CLEAR_WEBSITE_AUTHORIZATIONS',
  GET_ACTIVITY_LOGS: 'GET_ACTIVITY_LOGS',
  EXPORT_ACTIVITY_LOGS: 'EXPORT_ACTIVITY_LOGS',
  CLEAR_ACTIVITY_LOGS: 'CLEAR_ACTIVITY_LOGS',
  EXPORT_SETTINGS: 'EXPORT_SETTINGS',
  EXPORT_ENCRYPTED_SETTINGS: 'EXPORT_ENCRYPTED_SETTINGS',
  IMPORT_SETTINGS: 'IMPORT_SETTINGS',
  IMPORT_ENCRYPTED_SETTINGS: 'IMPORT_ENCRYPTED_SETTINGS',
  RESET_SETTINGS: 'RESET_SETTINGS',
  GET_DIAGNOSTICS: 'GET_DIAGNOSTICS',
  OPEN_LOCK_SCREEN: 'OPEN_LOCK_SCREEN',
  GET_SHORTCUT_INFO: 'GET_SHORTCUT_INFO'
});

export const WEBSITE_CATEGORY_PACKS = Object.freeze({
  email: {
    label: 'Email & Messaging',
    domains: ['mail.google.com', 'outlook.live.com', 'mail.yahoo.com', 'proton.me']
  },
  cloud: {
    label: 'Cloud & Developer Consoles',
    domains: ['github.com', 'console.cloud.google.com', 'portal.azure.com', 'console.aws.amazon.com']
  },
  finance: {
    label: 'Banking & Payments',
    domains: ['paypal.com', 'stripe.com', 'wise.com']
  },
  social: {
    label: 'Social Media',
    domains: ['x.com', 'instagram.com', 'facebook.com', 'reddit.com', 'linkedin.com']
  },
  ai: {
    label: 'AI Assistants',
    domains: ['chatgpt.com', 'claude.ai', 'gemini.google.com']
  }
});

export const RESTRICTED_URL_PREFIXES = Object.freeze([
  'chrome://',
  'brave://',
  'edge://',
  'vivaldi://',
  'opera://',
  'about:',
  'chrome-extension://',
  'extension://',
  'devtools://',
  'view-source:',
  'data:',
  'blob:',
  'javascript:'
]);

export const RESTRICTED_WEBSTORE_HOSTS = Object.freeze([
  'chrome.google.com',
  'chromewebstore.google.com',
  'microsoftedge.microsoft.com'
]);

export const NEWTAB_URLS = Object.freeze([
  'chrome://newtab/',
  'chrome://newtab',
  'edge://newtab/',
  'edge://newtab',
  'brave://newtab/',
  'brave://newtab',
  'about:blank'
]);

export const EXTENSION_PAGES = Object.freeze({
  LOCK: 'lock/lock.html',
  SETUP: 'setup/setup.html',
  RECOVERY: 'recovery/recovery.html',
  SETTINGS: 'settings/settings.html',
  POPUP: 'popup/popup.html',
  GUIDE: 'guide/guide.html'
});
