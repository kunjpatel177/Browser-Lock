import {
  ACCENT_COLORS,
  DEFAULT_APPEARANCE_SETTINGS,
  DEFAULT_SCHEDULES,
  DEFAULT_SECURITY_SETTINGS,
  RESTRICTED_URL_PREFIXES,
  RESTRICTED_WEBSTORE_HOSTS,
  NEWTAB_URLS,
  SCHEMA_VERSION,
  THEMES
} from './constants.js';

const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  'password123',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty123',
  'admin123',
  'letmein123',
  'welcome123',
  'browseguard'
]);

const WEAK_PINS = new Set(['0000', '1111', '1234', '4321', '123456', '000000', '111111']);

export function evaluatePasswordStrength(password) {
  if (typeof password !== 'string') {
    return {
      valid: false,
      score: 0,
      label: 'Invalid',
      checks: {
        minLength: false,
        recommendedLength: false,
        hasLower: false,
        hasUpper: false,
        hasDigit: false,
        hasSymbol: false,
        notCommon: false
      },
      errors: ['Password must be a text string.']
    };
  }

  const trimmedCheck = password.toLowerCase();
  const minLength = password.length >= 8;
  const recommendedLength = password.length >= 12;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const notCommon = !COMMON_WEAK_PASSWORDS.has(trimmedCheck) && !/^(.)\1+$/.test(password);

  const classCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;

  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  if (classCount >= 3) score += 1;
  if (classCount === 4) score += 1;
  if (!notCommon || password.length < 8) {
    score = Math.min(score, 1);
  }
  score = Math.max(0, Math.min(4, score));

  const labels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  const errors = [];

  if (!minLength) {
    errors.push('Use at least 8 characters (12+ recommended).');
  }
  if (classCount < 3 && !(recommendedLength && classCount >= 2)) {
    errors.push('Include at least 3 character types: uppercase, lowercase, numbers, and symbols.');
  }
  if (!notCommon && password.length > 0) {
    errors.push('Avoid common or repeated-character passwords.');
  }

  return {
    valid: errors.length === 0,
    score,
    label: labels[score],
    checks: {
      minLength,
      recommendedLength,
      hasLower,
      hasUpper,
      hasDigit,
      hasSymbol,
      notCommon
    },
    errors
  };
}

/**
 * Validates an optional Quick-Unlock numeric PIN (4-12 digits, non-trivial).
 */
export function validatePinFormat(pin) {
  if (typeof pin !== 'string' || !/^\d{4,12}$/.test(pin)) {
    return { valid: false, error: 'PIN must be 4 to 12 digits.' };
  }
  if (/^(\d)\1+$/.test(pin) || WEAK_PINS.has(pin)) {
    return { valid: false, error: 'Choose a less predictable numeric PIN.' };
  }
  return { valid: true };
}

export function normalizeDomain(rawInput) {
  if (typeof rawInput !== 'string') return null;
  let value = rawInput.trim().toLowerCase();
  if (!value) return null;

  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  if (value.includes('@')) {
    const parts = value.split('@');
    value = parts[parts.length - 1];
  }
  value = value.split(/[/?#]/)[0];
  value = value.split(':')[0];
  if (value.startsWith('*.')) {
    value = value.slice(2);
  }
  value = value.replace(/\.+$/, '');

  if (!value || value.length > 253) return null;
  if (value === 'localhost') return 'localhost';

  const labels = value.split('.');
  if (labels.length < 2) return null;

  const labelRegex = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) return null;
  }

  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  return value;
}

export function isValidDomain(rawInput) {
  return normalizeDomain(rawInput) !== null;
}

export function normalizePathPrefix(rawPath) {
  if (typeof rawPath !== 'string') return '';
  let p = rawPath.trim();
  if (!p || p === '/') return '';
  if (!p.startsWith('/')) p = `/${p}`;
  return p.replace(/\*+$/, '');
}

export function normalizeExemptPaths(input) {
  if (!input) return [];
  const list = Array.isArray(input) ? input : String(input).split(',');
  const out = [];
  for (const item of list) {
    const normalized = normalizePathPrefix(item);
    if (normalized && !out.includes(normalized)) {
      out.push(normalized);
    }
  }
  return out.slice(0, 20);
}

/**
 * Checks whether a hostname + optional pathname match a protected website rule,
 * supporting path prefixes and exempt path exceptions without domain false positives.
 */
export function hostMatchesRule(hostname, rule, pathname = '/') {
  if (!hostname || !rule || !rule.enabled) return false;
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  const domain = String(rule.domain || '').toLowerCase().replace(/\.+$/, '');
  if (!domain) return false;

  const hostMatched =
    host === domain || (rule.includeSubdomains && host.endsWith(`.${domain}`));
  if (!hostMatched) return false;

  const normalizedPath = typeof pathname === 'string' && pathname.startsWith('/') ? pathname : '/';
  const lowerPath = normalizedPath.toLowerCase();

  if (Array.isArray(rule.exemptPaths)) {
    for (const exempt of rule.exemptPaths) {
      const ep = normalizePathPrefix(exempt).toLowerCase();
      if (ep && lowerPath.startsWith(ep)) {
        return false;
      }
    }
  }

  if (rule.pathPrefix) {
    const required = normalizePathPrefix(rule.pathPrefix).toLowerCase();
    if (required && !lowerPath.startsWith(required)) {
      return false;
    }
  }

  return true;
}

export function isNewTabUrl(url) {
  if (typeof url !== 'string') return false;
  const lower = url.toLowerCase();
  return NEWTAB_URLS.some((prefix) => lower === prefix || lower.startsWith(`${prefix}?`));
}

export function isExtensionManagementUrl(url) {
  if (typeof url !== 'string') return false;
  const lower = url.trim().toLowerCase();
  return (
    lower.startsWith('chrome://extensions') ||
    lower.startsWith('brave://extensions') ||
    lower.startsWith('edge://extensions') ||
    lower.startsWith('vivaldi://extensions') ||
    lower.startsWith('opera://extensions')
  );
}

export function isLockableInternalUrl(url, securitySettings = DEFAULT_SECURITY_SETTINGS) {
  if (typeof url !== 'string' || !url.trim()) return false;
  if (isExtensionManagementUrl(url)) return false;
  const lower = url.trim().toLowerCase();
  if (lower.startsWith('devtools://') || lower.startsWith('chrome-extension://') || lower.startsWith('extension://')) {
    return false;
  }
  const isInternal =
    lower.startsWith('chrome://') ||
    lower.startsWith('brave://') ||
    lower.startsWith('edge://') ||
    lower.startsWith('vivaldi://') ||
    lower.startsWith('opera://') ||
    lower.startsWith('about:');

  if (!isInternal) return false;

  if (lower.includes('://history')) return securitySettings.lockInternalHistory !== false;
  if (lower.includes('://bookmarks')) return securitySettings.lockInternalBookmarks !== false;
  if (lower.includes('://downloads')) return securitySettings.lockInternalDownloads !== false;
  if (lower.includes('://settings') || lower.includes('://password-manager')) {
    return securitySettings.lockInternalSettings !== false;
  }

  return true;
}

export function isRestrictedUrl(url) {
  if (typeof url !== 'string' || !url.trim()) return true;
  const lower = url.trim().toLowerCase();

  for (const prefix of RESTRICTED_URL_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return true;
    }
  }

  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return true;
    }
    const host = parsed.hostname.toLowerCase();
    if (
      (host === 'chrome.google.com' && parsed.pathname.startsWith('/webstore')) ||
      host === 'chromewebstore.google.com' ||
      (host === 'microsoftedge.microsoft.com' && parsed.pathname.startsWith('/addons'))
    ) {
      return true;
    }
    if (RESTRICTED_WEBSTORE_HOSTS.includes(host) && parsed.pathname.includes('webstore')) {
      return true;
    }
  } catch {
    return true;
  }

  return false;
}

export function isSupportedWebUrl(url) {
  if (isRestrictedUrl(url)) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function normalizeRecoveryKey(rawKey) {
  if (typeof rawKey !== 'string') return '';
  return rawKey.trim().toUpperCase().replace(/[\s-]+/g, '');
}

export function isValidRecoveryKeyFormat(rawKey) {
  const normalized = normalizeRecoveryKey(rawKey);
  return /^[A-Z2-7]{32}$/.test(normalized);
}

export function validateSecuritySettings(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, error: 'Security settings must be an object.' };
  }

  const result = {};

  const boolFields = [
    'lockOnStartup',
    'dedicatedLockWindow',
    'autoLockEnabled',
    'lockOnOsLock',
    'lockOnFocusLoss',
    'restoreTabsOnUnlock',
    'progressiveCooldown',
    'sensitiveActionAuth',
    'lockInternalHistory',
    'lockInternalBookmarks',
    'lockInternalDownloads',
    'lockInternalSettings'
  ];

  for (const field of boolFields) {
    if (field in input) {
      if (typeof input[field] !== 'boolean') {
        return { valid: false, error: `Field "${field}" must be a boolean.` };
      }
      result[field] = input[field];
    }
  }

  if ('inactivityTimeoutMinutes' in input) {
    const val = Number(input.inactivityTimeoutMinutes);
    if (!Number.isFinite(val) || val < 0 || val > 1440 || (val > 0 && val < 0.5)) {
      return { valid: false, error: 'Inactivity timeout must be 0 (disabled) or between 0.5 and 1440 minutes.' };
    }
    result.inactivityTimeoutMinutes = val;
  }

  if ('customTimeoutMinutes' in input) {
    const val = Number(input.customTimeoutMinutes);
    if (!Number.isFinite(val) || val < 0.5 || val > 1440) {
      return { valid: false, error: 'Custom timeout must be between 0.5 and 1440 minutes.' };
    }
    result.customTimeoutMinutes = val;
  }

  if ('autoLockGraceSeconds' in input) {
    const val = Number(input.autoLockGraceSeconds);
    if (!Number.isInteger(val) || val < 0 || val > 60) {
      return { valid: false, error: 'Auto-lock grace period must be between 0 and 60 seconds.' };
    }
    result.autoLockGraceSeconds = val;
  }

  if ('maxFailedAttempts' in input) {
    const val = Number(input.maxFailedAttempts);
    if (!Number.isInteger(val) || val < 1 || val > 25) {
      return { valid: false, error: 'Max failed attempts must be an integer between 1 and 25.' };
    }
    result.maxFailedAttempts = val;
  }

  if ('pinMaxAttempts' in input) {
    const val = Number(input.pinMaxAttempts);
    if (!Number.isInteger(val) || val < 1 || val > 10) {
      return { valid: false, error: 'PIN attempt limit must be an integer between 1 and 10.' };
    }
    result.pinMaxAttempts = val;
  }

  if ('baseCooldownSeconds' in input) {
    const val = Number(input.baseCooldownSeconds);
    if (!Number.isInteger(val) || val < 5 || val > 3600) {
      return { valid: false, error: 'Cooldown duration must be an integer between 5 and 3600 seconds.' };
    }
    result.baseCooldownSeconds = val;
  }

  if ('websiteUnlockMinutes' in input) {
    const val = Number(input.websiteUnlockMinutes);
    if (!Number.isInteger(val) || val < 1 || val > 1440) {
      return { valid: false, error: 'Website unlock duration must be an integer between 1 and 1440 minutes.' };
    }
    result.websiteUnlockMinutes = val;
  }

  if ('maxActivityLogs' in input) {
    const val = Number(input.maxActivityLogs);
    if (!Number.isInteger(val) || val < 50 || val > 5000) {
      return { valid: false, error: 'Maximum activity logs must be an integer between 50 and 5000.' };
    }
    result.maxActivityLogs = val;
  }

  return { valid: true, value: result };
}

export function validateAppearanceSettings(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, error: 'Appearance settings must be an object.' };
  }

  const result = {};
  if ('theme' in input) {
    if (!Object.values(THEMES).includes(input.theme)) {
      return { valid: false, error: 'Theme must be system, light, dark, or high-contrast.' };
    }
    result.theme = input.theme;
  }

  if ('animationsEnabled' in input) {
    if (typeof input.animationsEnabled !== 'boolean') {
      return { valid: false, error: 'Animations setting must be a boolean.' };
    }
    result.animationsEnabled = input.animationsEnabled;
  }

  if ('accentColor' in input) {
    if (input.accentColor !== 'custom' && !Object.values(ACCENT_COLORS).includes(input.accentColor)) {
      return { valid: false, error: 'Invalid accent color selection.' };
    }
    result.accentColor = input.accentColor;
  }

  if ('customAccentHex' in input) {
    if (typeof input.customAccentHex !== 'string' || !/^#[0-9a-fA-F]{6}$/.test(input.customAccentHex.trim())) {
      return { valid: false, error: 'Custom accent color must be a 6-digit hex value (e.g., #0f62fe).' };
    }
    result.customAccentHex = input.customAccentHex.trim().toLowerCase();
  }

  if ('stealthMode' in input) {
    if (typeof input.stealthMode !== 'boolean') {
      return { valid: false, error: 'Stealth mode setting must be a boolean.' };
    }
    result.stealthMode = input.stealthMode;
  }

  if ('lockGreeting' in input) {
    if (typeof input.lockGreeting !== 'string') {
      return { valid: false, error: 'Lock greeting must be text.' };
    }
    result.lockGreeting = input.lockGreeting.trim().slice(0, 80);
  }

  return { valid: true, value: result };
}

const TIME_HHMM_REGEX = /^([01]\d|2[0-3]):[0-5]\d$/;

export function validateSchedules(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, error: 'Schedules must be an object.' };
  }

  const result = {};

  for (const flag of ['browserScheduleEnabled', 'websiteScheduleEnabled']) {
    if (flag in input) {
      if (typeof input[flag] !== 'boolean') {
        return { valid: false, error: `Field "${flag}" must be a boolean.` };
      }
      result[flag] = input[flag];
    }
  }

  for (const daysField of ['browserDays', 'websiteDays']) {
    if (daysField in input) {
      if (!Array.isArray(input[daysField])) {
        return { valid: false, error: `Field "${daysField}" must be an array of weekdays (0-6).` };
      }
      const uniqueDays = [...new Set(input[daysField].map(Number))].filter(
        (d) => Number.isInteger(d) && d >= 0 && d <= 6
      );
      result[daysField] = uniqueDays.sort((a, b) => a - b);
    }
  }

  for (const timeField of ['browserStartTime', 'browserEndTime', 'websiteStartTime', 'websiteEndTime']) {
    if (timeField in input) {
      if (typeof input[timeField] !== 'string' || !TIME_HHMM_REGEX.test(input[timeField])) {
        return { valid: false, error: `Time "${timeField}" must be in HH:MM (24-hour) format.` };
      }
      result[timeField] = input[timeField];
    }
  }

  return { valid: true, value: result };
}

export function validateImportedConfig(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, error: 'Configuration file must contain a JSON object.' };
  }

  if (payload.application !== 'BrowseGuard') {
    return { valid: false, error: 'Unrecognized configuration file (missing BrowseGuard identifier).' };
  }

  if (!Number.isInteger(payload.schemaVersion) || payload.schemaVersion < 1 || payload.schemaVersion > SCHEMA_VERSION) {
    return { valid: false, error: `Unsupported configuration schema version: ${String(payload.schemaVersion)}.` };
  }

  const forbiddenKeys = [
    'auth',
    'webauthn',
    'passwordHash',
    'passwordSalt',
    'pinHash',
    'pinSalt',
    'recoveryHash',
    'recoverySalt',
    'lockedTabs',
    'securityState'
  ];
  for (const key of forbiddenKeys) {
    if (key in payload) {
      return { valid: false, error: `Configuration contains prohibited sensitive field "${key}".` };
    }
  }

  const securityCheck = validateSecuritySettings(payload.security || {});
  if (!securityCheck.valid) {
    return { valid: false, error: `Invalid security settings: ${securityCheck.error}` };
  }

  const appearanceCheck = validateAppearanceSettings(payload.appearance || {});
  if (!appearanceCheck.valid) {
    return { valid: false, error: `Invalid appearance settings: ${appearanceCheck.error}` };
  }

  const schedulesCheck = validateSchedules(payload.schedules || {});
  if (!schedulesCheck.valid) {
    return { valid: false, error: `Invalid schedules: ${schedulesCheck.error}` };
  }

  const websites = [];
  if ('protectedWebsites' in payload) {
    if (!Array.isArray(payload.protectedWebsites)) {
      return { valid: false, error: 'protectedWebsites must be an array.' };
    }
    if (payload.protectedWebsites.length > 1000) {
      return { valid: false, error: 'Too many protected website rules in backup (max 1000).' };
    }

    const seenDomains = new Set();
    for (const item of payload.protectedWebsites) {
      if (!item || typeof item !== 'object') {
        return { valid: false, error: 'Each protected website entry must be an object.' };
      }
      const normalized = normalizeDomain(item.domain);
      if (!normalized) {
        return { valid: false, error: `Invalid protected domain in backup: ${String(item.domain)}` };
      }
      const pathPrefix = normalizePathPrefix(item.pathPrefix || '');
      const dedupeKey = `${normalized}|${pathPrefix}`;
      if (seenDomains.has(dedupeKey)) continue;
      seenDomains.add(dedupeKey);

      const unlockMins =
        item.unlockMinutes !== null && item.unlockMinutes !== undefined && item.unlockMinutes !== ''
          ? Number(item.unlockMinutes)
          : null;

      websites.push({
        id: typeof item.id === 'string' && item.id.trim() ? item.id.trim().slice(0, 64) : undefined,
        domain: normalized,
        includeSubdomains: typeof item.includeSubdomains === 'boolean' ? item.includeSubdomains : true,
        enabled: typeof item.enabled === 'boolean' ? item.enabled : true,
        note: typeof item.note === 'string' ? item.note.trim().slice(0, 120) : '',
        pathPrefix,
        exemptPaths: normalizeExemptPaths(item.exemptPaths),
        unlockMinutes:
          unlockMins !== null && Number.isInteger(unlockMins) && unlockMins >= 1 && unlockMins <= 1440
            ? unlockMins
            : null,
        relockOnTabClose: Boolean(item.relockOnTabClose)
      });
    }
  }

  return {
    valid: true,
    value: {
      schemaVersion: payload.schemaVersion,
      security: { ...DEFAULT_SECURITY_SETTINGS, ...securityCheck.value },
      appearance: { ...DEFAULT_APPEARANCE_SETTINGS, ...appearanceCheck.value },
      schedules: { ...DEFAULT_SCHEDULES, ...schedulesCheck.value },
      protectedWebsites: websites
    }
  };
}
