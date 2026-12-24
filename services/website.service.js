import {
  EXTENSION_PAGES,
  LOCAL_STORAGE_KEYS,
  SESSION_STORAGE_KEYS,
  WEBSITE_CATEGORY_PACKS
} from '../utils/constants.js';
import { AppError, ERROR_CODES, logSafeError } from '../utils/error-handler.js';
import { generateId } from '../utils/helpers.js';
import {
  hostMatchesRule,
  isSupportedWebUrl,
  normalizeDomain,
  normalizeExemptPaths,
  normalizePathPrefix
} from '../utils/validators.js';
import { getSchedules, isWebsiteScheduleActive } from './schedule.service.js';
import { localGet, localSet, sessionGet, sessionSet } from './storage.service.js';

function escapeRegexLiteral(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export async function getProtectedWebsites() {
  const data = await localGet([LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]);
  return Array.isArray(data[LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES])
    ? data[LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]
    : [];
}

function parseOptionalUnlockMinutes(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  const val = Number(raw);
  if (!Number.isInteger(val) || val < 1 || val > 1440) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      'Per-website unlock duration must be blank (use default) or an integer between 1 and 1440 minutes.'
    );
  }
  return val;
}

export async function addProtectedWebsite({
  domain,
  includeSubdomains = true,
  enabled = true,
  note = '',
  pathPrefix = '',
  exemptPaths = [],
  unlockMinutes = null,
  relockOnTabClose = false
}) {
  const normalized = normalizeDomain(domain);
  if (!normalized) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      'Please enter a valid domain name (for example, example.com).'
    );
  }

  const normalizedPath = normalizePathPrefix(pathPrefix);
  const normalizedExempt = normalizeExemptPaths(exemptPaths);
  const parsedUnlock = parseOptionalUnlockMinutes(unlockMinutes);

  const websites = await getProtectedWebsites();
  if (websites.some((item) => item.domain === normalized && (item.pathPrefix || '') === normalizedPath)) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      `Rule for "${normalized}${normalizedPath}" is already in the protected websites list.`
    );
  }

  const now = Date.now();
  const entry = {
    id: generateId(),
    domain: normalized,
    includeSubdomains: Boolean(includeSubdomains),
    enabled: Boolean(enabled),
    note: typeof note === 'string' ? note.trim().slice(0, 120) : '',
    pathPrefix: normalizedPath,
    exemptPaths: normalizedExempt,
    unlockMinutes: parsedUnlock,
    relockOnTabClose: Boolean(relockOnTabClose),
    createdAt: now,
    updatedAt: now
  };

  await localSet({ [LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]: [entry, ...websites] });
  return entry;
}

export async function addWebsiteCategoryPack(packKey) {
  const pack = WEBSITE_CATEGORY_PACKS[packKey];
  if (!pack) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Unknown website category pack.');
  }

  const websites = await getProtectedWebsites();
  const existingKeys = new Set(websites.map((w) => `${w.domain}|${w.pathPrefix || ''}`));
  const now = Date.now();
  const addedEntries = [];

  for (const rawDomain of pack.domains) {
    const normalized = normalizeDomain(rawDomain);
    if (!normalized) continue;
    const key = `${normalized}|`;
    if (existingKeys.has(key)) continue;
    existingKeys.add(key);

    addedEntries.push({
      id: generateId(),
      domain: normalized,
      includeSubdomains: true,
      enabled: true,
      note: pack.label,
      pathPrefix: '',
      exemptPaths: [],
      unlockMinutes: null,
      relockOnTabClose: false,
      createdAt: now,
      updatedAt: now
    });
  }

  if (addedEntries.length > 0) {
    await localSet({ [LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]: [...addedEntries, ...websites] });
  }

  return {
    packLabel: pack.label,
    addedCount: addedEntries.length,
    skippedCount: pack.domains.length - addedEntries.length
  };
}

export async function updateProtectedWebsite(id, updates) {
  const websites = await getProtectedWebsites();
  const index = websites.findIndex((item) => item.id === id);
  if (index === -1) {
    throw new AppError(ERROR_CODES.NOT_FOUND, 'Protected website rule not found.');
  }

  const existing = websites[index];
  let nextDomain = existing.domain;
  const nextPath = 'pathPrefix' in updates ? normalizePathPrefix(updates.pathPrefix) : (existing.pathPrefix || '');

  if ('domain' in updates) {
    const normalized = normalizeDomain(updates.domain);
    if (!normalized) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Please enter a valid domain name.');
    }
    nextDomain = normalized;
  }

  if (websites.some((item) => item.id !== id && item.domain === nextDomain && (item.pathPrefix || '') === nextPath)) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      `Rule for "${nextDomain}${nextPath}" already exists.`
    );
  }

  const updated = {
    ...existing,
    domain: nextDomain,
    includeSubdomains:
      'includeSubdomains' in updates ? Boolean(updates.includeSubdomains) : existing.includeSubdomains,
    enabled: 'enabled' in updates ? Boolean(updates.enabled) : existing.enabled,
    note: 'note' in updates && typeof updates.note === 'string' ? updates.note.trim().slice(0, 120) : existing.note,
    pathPrefix: nextPath,
    exemptPaths: 'exemptPaths' in updates ? normalizeExemptPaths(updates.exemptPaths) : (existing.exemptPaths || []),
    unlockMinutes:
      'unlockMinutes' in updates ? parseOptionalUnlockMinutes(updates.unlockMinutes) : (existing.unlockMinutes ?? null),
    relockOnTabClose:
      'relockOnTabClose' in updates ? Boolean(updates.relockOnTabClose) : Boolean(existing.relockOnTabClose),
    updatedAt: Date.now()
  };

  const nextList = [...websites];
  nextList[index] = updated;
  await localSet({ [LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]: nextList });
  return updated;
}

export async function deleteProtectedWebsite(id) {
  const websites = await getProtectedWebsites();
  const nextList = websites.filter((item) => item.id !== id);
  if (nextList.length === websites.length) {
    throw new AppError(ERROR_CODES.NOT_FOUND, 'Protected website rule not found.');
  }
  await localSet({ [LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]: nextList });
  return true;
}

export async function getWebsiteAuthorizations() {
  const data = await sessionGet([SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS]);
  const raw = data[SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS];
  return raw && typeof raw === 'object' ? raw : {};
}

export async function pruneExpiredWebsiteAuthorizations() {
  const current = await getWebsiteAuthorizations();
  const now = Date.now();
  const pruned = {};
  let changed = false;

  for (const [ruleId, expiresAt] of Object.entries(current)) {
    if (typeof expiresAt === 'number' && expiresAt > now) {
      pruned[ruleId] = expiresAt;
    } else {
      changed = true;
    }
  }

  if (changed) {
    await sessionSet({ [SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS]: pruned });
  }
  return pruned;
}

export async function grantWebsiteAuthorization(ruleId, durationMinutes) {
  const current = await pruneExpiredWebsiteAuthorizations();
  const expiresAt = Date.now() + Math.max(1, durationMinutes) * 60 * 1000;
  const next = { ...current, [ruleId]: expiresAt };
  await sessionSet({ [SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS]: next });
  return { ruleId, expiresAt, authorizations: next };
}

export async function revokeWebsiteAuthorization(ruleId) {
  const current = await getWebsiteAuthorizations();
  if (!(ruleId in current)) return false;
  const next = { ...current };
  delete next[ruleId];
  await sessionSet({ [SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS]: next });
  return true;
}

export async function clearWebsiteAuthorizations() {
  await sessionSet({ [SESSION_STORAGE_KEYS.WEBSITE_AUTHORIZATIONS]: {} });
}

export function isRuleAuthorized(ruleId, authorizations, now = Date.now()) {
  if (!ruleId || !authorizations) return false;
  const expiresAt = authorizations[ruleId];
  return typeof expiresAt === 'number' && expiresAt > now;
}

export function findMatchingUnauthorizedRule(
  url,
  websites,
  authorizations,
  now = Date.now(),
  schedules = null
) {
  if (!isSupportedWebUrl(url) || !Array.isArray(websites) || websites.length === 0) {
    return null;
  }
  if (schedules && !isWebsiteScheduleActive(schedules, new Date(now))) {
    return null;
  }

  let hostname = '';
  let pathname = '/';
  try {
    const parsed = new URL(url);
    hostname = parsed.hostname.toLowerCase();
    pathname = parsed.pathname || '/';
  } catch {
    return null;
  }

  for (const rule of websites) {
    if (!rule.enabled) continue;
    if (hostMatchesRule(hostname, rule, pathname) && !isRuleAuthorized(rule.id, authorizations, now)) {
      return rule;
    }
  }
  return null;
}

export async function syncDeclarativeNetRequestRules(isBrowserLocked = false) {
  if (
    typeof chrome === 'undefined' ||
    !chrome.declarativeNetRequest ||
    typeof chrome.declarativeNetRequest.updateDynamicRules !== 'function'
  ) {
    return;
  }

  try {
    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existingRules.map((rule) => rule.id);

    const addRules = [];
    const schedules = await getSchedules();
    const scheduleActive = isWebsiteScheduleActive(schedules);

    if (!isBrowserLocked && scheduleActive) {
      const websites = await getProtectedWebsites();
      const authorizations = await pruneExpiredWebsiteAuthorizations();
      const now = Date.now();

      let nextId = 1000;
      for (const site of websites) {
        if (!site.enabled || isRuleAuthorized(site.id, authorizations, now)) {
          continue;
        }
        // Rules with exemptPaths are enforced cleanly via webNavigation + tabs
        if (Array.isArray(site.exemptPaths) && site.exemptPaths.length > 0) {
          continue;
        }

        const pathSuffix = site.pathPrefix ? escapeRegexLiteral(site.pathPrefix) : '';
        let condition;

        if (site.includeSubdomains && !site.pathPrefix) {
          condition = {
            urlFilter: `||${site.domain}^`,
            resourceTypes: ['main_frame']
          };
        } else if (site.includeSubdomains && site.pathPrefix) {
          condition = {
            regexFilter: `^https?://([a-z0-9-]+\\.)*${escapeRegexLiteral(site.domain)}(:[0-9]+)?${pathSuffix}`,
            resourceTypes: ['main_frame']
          };
        } else {
          condition = {
            regexFilter: `^https?://${escapeRegexLiteral(site.domain)}(:[0-9]+)?${pathSuffix || '(/|$)'}`,
            resourceTypes: ['main_frame']
          };
        }

        addRules.push({
          id: nextId,
          priority: 1,
          action: {
            type: 'redirect',
            redirect: {
              extensionPath: `/${EXTENSION_PAGES.LOCK}?mode=website`
            }
          },
          condition
        });
        nextId += 1;
      }
    }

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules
    });
  } catch (error) {
    logSafeError('syncDNR', error);
  }
}
