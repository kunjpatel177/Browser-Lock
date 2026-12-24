import {
  DEFAULT_APPEARANCE_SETTINGS,
  DEFAULT_SCHEDULES,
  DEFAULT_SECURITY_SETTINGS,
  EXTENSION_VERSION,
  LOCAL_STORAGE_KEYS,
  SCHEMA_VERSION
} from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { generateId } from '../utils/helpers.js';
import {
  validateAppearanceSettings,
  validateImportedConfig,
  validateSecuritySettings
} from '../utils/validators.js';
import { decryptJsonPayload, encryptJsonPayload } from './crypto.service.js';
import { localGet, localSet } from './storage.service.js';

export async function getSecuritySettings() {
  const data = await localGet([LOCAL_STORAGE_KEYS.SECURITY]);
  return { ...DEFAULT_SECURITY_SETTINGS, ...(data[LOCAL_STORAGE_KEYS.SECURITY] || {}) };
}

export async function updateSecuritySettings(partial) {
  const validation = validateSecuritySettings(partial);
  if (!validation.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, validation.error);
  }
  const current = await getSecuritySettings();
  const next = { ...current, ...validation.value };
  await localSet({ [LOCAL_STORAGE_KEYS.SECURITY]: next });
  return next;
}

export async function getAppearanceSettings() {
  const data = await localGet([LOCAL_STORAGE_KEYS.APPEARANCE]);
  return { ...DEFAULT_APPEARANCE_SETTINGS, ...(data[LOCAL_STORAGE_KEYS.APPEARANCE] || {}) };
}

export async function updateAppearanceSettings(partial) {
  const validation = validateAppearanceSettings(partial);
  if (!validation.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, validation.error);
  }
  const current = await getAppearanceSettings();
  const next = { ...current, ...validation.value };
  await localSet({ [LOCAL_STORAGE_KEYS.APPEARANCE]: next });
  return next;
}

export async function exportNonSensitiveSettings() {
  const data = await localGet([
    LOCAL_STORAGE_KEYS.SECURITY,
    LOCAL_STORAGE_KEYS.APPEARANCE,
    LOCAL_STORAGE_KEYS.SCHEDULES,
    LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES
  ]);

  const security = { ...DEFAULT_SECURITY_SETTINGS, ...(data[LOCAL_STORAGE_KEYS.SECURITY] || {}) };
  const appearance = { ...DEFAULT_APPEARANCE_SETTINGS, ...(data[LOCAL_STORAGE_KEYS.APPEARANCE] || {}) };
  const schedules = { ...DEFAULT_SCHEDULES, ...(data[LOCAL_STORAGE_KEYS.SCHEDULES] || {}) };
  const rawWebsites = Array.isArray(data[LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES])
    ? data[LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]
    : [];

  const protectedWebsites = rawWebsites.map((site) => ({
    id: site.id,
    domain: site.domain,
    includeSubdomains: Boolean(site.includeSubdomains),
    enabled: Boolean(site.enabled),
    note: typeof site.note === 'string' ? site.note : '',
    pathPrefix: site.pathPrefix || '',
    exemptPaths: Array.isArray(site.exemptPaths) ? site.exemptPaths : [],
    unlockMinutes: Number.isInteger(site.unlockMinutes) ? site.unlockMinutes : null,
    relockOnTabClose: Boolean(site.relockOnTabClose)
  }));

  return {
    application: 'BrowseGuard',
    extensionVersion: EXTENSION_VERSION,
    schemaVersion: SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    security,
    appearance,
    schedules,
    protectedWebsites
  };
}

export async function exportEncryptedSettings(passphrase) {
  const payload = await exportNonSensitiveSettings();
  return encryptJsonPayload(payload, passphrase);
}

export async function importNonSensitiveSettings(rawPayload) {
  const validation = validateImportedConfig(rawPayload);
  if (!validation.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, validation.error);
  }

  const now = Date.now();
  const importedSites = validation.value.protectedWebsites.map((site) => ({
    id: site.id || generateId(),
    domain: site.domain,
    includeSubdomains: site.includeSubdomains,
    enabled: site.enabled,
    note: site.note,
    pathPrefix: site.pathPrefix || '',
    exemptPaths: Array.isArray(site.exemptPaths) ? site.exemptPaths : [],
    unlockMinutes: Number.isInteger(site.unlockMinutes) ? site.unlockMinutes : null,
    relockOnTabClose: Boolean(site.relockOnTabClose),
    createdAt: now,
    updatedAt: now
  }));

  await localSet({
    [LOCAL_STORAGE_KEYS.SECURITY]: validation.value.security,
    [LOCAL_STORAGE_KEYS.APPEARANCE]: validation.value.appearance,
    [LOCAL_STORAGE_KEYS.SCHEDULES]: validation.value.schedules,
    [LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]: importedSites
  });

  return {
    security: validation.value.security,
    appearance: validation.value.appearance,
    schedules: validation.value.schedules,
    protectedWebsitesCount: importedSites.length
  };
}

export async function importEncryptedSettings(envelope, passphrase) {
  const decrypted = await decryptJsonPayload(envelope, passphrase);
  return importNonSensitiveSettings(decrypted);
}

export async function resetSettingsToDefaults() {
  const security = { ...DEFAULT_SECURITY_SETTINGS };
  const appearance = { ...DEFAULT_APPEARANCE_SETTINGS };
  const schedules = { ...DEFAULT_SCHEDULES };
  await localSet({
    [LOCAL_STORAGE_KEYS.SECURITY]: security,
    [LOCAL_STORAGE_KEYS.APPEARANCE]: appearance,
    [LOCAL_STORAGE_KEYS.SCHEDULES]: schedules,
    [LOCAL_STORAGE_KEYS.PROTECTED_WEBSITES]: []
  });
  return { security, appearance, schedules };
}
