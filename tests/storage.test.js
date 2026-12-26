import {
  exportEncryptedSettings,
  exportNonSensitiveSettings,
  importEncryptedSettings,
  importNonSensitiveSettings,
  resetSettingsToDefaults,
  updateAppearanceSettings,
  updateSecuritySettings
} from '../services/settings.service.js';
import {
  ensureInitializedAndMigrate,
  localGet,
  localSet
} from '../services/storage.service.js';
import {
  AUTH_STATES,
  DEFAULT_SECURITY_SETTINGS,
  LOCAL_STORAGE_KEYS,
  SCHEMA_VERSION,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { assert, assertEqual, assertRejects, createMockChrome, runSuite } from './test-harness.js';

export function runStorageTests() {
  return runSuite('Storage & Settings Service', [
    ['initializes default schema and session keys on fresh install', async () => {
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();

      const local = await localGet([
        LOCAL_STORAGE_KEYS.SCHEMA_VERSION,
        LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
        LOCAL_STORAGE_KEYS.SECURITY
      ]);
      assertEqual(local[LOCAL_STORAGE_KEYS.SCHEMA_VERSION], SCHEMA_VERSION);
      assertEqual(local[LOCAL_STORAGE_KEYS.SETUP_COMPLETED], false);
      assertEqual(
        local[LOCAL_STORAGE_KEYS.SECURITY].maxFailedAttempts,
        DEFAULT_SECURITY_SETTINGS.maxFailedAttempts
      );
      assertEqual(mock.__inspect.sessionStore[SESSION_STORAGE_KEYS.LOCK_STATE], AUTH_STATES.UNCONFIGURED);
    }],

    ['recovers safely from corrupted settings and missing auth', async () => {
      createMockChrome();
      await localSet({
        [LOCAL_STORAGE_KEYS.SCHEMA_VERSION]: 0,
        [LOCAL_STORAGE_KEYS.SETUP_COMPLETED]: true,
        [LOCAL_STORAGE_KEYS.AUTH]: null,
        [LOCAL_STORAGE_KEYS.SECURITY]: { maxFailedAttempts: 999 }
      });

      await ensureInitializedAndMigrate();
      const local = await localGet([
        LOCAL_STORAGE_KEYS.SCHEMA_VERSION,
        LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
        LOCAL_STORAGE_KEYS.SECURITY
      ]);

      assertEqual(local[LOCAL_STORAGE_KEYS.SCHEMA_VERSION], SCHEMA_VERSION);
      assertEqual(local[LOCAL_STORAGE_KEYS.SETUP_COMPLETED], false, 'Missing auth must force setupCompleted=false');
      assertEqual(local[LOCAL_STORAGE_KEYS.SECURITY].maxFailedAttempts, DEFAULT_SECURITY_SETTINGS.maxFailedAttempts);
    }],

    ['exports strictly non-sensitive settings and imports valid backups', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();
      await localSet({
        [LOCAL_STORAGE_KEYS.AUTH]: { passwordHash: 'secret-hash', passwordSalt: 'secret-salt' }
      });
      await updateSecuritySettings({ inactivityTimeoutMinutes: 15, lockOnFocusLoss: true });

      const exported = await exportNonSensitiveSettings();
      assertEqual(exported.application, 'BrowseGuard');
      assert(!('auth' in exported), 'Export must never include auth');
      assert(!('passwordHash' in exported), 'Export must never include passwordHash');
      assert(!('securityState' in exported), 'Export must never include securityState');

      exported.protectedWebsites = [
        { domain: 'https://mail.example.com/inbox', includeSubdomains: false, enabled: true, note: 'Mail' }
      ];
      await resetSettingsToDefaults();

      const imported = await importNonSensitiveSettings(exported);
      assertEqual(imported.security.inactivityTimeoutMinutes, 15);
      assertEqual(imported.security.lockOnFocusLoss, true);
      assertEqual(imported.protectedWebsitesCount, 1);
    }],

    ['rejects malformed or forbidden backup payloads', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();

      await assertRejects(() => importNonSensitiveSettings({ application: 'OtherApp' }), 'Unrecognized');
      await assertRejects(
        () => importNonSensitiveSettings({ application: 'BrowseGuard', schemaVersion: 999 }),
        'Unsupported configuration schema'
      );
      await assertRejects(
        () => importNonSensitiveSettings({ application: 'BrowseGuard', schemaVersion: 1, auth: {} }),
        'prohibited sensitive field'
      );
    }],

    ['propagates storage write failures cleanly as AppError', async () => {
      const mock = createMockChrome();
      mock.storage.local.set = async () => {
        throw new Error('QUOTA_BYTES quota exceeded');
      };
      await assertRejects(() => localSet({ test: 1 }), 'quota exceeded');
    }],

    ['exports and imports encrypted AES-256-GCM backups safely', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();
      await updateSecuritySettings({ autoLockGraceSeconds: 15, lockInternalHistory: false });

      const encrypted = await exportEncryptedSettings('ExportSecret#99');
      await resetSettingsToDefaults();

      const imported = await importEncryptedSettings(encrypted, 'ExportSecret#99');
      assertEqual(imported.security.autoLockGraceSeconds, 15);
      assertEqual(imported.security.lockInternalHistory, false);

      await assertRejects(
        () => importEncryptedSettings(encrypted, 'WrongSecret#99'),
        'Incorrect backup passphrase'
      );
    }],

    ['validates and persists custom hex accent color across backups', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();

      const updated = await updateAppearanceSettings({
        accentColor: 'custom',
        customAccentHex: '#10B981'
      });
      assertEqual(updated.accentColor, 'custom');
      assertEqual(updated.customAccentHex, '#10b981');

      await assertRejects(
        () => updateAppearanceSettings({ accentColor: 'custom', customAccentHex: 'not-a-hex' }),
        '6-digit hex value'
      );

      const exported = await exportNonSensitiveSettings();
      assertEqual(exported.appearance.accentColor, 'custom');
      assertEqual(exported.appearance.customAccentHex, '#10b981');

      await resetSettingsToDefaults();
      const imported = await importNonSensitiveSettings(exported);
      assertEqual(imported.appearance.accentColor, 'custom');
      assertEqual(imported.appearance.customAccentHex, '#10b981');
    }]
  ]);
}
