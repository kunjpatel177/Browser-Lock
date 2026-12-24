import {
  changeMasterPassword,
  completeInitialSetup,
  dismissSecurityAlert,
  getAuthSnapshot,
  regenerateRecoveryKey,
  removeQuickPin,
  resetPasswordWithRecoveryKey,
  setQuickPin,
  verifyMasterPassword,
  verifyQuickPin
} from '../services/auth.service.js';
import { bytesToBase64, bytesToBase64Url } from '../services/crypto.service.js';
import { ensureInitializedAndMigrate, localGet } from '../services/storage.service.js';
import { updateSecuritySettings } from '../services/settings.service.js';
import {
  issueWebAuthnChallenge,
  registerWebAuthnCredential,
  verifyWebAuthnAssertion
} from '../services/webauthn.service.js';
import { AUTH_STATES, LOCAL_STORAGE_KEYS } from '../utils/constants.js';
import { evaluatePasswordStrength, validatePinFormat } from '../utils/validators.js';
import { assert, assertEqual, assertRejects, createMockChrome, runSuite } from './test-harness.js';

function p1363ToDer(p1363Bytes) {
  const encodeInt = (slice) => {
    let i = 0;
    while (i < slice.length - 1 && slice[i] === 0) i += 1;
    let trimmed = slice.slice(i);
    if (trimmed[0] & 0x80) {
      const prefixed = new Uint8Array(trimmed.length + 1);
      prefixed[0] = 0;
      prefixed.set(trimmed, 1);
      trimmed = prefixed;
    }
    return new Uint8Array([0x02, trimmed.length, ...trimmed]);
  };
  const rDer = encodeInt(p1363Bytes.slice(0, 32));
  const sDer = encodeInt(p1363Bytes.slice(32, 64));
  return new Uint8Array([0x30, rDer.length + sDer.length, ...rDer, ...sDer]);
}

export function runAuthTests() {
  return runSuite('Authentication, PIN, WebAuthn & Recovery', [
    ['validates password and PIN strength accurately', async () => {
      assert(!evaluatePasswordStrength('short').valid, 'Short password must fail');
      assert(!evaluatePasswordStrength('password123').valid, 'Common weak password must fail');
      assert(!evaluatePasswordStrength('aaaaaaaaaaaa').valid, 'Repeated characters must fail');
      const strong = evaluatePasswordStrength('V@ultGuard#2026');
      assert(strong.valid, 'Strong mixed password must pass');
      assert(strong.score >= 3, 'Strong password should score >= 3');

      assert(!validatePinFormat('12').valid, 'Short PIN must fail');
      assert(!validatePinFormat('1234').valid, 'Weak sequential PIN must fail');
      assert(!validatePinFormat('1111').valid, 'Repeated PIN must fail');
      assert(validatePinFormat('739204').valid, 'Strong numeric PIN must pass');
    }],

    ['completes initial setup without storing plaintext password or recovery key', async () => {
      const mock = createMockChrome();
      await ensureInitializedAndMigrate();

      const pw = 'MasterPass!2026';
      const setupResult = await completeInitialSetup({
        password: pw,
        confirmPassword: pw,
        initialPreferences: { lockOnStartup: true, inactivityTimeoutMinutes: 10 }
      });

      assert(setupResult.recoveryKey.length >= 32, 'Should return generated recovery key once');
      const storedAuth = mock.__inspect.localStore[LOCAL_STORAGE_KEYS.AUTH];
      assert(storedAuth.passwordHash !== pw, 'Must never store plaintext password');
      assert(storedAuth.recoveryHash !== setupResult.recoveryKey, 'Must never store plaintext recovery key');
      assert(storedAuth.passwordSalt !== storedAuth.recoverySalt, 'Must use independent salts');

      const snap = await getAuthSnapshot();
      assertEqual(snap.effectiveState, AUTH_STATES.UNLOCKED);
    }],

    ['tracks failed attempts, triggers persistent cooldown, and surfaces tamper alert until dismissed', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'MasterPass!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });
      await updateSecuritySettings({ maxFailedAttempts: 3, baseCooldownSeconds: 20, progressiveCooldown: true });

      const r1 = await verifyMasterPassword('Wrong1!');
      assertEqual(r1.verified, false);
      assertEqual(r1.remainingAttempts, 2);

      const r2 = await verifyMasterPassword('Wrong2!');
      assertEqual(r2.verified, false);
      assertEqual(r2.remainingAttempts, 1);

      const r3 = await verifyMasterPassword('Wrong3!');
      assertEqual(r3.verified, false);
      assertEqual(r3.remainingAttempts, 0);
      assert(r3.cooldownUntil > Date.now(), 'Cooldown expiration timestamp must be set');

      const snapDuringCooldown = await getAuthSnapshot();
      assertEqual(snapDuringCooldown.effectiveState, AUTH_STATES.COOLDOWN);
      assertEqual(snapDuringCooldown.unacknowledgedFailures, 3);

      await assertRejects(() => verifyMasterPassword(pw), 'Too many failed attempts');

      const local = await localGet([LOCAL_STORAGE_KEYS.SECURITY_STATE]);
      local[LOCAL_STORAGE_KEYS.SECURITY_STATE].cooldownUntil = Date.now() - 1000;
      await chrome.storage.local.set(local);

      const ok = await verifyMasterPassword(pw);
      assertEqual(ok.verified, true);
      assertEqual((await getAuthSnapshot()).unacknowledgedFailures, 3, 'Tamper alert stays visible after unlock');

      await dismissSecurityAlert();
      assertEqual((await getAuthSnapshot()).unacknowledgedFailures, 0);
    }],

    ['configures Quick PIN, enforces session PIN lockout, and allows removal', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'PinMaster!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });
      await updateSecuritySettings({ pinMaxAttempts: 2 });

      await setQuickPin({ currentPassword: pw, pin: '849271' });
      assertEqual((await getAuthSnapshot()).pinConfigured, true);

      const okPin = await verifyQuickPin('849271');
      assertEqual(okPin.verified, true);

      const bad1 = await verifyQuickPin('111999');
      assertEqual(bad1.verified, false);
      assertEqual(bad1.pinLockedOut, false);

      const bad2 = await verifyQuickPin('222888');
      assertEqual(bad2.verified, false);
      assertEqual(bad2.pinLockedOut, true);

      await assertRejects(() => verifyQuickPin('849271'), 'Quick PIN is locked for this session');

      await removeQuickPin({ currentPassword: pw });
      assertEqual((await getAuthSnapshot()).pinConfigured, false);
    }],

    ['verifies WebAuthn ES256 assertion signatures and rejects replays', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();
      const pw = 'WebAuthnMaster!2026';
      await completeInitialSetup({ password: pw, confirmPassword: pw });

      const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
      );
      const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
      const credId = bytesToBase64Url(new Uint8Array([9, 8, 7, 6, 5, 4]));

      await registerWebAuthnCredential({
        credentialIdBase64Url: credId,
        publicKeySpkiBase64: bytesToBase64(spki),
        label: 'Test Platform Authenticator'
      });

      const challenge = await issueWebAuthnChallenge();
      const clientDataBytes = new TextEncoder().encode(
        JSON.stringify({ type: 'webauthn.get', challenge, origin: 'chrome-extension://mock-browseguard-id' })
      );
      const rpIdHash = new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode('mock-browseguard-id'))
      );
      const authData = new Uint8Array(37);
      authData.set(rpIdHash, 0);
      authData[32] = 0x05; // UP | UV flags set

      const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
      const signedPayload = new Uint8Array(authData.length + clientHash.length);
      signedPayload.set(authData, 0);
      signedPayload.set(clientHash, authData.length);

      const p1363Sig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedPayload)
      );
      const derSig = p1363ToDer(p1363Sig);

      const assertionPayload = {
        credentialIdBase64Url: credId,
        clientDataJSONBase64Url: bytesToBase64Url(clientDataBytes),
        authenticatorDataBase64Url: bytesToBase64Url(authData),
        signatureBase64Url: bytesToBase64Url(derSig)
      };

      const verified = await verifyWebAuthnAssertion(assertionPayload);
      assertEqual(verified.verified, true);

      // Replay must be rejected because challenge was consumed
      await assertRejects(() => verifyWebAuthnAssertion(assertionPayload), 'challenge expired');

      // Also verify RS256 (-257) + chrome-extension:// rpIdHash support (Windows Hello fallback)
      const rsaPair = await crypto.subtle.generateKey(
        { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true,
        ['sign', 'verify']
      );
      const rsaSpki = new Uint8Array(await crypto.subtle.exportKey('spki', rsaPair.publicKey));
      const rsaCredId = bytesToBase64Url(new Uint8Array([1, 2, 3, 4, 5, 6]));
      const extRpHash = new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode('chrome-extension://mock-browseguard-id'))
      );

      await registerWebAuthnCredential({
        credentialIdBase64Url: rsaCredId,
        publicKeySpkiBase64: bytesToBase64(rsaSpki),
        algorithm: -257,
        transports: ['internal'],
        rpIdHashBase64Url: bytesToBase64Url(extRpHash)
      });

      const rsaChallenge = await issueWebAuthnChallenge();
      const rsaClientData = new TextEncoder().encode(
        JSON.stringify({ type: 'webauthn.get', challenge: rsaChallenge, origin: 'chrome-extension://mock-browseguard-id' })
      );
      const rsaAuthData = new Uint8Array(37);
      rsaAuthData.set(extRpHash, 0);
      rsaAuthData[32] = 0x05;

      const rsaClientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', rsaClientData));
      const rsaSigned = new Uint8Array(rsaAuthData.length + rsaClientHash.length);
      rsaSigned.set(rsaAuthData, 0);
      rsaSigned.set(rsaClientHash, rsaAuthData.length);
      const rsaSig = new Uint8Array(
        await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, rsaPair.privateKey, rsaSigned)
      );

      const rsaVerified = await verifyWebAuthnAssertion({
        credentialIdBase64Url: rsaCredId,
        clientDataJSONBase64Url: bytesToBase64Url(rsaClientData),
        authenticatorDataBase64Url: bytesToBase64Url(rsaAuthData),
        signatureBase64Url: bytesToBase64Url(rsaSig)
      });
      assertEqual(rsaVerified.verified, true);
    }],

    ['supports password change and recovery key invalidation/regeneration', async () => {
      createMockChrome();
      await ensureInitializedAndMigrate();
      const pw1 = 'InitialPass!2026';
      const { recoveryKey: key1 } = await completeInitialSetup({ password: pw1, confirmPassword: pw1 });

      const pw2 = 'ChangedPass!2026';
      await changeMasterPassword({
        currentPassword: pw1,
        newPassword: pw2,
        confirmPassword: pw2
      });

      const oldVerify = await verifyMasterPassword(pw1);
      assertEqual(oldVerify.verified, false, 'Old password must no longer work');
      const newVerify = await verifyMasterPassword(pw2);
      assertEqual(newVerify.verified, true, 'New password must verify');

      const pw3 = 'RecoveredPass!2026';
      const { recoveryKey: key2 } = await resetPasswordWithRecoveryKey({
        recoveryKey: key1,
        newPassword: pw3,
        confirmPassword: pw3
      });
      assert(key2 !== key1, 'Recovery must generate a new recovery key');

      await assertRejects(
        () => resetPasswordWithRecoveryKey({ recoveryKey: key1, newPassword: pw2, confirmPassword: pw2 }),
        'Invalid recovery key'
      );

      const { recoveryKey: key3 } = await regenerateRecoveryKey(pw3);
      assert(key3 !== key2, 'Regenerated key must differ from previous key');
    }]
  ]);
}
