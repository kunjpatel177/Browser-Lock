import {
  ACTIVITY_EVENT_TYPES,
  ACTIVITY_STATUS,
  AUTH_STATES,
  DEFAULT_SECURITY_SETTINGS,
  DEFAULT_SECURITY_STATE,
  LOCAL_STORAGE_KEYS,
  PBKDF2_DEFAULT_ITERATIONS,
  SENSITIVE_AUTH_TTL_MS,
  SESSION_STORAGE_KEYS
} from '../utils/constants.js';
import { AppError, ERROR_CODES } from '../utils/error-handler.js';
import { evaluatePasswordStrength, validatePinFormat } from '../utils/validators.js';
import { logActivity } from './activity.service.js';
import { hashSecret, verifySecret } from './crypto.service.js';
import { generateRecoveryRecord, verifyRecoveryKey } from './recovery.service.js';
import { localGet, localSet, sessionGet, sessionSet } from './storage.service.js';
import { getWebAuthnCredential } from './webauthn.service.js';

const MAX_COOLDOWN_SECONDS = 3600;

export function computeEffectiveAuthState({ setupCompleted, lockState, cooldownUntil, now = Date.now() }) {
  if (!setupCompleted) {
    return AUTH_STATES.UNCONFIGURED;
  }
  if (typeof cooldownUntil === 'number' && cooldownUntil > now) {
    return AUTH_STATES.COOLDOWN;
  }
  if (lockState === AUTH_STATES.UNLOCKED) {
    return AUTH_STATES.UNLOCKED;
  }
  return AUTH_STATES.LOCKED;
}

export async function getSecurityState() {
  const data = await localGet([LOCAL_STORAGE_KEYS.SECURITY_STATE]);
  const raw = data[LOCAL_STORAGE_KEYS.SECURITY_STATE];
  return { ...DEFAULT_SECURITY_STATE, ...(raw || {}) };
}

export async function getAuthSnapshot() {
  const [localData, sessionData, webauthnCred] = await Promise.all([
    localGet([
      LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
      LOCAL_STORAGE_KEYS.AUTH,
      LOCAL_STORAGE_KEYS.SECURITY,
      LOCAL_STORAGE_KEYS.SECURITY_STATE
    ]),
    sessionGet([
      SESSION_STORAGE_KEYS.LOCK_STATE,
      SESSION_STORAGE_KEYS.IS_AUTHENTICATED,
      SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT,
      SESSION_STORAGE_KEYS.LOCK_REASON,
      SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION
    ]),
    getWebAuthnCredential()
  ]);

  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  const setupCompleted = Boolean(localData[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] && auth);
  const security = { ...DEFAULT_SECURITY_SETTINGS, ...(localData[LOCAL_STORAGE_KEYS.SECURITY] || {}) };
  const securityState = { ...DEFAULT_SECURITY_STATE, ...(localData[LOCAL_STORAGE_KEYS.SECURITY_STATE] || {}) };
  const now = Date.now();
  const lockState = sessionData[SESSION_STORAGE_KEYS.LOCK_STATE] || (setupCompleted ? AUTH_STATES.LOCKED : AUTH_STATES.UNCONFIGURED);
  const effectiveState = computeEffectiveAuthState({
    setupCompleted,
    lockState,
    cooldownUntil: securityState.cooldownUntil,
    now
  });

  const remainingAttempts = Math.max(0, security.maxFailedAttempts - securityState.failedAttempts);
  const pinRemainingAttempts = Math.max(0, security.pinMaxAttempts - securityState.pinFailedAttempts);
  const cooldownRemainingSeconds =
    securityState.cooldownUntil > now
      ? Math.ceil((securityState.cooldownUntil - now) / 1000)
      : 0;

  const sensitiveVerifiedAt = sessionData[SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT] || 0;
  const sensitiveAuthenticated =
    effectiveState === AUTH_STATES.UNLOCKED &&
    (!security.sensitiveActionAuth || now - sensitiveVerifiedAt < SENSITIVE_AUTH_TTL_MS);

  const pinConfigured = Boolean(auth && auth.pinHash && auth.pinSalt);
  const pinLockedOutSession = Boolean(sessionData[SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]);

  return {
    setupCompleted,
    effectiveState,
    lockState,
    isAuthenticated: Boolean(sessionData[SESSION_STORAGE_KEYS.IS_AUTHENTICATED]) && effectiveState === AUTH_STATES.UNLOCKED,
    sensitiveAuthenticated,
    lockReason: sessionData[SESSION_STORAGE_KEYS.LOCK_REASON] || null,
    failedAttempts: securityState.failedAttempts,
    maxFailedAttempts: security.maxFailedAttempts,
    remainingAttempts,
    pinConfigured,
    pinLockedOutSession,
    pinRemainingAttempts,
    pinMaxAttempts: security.pinMaxAttempts,
    webauthnConfigured: Boolean(webauthnCred),
    webauthnLabel: webauthnCred ? webauthnCred.label : null,
    unacknowledgedFailures: securityState.unacknowledgedFailures || 0,
    lastFailureAt: securityState.lastFailureAt || 0,
    cooldownUntil: securityState.cooldownUntil,
    cooldownRemainingSeconds
  };
}

export async function completeInitialSetup({ password, confirmPassword, initialPreferences = {} }) {
  const localData = await localGet([LOCAL_STORAGE_KEYS.SETUP_COMPLETED]);
  if (localData[LOCAL_STORAGE_KEYS.SETUP_COMPLETED]) {
    throw new AppError(ERROR_CODES.ALREADY_CONFIGURED, 'BrowseGuard is already configured.');
  }

  if (password !== confirmPassword) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Passwords do not match.');
  }

  const strength = evaluatePasswordStrength(password);
  if (!strength.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, strength.errors[0] || 'Password is too weak.');
  }

  const passwordRecord = await hashSecret(password, PBKDF2_DEFAULT_ITERATIONS);
  const recoveryRecord = await generateRecoveryRecord(PBKDF2_DEFAULT_ITERATIONS);
  const now = Date.now();

  const auth = {
    passwordHash: passwordRecord.hash,
    passwordSalt: passwordRecord.salt,
    iterations: passwordRecord.iterations,
    recoveryHash: recoveryRecord.recoveryHash,
    recoverySalt: recoveryRecord.recoverySalt,
    recoveryIterations: recoveryRecord.recoveryIterations,
    pinHash: null,
    pinSalt: null,
    pinIterations: null,
    createdAt: now,
    updatedAt: now
  };

  const security = {
    ...DEFAULT_SECURITY_SETTINGS,
    ...(typeof initialPreferences.lockOnStartup === 'boolean' ? { lockOnStartup: initialPreferences.lockOnStartup } : {}),
    ...(typeof initialPreferences.dedicatedLockWindow === 'boolean'
      ? { dedicatedLockWindow: initialPreferences.dedicatedLockWindow }
      : {}),
    ...(typeof initialPreferences.autoLockEnabled === 'boolean' ? { autoLockEnabled: initialPreferences.autoLockEnabled } : {}),
    ...(typeof initialPreferences.inactivityTimeoutMinutes === 'number'
      ? { inactivityTimeoutMinutes: initialPreferences.inactivityTimeoutMinutes }
      : {}),
    ...(typeof initialPreferences.lockOnOsLock === 'boolean' ? { lockOnOsLock: initialPreferences.lockOnOsLock } : {}),
    ...(typeof initialPreferences.restoreTabsOnUnlock === 'boolean'
      ? { restoreTabsOnUnlock: initialPreferences.restoreTabsOnUnlock }
      : {})
  };

  await localSet({
    [LOCAL_STORAGE_KEYS.AUTH]: auth,
    [LOCAL_STORAGE_KEYS.SECURITY]: security,
    [LOCAL_STORAGE_KEYS.SETUP_COMPLETED]: true,
    [LOCAL_STORAGE_KEYS.SECURITY_STATE]: { ...DEFAULT_SECURITY_STATE }
  });

  await sessionSet({
    [SESSION_STORAGE_KEYS.LOCK_STATE]: AUTH_STATES.UNLOCKED,
    [SESSION_STORAGE_KEYS.IS_AUTHENTICATED]: true,
    [SESSION_STORAGE_KEYS.AUTHENTICATED_AT]: now,
    [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: now,
    [SESSION_STORAGE_KEYS.LOCK_REASON]: null,
    [SESSION_STORAGE_KEYS.STARTUP_HANDLED]: true,
    [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: false
  });

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.PASSWORD_CREATED,
    status: ACTIVITY_STATUS.SUCCESS,
    description: 'Master password and recovery key created during initial setup.'
  });

  return {
    recoveryKey: recoveryRecord.plaintextKey
  };
}

export async function verifyMasterPassword(candidatePassword, { context = 'unlock' } = {}) {
  const localData = await localGet([
    LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
    LOCAL_STORAGE_KEYS.AUTH,
    LOCAL_STORAGE_KEYS.SECURITY,
    LOCAL_STORAGE_KEYS.SECURITY_STATE
  ]);

  if (!localData[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] || !localData[LOCAL_STORAGE_KEYS.AUTH]) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'Master password is not configured.');
  }

  const security = { ...DEFAULT_SECURITY_SETTINGS, ...(localData[LOCAL_STORAGE_KEYS.SECURITY] || {}) };
  const securityState = { ...DEFAULT_SECURITY_STATE, ...(localData[LOCAL_STORAGE_KEYS.SECURITY_STATE] || {}) };
  const now = Date.now();

  if (securityState.cooldownUntil > now) {
    const remainingSec = Math.ceil((securityState.cooldownUntil - now) / 1000);
    throw new AppError(
      ERROR_CODES.COOLDOWN_ACTIVE,
      `Too many failed attempts. Please wait ${remainingSec} seconds before trying again.`
    );
  }

  if (typeof candidatePassword !== 'string' || !candidatePassword) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Please enter your master password.');
  }

  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  const isValid = await verifySecret(
    candidatePassword,
    auth.passwordHash,
    auth.passwordSalt,
    auth.iterations
  );

  if (isValid) {
    await localSet({
      [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
        ...DEFAULT_SECURITY_STATE,
        unacknowledgedFailures: securityState.unacknowledgedFailures || 0,
        lastFailureAt: securityState.lastFailureAt || 0
      }
    });
    await sessionSet({ [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: false });
    return {
      verified: true,
      remainingAttempts: security.maxFailedAttempts,
      cooldownUntil: 0
    };
  }

  const nextAttempts = securityState.failedAttempts + 1;
  const nextUnack = (securityState.unacknowledgedFailures || 0) + 1;
  let nextCooldownLevel = securityState.cooldownLevel;

  if (nextAttempts >= security.maxFailedAttempts) {
    nextCooldownLevel = securityState.cooldownLevel + 1;
    const multiplier = security.progressiveCooldown ? Math.pow(2, nextCooldownLevel - 1) : 1;
    const cooldownSeconds = Math.min(
      MAX_COOLDOWN_SECONDS,
      Math.round(security.baseCooldownSeconds * multiplier)
    );
    const nextCooldownUntil = now + cooldownSeconds * 1000;

    await localSet({
      [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
        ...securityState,
        failedAttempts: 0,
        cooldownLevel: nextCooldownLevel,
        cooldownUntil: nextCooldownUntil,
        unacknowledgedFailures: nextUnack,
        lastFailureAt: now
      }
    });

    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.COOLDOWN_TRIGGERED,
      status: ACTIVITY_STATUS.WARNING,
      description: `Temporary ${cooldownSeconds}s lockout triggered after ${security.maxFailedAttempts} failed ${context} attempts.`
    });

    return {
      verified: false,
      remainingAttempts: 0,
      cooldownUntil: nextCooldownUntil,
      cooldownSeconds
    };
  }

  await localSet({
    [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
      ...securityState,
      failedAttempts: nextAttempts,
      cooldownLevel: nextCooldownLevel,
      cooldownUntil: 0,
      unacknowledgedFailures: nextUnack,
      lastFailureAt: now
    }
  });

  const remainingAttempts = Math.max(0, security.maxFailedAttempts - nextAttempts);

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.UNLOCK_FAILED,
    status: ACTIVITY_STATUS.WARNING,
    description: `Failed ${context} attempt. ${remainingAttempts} attempt(s) remaining.`
  });

  return {
    verified: false,
    remainingAttempts,
    cooldownUntil: 0,
    cooldownSeconds: 0
  };
}

export async function setQuickPin({ currentPassword, pin }) {
  const pinCheck = validatePinFormat(pin);
  if (!pinCheck.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, pinCheck.error);
  }

  const verification = await verifyMasterPassword(currentPassword, { context: 'PIN setup' });
  if (!verification.verified) {
    if (verification.cooldownUntil > Date.now()) {
      throw new AppError(
        ERROR_CODES.COOLDOWN_ACTIVE,
        `Too many failed attempts. Try again in ${verification.cooldownSeconds} seconds.`
      );
    }
    throw new AppError(
      ERROR_CODES.INVALID_CREDENTIALS,
      `Master password is incorrect. ${verification.remainingAttempts} attempt(s) remaining.`
    );
  }

  const localData = await localGet([LOCAL_STORAGE_KEYS.AUTH]);
  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  const pinRecord = await hashSecret(pin, PBKDF2_DEFAULT_ITERATIONS);

  await localSet({
    [LOCAL_STORAGE_KEYS.AUTH]: {
      ...auth,
      pinHash: pinRecord.hash,
      pinSalt: pinRecord.salt,
      pinIterations: pinRecord.iterations,
      updatedAt: Date.now()
    }
  });

  await sessionSet({ [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: false });

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.PIN_UPDATED,
    status: ACTIVITY_STATUS.SUCCESS,
    description: 'Quick-Unlock numeric PIN was configured.'
  });

  return { configured: true };
}

export async function removeQuickPin({ currentPassword }) {
  const verification = await verifyMasterPassword(currentPassword, { context: 'PIN removal' });
  if (!verification.verified) {
    if (verification.cooldownUntil > Date.now()) {
      throw new AppError(
        ERROR_CODES.COOLDOWN_ACTIVE,
        `Too many failed attempts. Try again in ${verification.cooldownSeconds} seconds.`
      );
    }
    throw new AppError(
      ERROR_CODES.INVALID_CREDENTIALS,
      `Master password is incorrect. ${verification.remainingAttempts} attempt(s) remaining.`
    );
  }

  const localData = await localGet([LOCAL_STORAGE_KEYS.AUTH]);
  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];

  await localSet({
    [LOCAL_STORAGE_KEYS.AUTH]: {
      ...auth,
      pinHash: null,
      pinSalt: null,
      pinIterations: null,
      updatedAt: Date.now()
    }
  });

  await sessionSet({ [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: false });

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.PIN_UPDATED,
    status: ACTIVITY_STATUS.INFO,
    description: 'Quick-Unlock numeric PIN was disabled.'
  });

  return { removed: true };
}

export async function verifyQuickPin(candidatePin, { context = 'PIN unlock' } = {}) {
  const [localData, sessionData] = await Promise.all([
    localGet([
      LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
      LOCAL_STORAGE_KEYS.AUTH,
      LOCAL_STORAGE_KEYS.SECURITY,
      LOCAL_STORAGE_KEYS.SECURITY_STATE
    ]),
    sessionGet([SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION])
  ]);

  if (!localData[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] || !localData[LOCAL_STORAGE_KEYS.AUTH]) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'BrowseGuard is not configured.');
  }

  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  if (!auth.pinHash || !auth.pinSalt || !auth.pinIterations) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'Quick PIN is not configured.');
  }

  if (sessionData[SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]) {
    throw new AppError(
      ERROR_CODES.UNAUTHORIZED,
      'Quick PIN is locked for this session. Use your master password.'
    );
  }

  const security = { ...DEFAULT_SECURITY_SETTINGS, ...(localData[LOCAL_STORAGE_KEYS.SECURITY] || {}) };
  const securityState = { ...DEFAULT_SECURITY_STATE, ...(localData[LOCAL_STORAGE_KEYS.SECURITY_STATE] || {}) };
  const now = Date.now();

  if (securityState.cooldownUntil > now) {
    const remainingSec = Math.ceil((securityState.cooldownUntil - now) / 1000);
    throw new AppError(ERROR_CODES.COOLDOWN_ACTIVE, `Too many failed attempts. Wait ${remainingSec} seconds.`);
  }

  if (typeof candidatePin !== 'string' || !/^\d{4,12}$/.test(candidatePin)) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'Enter your numeric PIN (4–12 digits).');
  }

  const isValid = await verifySecret(candidatePin, auth.pinHash, auth.pinSalt, auth.pinIterations);
  if (isValid) {
    await localSet({
      [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
        ...DEFAULT_SECURITY_STATE,
        unacknowledgedFailures: securityState.unacknowledgedFailures || 0,
        lastFailureAt: securityState.lastFailureAt || 0
      }
    });
    return { verified: true, pinRemainingAttempts: security.pinMaxAttempts, pinLockedOut: false };
  }

  const nextPinAttempts = (securityState.pinFailedAttempts || 0) + 1;
  const nextUnack = (securityState.unacknowledgedFailures || 0) + 1;
  const pinLockedOut = nextPinAttempts >= security.pinMaxAttempts;

  await localSet({
    [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
      ...securityState,
      pinFailedAttempts: pinLockedOut ? 0 : nextPinAttempts,
      unacknowledgedFailures: nextUnack,
      lastFailureAt: now
    }
  });

  if (pinLockedOut) {
    await sessionSet({ [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: true });
    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.UNLOCK_FAILED,
      status: ACTIVITY_STATUS.WARNING,
      description: `Quick PIN disabled for this session after ${security.pinMaxAttempts} failed attempts.`
    });
    return { verified: false, pinRemainingAttempts: 0, pinLockedOut: true };
  }

  const pinRemainingAttempts = Math.max(0, security.pinMaxAttempts - nextPinAttempts);
  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.UNLOCK_FAILED,
    status: ACTIVITY_STATUS.WARNING,
    description: `Failed ${context} attempt. ${pinRemainingAttempts} PIN attempt(s) remaining.`
  });

  return { verified: false, pinRemainingAttempts, pinLockedOut: false };
}

export async function dismissSecurityAlert() {
  const securityState = await getSecurityState();
  await localSet({
    [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
      ...securityState,
      unacknowledgedFailures: 0,
      lastFailureAt: 0
    }
  });
  return { dismissed: true };
}

export async function resetBruteForceStateOnVerifiedUnlock() {
  const securityState = await getSecurityState();
  await localSet({
    [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
      ...DEFAULT_SECURITY_STATE,
      unacknowledgedFailures: securityState.unacknowledgedFailures || 0,
      lastFailureAt: securityState.lastFailureAt || 0
    }
  });
  await sessionSet({ [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: false });
}

export async function changeMasterPassword({ currentPassword, newPassword, confirmPassword }) {
  if (newPassword !== confirmPassword) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'New passwords do not match.');
  }

  const strength = evaluatePasswordStrength(newPassword);
  if (!strength.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, strength.errors[0] || 'New password is too weak.');
  }

  const verification = await verifyMasterPassword(currentPassword, { context: 'password change' });
  if (!verification.verified) {
    if (verification.cooldownUntil > Date.now()) {
      throw new AppError(
        ERROR_CODES.COOLDOWN_ACTIVE,
        `Too many failed attempts. Try again in ${verification.cooldownSeconds} seconds.`
      );
    }
    throw new AppError(
      ERROR_CODES.INVALID_CREDENTIALS,
      `Current password is incorrect. ${verification.remainingAttempts} attempt(s) remaining.`
    );
  }

  const localData = await localGet([LOCAL_STORAGE_KEYS.AUTH]);
  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  const passwordRecord = await hashSecret(newPassword, PBKDF2_DEFAULT_ITERATIONS);

  await localSet({
    [LOCAL_STORAGE_KEYS.AUTH]: {
      ...auth,
      passwordHash: passwordRecord.hash,
      passwordSalt: passwordRecord.salt,
      iterations: passwordRecord.iterations,
      updatedAt: Date.now()
    }
  });

  await sessionSet({
    [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: Date.now()
  });

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.PASSWORD_CHANGED,
    status: ACTIVITY_STATUS.SUCCESS,
    description: 'Master password was changed successfully.'
  });

  return { changed: true };
}

export async function resetPasswordWithRecoveryKey({ recoveryKey, newPassword, confirmPassword }) {
  const localData = await localGet([
    LOCAL_STORAGE_KEYS.SETUP_COMPLETED,
    LOCAL_STORAGE_KEYS.AUTH,
    LOCAL_STORAGE_KEYS.SECURITY,
    LOCAL_STORAGE_KEYS.SECURITY_STATE
  ]);

  if (!localData[LOCAL_STORAGE_KEYS.SETUP_COMPLETED] || !localData[LOCAL_STORAGE_KEYS.AUTH]) {
    throw new AppError(ERROR_CODES.NOT_CONFIGURED, 'BrowseGuard is not configured.');
  }

  const security = { ...DEFAULT_SECURITY_SETTINGS, ...(localData[LOCAL_STORAGE_KEYS.SECURITY] || {}) };
  const securityState = { ...DEFAULT_SECURITY_STATE, ...(localData[LOCAL_STORAGE_KEYS.SECURITY_STATE] || {}) };
  const now = Date.now();

  if (securityState.cooldownUntil > now) {
    const remainingSec = Math.ceil((securityState.cooldownUntil - now) / 1000);
    throw new AppError(
      ERROR_CODES.COOLDOWN_ACTIVE,
      `Temporary lockout active. Wait ${remainingSec} seconds before attempting recovery.`
    );
  }

  if (newPassword !== confirmPassword) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, 'New passwords do not match.');
  }

  const strength = evaluatePasswordStrength(newPassword);
  if (!strength.valid) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, strength.errors[0] || 'New password is too weak.');
  }

  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  const validKey = await verifyRecoveryKey(recoveryKey, auth);

  if (!validKey) {
    const nextAttempts = securityState.failedAttempts + 1;
    const nextUnack = (securityState.unacknowledgedFailures || 0) + 1;
    if (nextAttempts >= security.maxFailedAttempts) {
      const nextLevel = securityState.cooldownLevel + 1;
      const multiplier = security.progressiveCooldown ? Math.pow(2, nextLevel - 1) : 1;
      const cooldownSeconds = Math.min(
        MAX_COOLDOWN_SECONDS,
        Math.round(security.baseCooldownSeconds * multiplier)
      );
      await localSet({
        [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
          ...securityState,
          failedAttempts: 0,
          cooldownLevel: nextLevel,
          cooldownUntil: now + cooldownSeconds * 1000,
          unacknowledgedFailures: nextUnack,
          lastFailureAt: now
        }
      });
      await logActivity({
        eventType: ACTIVITY_EVENT_TYPES.COOLDOWN_TRIGGERED,
        status: ACTIVITY_STATUS.WARNING,
        description: `Temporary ${cooldownSeconds}s lockout triggered after failed recovery attempts.`
      });
      throw new AppError(
        ERROR_CODES.COOLDOWN_ACTIVE,
        `Too many invalid recovery attempts. Wait ${cooldownSeconds} seconds.`
      );
    }

    await localSet({
      [LOCAL_STORAGE_KEYS.SECURITY_STATE]: {
        ...securityState,
        failedAttempts: nextAttempts,
        unacknowledgedFailures: nextUnack,
        lastFailureAt: now
      }
    });

    await logActivity({
      eventType: ACTIVITY_EVENT_TYPES.UNLOCK_FAILED,
      status: ACTIVITY_STATUS.WARNING,
      description: 'Failed password recovery attempt using an invalid recovery key.'
    });

    throw new AppError(
      ERROR_CODES.INVALID_CREDENTIALS,
      `Invalid recovery key. ${Math.max(0, security.maxFailedAttempts - nextAttempts)} attempt(s) remaining.`
    );
  }

  const passwordRecord = await hashSecret(newPassword, PBKDF2_DEFAULT_ITERATIONS);
  const newRecoveryRecord = await generateRecoveryRecord(PBKDF2_DEFAULT_ITERATIONS);

  await localSet({
    [LOCAL_STORAGE_KEYS.AUTH]: {
      ...auth,
      passwordHash: passwordRecord.hash,
      passwordSalt: passwordRecord.salt,
      iterations: passwordRecord.iterations,
      recoveryHash: newRecoveryRecord.recoveryHash,
      recoverySalt: newRecoveryRecord.recoverySalt,
      recoveryIterations: newRecoveryRecord.recoveryIterations,
      updatedAt: now
    },
    [LOCAL_STORAGE_KEYS.SECURITY_STATE]: { ...DEFAULT_SECURITY_STATE }
  });

  await sessionSet({
    [SESSION_STORAGE_KEYS.LOCK_STATE]: AUTH_STATES.UNLOCKED,
    [SESSION_STORAGE_KEYS.IS_AUTHENTICATED]: true,
    [SESSION_STORAGE_KEYS.AUTHENTICATED_AT]: now,
    [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: now,
    [SESSION_STORAGE_KEYS.LOCK_REASON]: null,
    [SESSION_STORAGE_KEYS.PIN_LOCKED_OUT_SESSION]: false
  });

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.RECOVERY_USED,
    status: ACTIVITY_STATUS.SUCCESS,
    description: 'Master password reset via recovery key. Recovery key regenerated.'
  });

  return {
    recoveryKey: newRecoveryRecord.plaintextKey
  };
}

export async function regenerateRecoveryKey(currentPassword) {
  const verification = await verifyMasterPassword(currentPassword, { context: 'recovery key regeneration' });
  if (!verification.verified) {
    if (verification.cooldownUntil > Date.now()) {
      throw new AppError(
        ERROR_CODES.COOLDOWN_ACTIVE,
        `Too many failed attempts. Try again in ${verification.cooldownSeconds} seconds.`
      );
    }
    throw new AppError(
      ERROR_CODES.INVALID_CREDENTIALS,
      `Password is incorrect. ${verification.remainingAttempts} attempt(s) remaining.`
    );
  }

  const localData = await localGet([LOCAL_STORAGE_KEYS.AUTH]);
  const auth = localData[LOCAL_STORAGE_KEYS.AUTH];
  const newRecoveryRecord = await generateRecoveryRecord(PBKDF2_DEFAULT_ITERATIONS);

  await localSet({
    [LOCAL_STORAGE_KEYS.AUTH]: {
      ...auth,
      recoveryHash: newRecoveryRecord.recoveryHash,
      recoverySalt: newRecoveryRecord.recoverySalt,
      recoveryIterations: newRecoveryRecord.recoveryIterations,
      updatedAt: Date.now()
    }
  });

  await sessionSet({
    [SESSION_STORAGE_KEYS.SENSITIVE_VERIFIED_AT]: Date.now()
  });

  await logActivity({
    eventType: ACTIVITY_EVENT_TYPES.RECOVERY_REGENERATED,
    status: ACTIVITY_STATUS.SUCCESS,
    description: 'Recovery key was regenerated after password verification.'
  });

  return {
    recoveryKey: newRecoveryRecord.plaintextKey
  };
}
