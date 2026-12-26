import { AUTH_STATES, EXTENSION_PAGES, MESSAGE_TYPES } from '../utils/constants.js';
import { formatDurationSeconds, getExtensionUrl } from '../utils/helpers.js';
import { sendMessage } from '../utils/messaging.js';
import { applyAppearance, bindPasswordToggle, watchAppearanceChanges } from '../utils/ui-helpers.js';

if (window.top !== window.self) {
  document.documentElement.textContent = '';
}

const params = new URLSearchParams(window.location.search);
const modeParam = params.get('mode');
const mode =
  modeParam === 'website'
    ? 'website'
    : modeParam === 'tab'
      ? 'tab'
      : modeParam === 'preview'
        ? 'preview'
        : 'browser';

const els = {
  vpBrandLabel: document.getElementById('vp-brand-label'),
  vpCredit: document.getElementById('vp-credit'),
  previewBanner: document.getElementById('preview-banner'),
  brandRow: document.getElementById('lock-brand-row'),
  logoImg: document.getElementById('lock-logo-img'),
  themeToggleBtn: document.getElementById('lock-theme-toggle'),
  badge: document.getElementById('lock-badge'),
  heading: document.getElementById('lock-heading'),
  subtitle: document.getElementById('lock-subtitle'),
  greeting: document.getElementById('custom-greeting'),
  clockTime: document.getElementById('clock-time'),
  clockDate: document.getElementById('clock-date'),
  cooldownBanner: document.getElementById('cooldown-banner'),
  cooldownText: document.getElementById('cooldown-text'),
  errorBanner: document.getElementById('error-banner'),
  authMethodTabs: document.getElementById('auth-method-tabs'),
  tabPassword: document.getElementById('tab-method-password'),
  tabPin: document.getElementById('tab-method-pin'),
  form: document.getElementById('unlock-form'),
  passwordGroup: document.getElementById('password-group'),
  passwordInput: document.getElementById('master-password'),
  togglePassword: document.getElementById('toggle-password'),
  attemptsHint: document.getElementById('attempts-hint'),
  pinGroup: document.getElementById('pin-group'),
  pinInput: document.getElementById('quick-pin-input'),
  pinAttemptsHint: document.getElementById('pin-attempts-hint'),
  unlockBtn: document.getElementById('unlock-btn'),
  unlockBtnText: document.getElementById('unlock-btn-text'),
  unlockSpinner: document.getElementById('unlock-spinner'),
  webauthnBox: document.getElementById('webauthn-box'),
  webauthnBtn: document.getElementById('btn-webauthn-unlock'),
  unlockedState: document.getElementById('unlocked-state'),
  openSettingsBtn: document.getElementById('open-settings-btn'),
  lockFooter: document.getElementById('lock-footer'),
  privacyNote: document.getElementById('lock-privacy-note')
};

let cooldownTimerId = null;
let isSubmitting = false;
let activeCooldownUntil = 0;
let activeMethod = 'password';
let latestAuthData = null;
let prefetchedWebAuthn = null;
let prefetchedWebAuthnAt = 0;

async function ensureWebAuthnChallenge(force = false) {
  if (!force && prefetchedWebAuthn && Date.now() - prefetchedWebAuthnAt < 90000) {
    return prefetchedWebAuthn;
  }
  const chRes = await sendMessage(MESSAGE_TYPES.GET_WEBAUTHN_CHALLENGE);
  if (chRes.ok && chRes.data?.challenge && chRes.data?.credentialId) {
    prefetchedWebAuthn = chRes.data;
    prefetchedWebAuthnAt = Date.now();
    return prefetchedWebAuthn;
  }
  return null;
}

function bufferToBase64Url(buf) {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBuffer(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

function updateClock() {
  const now = new Date();
  els.clockTime.textContent = now.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
  els.clockDate.textContent = now.toLocaleDateString(undefined, {
    weekday: 'long',
    year: 'numeric',
    month: 'long',
    day: 'numeric'
  });
}

function showError(msg) {
  if (!msg) {
    els.errorBanner.classList.add('hidden');
    els.errorBanner.textContent = '';
    return;
  }
  els.errorBanner.textContent = msg;
  els.errorBanner.classList.remove('hidden');
}

function setAuthMethod(method) {
  activeMethod = method === 'pin' ? 'pin' : 'password';
  els.tabPassword.classList.toggle('active', activeMethod === 'password');
  els.tabPin.classList.toggle('active', activeMethod === 'pin');
  els.tabPassword.setAttribute('aria-selected', String(activeMethod === 'password'));
  els.tabPin.setAttribute('aria-selected', String(activeMethod === 'pin'));
  els.passwordGroup.classList.toggle('hidden', activeMethod !== 'password');
  els.pinGroup.classList.toggle('hidden', activeMethod !== 'pin');
  showError('');
  if (activeMethod === 'pin') {
    els.pinInput.focus();
  } else {
    els.passwordInput.focus();
  }
}

function updateControlDisabledState() {
  const inCooldown = activeCooldownUntil > Date.now();
  els.passwordInput.disabled = isSubmitting || inCooldown;
  els.pinInput.disabled = isSubmitting || inCooldown;
  els.unlockBtn.disabled = isSubmitting || inCooldown;
  els.webauthnBtn.disabled = isSubmitting || inCooldown;
}

function setLoading(loading) {
  isSubmitting = loading;
  els.unlockSpinner.classList.toggle('hidden', !loading);
  els.unlockBtnText.textContent = loading
    ? 'Verifying...'
    : mode === 'website'
      ? 'Unlock Website'
      : mode === 'tab'
        ? 'Unlock Tab'
        : 'Unlock Browser';
  updateControlDisabledState();
}

function startCooldownCountdown(cooldownUntil) {
  activeCooldownUntil = cooldownUntil || 0;
  if (cooldownTimerId) {
    clearInterval(cooldownTimerId);
    cooldownTimerId = null;
  }

  const tick = () => {
    const remainingMs = activeCooldownUntil - Date.now();
    if (remainingMs <= 0) {
      activeCooldownUntil = 0;
      els.cooldownBanner.classList.add('hidden');
      updateControlDisabledState();
      if (cooldownTimerId) {
        clearInterval(cooldownTimerId);
        cooldownTimerId = null;
      }
      loadStatus();
      return;
    }

    const secs = Math.ceil(remainingMs / 1000);
    els.cooldownBanner.classList.remove('hidden');
    els.cooldownText.textContent = `Too many failed attempts. Try again in ${formatDurationSeconds(secs)}.`;
    updateControlDisabledState();
  };

  tick();
  if (activeCooldownUntil > Date.now()) {
    cooldownTimerId = setInterval(tick, 500);
  }
}

let latestAppearance = {};
let themeUpdateSeq = 0;

function resolveVisualTheme(appearance) {
  const theme = appearance?.theme || document.documentElement.getAttribute('data-theme') || 'system';
  if (theme === 'dark' || theme === 'high-contrast') return 'dark';
  if (theme === 'light') return 'light';
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

function syncThemeToggleUi(appearance) {
  if (!els.themeToggleBtn) return;
  const isDark = resolveVisualTheme(appearance) === 'dark';
  els.themeToggleBtn.setAttribute('aria-pressed', String(isDark));
  const label = isDark ? 'Switch to light mode' : 'Switch to dark mode';
  els.themeToggleBtn.setAttribute('aria-label', label);
  els.themeToggleBtn.title = label;
}

function applyCustomAppearance(appearance) {
  latestAppearance = appearance && typeof appearance === 'object' ? { ...appearance } : {};
  syncThemeToggleUi(latestAppearance);
  const stealth = Boolean(appearance?.stealthMode);
  els.logoImg.classList.toggle('hidden', stealth);
  els.privacyNote.classList.toggle('hidden', stealth);
  if (els.vpBrandLabel) {
    els.vpBrandLabel.textContent = stealth ? 'Protected Session' : 'BrowseGuard Security';
  }
  if (els.vpCredit) {
    els.vpCredit.textContent = stealth ? 'Local Session Guard' : 'BrowseGuard v1.1.0 • By Kunj M. Patel';
  }
  if (stealth) {
    document.title = 'Session Locked';
  } else {
    document.title = 'BrowseGuard — Locked';
  }
  const greeting = typeof appearance?.lockGreeting === 'string' ? appearance.lockGreeting.trim() : '';
  if (greeting) {
    els.greeting.textContent = greeting;
    els.greeting.classList.remove('hidden');
  } else {
    els.greeting.classList.add('hidden');
  }
}

function renderModeHeaders(data) {
  if (mode === 'preview') {
    els.previewBanner.classList.remove('hidden');
    els.badge.textContent = 'Lock Preview';
    els.heading.textContent = 'Browser Access Locked';
    els.subtitle.textContent = 'Preview of your current lock screen theme, greeting, and stealth settings.';
    els.unlockBtnText.textContent = 'Unlock Browser';
    return 'preview';
  }

  const effectiveMode =
    data.auth.effectiveState === AUTH_STATES.UNLOCKED && data.hasSingleLockedTab
      ? 'tab'
      : data.auth.effectiveState === AUTH_STATES.UNLOCKED && data.hasPendingWebsiteAccess
        ? 'website'
        : mode;

  if (effectiveMode === 'website') {
    els.badge.textContent = 'Website Protected';
    els.heading.textContent = 'Protected Website Locked';
    els.subtitle.textContent =
      'Enter your master password to temporarily unlock access to this protected website.';
    if (!isSubmitting) els.unlockBtnText.textContent = 'Unlock Website';
  } else if (effectiveMode === 'tab') {
    els.badge.textContent = 'Tab Locked';
    els.heading.textContent = 'Tab Access Locked';
    els.subtitle.textContent = 'Authenticate to unlock and return to this tab.';
    if (!isSubmitting) els.unlockBtnText.textContent = 'Unlock Tab';
  } else {
    els.badge.textContent = 'Browser Locked';
    els.heading.textContent = 'Browser Access Locked';
    els.subtitle.textContent = 'Enter your master password to unlock your browser session.';
    if (!isSubmitting) els.unlockBtnText.textContent = 'Unlock Browser';
  }
  return effectiveMode;
}

async function loadStatus() {
  const res = await sendMessage(MESSAGE_TYPES.GET_STATUS);
  if (!res.ok || !res.data) {
    showError(res.error?.message || 'Unable to communicate with BrowseGuard service.');
    return;
  }

  const data = res.data;
  latestAuthData = data.auth;
  applyAppearance(data.appearance);
  applyCustomAppearance(data.appearance);

  if (data.auth.effectiveState === AUTH_STATES.UNCONFIGURED) {
    window.location.replace(getExtensionUrl(EXTENSION_PAGES.SETUP));
    return;
  }

  const effectiveMode = renderModeHeaders(data);

  if (
    mode !== 'preview' &&
    data.auth.effectiveState === AUTH_STATES.UNLOCKED &&
    effectiveMode !== 'website' &&
    effectiveMode !== 'tab'
  ) {
    els.form.classList.add('hidden');
    els.authMethodTabs.classList.add('hidden');
    els.webauthnBox.classList.add('hidden');
    els.unlockedState.classList.remove('hidden');
    els.badge.className = 'badge badge-success';
    els.badge.textContent = 'Unlocked';
    els.heading.textContent = 'Browser Unlocked';
    els.subtitle.textContent = 'Authentication succeeded.';
    return;
  }

  els.form.classList.remove('hidden');
  els.unlockedState.classList.add('hidden');

  const pinAvailable = Boolean(data.auth.pinConfigured && !data.auth.pinLockedOutSession);
  els.authMethodTabs.classList.toggle('hidden', !pinAvailable);
  if (!pinAvailable && activeMethod === 'pin') {
    setAuthMethod('password');
  }

  const webauthnAvailable = Boolean(
    data.auth.webauthnConfigured && typeof window.PublicKeyCredential !== 'undefined'
  );
  els.webauthnBox.classList.toggle('hidden', !webauthnAvailable || mode === 'preview');
  if (webauthnAvailable && mode !== 'preview') {
    ensureWebAuthnChallenge(false).catch(() => {});
  }

  if (data.auth.remainingAttempts < data.auth.maxFailedAttempts) {
    els.attemptsHint.textContent = `${data.auth.remainingAttempts} of ${data.auth.maxFailedAttempts} attempts remaining before temporary lockout.`;
  } else {
    els.attemptsHint.textContent = '';
  }

  if (pinAvailable && data.auth.pinRemainingAttempts < data.auth.pinMaxAttempts) {
    els.pinAttemptsHint.textContent = `${data.auth.pinRemainingAttempts} of ${data.auth.pinMaxAttempts} PIN attempts remaining.`;
  } else {
    els.pinAttemptsHint.textContent = '';
  }

  if (data.auth.cooldownUntil > Date.now()) {
    startCooldownCountdown(data.auth.cooldownUntil);
  } else {
    startCooldownCountdown(0);
    if (activeMethod === 'pin' && document.activeElement !== els.pinInput) {
      els.pinInput.focus();
    } else if (activeMethod === 'password' && document.activeElement !== els.passwordInput) {
      els.passwordInput.focus();
    }
  }
}

async function handleUnlockResult(res) {
  if (!res.ok) {
    showError(res.error?.message || 'Authentication failed.');
    await loadStatus();
    return;
  }

  if (res.data.unlocked) {
    if ((mode === 'website' || mode === 'tab') && !res.data.restored) {
      els.form.classList.add('hidden');
      els.unlockedState.classList.remove('hidden');
    }
    return;
  }

  if (res.data.pinLockedOut) {
    showError('Quick PIN temporarily disabled after repeated failures. Enter your master password.');
    setAuthMethod('password');
    await loadStatus();
    return;
  }

  if (res.data.cooldownUntil > Date.now()) {
    showError('Too many incorrect attempts. Temporary lockout activated.');
    startCooldownCountdown(res.data.cooldownUntil);
  } else {
    showError(`Incorrect credentials. ${res.data.remainingAttempts} attempt(s) remaining.`);
    await loadStatus();
  }
}

els.form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (mode === 'preview') {
    showError('Preview mode: no unlock action performed.');
    return;
  }
  if (isSubmitting || activeCooldownUntil > Date.now()) return;

  const isPin = activeMethod === 'pin';
  const secret = isPin ? els.pinInput.value : els.passwordInput.value;

  if (!secret) {
    showError(isPin ? 'Please enter your Quick PIN.' : 'Please enter your master password.');
    return;
  }

  showError('');
  setLoading(true);

  let msgType;
  let payload;

  if (mode === 'website') {
    msgType = MESSAGE_TYPES.UNLOCK_WEBSITE;
    payload = isPin ? { method: 'pin', pin: secret } : { method: 'password', password: secret };
  } else if (mode === 'tab') {
    msgType = MESSAGE_TYPES.UNLOCK_SINGLE_TAB;
    payload = isPin ? { method: 'pin', pin: secret } : { method: 'password', password: secret };
  } else {
    msgType = isPin ? MESSAGE_TYPES.UNLOCK_WITH_PIN : MESSAGE_TYPES.UNLOCK_BROWSER;
    payload = isPin ? { pin: secret } : { password: secret };
  }

  const res = await sendMessage(msgType, payload);
  els.passwordInput.value = '';
  els.pinInput.value = '';
  setLoading(false);
  await handleUnlockResult(res);
});

els.webauthnBtn.addEventListener('click', async () => {
  if (mode === 'preview' || isSubmitting || activeCooldownUntil > Date.now()) return;
  showError('');
  setLoading(true);

  try {
    // Use pre-fetched challenge synchronously to keep browser user activation intact for Windows Hello
    const chData = prefetchedWebAuthn && Date.now() - prefetchedWebAuthnAt < 90000
      ? prefetchedWebAuthn
      : await ensureWebAuthnChallenge(true);
    prefetchedWebAuthn = null;

    if (!chData || !chData.challenge || !chData.credentialId) {
      throw new Error('Unable to start Windows Hello verification.');
    }

    const allowCred = {
      id: new Uint8Array(base64UrlToBuffer(chData.credentialId)),
      type: 'public-key'
    };
    if (Array.isArray(chData.transports) && chData.transports.length > 0) {
      allowCred.transports = chData.transports.includes('internal') ? ['internal'] : chData.transports;
    }

    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: new Uint8Array(base64UrlToBuffer(chData.challenge)),
        ...(chData.rpId ? { rpId: chData.rpId } : {}),
        allowCredentials: [allowCred],
        userVerification: 'required',
        timeout: 60000
      }
    });

    if (!assertion || !assertion.response) {
      throw new Error('Windows Hello verification was cancelled.');
    }

    const assertionPayload = {
      credentialIdBase64Url: bufferToBase64Url(assertion.rawId),
      clientDataJSONBase64Url: bufferToBase64Url(assertion.response.clientDataJSON),
      authenticatorDataBase64Url: bufferToBase64Url(assertion.response.authenticatorData),
      signatureBase64Url: bufferToBase64Url(assertion.response.signature)
    };

    const msgType =
      mode === 'website'
        ? MESSAGE_TYPES.UNLOCK_WEBSITE
        : mode === 'tab'
          ? MESSAGE_TYPES.UNLOCK_SINGLE_TAB
          : MESSAGE_TYPES.UNLOCK_WEBAUTHN;

    const res = await sendMessage(msgType, { method: 'webauthn', assertion: assertionPayload });
    setLoading(false);
    await handleUnlockResult(res);
  } catch (error) {
    setLoading(false);
    ensureWebAuthnChallenge(true).catch(() => {});
    const errName = error && error.name ? error.name : 'Error';
    const errMsg = error instanceof Error ? error.message : 'Passkey authentication failed.';
    if (errName === 'SecurityError') {
      showError(
        `Browser does not permit Windows Hello on extension pages (${errName}). Unlock with Master Password or Quick PIN.`
      );
    } else if (errName === 'NotAllowedError') {
      showError(
        `Windows Hello prompt was cancelled, timed out, or blocked in this window (${errName}). Try again or use Master Password / PIN.`
      );
    } else {
      showError(`Biometric unlock failed (${errName}): ${errMsg}`);
    }
  }
});

els.tabPassword.addEventListener('click', () => setAuthMethod('password'));
els.tabPin.addEventListener('click', () => setAuthMethod('pin'));

els.openSettingsBtn.addEventListener('click', () => {
  window.location.href = getExtensionUrl(EXTENSION_PAGES.SETTINGS);
});

if (els.themeToggleBtn) {
  els.themeToggleBtn.addEventListener('click', async () => {
    const previousAppearance = { ...latestAppearance };
    const previousEffective = resolveVisualTheme(previousAppearance);
    const nextTheme = previousEffective === 'dark' ? 'light' : 'dark';
    const optimistic = { ...previousAppearance, theme: nextTheme };

    const seq = ++themeUpdateSeq;
    latestAppearance = optimistic;
    applyAppearance(optimistic);
    syncThemeToggleUi(optimistic);

    const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, { theme: nextTheme });
    if (seq !== themeUpdateSeq) return;

    if (!res.ok) {
      latestAppearance = previousAppearance;
      applyAppearance(previousAppearance);
      syncThemeToggleUi(previousAppearance);
      showError(res.error?.message || 'Failed to update theme.');
      return;
    }

    if (res.data && typeof res.data === 'object') {
      latestAppearance = res.data;
      applyAppearance(res.data);
      applyCustomAppearance(res.data);
    }
  });
}

bindPasswordToggle(els.passwordInput, els.togglePassword);
watchAppearanceChanges((appearance) => applyCustomAppearance(appearance));

if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'session') {
      const relevant =
        'lockState' in changes ||
        'isAuthenticated' in changes ||
        'pinLockedOutSession' in changes ||
        'pendingWebsiteAccess' in changes ||
        'singleLockedTabs' in changes;
      if (!relevant) return;
    }
    if (area === 'local') {
      if ('appearance' in changes && !('securityState' in changes || 'security' in changes || 'auth' in changes)) {
        return;
      }
      if (!('securityState' in changes || 'security' in changes || 'appearance' in changes || 'auth' in changes)) {
        return;
      }
    }
    loadStatus();
  });
}

updateClock();
setInterval(updateClock, 1000);
loadStatus();
