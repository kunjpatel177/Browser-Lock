import { ACCENT_COLORS, THEMES } from './constants.js';
import { evaluatePasswordStrength } from './validators.js';

/**
 * Applies theme, accent color, and animation preferences to the document root.
 */
export function applyAppearance(appearance = {}) {
  const root = document.documentElement;
  const theme = Object.values(THEMES).includes(appearance.theme)
    ? appearance.theme
    : THEMES.SYSTEM;
  root.setAttribute('data-theme', theme);

  const accent = Object.values(ACCENT_COLORS).includes(appearance.accentColor)
    ? appearance.accentColor
    : ACCENT_COLORS.BLUE;
  root.setAttribute('data-accent', accent);

  const animations = appearance.animationsEnabled !== false;
  root.setAttribute('data-animations', String(animations));
}

/**
 * Subscribes to chrome.storage.onChanged for appearance updates so every open
 * extension page updates theme dynamically.
 */
export function watchAppearanceChanges(onChange) {
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes.appearance && changes.appearance.newValue) {
        applyAppearance(changes.appearance.newValue);
        if (typeof onChange === 'function') {
          onChange(changes.appearance.newValue);
        }
      }
    });
  }
}

/**
 * Binds an accessible show/hide password toggle button to an input element.
 */
export function bindPasswordToggle(inputEl, toggleBtnEl) {
  if (!inputEl || !toggleBtnEl) return;
  toggleBtnEl.addEventListener('click', () => {
    const isPassword = inputEl.type === 'password';
    inputEl.type = isPassword ? 'text' : 'password';
    toggleBtnEl.setAttribute('aria-pressed', String(isPassword));
    toggleBtnEl.setAttribute('aria-label', isPassword ? 'Hide password' : 'Show password');
    const eyeOpen = toggleBtnEl.querySelector('.icon-eye-open');
    const eyeClosed = toggleBtnEl.querySelector('.icon-eye-closed');
    if (eyeOpen && eyeClosed) {
      eyeOpen.classList.toggle('hidden', isPassword);
      eyeClosed.classList.toggle('hidden', !isPassword);
    }
  });
}

/**
 * Updates a password strength meter DOM container cleanly using safe DOM APIs.
 */
export function renderPasswordStrength(password, elements) {
  const result = evaluatePasswordStrength(password);
  const { bars, labelEl, checks } = elements;

  if (bars && bars.length === 4) {
    const activeCount = password.length === 0 ? 0 : Math.min(4, Math.max(1, result.score));
    const cls =
      result.score <= 1 ? 'active-weak' : result.score === 2 ? 'active-fair' : 'active-strong';
    bars.forEach((bar, index) => {
      bar.classList.remove('active-weak', 'active-fair', 'active-strong');
      if (index < activeCount) {
        bar.classList.add(cls);
      }
    });
  }

  if (labelEl) {
    labelEl.textContent = password.length === 0 ? 'Enter a password' : `Strength: ${result.label}`;
  }

  if (checks) {
    if (checks.minLength) checks.minLength.classList.toggle('met', result.checks.minLength);
    if (checks.upper) checks.upper.classList.toggle('met', result.checks.hasUpper);
    if (checks.lower) checks.lower.classList.toggle('met', result.checks.hasLower);
    if (checks.digit) checks.digit.classList.toggle('met', result.checks.hasDigit);
    if (checks.symbol) checks.symbol.classList.toggle('met', result.checks.hasSymbol);
    if (checks.notCommon) checks.notCommon.classList.toggle('met', result.checks.notCommon);
  }

  return result;
}

/**
 * Displays a non-blocking toast notification.
 */
export function showToast(message, variant = 'info', durationMs = 3200) {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'toast-container';
    container.setAttribute('aria-live', 'polite');
    document.body.appendChild(container);
  }

  const toast = document.createElement('div');
  toast.className = `toast toast-${variant}`;
  toast.textContent = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.remove();
  }, durationMs);
}

/**
 * Opens an accessible confirmation dialog and resolves to true or false.
 */
export function showConfirmDialog({
  title = 'Confirm Action',
  message = 'Are you sure?',
  confirmText = 'Confirm',
  cancelText = 'Cancel',
  danger = false
}) {
  return new Promise((resolve) => {
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-modal', 'true');

    const dialog = document.createElement('div');
    dialog.className = 'modal-dialog';

    const titleEl = document.createElement('h3');
    titleEl.className = 'modal-title';
    titleEl.textContent = title;

    const bodyEl = document.createElement('p');
    bodyEl.className = 'modal-body';
    bodyEl.textContent = message;

    const actions = document.createElement('div');
    actions.className = 'modal-actions';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-secondary';
    cancelBtn.textContent = cancelText;

    const confirmBtn = document.createElement('button');
    confirmBtn.type = 'button';
    confirmBtn.className = `btn ${danger ? 'btn-danger' : 'btn-primary'}`;
    confirmBtn.textContent = confirmText;

    const close = (result) => {
      backdrop.remove();
      resolve(result);
    };

    cancelBtn.addEventListener('click', () => close(false));
    confirmBtn.addEventListener('click', () => close(true));
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) close(false);
    });

    actions.append(cancelBtn, confirmBtn);
    dialog.append(titleEl, bodyEl, actions);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);
    confirmBtn.focus();
  });
}

/**
 * Triggers a local browser file download from an in-memory string.
 */
export function downloadTextFile(filename, content, mimeType = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
