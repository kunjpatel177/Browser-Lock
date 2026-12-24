import { AUTH_STATES, EXTENSION_PAGES, MESSAGE_TYPES } from '../utils/constants.js';
import { getExtensionUrl } from '../utils/helpers.js';
import { sendMessage } from '../utils/messaging.js';
import {
  applyAppearance,
  bindPasswordToggle,
  downloadTextFile,
  renderPasswordStrength,
  showToast,
  watchAppearanceChanges
} from '../utils/ui-helpers.js';
import { evaluatePasswordStrength, isValidRecoveryKeyFormat } from '../utils/validators.js';

const els = {
  errorBox: document.getElementById('recovery-error'),
  form: document.getElementById('recovery-form'),
  keyInput: document.getElementById('recovery-key-input'),
  newPw: document.getElementById('new-password'),
  confirmPw: document.getElementById('confirm-new-password'),
  toggleNew: document.getElementById('toggle-new-password'),
  toggleConfirm: document.getElementById('toggle-confirm-password'),
  submitBtn: document.getElementById('recover-submit-btn'),
  btnText: document.getElementById('recover-btn-text'),
  spinner: document.getElementById('recover-spinner'),
  successPanel: document.getElementById('recovery-success'),
  newKeyDisplay: document.getElementById('new-recovery-key-display'),
  copyNewKey: document.getElementById('btn-copy-new-key'),
  downloadNewKey: document.getElementById('btn-download-new-key'),
  ackNewKey: document.getElementById('ack-new-key'),
  finishBtn: document.getElementById('btn-finish-recovery')
};

const strengthEls = {
  bars: [
    document.getElementById('rec-bar-1'),
    document.getElementById('rec-bar-2'),
    document.getElementById('rec-bar-3'),
    document.getElementById('rec-bar-4')
  ],
  labelEl: document.getElementById('rec-strength-label')
};

let regeneratedKey = '';

function showError(msg) {
  if (!msg) {
    els.errorBox.classList.add('hidden');
    els.errorBox.textContent = '';
    return;
  }
  els.errorBox.textContent = msg;
  els.errorBox.classList.remove('hidden');
}

els.newPw.addEventListener('input', () => {
  renderPasswordStrength(els.newPw.value, strengthEls);
});

els.form.addEventListener('submit', async (event) => {
  event.preventDefault();
  showError('');

  const recoveryKey = els.keyInput.value;
  const newPassword = els.newPw.value;
  const confirmPassword = els.confirmPw.value;

  if (!isValidRecoveryKeyFormat(recoveryKey)) {
    showError('Invalid recovery key format. Enter the 32-character key (hyphens optional).');
    els.keyInput.focus();
    return;
  }

  const strength = evaluatePasswordStrength(newPassword);
  if (!strength.valid) {
    showError(strength.errors[0] || 'Please choose a stronger master password.');
    els.newPw.focus();
    return;
  }

  if (newPassword !== confirmPassword) {
    showError('New password and confirmation do not match.');
    els.confirmPw.focus();
    return;
  }

  els.submitBtn.disabled = true;
  els.spinner.classList.remove('hidden');
  els.btnText.textContent = 'Verifying...';

  const res = await sendMessage(MESSAGE_TYPES.RECOVER_PASSWORD, {
    recoveryKey,
    newPassword,
    confirmPassword
  });

  els.submitBtn.disabled = false;
  els.spinner.classList.add('hidden');
  els.btnText.textContent = 'Reset Password & Unlock';

  if (!res.ok) {
    showError(res.error?.message || 'Recovery failed.');
    return;
  }

  els.keyInput.value = '';
  els.newPw.value = '';
  els.confirmPw.value = '';

  regeneratedKey = res.data.recoveryKey;
  els.newKeyDisplay.textContent = regeneratedKey;
  els.form.classList.add('hidden');
  els.successPanel.classList.remove('hidden');
});

els.copyNewKey.addEventListener('click', async () => {
  if (!regeneratedKey) return;
  try {
    await navigator.clipboard.writeText(regeneratedKey);
    showToast('New recovery key copied to clipboard.', 'success');
  } catch {
    showToast('Clipboard access unavailable. Please download the key.', 'warning');
  }
});

els.downloadNewKey.addEventListener('click', () => {
  if (!regeneratedKey) return;
  const content = [
    'BrowseGuard Regenerated Recovery Key',
    '====================================',
    `Generated: ${new Date().toISOString()}`,
    '',
    `Recovery Key: ${regeneratedKey}`,
    '',
    'Your previous recovery key is invalid. Keep this new key safe offline.'
  ].join('\n');
  downloadTextFile('browseguard-recovery-key.txt', content);
  showToast('Recovery key downloaded.', 'success');
});

els.ackNewKey.addEventListener('change', () => {
  els.finishBtn.disabled = !els.ackNewKey.checked;
});

els.finishBtn.addEventListener('click', async () => {
  regeneratedKey = '';
  const settingsUrl = getExtensionUrl(EXTENSION_PAGES.SETTINGS);
  try {
    const currentWin = await chrome.windows.getCurrent();
    if (currentWin && currentWin.type === 'popup') {
      const normalWins = await chrome.windows.getAll({ windowTypes: ['normal'] });
      if (normalWins.length > 0) {
        await chrome.tabs.create({ windowId: normalWins[0].id, url: settingsUrl, active: true });
        await chrome.windows.update(normalWins[0].id, { focused: true }).catch(() => {});
      } else {
        await chrome.windows.create({ url: settingsUrl, focused: true });
      }
      window.close();
      return;
    }
  } catch {
    // Fallback to in-tab navigation
  }
  window.location.replace(settingsUrl);
});

bindPasswordToggle(els.newPw, els.toggleNew);
bindPasswordToggle(els.confirmPw, els.toggleConfirm);
watchAppearanceChanges();

async function init() {
  const res = await sendMessage(MESSAGE_TYPES.GET_STATUS);
  if (res.ok && res.data) {
    applyAppearance(res.data.appearance);
    if (res.data.auth.effectiveState === AUTH_STATES.UNCONFIGURED) {
      window.location.replace(getExtensionUrl(EXTENSION_PAGES.SETUP));
    }
  }
}

init();
