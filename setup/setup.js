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
import { evaluatePasswordStrength } from '../utils/validators.js';

let currentStep = 1;
let generatedRecoveryKey = '';

const els = {
  stepIndicator: document.getElementById('step-indicator'),
  errorBox: document.getElementById('setup-error'),
  dots: Array.from(document.querySelectorAll('.step-dot')),
  sections: [1, 2, 3, 4, 5].map((n) => document.getElementById(`step-${n}`)),

  password: document.getElementById('setup-password'),
  confirm: document.getElementById('setup-confirm'),
  togglePassword: document.getElementById('toggle-setup-password'),
  toggleConfirm: document.getElementById('toggle-setup-confirm'),

  prefStartup: document.getElementById('pref-startup'),
  prefAutoLock: document.getElementById('pref-autolock'),
  prefTimeout: document.getElementById('pref-timeout'),
  prefOsLock: document.getElementById('pref-oslock'),
  prefRestore: document.getElementById('pref-restore'),
  ackLimitations: document.getElementById('ack-limitations'),

  submitBtn: document.getElementById('btn-step3-submit'),
  submitText: document.getElementById('submit-text'),
  submitSpinner: document.getElementById('submit-spinner'),

  recoveryKeyCode: document.getElementById('generated-recovery-key'),
  btnCopyKey: document.getElementById('btn-copy-key'),
  btnDownloadKey: document.getElementById('btn-download-key'),
  ackRecovery: document.getElementById('ack-recovery'),
  btnStep4Next: document.getElementById('btn-step4-next')
};

const strengthElements = {
  bars: [
    document.getElementById('bar-1'),
    document.getElementById('bar-2'),
    document.getElementById('bar-3'),
    document.getElementById('bar-4')
  ],
  labelEl: document.getElementById('strength-label'),
  checks: {
    minLength: document.getElementById('chk-len'),
    upper: document.getElementById('chk-upper'),
    lower: document.getElementById('chk-lower'),
    digit: document.getElementById('chk-digit'),
    symbol: document.getElementById('chk-symbol'),
    notCommon: document.getElementById('chk-common')
  }
};

function showError(msg) {
  if (!msg) {
    els.errorBox.classList.add('hidden');
    els.errorBox.textContent = '';
    return;
  }
  els.errorBox.textContent = msg;
  els.errorBox.classList.remove('hidden');
}

function goToStep(stepNumber) {
  currentStep = stepNumber;
  showError('');
  els.stepIndicator.textContent = `Step ${stepNumber} of 5`;

  els.sections.forEach((sec, idx) => {
    sec.classList.toggle('hidden', idx + 1 !== stepNumber);
  });

  els.dots.forEach((dot, idx) => {
    const step = idx + 1;
    dot.classList.toggle('active', step === stepNumber);
    dot.classList.toggle('done', step < stepNumber);
  });
}

els.password.addEventListener('input', () => {
  renderPasswordStrength(els.password.value, strengthElements);
});

document.getElementById('btn-step1-next').addEventListener('click', () => {
  goToStep(2);
  els.password.focus();
});

document.getElementById('btn-step2-back').addEventListener('click', () => goToStep(1));

document.getElementById('btn-step2-next').addEventListener('click', () => {
  const pw = els.password.value;
  const confirm = els.confirm.value;
  const strength = evaluatePasswordStrength(pw);

  if (!strength.valid) {
    showError(strength.errors[0] || 'Please choose a stronger master password.');
    els.password.focus();
    return;
  }
  if (pw !== confirm) {
    showError('Master password and confirmation do not match.');
    els.confirm.focus();
    return;
  }
  goToStep(3);
});

document.getElementById('btn-step3-back').addEventListener('click', () => goToStep(2));

els.submitBtn.addEventListener('click', async () => {
  if (!els.ackLimitations.checked) {
    showError('Please acknowledge the extension security limitations before continuing.');
    return;
  }

  showError('');
  els.submitBtn.disabled = true;
  els.submitSpinner.classList.remove('hidden');
  els.submitText.textContent = 'Securing Vault...';

  const res = await sendMessage(MESSAGE_TYPES.COMPLETE_SETUP, {
    password: els.password.value,
    confirmPassword: els.confirm.value,
    initialPreferences: {
      lockOnStartup: els.prefStartup.checked,
      autoLockEnabled: els.prefAutoLock.checked,
      inactivityTimeoutMinutes: Number(els.prefTimeout.value),
      lockOnOsLock: els.prefOsLock.checked,
      restoreTabsOnUnlock: els.prefRestore.checked
    }
  });

  els.submitBtn.disabled = false;
  els.submitSpinner.classList.add('hidden');
  els.submitText.textContent = 'Save & Generate Recovery Key';

  if (!res.ok) {
    showError(res.error?.message || 'Unable to complete setup.');
    return;
  }

  // Clear password inputs from DOM immediately after setup succeeds
  els.password.value = '';
  els.confirm.value = '';

  generatedRecoveryKey = res.data.recoveryKey;
  els.recoveryKeyCode.textContent = generatedRecoveryKey;
  goToStep(4);
});

els.btnCopyKey.addEventListener('click', async () => {
  if (!generatedRecoveryKey) return;
  try {
    await navigator.clipboard.writeText(generatedRecoveryKey);
    showToast('Recovery key copied to clipboard.', 'success');
  } catch {
    showToast('Clipboard access unavailable. Please download or write down the key.', 'warning');
  }
});

els.btnDownloadKey.addEventListener('click', () => {
  if (!generatedRecoveryKey) return;
  const content = [
    'BrowseGuard Recovery Key',
    '========================',
    `Generated: ${new Date().toISOString()}`,
    '',
    `Recovery Key: ${generatedRecoveryKey}`,
    '',
    'Store this file in a secure offline location.',
    'This key can reset your BrowseGuard master password once, after which a new key is generated.'
  ].join('\n');
  downloadTextFile('browseguard-recovery-key.txt', content);
  showToast('Recovery key downloaded.', 'success');
});

els.ackRecovery.addEventListener('change', () => {
  els.btnStep4Next.disabled = !els.ackRecovery.checked;
});

els.btnStep4Next.addEventListener('click', () => {
  if (!els.ackRecovery.checked) return;
  // Clear plaintext recovery key from UI once acknowledged
  generatedRecoveryKey = '';
  els.recoveryKeyCode.textContent = 'Saved';
  goToStep(5);
});

document.getElementById('btn-open-settings').addEventListener('click', () => {
  window.location.href = getExtensionUrl(EXTENSION_PAGES.SETTINGS);
});

document.getElementById('btn-open-guide-setup').addEventListener('click', () => {
  window.location.href = getExtensionUrl(EXTENSION_PAGES.GUIDE);
});

document.getElementById('btn-close-setup').addEventListener('click', () => {
  window.close();
});

bindPasswordToggle(els.password, els.togglePassword);
bindPasswordToggle(els.confirm, els.toggleConfirm);
watchAppearanceChanges();

async function init() {
  const res = await sendMessage(MESSAGE_TYPES.GET_STATUS);
  if (res.ok && res.data) {
    applyAppearance(res.data.appearance);
    if (res.data.auth.effectiveState !== AUTH_STATES.UNCONFIGURED) {
      window.location.replace(getExtensionUrl(EXTENSION_PAGES.SETTINGS));
    }
  }
}

init();
