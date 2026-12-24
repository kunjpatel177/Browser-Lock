import { EXTENSION_PAGES, MESSAGE_TYPES } from '../utils/constants.js';
import { getExtensionUrl } from '../utils/helpers.js';
import { sendMessage } from '../utils/messaging.js';
import { applyAppearance, watchAppearanceChanges } from '../utils/ui-helpers.js';

document.getElementById('btn-open-settings').addEventListener('click', () => {
  window.location.href = getExtensionUrl(EXTENSION_PAGES.SETTINGS);
});

watchAppearanceChanges();

async function init() {
  const res = await sendMessage(MESSAGE_TYPES.GET_STATUS);
  if (res.ok && res.data?.appearance) {
    applyAppearance(res.data.appearance);
  }
}

init();
