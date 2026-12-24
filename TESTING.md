# Testing Documentation — BrowseGuard

## 1. Automated Verification Executed

### Static & Structural Verification
- **Executed**: `node verify_browseguard.mjs`
- **Result**: **PASS** — Verified **4 JSON files** (`manifest.json` + `_locales/{en,es,fr}/messages.json`), **32 JS modules** (`node --check` syntax validation + relative ES import resolution), **6 HTML files** (asset reference verification, DOM ID matching against sibling scripts, zero inline `<script>` tags, zero inline `on*` handlers, zero external URLs), and **10 CSS files**.

### Automated Unit & Mocked MV3 Integration Tests
- **Executed**: Node.js `v26.15.1` ESM runner with Web Crypto API (`crypto.subtle`) and mocked `chrome.*` MV3 APIs (`tests/test-harness.js`).
- **Result**: **30 / 30 passed, 0 failed**.

| Suite | Tests | Result |
| :--- | :---: | :--- |
| `tests/crypto.test.js` | 8 | 8 / 8 PASS |
| `tests/storage.test.js` | 6 | 6 / 6 PASS |
| `tests/auth.test.js` | 6 | 6 / 6 PASS |
| `tests/lock.test.js` | 6 | 6 / 6 PASS |
| `tests/website.test.js` | 4 | 4 / 4 PASS |

#### How to Re-Run Automated Tests
- **In Browser**: Load the extension in Developer Mode and open `chrome-extension://<extension-id>/tests/test-runner.html` (or serve `BrowseGuard/` locally and open `/tests/test-runner.html`).
- **In Node.js (v20+)**:
  ```bash
  node --input-type=module -e "
  import { runCryptoTests } from './BrowseGuard/tests/crypto.test.js';
  import { runStorageTests } from './BrowseGuard/tests/storage.test.js';
  import { runAuthTests } from './BrowseGuard/tests/auth.test.js';
  import { runLockTests } from './BrowseGuard/tests/lock.test.js';
  import { runWebsiteTests } from './BrowseGuard/tests/website.test.js';
  const all = [...(await runCryptoTests()), ...(await runStorageTests()), ...(await runAuthTests()), ...(await runLockTests()), ...(await runWebsiteTests())];
  console.log(all.filter(r => r.passed).length + '/' + all.length + ' passed');
  "
  ```

## 2. Unexecuted Live-Browser Scenarios

Live browser execution in Google Chrome, Brave, and Microsoft Edge was **not executed** in this workspace environment (no real Chromium extension host was launched). The following 35-scenario manual integration checklist must be executed in-browser to validate live MV3 runtime APIs (`chrome.idle`, `chrome.commands`, `chrome.declarativeNetRequest`, service worker suspension/wake, and multi-browser UI).

## 3. Manual Browser Integration Test Checklist (35 Scenarios)

1. **Fresh extension installation**: Load unpacked `BrowseGuard/` in `chrome://extensions` -> confirm zero manifest/SW errors and `setup/setup.html` opens automatically.
2. **First-time setup**: Complete all 5 steps -> confirm recovery key copy/download and mandatory checkboxes.
3. **Password strength validation**: Test weak/common passwords -> confirm rejection and live meter feedback.
4. **Password hashing and verification**: Inspect `chrome.storage.local` via DevTools -> verify `passwordHash`, `passwordSalt`, `iterations >= 600000`, and absence of plaintext secrets.
5. **Correct password authentication**: Lock browser, enter master password -> verify unlock.
6. **Incorrect password authentication**: Enter wrong password -> verify clear error and decremented remaining attempts.
7. **Manual locking and unlocking**: Click **Lock Browser** in popup -> verify lock screen -> unlock.
8. **Automatic startup locking**: Enable **Lock on Startup**, restart browser -> confirm tabs lock automatically.
9. **Inactivity-based locking**: Set timeout to 30 seconds or 1 minute, leave system/browser idle -> verify automatic lock triggers via `chrome.idle` / `chrome.alarms`.
10. **Operating system lock detection**: Enable **Lock on OS Lock**, lock OS screen (`Win+L` / macOS Lock Screen), unlock OS -> verify browser is locked.
11. **Keyboard shortcut locking**: Press `Ctrl+Shift+L` (or `Command+Shift+L` on macOS); test shortcut reassignment/conflict at `chrome://extensions/shortcuts`.
12. **Multiple tabs**: Open 5+ tabs -> lock -> verify supported tabs redirect without closing and restore on unlock.
13. **Multiple browser windows**: Open 2+ windows -> lock -> verify all windows lock and maintain consistent lock status.
14. **New tab creation while locked**: Press `Ctrl+T` while locked -> verify new tab redirects to `lock.html` without duplicate loops.
15. **Navigation while locked**: Type a URL in the address bar while locked -> verify redirection to `lock.html` and preservation of URL.
16. **Tab restoration**: Confirm URLs reopen after unlock and notice regarding unsaved form data is displayed.
17. **Website-specific protection**: Add `example.com`, navigate to `https://example.com` while unlocked -> verify `lock.html?mode=website` prompt without exposing URL on screen.
18. **Domain and subdomain matching**: Verify `sub.example.com` matches when subdomains enabled, and `notexample.com` does NOT match.
19. **Failed attempt tracking**: Fail 3 times -> reopen popup/tab -> confirm remaining attempts persist.
20. **Temporary cooldown**: Exceed attempt limit -> close popup / restart SW -> verify cooldown countdown persists and blocks unlocking until expiration.
21. **Service worker suspension and restart**: Stop service worker in `chrome://serviceworker-internals` while locked/in cooldown -> trigger tab/popup -> confirm state recovers.
22. **Browser restart**: Close and reopen browser while in cooldown or with startup lock enabled -> verify persistence.
23. **Password change**: Update master password in **Settings > Security** -> verify old password fails and new password unlocks.
24. **Recovery key authentication**: Click **Forgot password?** on lock screen, enter recovery key + new password -> verify unlock.
25. **Recovery key regeneration**: Confirm old recovery key fails after recovery, and explicit regeneration in Settings produces a new one-time key.
26. **Settings export and import**: Export JSON -> verify zero hashes/salts/session data in JSON -> modify settings -> re-import -> verify restoration.
27. **Malformed configuration handling**: Import corrupted JSON or JSON with `schemaVersion: 999` or forbidden `auth` key -> verify rejection.
28. **Theme switching**: Switch between Light, Dark, and System Default across popup, lock, setup, recovery, and settings; toggle OS dark mode in System mode.
29. **Activity log filtering and export**: Filter by search, event type, status, and date; paginate; export JSON and CSV; clear logs with confirmation.
30. **Restricted browser URLs**: Open `chrome://settings` / `brave://settings` / `edge://settings` -> lock browser -> verify no console errors or infinite loops.
31. **Simultaneous lock and unlock requests**: Trigger shortcut lock and popup lock rapidly -> verify clean state transitions.
32. **Missing tab and window handling**: Close a locked tab or window before unlocking -> unlock -> verify graceful restoration of remaining tabs.
33. **Storage failures**: Test invalid/oversized import or simulated quota error -> confirm user-friendly error message.
34. **Extension update and configuration migration**: Simulate older `schemaVersion` in `chrome.storage.local` and reload extension -> verify migration to `schemaVersion: 1`.
35. **Browser compatibility**: Repeat smoke test in **Google Chrome**, **Brave**, and **Microsoft Edge**.
