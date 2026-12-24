# BrowseGuard

BrowseGuard is an offline-first Chromium Manifest V3 browser security extension developed by **Kunj M. Patel**, providing master-password browser locking, automatic inactivity and startup locking, session management, brute-force protection, website-specific access rules, and local security activity auditing.

## Features

- **Master Password Authentication**: Guided first-time setup with password strength validation, visibility toggles, and 600,000-iteration PBKDF2-SHA256 verification using 256-bit cryptographically random salts.
- **Offline Recovery Key**: 160-bit (`crypto.getRandomValues`) Base32 recovery key generated once during setup, stored only as an independently salted PBKDF2-SHA256 hash, and automatically invalidated and regenerated upon use.
- **Browser Locking & Tab Restoration**: Manual lock, startup lock, full-page lock screen across all windows, preservation of supported `http://` and `https://` tab URLs before redirection, loop prevention, and tab restoration on unlock without silently closing tabs.
- **Automatic Locking**: Configurable startup lock, system inactivity (`chrome.idle`), browser inactivity (`chrome.alarms`), OS screen/session lock detection, optional window focus loss locking, and customizable keyboard shortcut (`Ctrl+Shift+L` / `Command+Shift+L` default).
- **Website-Specific Protection**: Domain and subdomain rules with input validation, false-positive prevention, temporary authenticated access with configurable expiry, and `chrome.declarativeNetRequest` dynamic rule integration alongside navigation guards.
- **Brute-Force Protection**: Configurable failed attempt limits (default 5), persistent temporary cooldowns (default 30s) with progressive backoff capped at 1 hour, surviving popup closure and service worker restarts.
- **Security Activity Logs**: Searchable, filterable, paginated local audit log with JSON/CSV export and authentication-protected clearing.
- **Settings Dashboard & Backup**: Responsive console with overview, general, security, protected websites, appearance (Light, Dark, System Default), activity logs, non-sensitive JSON backup/restore with schema versioning, and about sections.

## Technology Stack

- HTML5, CSS3, Vanilla JavaScript (ES6+ modules)
- Chromium Manifest V3
- Background Service Worker (`"type": "module"`)
- Web Crypto API (PBKDF2 with SHA-256, `crypto.getRandomValues`)
- Chrome Extension Storage API (`chrome.storage.local` & `chrome.storage.session`)
- Locally bundled SVG and PNG assets (zero external CDNs or backend services)

## Architecture

- **`background/`**: `service-worker.js` registers all MV3 event listeners synchronously at the top level and delegates to serialized `lock-manager.js`, `session-manager.js`, `tab-manager.js`, and `event-manager.js`.
- **`services/`**: Pure ES module services for cryptography, storage/migrations, authentication/cooldown state machine, recovery key management, settings/backup, website rules/DNR sync, and activity logging.
- **`utils/`**: Shared constants, validators, error handling, safe runtime message validation, helpers, and DOM UI helpers.
- **`popup/`, `setup/`, `lock/`, `recovery/`, `settings/`**: Trusted extension pages communicating with the background service worker exclusively via validated `chrome.runtime.sendMessage` commands.

## Project Structure

```text
BrowseGuard/
├── manifest.json
├── background/
│   ├── service-worker.js
│   ├── lock-manager.js
│   ├── session-manager.js
│   ├── tab-manager.js
│   └── event-manager.js
├── popup/
├── setup/
├── lock/
├── recovery/
├── settings/
├── services/
├── utils/
├── styles/
├── assets/
│   ├── icons/
│   └── images/
├── tests/
├── README.md
├── PRIVACY.md
├── SECURITY.md
├── TESTING.md
├── CHANGELOG.md
└── LICENSE
```

## Installation (Chrome, Brave, Microsoft Edge)

No build step is required. Load the unpacked `BrowseGuard/` folder directly:

1. **Google Chrome**: Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `BrowseGuard` directory.
2. **Brave**: Open `brave://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `BrowseGuard` directory.
3. **Microsoft Edge**: Open `edge://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `BrowseGuard` directory.

After installation, the first-time setup page opens automatically.

## Extension Permissions Explained

| Permission | Purpose |
| :--- | :--- |
| `storage` | Stores salted password/recovery hashes, settings, website rules, and activity logs in `chrome.storage.local`, and temporary session/lock/tab restoration state in `chrome.storage.session`. |
| `tabs` | Inspects open tabs, redirects supported tabs to the lock screen when locked, opens lock/setup screens, and restores preserved tab URLs after unlock. |
| `idle` | Detects system-wide inactivity and operating system lock events (`chrome.idle.onStateChanged`) for automatic locking. |
| `alarms` | Schedules persistent inactivity checks, cooldown expiry updates, and temporary website authorization expiration across service worker restarts. |
| `webNavigation` | Intercepts top-frame navigations (`onBeforeNavigate`) to enforce browser lock and protected website rules early while preserving the target URL in session storage. |
| `declarativeNetRequest` | Registers dynamic main-frame redirect rules for enabled, unauthorized protected websites when the browser is unlocked. |
| `http://*/*`, `https://*/*` (`host_permissions`) | Required by Chromium Manifest V3 for `declarativeNetRequest` dynamic redirects on user-configured protected HTTP/HTTPS websites. BrowseGuard injects no content scripts and does not read page DOM, cookies, or form inputs. |

## Security Architecture

- **Key Derivation**: PBKDF2-HMAC-SHA256 with 600,000 iterations and independent 32-byte (`256-bit`) random salts for master password and recovery key verification.
- **Zero Plaintext Secrets**: Passwords and recovery keys are never stored in `chrome.storage`, `localStorage`, `sessionStorage`, URL parameters, or activity logs.
- **Centralized Trust**: All authentication decisions and session mutations execute inside the background service worker. Runtime messages validate sender extension ID, origin, message type, and payload structure.
- **CSP**: Strict Manifest V3 Content Security Policy (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`).

## Known Limitations

- BrowseGuard cannot prevent users or local processes from disabling or uninstalling the extension via browser extension management pages.
- Restricted browser-internal pages (`chrome://`, `brave://`, `edge://`, `about:`, extension stores) cannot be intercepted or redirected.
- Does not isolate separate browser profiles, Guest mode, or Incognito windows (unless explicitly enabled for Incognito by the user).
- Does not encrypt browser profile files, cookies, saved passwords, or browsing history on disk.
- At browser startup, open tabs may be briefly visible before the extension service worker initializes and applies startup lock.
- Restoring tab URLs reloads pages after unlocking and does not guarantee restoration of unsaved form inputs or in-memory page state.

## Troubleshooting

- **Keyboard shortcut `Ctrl+Shift+L` does not trigger**: Another extension or browser feature may already claim `Ctrl+Shift+L`. Open your browser's Extension Shortcuts page (`chrome://extensions/shortcuts`) to view or reassign BrowseGuard's shortcut.
- **Protected website still opens briefly**: Ensure the rule is enabled in **Settings > Protected Websites** and check whether temporary access is still active (click **Revoke Temporary Access** to test immediately).
- **Locked out by cooldown**: Wait for the countdown timer on the lock screen to reach zero; BrowseGuard never permanently locks out legitimate users.

## Testing Instructions

Run automated unit and mocked MV3 integration tests:
- In Node.js (v20+): see [TESTING.md](TESTING.md).
- In Browser: open `tests/test-runner.html` inside the extension or via a local static server.

## Future Improvements

- Optional passwordless WebAuthn/platform biometric unlock wrapper where browser APIs permit.
- Per-website custom unlock schedules and wildcard path exclusions.
- Optional encrypted backup export protected by an export passphrase.
