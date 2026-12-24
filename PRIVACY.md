# Privacy Policy — BrowseGuard

**Effective Date:** December 23, 2026

BrowseGuard is designed with strict local-first privacy. All processing and data storage occur exclusively on your local device inside your browser's extension storage.

## Data Processed Locally

- **Cryptographic Verification Records**: Salted PBKDF2-SHA256 verification hashes and salts derived from your master password and recovery key are stored in `chrome.storage.local`. Plaintext passwords and recovery keys are never stored.
- **Configuration & Protected Website Rules**: Security preferences, theme preferences, and domain rules you configure are stored in `chrome.storage.local`.
- **Temporary Session State**: Current lock state, temporary website authorizations, and URLs of open supported tabs preserved during a lock session are held temporarily in `chrome.storage.session` and cleared when the browser session ends or upon unlock.
- **Local Security Activity Logs**: Timestamped event types and descriptions (such as lock, unlock, failed attempt, and settings updates) are stored in `chrome.storage.local`. Activity logs never record passwords, recovery keys, form data, or browsing history.

## Zero External Transmission

- BrowseGuard makes **zero** network requests.
- BrowseGuard contains **no** analytics, telemetry, crash reporting, remote scripts, or external authentication services.
- No personal data, browsing activity, or credentials are ever transmitted off your device.

## Minimal Permissions

BrowseGuard requests only the permissions required to lock tabs, detect inactivity/OS lock, manage dynamic website protection rules, and persist local settings. It does not request access to cookies, browsing history, downloads, clipboard read access, or webpage form contents.
