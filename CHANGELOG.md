# Changelog

All notable changes to BrowseGuard will be documented in this file.

## [1.1.0] - 2026-12-23

### Added
- Dedicated standalone popup lock window (`dedicatedLockWindow`) that minimizes browser windows until unlocked.
- Internal browser page protection toggles (`history`, `bookmarks`, `downloads`, `settings/password-manager`) while keeping extension management pages untouched.
- Optional Quick-Unlock Numeric PIN (4–12 digits, PBKDF2-SHA256 salted) with session PIN attempt limit fallback.
- Platform Passkey / Biometric WebAuthn unlock with background ES256 (P-256) SPKI signature verification and replay protection.
- AES-256-GCM + PBKDF2-SHA256 encrypted backup export and import (`.bgenc.json`).
- Panic Lock button and optional `panic-lock` command to revoke temporary authorizations and lock immediately.
- Tamper / failed-attempt alert banner shown after unlock until dismissed.
- Scheduled browser locking and scheduled website protection (same-day and overnight support).
- Single-tab locking (`Lock This Tab`), auto-lock grace period (`autoLockGraceSeconds`), and Incognito protection status indicator.
- Advanced website rules: path prefix filtering, exempt path exceptions, per-site unlock duration overrides, re-lock on tab close, and one-click category packs.
- Custom lock screen appearance (accent colors, high-contrast theme, stealth mode, custom greeting, preview mode).
- Multi-language `_locales/` (`en`, `es`, `fr`), Settings `Alt+1..9` keyboard navigation, storage usage & PBKDF2 benchmark diagnostics.

## [1.0.0] - 2026-12-23

### Added
- Initial release of BrowseGuard for Google Chrome, Brave, and Microsoft Edge (Manifest V3).
- Guided first-time setup wizard with password strength meter, visibility toggles, limitations acknowledgement, and one-time 160-bit recovery key generation.
- PBKDF2-SHA256 (600,000 iterations) verification with independent 256-bit salts for master password and recovery key.
- Full-page lock screen (`lock/lock.html`) with live clock, brute-force attempt counter, persistent progressive cooldown countdown, and zero exposure of protected tab URLs.
- Browser locking across multiple tabs and windows with URL preservation before redirect, loop prevention, and tab restoration on unlock.
- Automatic locking on startup, system idle (`chrome.idle`), browser inactivity (`chrome.alarms`), OS lock, window focus loss, and configurable keyboard shortcut (`Ctrl+Shift+L` default).
- Website-specific protection with domain/subdomain matching, temporary timed access, and `declarativeNetRequest` dynamic rule synchronization.
- Responsive Settings Dashboard with sidebar navigation, reauthentication gate, activity log search/filter/pagination/JSON+CSV export, and schema-versioned non-sensitive backup/restore.
- Light, Dark, and System Default themes with reduced-motion support.
- Automated unit and mocked MV3 integration tests in `tests/`.
