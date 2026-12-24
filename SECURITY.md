# Security Architecture & Threat Model — BrowseGuard

## Threat Model

BrowseGuard is designed to deter casual, opportunistic physical access to an unlocked Chromium browser session (for example, stepping away from a shared or unattended workstation) and to gate access to user-selected sensitive domains.

### In-Scope Threats

- Casual access to open browser tabs after browser startup, OS screen lock, or user inactivity.
- Unauthorized opening of new tabs or navigating to websites while the browser is locked.
- Unauthenticated access to protected domains configured by the user.
- Offline brute-force guessing through the lock screen UI (mitigated via 600,000-iteration PBKDF2-SHA256 and persistent progressive cooldowns).
- Race conditions between simultaneous lock/unlock triggers or service worker suspension/restart.
- Cross-context tampering or exposure of sensitive configuration/session state.

### Out-of-Scope Threats (Known Chromium Extension Limitations)

BrowseGuard **cannot** provide OS-level or hardware-enforced security boundaries:

1. **Extension Removal/Disabling**: Users with access to `chrome://extensions` (or equivalent in Brave/Edge) can disable or uninstall the extension.
2. **Restricted Browser Pages**: Extensions cannot inject into or redirect internal pages (`chrome://`, `brave://`, `edge://`, `about:`, extension web stores).
3. **Separate Profiles, Guest Mode, and Incognito**: Other browser profiles or Guest sessions do not load this profile's extension; Incognito windows only load BrowseGuard if explicitly enabled by the user.
4. **Local Disk / Profile Forensics**: BrowseGuard does not encrypt Chromium profile files, cookies, saved passwords, cache, or history on disk. An attacker with OS/file-system access can read profile data directly.
5. **Startup Race**: During browser cold start, previously open tabs may briefly appear before the MV3 service worker wakes and enforces `lockOnStartup`.

## Cryptographic Implementation

- **Algorithm**: PBKDF2 with HMAC-SHA-256 via `crypto.subtle.deriveBits`.
- **Iterations**: 600,000 iterations minimum (`PBKDF2_MIN_ITERATIONS = 600000`).
- **Salts**: 32-byte (`256-bit`) random salts generated via `crypto.getRandomValues()`, independent for master password and recovery key.
- **Recovery Key**: 20 random bytes (`160-bit` entropy, exceeding the 128-bit minimum) encoded as 32 Base32 characters (`XXXX-XXXX-...`). Never stored in plaintext; immediately invalidated and regenerated after use.
- **Comparison**: Constant-time byte array XOR comparison (`constantTimeEqual`).

## Extension Hardening

- **Manifest V3 CSP**: `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';` — zero inline scripts, `eval()`, `new Function()`, or remote scripts.
- **Trusted Context Isolation**: `chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })`.
- **Message Validation**: Background service worker validates sender `id`, extension URL origin, message type enum, and payload object types.
- **No Secret Leakage**: `exportNonSensitiveSettings()` explicitly strips all authentication hashes, salts, cooldown state, and tab snapshots; `validateImportedConfig()` rejects backups containing forbidden sensitive keys.
- **DOM Safety**: UI rendering uses `textContent` and `document.createElement` without unsafe `innerHTML` interpolation.
