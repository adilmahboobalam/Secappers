# Secapper security review (Phase 7)

Reviewed: 21 December 2026, branch `feature/phase-4-sync`.
Scope: the API server (`server/`), the desktop app (`src/`), the Android app (`mobile/`) and the shared
TypeScript libraries (`packages/`). The reference is OWASP ASVS 4.0 Level 2 (NFR-SEC-06), limited to
the chapters that apply to this system. Test evidence is in `docs/testing/test-report.md`.

## 1. Summary

| | Count |
|---|---|
| Problems found and fixed in this phase | 5 |
| Open items that need a decision | 4 (dependency upgrades: `mongodb`, `zod`, `firebase-admin`, `SQLitePCLRaw`) |
| Accepted risks | 3 |

Requirements: NFR-SEC-01 to NFR-SEC-05 and NFR-SEC-07 are met. NFR-SEC-06 is met, apart from the
dependency updates in section 4.

## 2. Problems found and fixed

| # | Where | Problem | Fix |
|---|---|---|---|
| F1 | Desktop, `MainWindow.xaml.cs` | The WebView2 bridge accepted messages from any page. If the WebView were ever sent to another site, that site could call vault and folder-lock actions. | Messages are accepted only from the app's own origin (`https://app.secapper.local`, or the Vite server in Debug builds). The WebView can no longer leave the app: `NavigationStarting` and `NewWindowRequested` open https links in the user's browser and ignore everything else. |
| F2 | Desktop, `MainWindow.xaml.cs` | When `wwwroot` was missing, release builds loaded `http://localhost:5173`, and any local program could serve that port. | The fallback only exists in Debug builds. A release build without its files stops with a clear message. |
| F3 | Desktop, `index.html` | The desktop page had no Content Security Policy. | Added a CSP: scripts only from the app, no `connect-src` except the app (and Vite's socket in development), `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`. The phone already had one. |
| F4 | API | There was no limit on failed sign-ins, so tokens could be guessed, and vault key changes had only the general device limit. | `FAILED_AUTH_PER_MINUTE` (default 30) per address for requests answered `401`; `AUTH_RATE_LIMIT_PER_MINUTE` (default 10) per user on `/v1/account/keys` and per address on development sign-in. Tests in `server/test/security.test.ts`. |
| F5 | Whole system | No second sign-in factor (FR-ACC-04). | TOTP two-step sign-in with Firebase Authentication. The development server copies Firebase's steps (`/v1/dev/*`, `server/src/totp.ts`, RFC 6238 with the standard test vector). The desktop app, the phone app and both client libraries support turning it on, signing in with a code, and turning it off (password and code needed). After 5 wrong codes the pending sign-in stops working. |

## 3. Controls checked (ASVS 4.0 L2)

| ASVS | Control | How Secapper meets it | Evidence |
|---|---|---|---|
| V1.4, V4.1 | Access control on a trusted layer | Every route except `/v1/health` checks the Firebase ID token on the server (`authenticate`). Vault routes also need a registered, not-revoked device (`X-Device-Id`). | `server/test/*.test.ts` |
| V4.2.1 | No access to other users' data (IDOR) | Every query is filtered by the caller's `uid`. Another user's IDs answer `404`, never `403`. | `security.test.ts`: 15 endpoints probed as another user; lists and feeds do not leak |
| V2.2.1 | Anti-automation | Rate limits per device, per user (key changes) and per address (failed sign-ins). 5 wrong codes end a pending two-step sign-in. | `security.test.ts` (rate limits) |
| V2.7, V2.8 | Second factor | TOTP (RFC 6238, 30 s, 6 digits, ±1 step, constant-time compare), as Firebase does it. Turning it off needs the password and a current code. | `security.test.ts`, `packages/cloud/test/client.test.ts`, `SecApper.Cloud.Tests` |
| V3.3 | Session ending | Signing out on a device, or "sign out" on another device, revokes that device: its next API call answers `401 device_revoked`, and its realtime socket closes with `4003`. | `client.test.ts` "signed out remotely" |
| V3.5 | Token-based sessions | Short-lived ID tokens (1 hour) with refresh tokens. The server never issues long-lived tokens. | `auth.ts`, `devAuth.ts` |
| V6.2 | Cryptography | AES-256-GCM (12-byte nonces, 16-byte tags) with keys from Argon2id (64 MiB, 3 passes), as in `docs/design/encryption-spec.md`. All three implementations (C#, TS, phone) pass the same test vectors. The server only stores ciphertext. | crypto test suites (NFR-SEC-01) |
| V6.4 | Secret storage on devices | Desktop: DPAPI (current user). Android: Keystore through `capacitor-secure-storage`. The browser fallback (localStorage) is for development only. | `SessionStore.cs`, `mobile/src/lib/platform.ts` |
| V7.1 | No secrets in logs (NFR-SEC-07) | The server logs only method, path (no query string) and error. No request bodies or headers are logged. Neither client logs tokens, passphrases, keys or names (checked by searching every log call). | code search |
| V8.3 | Sensitive data | File and folder names, file contents and keys are encrypted on the device. The server sees sizes and timestamps only. | encryption spec |
| V9.1 | TLS | Production needs `https` (Azure App Service). Storage links are HTTPS SAS links. | deployment notes |
| V12.4 | File storage | Blob links are signed (HMAC or Azure SAS), are valid for 15 minutes and for one blob path, and are checked in constant time. Local blob paths must match `^[A-Za-z0-9_-]+/[uuid]/\d{6}$`, so there is no path traversal. | `storage.ts` (NFR-SEC-03) |
| V13.1 | API input | Every body and query is validated with zod. Route parameters are strings, so Mongo operators cannot be injected. JSON bodies are limited to 2 MB. | `server/src/routes/*` |
| V14.4 | HTTP security headers | `helmet` defaults (HSTS, `nosniff`, frame denial and others). CORS is limited to `CORS_ORIGINS`. | `app.ts` |
| V14.1 | Build and configuration | In production the server refuses `AUTH_MODE=dev`, local storage, and an AI service without a token. No secrets are in the repository (scanned for API keys, private keys, connection strings). | `config.ts` (NFR-SEC-05) |

## 4. Open items: need a decision

`npm audit --omit=dev` and `dotnet list package --vulnerable`, 21 December 2026. Each fix needs a
major-version upgrade (and downloading packages), so nothing was changed in this phase.

| Package | Advisory | Exposure in Secapper | Proposed action |
|---|---|---|---|
| `mongodb` 6.x (server) | Critical: SRV lookup can send database traffic outside the expected domain | Only with `mongodb+srv://` connection strings (MongoDB Atlas). Local and test setups use `mongodb://`. | Upgrade to 7.x before production if Atlas is used. |
| `zod` 3.x (server) | High: memory use when validating very large constrained lists | Bounded by the 2 MB body limit and the rate limits. | Upgrade to 4.x, which changes the API, in Phase 8. |
| `firebase-admin` 13.x (server) | Moderate, through Google Cloud libraries (`uuid` buffer check) | Secapper does not call the affected functions. | Upgrade to 14.x with the zod upgrade. |
| `SQLitePCLRaw.lib.e_sqlite3` 2.1.6 (desktop) | High: SQLite engine advisory | The local database holds only the app's own settings and lock journal. | Pin `SQLitePCLRaw.bundle_e_sqlite3` 2.1.11 or later. |

## 5. Accepted risks

1. **A malicious server could serve old ciphertext** (rollback). Items are authenticated, but nothing
   proves a version is the newest. Detecting this needs a signed log, which is outside the FYP scope.
2. **A compromised device that is unlocked** can read the vault. Panic Lock and remote sign-out limit
   the damage. The ransomware monitor watches the protected local folders and, while sync runs, the
   synced Vault and backup folders on the PC; it cannot see the vault on the phone.
3. **The development server** (`AUTH_MODE=dev`) checks no passwords. It refuses to start in production.
