# Secapper 2.0

<p align="center">
  <img src="src/assets/branding/secapper-logo.png" alt="Secapper: Secure your world" width="480" />
</p>

<p align="center">
  <strong>An intelligent cross-platform encrypted cloud storage and digital vault with AI-powered smart security</strong><br />
  Final-year project, BSCS, Minhaj University Lahore (FYP/BSCS/Spring-2027)
</p>

Secapper keeps your files in a private cloud vault that only you can read. Files are encrypted on
your Windows PC or Android phone before they leave it, so the server, its database and the cloud
storage only ever hold encrypted data. The same account works on every device, files sync between
them, and the Windows app adds local folder locking and ransomware protection that can put files
back after an attack.

**Team:** Muhammad Adil, Muhammad Umair Makki · **Supervisor:** Ms. Rabia Asif (Lecturer) ·
**FYP Coordinator:** Mr. Muhammad Irfan Akram

## Project status

Version **2.0.0**. All nine phases (0 to 8) are built, and every automated test passes.

| Phase | Work | Status |
|---|---|---|
| 0 | Clean-up of the existing folder locker, repository, CI | Done |
| 1 | Requirements (SRS), design, API and encryption specification | Done |
| 2 | API server: accounts, devices, items, uploads | Done |
| 3 | Encryption libraries (C# and TypeScript), desktop cloud vault | Done |
| 4 | Sync engine, versions, trash, realtime updates | Done |
| 5 | Android app | Done |
| 6 | AI module: activity, alerts, security score, storage report, organiser | Done |
| 7 | Security hardening: two-step sign-in, rate limits, performance | Done |
| 8 | Report and release: last required features, documents, presentation | Code and documents done; release builds left |

What is left before final submission:

- Build the Windows installer and the signed Android APK ([release guide](docs/release/RELEASE.md)).
- Deploy the server to Azure, Firebase and MongoDB Atlas, and add the Google sign-in keys.
- Test the Android build on a phone, including sharing files into Secapper.
- Record the demo video ([demo script](docs/demo-script.md)), and fill the screenshot markers in
  the [final report](docs/report/report.md).

## What it does

| Area | Features |
|---|---|
| Account | Email and password, Sign in with Google (when configured), email verification, password reset, two-step sign-in with an authenticator app, account deletion |
| Vault | End-to-end encryption (AES-256-GCM, Argon2id, ECDH P-256 for the recovery key), vault passphrase (common ones are refused), change passphrase, recovery key checked by typing it back and replaceable, auto-lock after 1 to 120 idle minutes |
| Files | Upload, folders, rename, move, search, sort and filter by type, previews, version history, 30-day trash, pause and resume of transfers with retry on a bad connection |
| Locked folders | A second password on any vault folder, its own key, opened with the password or the recovery key, closes after 5 idle minutes, never kept on PCs while closed |
| Sync | A Vault folder on each PC kept in step with the cloud, folder backups, conflict copies, realtime updates, pause; offline copies on the phone with "Only on Wi-Fi" |
| Devices | List with type, version, last active and country; rename, remote sign-out and Panic Lock |
| Windows protection | NTFS folder locking with a master PIN, Explorer double-click unlock, tray and Panic Lock, recovery center, signed auto-updates |
| Ransomware | Detection of mass encryption and renaming in 0.25 s, automatic lockdown and sync pause, alerts on the other devices, restore of the files changed during the attack, a safe attack simulation; also watches the synced Vault and backup folders |
| AI and insights | Activity log with CSV export, unusual-activity alerts (per-user Isolation Forest, or built-in rules), security score and recommendations, storage report, file organiser; each feature can be turned off |
| Android | Fingerprint unlock, photos, camera and file upload, preview, share out and share into Secapper, offline copies, locked folders, screenshots blocked |

## How it fits together

![System overview](docs/diagrams/1-system-overview.svg)

| Folder | What it is |
|---|---|
| [`src/`](src) | Windows app (.NET 8 WPF hosting the Vue 3 screens in WebView2): folder locker, security engine, C# encryption (`SecApper.Crypto`), cloud client (`SecApper.Cloud`), sync engine (`SecApper.Sync`), updater, tests |
| [`src/views`, `src/components`](src/views) | The desktop screens (Vue 3, Vite, Tailwind) |
| [`server/`](server/README.md) | API server: Node.js, Express 5, TypeScript, MongoDB, Firebase Authentication, Azure Blob Storage |
| [`mobile/`](mobile/README.md) | Android app: Capacitor 8 and Vue 3 |
| [`packages/crypto`](packages/crypto/README.md) | TypeScript encryption library, byte-for-byte compatible with the C# one |
| [`packages/cloud`](packages/cloud/README.md) | TypeScript client for the API, used by the phone |
| [`packages/organiser`](packages/organiser) | On-device file organiser rules |
| [`ai/`](ai/README.md) | Python AI service: unusual-activity model and the ransomware classifier's training |
| [`docs/`](docs) | Requirements, design, API, test reports, manual, report, presentation and release guide |
| [`installer/`](installer) | Inno Setup script for the Windows installer |
| [`tools/release`](tools/release) | Update-manifest signing tool |
| [`tools/demo`](tools/demo) | Script that scrambles a test folder for the ransomware demo |

## Documents

| Document | |
|---|---|
| [User manual](docs/user-manual.md) | How to use Secapper on Windows and Android |
| [Final report](docs/report/report.md) | The FYP report |
| [Presentation](docs/report/Secapper-presentation.pptx) | 17 slides with speaker notes ([outline](docs/report/presentation-outline.md)) |
| [Demo script](docs/demo-script.md) | Step by step live demo |
| [Deployment and release guide](docs/release/RELEASE.md) | Cloud services, server, keys, installer, signed APK, updates |
| [Software requirements (SRS)](docs/srs/SRS.md) | Requirements and use cases |
| [Architecture](docs/design/architecture.md) and [encryption specification](docs/design/encryption-spec.md) | Design |
| [API (OpenAPI)](docs/api/openapi.yaml) | Every endpoint |
| [Test report](docs/testing/test-report.md) and [security review](docs/testing/security-review.md) | Results |
| [Development plan](docs/DEVELOPMENT_PLAN.md) | Phases 0 to 8 and what changed |
| [Diagrams](docs/diagrams/README.md) | System, encryption, sync, ransomware and phase diagrams |
| [Folder Locker README](docs/folder-locker.md) | The Windows folder locker in detail |

## Run it on one PC

Everything runs locally without any cloud account: the development server uses an in-memory
database, development sign-in (any email, password not checked) and local file storage.

Needs Node.js 22+, the .NET 8 SDK and Windows 10 or 11.

```powershell
npm ci
cd server; npm ci; npm run dev:local
```

The server listens on `http://localhost:8080` (set `$env:PORT` to change it). In a second
terminal, build the screens and start the Windows app:

```powershell
npm run build
dotnet run --project src\SecApper.FolderLocker
```

Open **Cloud Vault**, create an account and a vault. For the phone app in a browser:

```powershell
cd mobile; npm ci; npm run dev
```

and open `http://localhost:5174`. To run it on a phone, see [mobile/README.md](mobile/README.md).

## Test it

| Suite | Command | Tests |
|---|---|---|
| Desktop app | `dotnet test src\SecApper.FolderLocker.Tests` | 78 |
| API server | `cd server; npm test` | 56 |
| Desktop cloud client | `dotnet test src\SecApper.Cloud.Tests` | 27 |
| Encryption, C# | `dotnet test src\SecApper.Crypto.Tests` | 16 |
| Encryption, TypeScript | `cd packages\crypto; npm test` | 15 |
| Cloud client, TypeScript | `cd packages\cloud; npm test` | 12 |
| Sync engine | `dotnet test src\SecApper.Sync.Tests` | 12 |
| AI service | `cd ai; .venv\Scripts\python -m pytest` | 11 |
| File organiser | `cd packages\organiser; npm test` | 2 |
| **Total** | | **229, all passing** |

The cloud and sync tests that talk to a server run when `SECAPPER_TEST_API_URL` points at a
running development server (for example `http://localhost:8080`); otherwise they are skipped.
Results, coverage and performance are in [docs/testing/test-report.md](docs/testing/test-report.md).

Some measured results:

| Target | Result |
|---|---|
| Open the vault on a PC in under 2 s | 0.33 s |
| API answers 95% of requests in under 300 ms with 50 users at once | 234 ms |
| Detect and stop ransomware in under 5 s | 0.25 s |
| Desktop app idle CPU under 2% | 0.07% |

## Build for release

See the [deployment and release guide](docs/release/RELEASE.md): Firebase, MongoDB Atlas and Azure
set-up, the server's settings, Sign in with Google, the update signing key, the Windows installer
and the signed Android APK.

## Security in short

- Files, names and folder structure are encrypted on the device; keys never leave it unencrypted.
- The vault passphrase is never sent anywhere. Forgetting it and losing the recovery key means
  the files cannot be recovered, by design.
- The server checks every request against the signed-in account and the registered device, and
  rate-limits sign-in and key changes.
- Desktop updates install only when the manifest is signed by the release key and the installer
  matches its SHA-256.

See [docs/testing/security-review.md](docs/testing/security-review.md) for the threat review and
open items.

## Known limitations

- A changed file is uploaded again in full, as a new version; uploading only the changed pieces
  is future work.
- Push notifications to phones are not built yet.
- The AI models are trained on simulated data.
- Four dependency upgrades are open: mongodb, zod and firebase-admin on the server, SQLitePCLRaw
  on the desktop.

## License

Copyright © 2026 SecApper. All rights reserved.

This project is protected by a proprietary commercial cybersecurity software license.
