# Secapper — Development Plan (FYP, BSCS Spring 2027)

Plan for turning the existing **SecApper Folder Locker** (Windows-only, offline) into the system
described in the approved FYP proposal: *"An Intelligent Cross-Platform Encrypted Cloud Storage and
Digital Vault with AI-Powered Smart Security"*.

Status: approved. Phase 0 done. Phase 1 done (no Figma: simple diagrams in [diagrams/](diagrams/) instead). Phase 2 done: [server/](../server/README.md) (not yet deployed to Azure). Phase 3 done: encryption libraries ([packages/crypto](../packages/crypto/README.md), `src/SecApper.Crypto`) and the desktop cloud vault (`src/SecApper.Cloud`, Cloud Vault screen), tested against a local server; not yet against real Firebase and Azure. Phase 4 done: sync (`src/SecApper.Sync`: Vault folder, conflicts, version restore, 30-day trash, folder backups, pause, realtime on `/v1/realtime`), tested with two simulated PCs against a local server. Phase 5 done: Android app ([mobile/](../mobile/README.md), Capacitor 8) with the TypeScript cloud client ([packages/cloud](../packages/cloud/README.md)); tested in a browser against a local server, not yet built as an APK. Changes from the plan: the phone has its own screens (sharing the encryption, client and design colours with the desktop) instead of a shared UI package, because the desktop screens are about Windows folder locking; push notifications wait for the Firebase project. Phase 6 done: AI and insights ([ai/](../ai/README.md)). Activity log with CSV export; alerts for new devices, unusual activity (Isolation Forest per user through the optional AI service, built-in rules otherwise) and ransomware stopped on a PC ("this wasn't me" signs the device out); vault passphrase required again on a high score; security score with recommendations; storage report; on-device file organiser; AI features can be turned off one by one. The ransomware classifier runs on the PC and is checked against a real folder attack. Activity and Insights screens on desktop and phone. Models are trained on simulated data only; the AI service is not yet deployed, so the server uses its built-in rules until AI_SERVICE_URL is set. Phase 7 done: hardening and testing ([testing/test-report.md](testing/test-report.md), [testing/security-review.md](testing/security-review.md)). Two-step sign-in with an authenticator app (TOTP through Firebase; copied by the development server) on desktop and phone; stricter rate limits on key changes and failed sign-ins; the desktop WebView only accepts the app's own page; per-endpoint isolation tests; coverage and performance measured against the SRS targets. Four dependency upgrades (mongodb, zod, firebase-admin, SQLite) are proposed but not done, because they are major versions. Phase 8 (report and release): first the SRS "Must" features still missing were built, then the documents. Built: locked vault folders (own key per folder, password or recovery key, 5-minute idle close, wrong-try back-off, not kept on PCs while closed); a new recovery key; ransomware restore of the files changed during an attack, a safe attack simulation, and ransomware watching of the synced Vault and backup folders (sync's own writes are ignored); Sign in with Google (Firebase; loopback OAuth with PKCE on Windows, the native plugin on Android: needs its keys and plugin); account deletion with a 30-day removal job; screenshots blocked on Android (already on through the privacy-screen plugin); pause and Wi-Fi-only for offline copies on the phone; signed update manifests (ECDSA P-256, Usage: keygen <folder> | sign <latest.json> <private.pem> [installer.exe] | verify <latest.json> <public key>); refusal of common passphrases; desktop auto-lock after 1 to 120 idle minutes; pausing, resuming and per-piece retry of transfers; device list with rename and remote sign-out on both apps; search, sort, filter and move in both vault screens; typing back the recovery key; changing the passphrase on the desktop; sharing files into Secapper on Android (native code, untested until the APK is built). Documents: [user manual](user-manual.md), [release guide](release/RELEASE.md), [final report](report/report.md), [presentation outline](report/presentation-outline.md), [demo script](demo-script.md), a new README. Versions are 2.0.0. Not done here: the installer (needs Inno Setup), the signed APK (needs the Android SDK), the Word and PowerPoint files (need document tools installed), deployment to Azure, Firebase and MongoDB Atlas, the demo video.

| Phase 1 deliverable | File | State |
|---|---|---|
| SRS | [srs/SRS.md](srs/SRS.md) | Draft 0.1 |
| Architecture and diagrams | [design/architecture.md](design/architecture.md) | Draft |
| Encryption format spec | [design/encryption-spec.md](design/encryption-spec.md) | Draft, with test vectors |
| API contract | [api/openapi.yaml](api/openapi.yaml) | Draft 0.1.0 |
| Simple project diagrams (instead of Figma) | [diagrams/](diagrams/) | Done |

---

## 1. What the proposal promises

Every line below is taken from the proposal and is treated as a requirement.

| # | Requirement (from the proposal) |
|---|---|
| R1 | One account used from desktop and mobile |
| R2 | A private encrypted cloud workspace per user |
| R3 | Store, encrypt, lock and access files |
| R4 | Files synchronised across connected devices, in real time |
| R5 | Secure file and folder locking |
| R6 | Cloud backup |
| R7 | Locked folders protected from unauthorised access, changes and ransomware |
| R8 | AI: improve file organisation |
| R9 | AI: security recommendations |
| R10 | AI: detect unusual behaviour |
| R11 | AI: optimise storage |
| R12 | Strong encryption, secure authentication, access control |
| R13 | Tools: Android Studio, VS Code, Git and GitHub, Figma |
| R14 | Data services: Firebase, Azure, MongoDB Atlas |
| R15 | Platform: Windows 10 and 11 (plus mobile) |

---

## 2. What exists today

A Windows desktop app, version 1.1.0, about 19,000 lines.

- **Host:** WPF on .NET 8 with WebView2, tray icon, single instance, Inno Setup installer.
- **UI:** Vue 3 + TypeScript + Pinia + Tailwind, 9 screens, talks to .NET through a JSON bridge
  (35 actions in `VueBridgeController.cs`).
- **Security library (`SecApper.Security`):** NTFS ACL folder locking with backup, verify and
  rollback; PBKDF2 passwords and Master PIN; crash journal and Recovery Center; ransomware
  heuristics over `FileSystemWatcher`; security event log; self-updater with SHA-256 check.
- **Storage:** local SQLite only (`locker.db`), 6 tables.
- **Tests:** 45 xUnit tests.

### Coverage against the proposal

| Requirement | Today | Verdict |
|---|---|---|
| R1 one account | No accounts at all; a local profile name only | **New** |
| R2 encrypted cloud workspace | No cloud, no server | **New** |
| R3 encrypt files | **No encryption anywhere** — locking is ACL permissions only | **New** |
| R4 sync | None | **New** |
| R5 folder locking | Done on Windows; no file-level lock; nothing on mobile | **Update** |
| R6 cloud backup | None | **New** |
| R7 ransomware protection | Detection works; response is weak (see 2.1) | **Update** |
| R8–R11 AI module | None — the threat scorer is fixed rules, not AI | **New** |
| R12 auth and access control | Local password/PIN only | **Update + New** |
| R13 Android Studio | No mobile app | **New** |
| R14 Firebase, Azure, MongoDB | None used | **New** |
| R15 Windows 10/11 | Done | Keep |

About a third of the proposal exists (the local locker). The cloud, the mobile app, encryption and
the AI module are all new work.

### 2.1 Problems found in the existing code

These need fixing regardless of the new features.

1. **Git repository is broken.** `HEAD` points to `refs/heads/.invalid` and there are no commits.
   Everything is untracked.
2. **`.gitignore` does not ignore `node_modules`**, and build leftovers are in the folder
   (`tsconfig*.tsbuildinfo`, `vite.config.js`, `vite.config.d.ts`).
3. **Ransomware alerts never reach the Vue UI.** The only subscriber to `ThreatDetected` is
   `MainViewModel.cs`, which nothing uses. Alerts are written to the event log but there is no
   live warning and no automatic lock.
4. **Dead code:** `ViewModels/MainViewModel.cs` (1,410 lines) and most WPF dialogs in `Views/`
   are left over from the pre-Vue UI. Only `UnlockDialog` and `UpdateAvailableDialog` look live;
   confirm before deleting.
5. **Recovery code is stored in plain text** (`UserProfile_RecoveryCode` in `AppSettings`) and is
   never used to recover anything.
6. **Setup can be skipped with no PIN**, and "setup completed" is also kept in `localStorage`,
   which can disagree with the database.
7. **Process attribution is a guess.** `ProcessMonitorService` reports the foreground window's
   process, which is usually not the process that changed the files.
8. **Update manifest mismatch:** `latest.json` says version 1.1.4 but points at the 1.1.0
   installer. Updates are hash-checked but not signed.
9. **Weak minimums:** folder password 6 characters, Master PIN 4 characters.
10. **Naming is inconsistent:** `SecApper` in code, `Secapper` in the proposal, `Secappers` in the
    repository.
11. The README states the app needs no cloud or account. That becomes untrue.

---

## 3. Target design

### 3.1 Components

```text
        Windows desktop app                    Android app
   (existing WPF + WebView2 host)        (Capacitor, built in Android Studio)
        \                                        /
         \------ shared Vue 3 UI package -------/
                        |
                  HTTPS + WebSocket
                        |
              Secapper API (Node.js + Express + TypeScript)
               |              |                 |
        MongoDB Atlas    Azure Blob Storage   Firebase
        (metadata,       (encrypted file      (Authentication,
         activity log)    chunks)              Cloud Messaging)
                        |
              AI service (Python + FastAPI + scikit-learn)
```

### 3.2 Technology choices and why

| Part | Choice | Reason |
|---|---|---|
| Desktop | Keep WPF + WebView2 + Vue | Already built and tested; ACL locking needs native Windows code |
| Mobile | **Capacitor + the same Vue 3 UI**, Android project built in Android Studio | Reuses the existing UI and stores; satisfies "Android Studio" and "cross-platform" |
| API | Node.js + Express + TypeScript | Same language as the UI; one team of two can maintain it |
| Database | MongoDB Atlas (free tier) | Named in the proposal; fits file-tree and event documents |
| File storage | Azure Blob Storage | Named in the proposal; direct chunk upload with short-lived SAS links |
| Sign-in | Firebase Authentication | Named in the proposal; gives email verification, password reset, Google sign-in |
| Push / realtime | WebSocket for open apps, Firebase Cloud Messaging for closed apps | Real-time sync and security alerts on the phone |
| AI | Python FastAPI service with scikit-learn | Real trained models to show the committee; simple to evaluate and document |
| Hosting | Azure App Service (student credit) | Named in the proposal |

Each of the three services in the proposal gets one clear job: **Firebase** signs users in and
sends push messages, **Azure** holds encrypted files and hosts the API, **MongoDB Atlas** holds
metadata.

### 3.3 Encryption design (the core of the project)

End-to-end: the server only ever stores ciphertext.

- **Master key:** random 256-bit key created on first sign-up, on the device.
- **Key wrapping:** the master key is encrypted with a key derived from the user's *vault
  passphrase* (Argon2id; PBKDF2-SHA256 at 600,000 iterations as fallback). Only the wrapped copy
  goes to the server.
- **Recovery key:** a second wrapped copy, protected by a printed recovery key. This replaces the
  current plain-text recovery code.
- **Per-file key:** random 256-bit key per file, wrapped with the master key.
- **File content:** AES-256-GCM in 4 MB chunks, each chunk with its own nonce and the chunk index
  authenticated, so chunks cannot be reordered or dropped.
- **File and folder names:** encrypted in metadata.
- **Device storage of keys:** Windows DPAPI on desktop, Android Keystore (with biometric unlock)
  on mobile.
- **One written format spec with test vectors**, implemented twice (C# on desktop, TypeScript on
  mobile) and checked against the same vectors so both platforms read each other's files.

Limit to state honestly in the report: if the user loses both the passphrase and the recovery
key, the files cannot be recovered by anyone.

### 3.4 Sync design

- Desktop: a **Secapper Vault** folder, plus the option to add cloud backup to any protected folder.
- Each change gets a per-user sequence number; devices ask for "everything after N".
- WebSocket tells open devices to pull immediately; FCM wakes the phone.
- Upload is chunked (4 MiB pieces). Each change uploads the whole file as a new version with its
  own file key, so chunks belong to one version. Uploading only changed chunks (FR-SYNC-04) is
  future work.
- Conflict rule: keep both, name the second "(conflicted copy — device, date)".
- **Version history** (last 10 versions or 30 days) and a 30-day trash. This is what makes
  ransomware recovery possible.
- A locked folder syncs as ciphertext only; unlocking on one device does not unlock others.

### 3.5 AI module design

The server cannot read file contents, so the AI works on **activity and metadata**, and anything
that needs file contents runs **on the device**.

| Proposal item | What gets built | Technique |
|---|---|---|
| R10 unusual behaviour | Score every session and burst of activity: new device, unusual hour, unusual location, failed unlock streaks, mass download or delete | Isolation Forest trained per user on activity features, with rule fallback until enough history exists |
| R7/R10 ransomware | Add content signals to the current rules: file entropy jump, file-type header mismatch, rename patterns | Features computed on the device; gradient-boosted classifier trained on a labelled simulated dataset |
| R8 file organisation | Auto-categories (documents, photos, IDs, finance, study…), tag and folder suggestions, smart search | On-device classifier over name, extension, type and size; suggestions only, user confirms |
| R11 storage optimisation | Duplicate finder, large and unused file report, "safe to archive" suggestions, quota forecast | Keyed content hash for duplicates (server can match without learning content); usage statistics |
| R9 security recommendations | A security score (0–100) with a ranked to-do list: turn on 2-step sign-in, weak PIN, old device still signed in, folder left unlocked, no recovery key saved | Weighted rules over account posture plus the anomaly results |

Response to a detected threat: live alert on all devices, automatic Panic Lock on the affected
PC, sync paused for that device so bad files do not overwrite good cloud copies, one-click restore
from version history.

Evaluation for the report: precision, recall and false-positive rate on a simulated dataset
(a safe script that mass-renames and re-encrypts test files), plus timing from attack start to lock.

---

## 4. Work list: update vs new

### 4.1 Update (existing code)

| Area | File(s) | Change |
|---|---|---|
| Repository | `.git`, `.gitignore` | Repair git, ignore `node_modules` and build output, first clean commit, move to a monorepo layout |
| Dead code | `ViewModels/MainViewModel.cs`, unused `Views/*` | Remove after confirming nothing loads them |
| Threat alerts | `VueBridgeController.cs`, `MainWindow.xaml.cs` | Subscribe to `ThreatDetected`, push to the UI, auto Panic Lock, pause sync |
| Threat scoring | `ThreatScoringService.cs`, `ProcessMonitorService.cs` | Add entropy and header checks; feed the AI model; stop reporting the foreground process as the culprit |
| Passwords and PIN | `PasswordService.cs`, `MasterPinService.cs` | Stronger minimums, attempt lockout with growing delay |
| Recovery code | `VueBridgeController.cs` (setup.complete) | Replace plain-text code with the recovery key from 3.3 |
| Setup wizard | `DynamicSetupWizard.vue`, `stores/user.ts` | Becomes sign-up / sign-in + passphrase + recovery key; remove skip and the `localStorage` flag |
| Database | `SqliteDatabaseService.cs` | New schema version: account, device, sync items, upload queue, key store |
| Folder model | `Models.cs`, `FolderLockService.cs` | Add "backed up to cloud" and "encrypted" state; file-level lock |
| Bridge | `VueBridgeController.cs`, `nativeBridge.ts`, `types/bridge.ts` | New action groups: `auth`, `vault`, `sync`, `devices`, `ai` |
| UI | `Sidebar.vue`, `Dashboard.vue`, `Settings.vue`, router | New screens (4.2); dashboard shows sync state and security score |
| Updater | `UpdateService.cs`, `latest.json` | Fix version mismatch; add signature check on the manifest |
| Installer | `SecApperFolderLocker.iss` | Version 2.0.0, new name, Vault folder registration |
| Docs | `README.md` | Rewrite for the cloud product |
| Tests | `SecApper.FolderLocker.Tests` | Keep the 45 tests passing; add crypto and sync tests |

### 4.2 New

| Area | What |
|---|---|
| **API server** (`server/`) | Auth middleware (Firebase token check), users, devices, vault tree, chunk upload/download links, change feed, versions, trash, sharing-free access control, activity log, quota, rate limits |
| **Crypto library, C#** (`SecApper.Crypto`) | Key derivation, key wrap, chunked AES-GCM, DPAPI key store, test vectors |
| **Crypto library, TypeScript** (`packages/crypto`) | Same format for mobile, WebCrypto + Android Keystore |
| **Desktop sync engine** (`SecApper.Sync`) | Vault folder watcher, upload queue, resumable transfers, conflict handling, WebSocket client, offline queue |
| **Shared UI package** (`packages/ui`) | Current Vue code moved here, with a platform adapter so the same screens run on desktop and mobile |
| **Android app** (`mobile/`) | Capacitor shell, biometric/PIN app lock, file browser, upload from gallery/camera/files, download and preview, offline pinned files, push alerts, screenshot blocking in the vault |
| **New screens** | Sign in / sign up, Vault (cloud files), Devices, Activity, AI Insights, Storage, Version history and Trash |
| **AI service** (`ai/`) | Feature pipeline, anomaly model, ransomware classifier, recommendation engine, training and evaluation notebooks |
| **Device management** | List signed-in devices, sign one out remotely, remote Panic Lock |
| **2-step sign-in** | Authenticator-app codes |
| **Deployment** | Azure App Service, Blob container, Atlas cluster, Firebase project, GitHub Actions build and test |
| **FYP documents** | SRS, design diagrams (use case, class, sequence, ERD, architecture), test plan and results, final report, Figma designs |

### 4.3 Out of scope (say so in the SRS)

iPhone app, file sharing between users, team workspaces, payments, a kernel-level ransomware
driver, and a web browser client. The shared UI makes a web client cheap to add later if the
committee asks for it.

---

## 5. Phases

Durations assume two people. Each phase ends with something that can be demonstrated.

| Phase | Weeks | Work | Demo at the end |
|---|---|---|---|
| **0. Clean-up** | 1 | Repair git, monorepo layout, remove dead code, fix alert wiring, fix manifest, CI running the 45 tests | Existing app builds from a clean clone; live ransomware alert shows in the UI |
| **1. Design and SRS** | 2 | SRS, diagrams, Figma screens, encryption format spec, API contract | Documents for the 7th-semester objectives |
| **2. Backend foundation** | 2 | Firebase project, API skeleton, MongoDB models, device registration, Azure Blob links, deploy to Azure | Sign up and sign in from Postman; API live on Azure |
| **3. Encryption + desktop vault** | 3 | Both crypto libraries with shared test vectors; desktop sign-in; passphrase and recovery key; manual encrypted upload and download | File uploaded from the PC is unreadable in Azure and opens again after download |
| **4. Sync** | 3 | Vault folder, change feed, WebSocket, resumable upload, conflicts, versions, trash, cloud backup for locked folders | Edit on one PC, appears on a second within seconds; restore an old version |
| **5. Android app** | 4 | Shared UI package, Capacitor shell, app lock, browse/upload/download/preview, offline files, push | Same account on phone and PC; photo taken on phone appears on PC |
| **6. AI module** | 3 | Activity logging, anomaly model, ransomware classifier, organiser, storage report, security score, AI Insights screen | Simulated attack is detected, folders lock, files restored; security score with advice |
| **7. Hardening and testing** | 2 | 2-step sign-in, device sign-out, rate limits, security review, unit/integration/system tests, performance numbers | Test report |
| **8. Report and release** | 2 | Installer 2.0, signed APK, final report, user manual, presentation, demo video | Final submission |

Total: about 22 weeks. Phases 5 and 6 can overlap if one person takes mobile and the other AI,
which brings it to about 18 weeks.

Suggested split: **person A** — backend, desktop sync, C# crypto; **person B** — shared UI,
Android app, AI service. Documents are shared.

---

## 6. Risks

| Risk | Handling |
|---|---|
| Scope is large for two people | Phase order puts the must-haves first (encryption, sync, mobile); AI organiser and storage report are the first things to trim |
| C# and TypeScript encryption disagree | One format spec and shared test vectors before any feature uses them |
| Sync bugs lose data | Version history and trash from the first sync build; never delete local files without a confirmed cloud copy |
| No real attack data for the AI | Simulated dataset from a safe script; state this limit in the report |
| Free tiers run out (Atlas 512 MB, Azure credit) | Per-user quota (for example 1 GB); only metadata in MongoDB |
| Lost passphrase means lost files | Recovery key is mandatory at sign-up, with a confirm step |
| Existing users of version 1.x | Local-only mode keeps working without an account; migration on first run of 2.0 |

---

## 7. Decisions needed before development starts

Phase 1 documents assume the recommended option for 1–3 and "Secapper" for 6 (SRS section 2.6).
Changing one of them means revising the sections listed there.

1. **Mobile approach:** Capacitor with the shared Vue UI (recommended), or Flutter, or native Kotlin.
2. **Sign-in:** Firebase Authentication (recommended), or our own sign-in in the API.
3. **AI service:** separate Python service (recommended), or rules and statistics inside the Node API.
4. **Submission deadline** for the 8th semester, so the phases get real dates.
5. **Accounts available:** Azure student credit, Firebase project, MongoDB Atlas, GitHub repository
   (`adilmahboobalam/Secappers` is referenced in the code — is that still the one?).
6. **Product name spelling:** `Secapper` as in the proposal?
