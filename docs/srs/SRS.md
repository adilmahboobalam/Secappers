# Software Requirements Specification

## Secapper: An Intelligent Cross-Platform Encrypted Cloud Storage and Digital Vault with AI-Powered Smart Security

| | |
|---|---|
| Document | Software Requirements Specification (SRS) |
| Version | 0.1 (draft for supervisor review) |
| Programme | BSCS, FYP Spring 2027, Minhaj University Lahore, School of Computer Science |
| Team | Muhammad Adil, Muhammad Umair Makki |
| Supervisor | Ms. Rabia Asif, Lecturer |
| Structure | Based on IEEE Std 830-1998 |

### Revision history

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-12-20 | First draft |

---

## 1. Introduction

### 1.1 Purpose

This document states what Secapper must do and how well it must do it. It is the agreed basis for
design, implementation and testing in the 8th semester, and the reference for checking the
finished system against the approved proposal.

Readers: the supervisor, the FYP evaluation committee and the two developers.

### 1.2 Scope

Secapper is a secure storage and digital vault system. Each user has one account that works on a
Windows desktop app and an Android app. Files are encrypted on the device before they are uploaded,
kept in a private cloud workspace, and synchronised between the user's devices. Folders can be
locked locally (Windows permissions) and in the cloud (encryption with a separate password). The
system watches for ransomware and unusual account activity, and an AI module gives security,
organisation and storage advice.

Secapper builds on the team's existing **SecApper Folder Locker 1.1** desktop app, which already
provides local folder locking, ransomware heuristics, a recovery centre and live updates.

The benefits are:

- Personal and professional files kept encrypted, so a breach of the cloud provider does not
  expose them.
- The same protected files on both computer and phone.
- Early warning, automatic lockdown and recovery when ransomware strikes.
- Clear, ranked advice that improves the user's security over time.

### 1.3 Definitions, acronyms and abbreviations

| Term | Meaning |
|---|---|
| Vault | A user's encrypted cloud workspace |
| Vault passphrase | Secret used to unlock the vault; separate from the sign-in password and never sent to the server |
| Recovery key | 56-character code shown once at vault setup; restores access if the passphrase is lost |
| Locked folder | A folder that needs its own password even when the vault is open |
| Local lock | The existing Windows NTFS permission lock on a folder on the PC |
| Device | One installation of the desktop or Android app signed in to an account |
| Version | An immutable saved state of a file |
| Change feed | Ordered list of changes to a user's vault, used for sync |
| E2EE | End-to-end encryption: only the user's devices can decrypt |
| ACL | Access Control List (Windows file permissions) |
| AES-GCM | Authenticated encryption algorithm (AES, Galois/Counter Mode) |
| Argon2id | Memory-hard password hashing algorithm |
| FCM | Firebase Cloud Messaging (push notifications) |
| SAS | Azure Shared Access Signature (short-lived storage link) |
| TOTP | Time-based one-time password (authenticator app codes) |
| API | The Secapper server interface |
| MFA | Multi-factor authentication |

### 1.4 References

1. Secapper FYP Proposal Submission Form, FYP/BSCS/Spring-2027.
2. `docs/DEVELOPMENT_PLAN.md`: phases, technology choices and risks.
3. `docs/design/encryption-spec.md`: encryption format version 1.
4. `docs/design/architecture.md`: architecture and design diagrams.
5. `docs/api/openapi.yaml`: API contract.
6. IEEE Std 830-1998, Recommended Practice for Software Requirements Specifications.
7. RFC 9106 (Argon2), RFC 5869 (HKDF), NIST SP 800-38D (GCM).
8. OWASP Application Security Verification Standard 4.0, Level 2.

### 1.5 Overview

Section 2 describes the product, its users and its environment. Section 3 lists the functional and
non-functional requirements, each with an ID. Section 4 gives use cases. Section 5 maps the
requirements to the proposal. Section 6 lists what is out of scope.

---

## 2. Overall description

### 2.1 Product perspective

Secapper replaces the standalone, offline SecApper Folder Locker with a connected system of five
parts:

| Part | Technology | Role |
|---|---|---|
| Desktop app | WPF (.NET 8) hosting a Vue 3 interface in WebView2 | Existing local protection, plus vault, sync and encryption |
| Android app | Vue 3 interface in Capacitor, built with Android Studio | Vault on the phone |
| API server | Node.js, Express, TypeScript, on Azure App Service | Accounts, devices, file metadata, sync, access control |
| AI service | Python, FastAPI, scikit-learn | Anomaly detection, scoring and recommendations |
| Cloud services | Firebase Authentication and Cloud Messaging; MongoDB Atlas; Azure Blob Storage | Sign-in and push; metadata; encrypted file chunks |

Diagrams: `docs/design/architecture.md`, sections 1 and 2.

### 2.2 Product functions

1. Create an account, sign in, and turn on two-step sign-in.
2. Set up the vault with a passphrase and recovery key; open it on any device.
3. Upload, browse, preview, download, rename, move and delete encrypted files and folders.
4. Keep files in sync across devices, with version history and a trash.
5. Lock folders locally on Windows and in the cloud with a separate password.
6. Detect ransomware and respond automatically; restore files from version history.
7. Detect unusual account behaviour and alert the user.
8. Give AI-based security recommendations, organisation suggestions and storage advice.
9. Manage signed-in devices, including remote sign-out and remote lockdown.
10. Keep an activity log; keep the existing recovery centre and live updates.

### 2.3 User classes

| Class | Description | Frequency | Technical skill |
|---|---|---|---|
| Individual user | A student or private person storing personal documents, photos and IDs | Daily | Basic |
| Professional user | Freelancer or small-business user storing work and client files on PC and phone | Daily | Basic to moderate |
| Administrator (team) | Developers operating the cloud services | As needed | High; has no access to vault contents |

All users have the same features. There is no file sharing between users in this version.

### 2.4 Operating environment

| Item | Requirement |
|---|---|
| Desktop | Windows 10 (21H2 or later) or Windows 11, 64-bit; NTFS; Microsoft Edge WebView2 Runtime; 4 GB RAM |
| Mobile | Android 9 (API 28) or later; 3 GB RAM; Android System WebView 120 or later |
| Server | Azure App Service (Linux, Node.js 22 LTS) |
| AI service | Azure App Service or Container Apps (Python 3.12) |
| Database | MongoDB Atlas (M0 free tier during development) |
| Storage | Azure Blob Storage (hot tier, LRS) |
| Network | HTTPS (TLS 1.2+) and secure WebSocket |

### 2.5 Design and implementation constraints

- C1. Tools, databases and platform are those named in the proposal: Android Studio, Visual Studio
  Code, Git and GitHub, Figma; Firebase, Azure and MongoDB Atlas; Windows 10 and 11.
- C2. The server must never receive plaintext file contents, file names, vault passphrases or
  recovery keys (encryption spec, section 1).
- C3. Only standard, published algorithms (encryption spec, section 3). No custom cryptography.
- C4. Free or student tiers only: Azure for Students credit, Firebase Spark/Blaze free quota,
  MongoDB Atlas M0. A default quota of 1 GB per user keeps within these limits.
- C5. Two developers, about 22 weeks of development (development plan, section 5).
- C6. The existing desktop app's behaviour and its 50 automated tests must keep working.

### 2.6 Assumptions and dependencies

Assumptions made because the decisions listed in the development plan, section 7, are still open.
Changing one of them changes the sections named.

| ID | Assumption | Affects |
|---|---|---|
| A1 | The Android app uses Capacitor with the shared Vue interface | 2.1, 3.3, NFR-POR |
| A2 | Sign-in uses Firebase Authentication (email/password and Google), and two-step sign-in uses Firebase TOTP MFA (Identity Platform) | FR-ACC |
| A3 | The AI module is a separate Python service | 2.1, FR-AI |
| A4 | The product name is "Secapper"; the desktop app keeps "SecApper" until rebranding in Phase 8 | All |
| A5 | Users have a stable internet connection for sync; the apps still work offline for local features and pinned files | FR-SYNC |

Dependencies: Google Firebase, Microsoft Azure and MongoDB Atlas availability; Google Play
Services on Android devices for push notifications.

---

## 3. Specific requirements

Priority: **M** must have (needed to meet the proposal), **S** should have, **C** could have
(dropped first if time runs short). Every requirement is tested (section 3.5 and the test plan).

### 3.1 External interface requirements

#### 3.1.1 User interfaces

- UI-1. Desktop and Android share one design system (colours, type, components) designed in Figma.
- UI-2. Desktop keeps the current layout: sidebar navigation, top bar, pages. New pages: Sign in,
  Vault, Devices, Activity, AI Insights, Storage, Version history and Trash.
- UI-3. Android uses bottom navigation with Vault, Activity, Insights and Settings tabs.
- UI-4. Both support light and dark themes and follow the system setting by default.
- UI-5. Every destructive action (delete forever, remove lock, sign out device) asks for
  confirmation and names exactly what will be affected.
- UI-6. Text meets WCAG 2.1 AA contrast; all controls have accessible names.

#### 3.1.2 Hardware interfaces

- HW-1. Android: camera (capture to vault), fingerprint or face sensor (app unlock).
- HW-2. Windows: no special hardware. Windows Hello may be used for unlock (C).

#### 3.1.3 Software interfaces

| ID | System | Use |
|---|---|---|
| SW-1 | Firebase Authentication | Sign-in, email verification, password reset, ID tokens, TOTP MFA |
| SW-2 | Firebase Cloud Messaging | Push notifications to Android |
| SW-3 | MongoDB Atlas | Account, device, item, version, change and activity data |
| SW-4 | Azure Blob Storage | Encrypted chunks, uploaded and downloaded directly by clients through SAS links |
| SW-5 | Windows APIs | NTFS ACLs, DPAPI, FileSystemWatcher, shell integration (existing) |
| SW-6 | Android Keystore, BiometricPrompt | Key protection and app unlock |
| SW-7 | AI service (internal HTTP) | Called only by the API server |

#### 3.1.4 Communications interfaces

- COM-1. All client–server traffic uses HTTPS with TLS 1.2 or later; HTTP is refused.
- COM-2. Realtime notices use a secure WebSocket (`wss://`) authenticated with the same token.
- COM-3. The API is versioned under `/v1` and described in `docs/api/openapi.yaml`.

### 3.2 Functional requirements

#### 3.2.1 Accounts and sign-in (FR-ACC)

| ID | Requirement | Priority |
|---|---|---|
| FR-ACC-01 | The user can create an account with email and password. The email must be verified before the vault can be set up. | M |
| FR-ACC-02 | The user can sign in with email and password, or with Google. | M |
| FR-ACC-03 | The user can reset a forgotten sign-in password by email. This does not affect the vault passphrase or the files. | M |
| FR-ACC-04 | The user can turn on two-step sign-in with an authenticator app (TOTP) and turn it off after re-entering a code. | S |
| FR-ACC-05 | The same account works on the desktop and Android apps at the same time. | M |
| FR-ACC-06 | The user can delete the account. All server data and stored blobs are deleted within 30 days, and the user is told this before confirming. | S |
| FR-ACC-07 | Repeated failed sign-ins are slowed and then blocked for a period by Firebase; the app shows a clear message. | M |
| FR-ACC-08 | The desktop app keeps working in local-only mode (current features) without an account. | M |

#### 3.2.2 Vault and encryption (FR-VLT)

| ID | Requirement | Priority |
|---|---|---|
| FR-VLT-01 | On first sign-in, the user sets a vault passphrase (at least 10 characters, checked against a list of common passwords) different from the sign-in password. | M |
| FR-VLT-02 | The app shows a recovery key once, offers to save or print it, and requires the user to type back two random groups before continuing. | M |
| FR-VLT-03 | All file contents and file and folder names are encrypted on the device before upload, as defined in the encryption spec. | M |
| FR-VLT-04 | On a new device, the user opens the vault with the vault passphrase. A wrong passphrase gives a clear error and no other information. | M |
| FR-VLT-05 | The user can change the vault passphrase without re-uploading files. | M |
| FR-VLT-06 | The user can regain access with the recovery key and must then set a new passphrase. | M |
| FR-VLT-07 | The user can create a new recovery key; the old one stops working. | S |
| FR-VLT-08 | The vault locks itself after a set idle time (default 15 minutes, range 1–120) and when the app is closed; opening it again needs the app PIN or biometrics. | M |
| FR-VLT-09 | Any tampered or corrupted ciphertext is detected; the file is not shown, and the event is logged. | M |

#### 3.2.3 Files and folders (FR-FIL)

| ID | Requirement | Priority |
|---|---|---|
| FR-FIL-01 | The user can create folders and upload files of any type up to 2 GB each. | M |
| FR-FIL-02 | The user can browse, search by name (on the device), sort and filter the vault. | M |
| FR-FIL-03 | The user can preview images, PDFs and text files inside the app without saving a decrypted copy to shared storage. | S |
| FR-FIL-04 | The user can download a file, rename it, and move it between folders. | M |
| FR-FIL-05 | Deleted items go to a trash for 30 days, can be restored, and can be deleted forever. | M |
| FR-FIL-06 | Uploads and downloads show progress, can be paused and resumed, and continue after a lost connection without starting again. | M |
| FR-FIL-07 | On Android, the user can add files from the file picker, gallery and camera, and share files into Secapper from other apps. | M |
| FR-FIL-08 | On Android, the user can mark files as available offline; they are kept encrypted on the device. | S |
| FR-FIL-09 | The user's storage use and quota are shown; uploads that would exceed the quota are refused before they start. | M |

#### 3.2.4 Synchronisation and backup (FR-SYNC)

| ID | Requirement | Priority |
|---|---|---|
| FR-SYNC-01 | The desktop app has a "Secapper Vault" folder. Files added, changed or deleted there are synced to the cloud. | M |
| FR-SYNC-02 | A change made on one online device appears on the user's other online devices within 10 seconds (files under 10 MB, normal broadband). | M |
| FR-SYNC-03 | Devices that were offline catch up with all missed changes when they reconnect. | M |
| FR-SYNC-04 | Only changed 4 MB chunks are uploaded for a changed file. | C |
| FR-SYNC-05 | When the same file is changed on two devices before syncing, both copies are kept; the second is named "(conflicted copy — device, date)". | M |
| FR-SYNC-06 | The last 10 versions of each file, or 30 days of versions (whichever keeps more), are kept. | M |
| FR-SYNC-07 | The user can view a file's versions and restore any of them; restoring creates a new version. | M |
| FR-SYNC-08 | The user can turn on cloud backup for any locally protected folder on the PC; it is then backed up encrypted like the vault folder. | M |
| FR-SYNC-09 | The user can pause sync and choose to sync only on Wi-Fi (Android). | S |
| FR-SYNC-10 | Sync never deletes a local file unless the cloud confirms the deletion came from another of the user's devices; a sync-paused device never deletes. | M |

#### 3.2.5 Locking (FR-LCK)

| ID | Requirement | Priority |
|---|---|---|
| FR-LCK-01 | The existing local folder lock (NTFS permissions, Master PIN or folder password, Explorer integration, auto re-lock) keeps working. | M |
| FR-LCK-02 | The user can lock any vault folder with its own password; its names and contents then need that password on every device. | M |
| FR-LCK-03 | An opened locked folder closes again when the app locks, after its own idle time (default 5 minutes), or when the user closes it. | M |
| FR-LCK-04 | After 5 wrong folder passwords, further attempts on that device wait 30 seconds, doubling up to 15 minutes; each failure is logged and counted by the anomaly detector. | M |
| FR-LCK-05 | The user can open a locked folder with the recovery key and set a new folder password. | M |
| FR-LCK-06 | The user can remove a folder lock after entering the folder password. | M |
| FR-LCK-07 | The user can lock individual files the same way as folders. | C |
| FR-LCK-08 | Android blocks screenshots and hides content in the app switcher while the vault or a locked folder is open. | S |

#### 3.2.6 Ransomware protection (FR-RAN)

| ID | Requirement | Priority |
|---|---|---|
| FR-RAN-01 | The desktop app watches unlocked protected folders and the vault folder for ransomware-like activity (existing heuristics plus file-content signals: entropy rise, file header not matching its type). | M |
| FR-RAN-02 | A suspicious event alerts the user in the app, the Windows tray and the user's other devices. | M |
| FR-RAN-03 | A critical event locks every unlocked local folder and pauses uploads from that PC, so damaged files do not replace good cloud copies. | M |
| FR-RAN-04 | After an event, the app lists the files changed during it and restores their last versions from before it with one action. | M |
| FR-RAN-05 | The user can lock everything on a PC remotely from another device ("remote panic lock"). | S |
| FR-RAN-06 | The user can mark an alert as a false alarm; this feeds back to the detector. | S |
| FR-RAN-07 | A safe test tool simulates an attack on a test folder for demonstration and evaluation. | M |

#### 3.2.7 AI module (FR-AI)

| ID | Requirement | Priority |
|---|---|---|
| FR-AI-01 | **Unusual behaviour.** Each sign-in and activity burst gets an anomaly score from a model trained on the user's own history (new device, unusual time or country, failed-unlock streaks, mass download or delete). Rules are used until the user has 14 days of history. | M |
| FR-AI-02 | High anomaly scores alert the user and, above a second threshold, require the vault passphrase again on that device. | M |
| FR-AI-03 | **Ransomware classifier.** Activity windows are scored by a trained classifier in addition to the rules of FR-RAN-01. | M |
| FR-AI-04 | **Security recommendations.** A security score from 0 to 100 and a ranked list of actions (for example: turn on two-step sign-in, save recovery key, sign out an unused device, lock a sensitive folder). Each item explains why and links to the fix. | M |
| FR-AI-05 | **File organisation.** On the device, files are put into categories (documents, photos, IDs, finance, study, work, other) from their name, type and size, and the app suggests folders and tags. Nothing moves until the user accepts. | M |
| FR-AI-06 | **Storage optimisation.** The app reports duplicate files (by encrypted content hash), the largest files, files not opened for 6 months, and a forecast of when the quota will be full. | M |
| FR-AI-07 | The AI service never receives file contents or names; it uses activity records, sizes, hashes and account settings only. Organisation runs on the device. | M |
| FR-AI-08 | The user can see why each alert or recommendation was made, and turn individual AI features off. | S |

#### 3.2.8 Devices (FR-DEV)

| ID | Requirement | Priority |
|---|---|---|
| FR-DEV-01 | The user can see all signed-in devices with name, type, app version, last activity and approximate location. | M |
| FR-DEV-02 | The user can sign a device out remotely; it loses its stored keys and must open the vault again. | M |
| FR-DEV-03 | Signing in on a new device alerts the user's other devices. | M |
| FR-DEV-04 | The user can rename devices. | C |

#### 3.2.9 Activity and audit (FR-ACT)

| ID | Requirement | Priority |
|---|---|---|
| FR-ACT-01 | The system records sign-ins, vault opens, uploads, downloads, deletions, restores, lock changes, failed unlocks, alerts and device changes, with time and device. | M |
| FR-ACT-02 | The user can view, filter and export (CSV) their activity. | M |
| FR-ACT-03 | The existing local security event log stays available on the desktop. | M |
| FR-ACT-04 | Activity records are kept for 12 months. | S |

#### 3.2.10 Existing desktop features (FR-DSK)

| ID | Requirement | Priority |
|---|---|---|
| FR-DSK-01 | Recovery Center, Explorer context menu, tray, Start with Windows and live updates keep working. | M |
| FR-DSK-02 | Update packages are checked against a SHA-256 hash and a signature on the manifest. | S |

### 3.3 Non-functional requirements

#### Security (NFR-SEC)

| ID | Requirement |
|---|---|
| NFR-SEC-01 | Encryption follows `docs/design/encryption-spec.md`; both apps pass the shared test vectors. |
| NFR-SEC-02 | Every API request except health checks needs a valid Firebase ID token; every query is limited to the caller's own data (checked by automated tests for each endpoint). |
| NFR-SEC-03 | Azure storage links are valid for at most 15 minutes and for one blob path. |
| NFR-SEC-04 | Rate limits: 60 requests per minute per device by default, stricter on key and unlock endpoints. |
| NFR-SEC-05 | No secrets in the source code or repository; server secrets in Azure configuration. |
| NFR-SEC-06 | The system meets the relevant OWASP ASVS 4.0 Level 2 controls; findings are recorded in the test report. |
| NFR-SEC-07 | Logs never contain tokens, passphrases, keys or decrypted names. |

#### Performance (NFR-PER)

| ID | Requirement |
|---|---|
| NFR-PER-01 | Opening the vault (Argon2id) takes under 2 seconds on a mid-range PC and under 4 seconds on a mid-range phone. |
| NFR-PER-02 | Encryption adds no more than 20% to upload or download time compared with sending the same bytes unencrypted. |
| NFR-PER-03 | The vault list of 1,000 items appears within 1 second after the first load. |
| NFR-PER-04 | API responses (excluding file transfer) take under 300 ms at the 95th percentile under 50 concurrent users. |
| NFR-PER-05 | A simulated ransomware attack is detected and folders locked within 5 seconds of its start. |
| NFR-PER-06 | The desktop app uses under 250 MB of memory and under 2% CPU on average when idle. |

#### Reliability (NFR-REL)

| ID | Requirement |
|---|---|
| NFR-REL-01 | No user data is lost if the app, device or network fails at any point in an upload or sync (resumable uploads, versions are only published when complete). |
| NFR-REL-02 | The existing crash-safe lock journal continues to protect local locks. |
| NFR-REL-03 | Server availability target 99% during the evaluation period. |

#### Usability (NFR-USA)

| ID | Requirement |
|---|---|
| NFR-USA-01 | A new user can sign up, set up the vault and upload a first file in under 5 minutes without help (checked with 5 test users). |
| NFR-USA-02 | Error messages say what happened and what to do next, in plain language. |
| NFR-USA-03 | The interface is in English. |

#### Portability and maintainability (NFR-POR, NFR-MNT)

| ID | Requirement |
|---|---|
| NFR-POR-01 | The desktop and Android apps share the same Vue interface code; platform differences sit behind one adapter. |
| NFR-MNT-01 | CI (GitHub Actions) builds every part and runs all tests on every push. |
| NFR-MNT-02 | Unit test coverage of 70% or more for the crypto libraries, sync engine and API. |
| NFR-MNT-03 | The API contract (`openapi.yaml`) and the code are kept in step; CI fails on differences. |

### 3.4 Data requirements

Data stored by the server (full model in `docs/design/architecture.md`, section 4):

| Data | Stored as | Retention |
|---|---|---|
| Account (email, display name, quota, key bundle) | MongoDB; key bundle is wrapped keys only | Until account deletion |
| Devices | MongoDB | Until signed out + 30 days |
| Items and versions | MongoDB; names encrypted; sizes in plain form | Versions per FR-SYNC-06; trash 30 days |
| File contents | Azure Blob, encrypted chunks | Same as their version |
| Activity | MongoDB; IP address reduced to country | 12 months |
| AI models | Per-user model parameters in MongoDB | Until account deletion |

### 3.5 Verification

| Method | Used for |
|---|---|
| Unit tests | Crypto (test vectors), sync engine, API handlers, AI feature extraction |
| Integration tests | API against a test MongoDB and Azurite (local Azure Storage emulator) |
| System tests | End-to-end scenarios across PC and phone (use cases in section 4) |
| Security tests | Access control per endpoint, tamper tests, OWASP ASVS checklist, dependency scanning |
| Performance tests | NFR-PER measurements on stated hardware |
| AI evaluation | Precision, recall and false-positive rate on a labelled simulated dataset |
| Usability test | 5 users, task completion and time (NFR-USA-01) |

---

## 4. Use cases

### 4.1 Actors

| Actor | Description |
|---|---|
| User | A person with a Secapper account |
| Desktop app, Android app | The user's devices (also secondary actors when one device acts on another) |
| Firebase | Sign-in and push |
| AI service | Scores activity and builds recommendations |
| Attacker (ransomware) | Malicious software running on the user's PC |

### 4.2 Use case list

| ID | Use case | Primary actor | Requirements |
|---|---|---|---|
| UC-01 | Create account and set up vault | User | FR-ACC-01, FR-VLT-01..03 |
| UC-02 | Sign in and open vault on a new device | User | FR-ACC-02, FR-VLT-04, FR-DEV-03 |
| UC-03 | Upload a file | User | FR-FIL-01, FR-FIL-06, FR-VLT-03 |
| UC-04 | Sync a change to another device | Desktop/Android app | FR-SYNC-01..03, FR-SYNC-05 |
| UC-05 | Restore a previous version | User | FR-SYNC-07 |
| UC-06 | Lock a vault folder | User | FR-LCK-02 |
| UC-07 | Open a locked folder | User | FR-LCK-03, FR-LCK-04 |
| UC-08 | Recover with the recovery key | User | FR-VLT-06, FR-LCK-05 |
| UC-09 | Respond to a ransomware attack | Desktop app | FR-RAN-01..04 |
| UC-10 | Review an unusual sign-in alert | User | FR-AI-01, FR-AI-02 |
| UC-11 | Follow security recommendations | User | FR-AI-04 |
| UC-12 | Clean up storage | User | FR-AI-06 |
| UC-13 | Accept organisation suggestions | User | FR-AI-05 |
| UC-14 | Sign out a lost device remotely | User | FR-DEV-02, FR-RAN-05 |
| UC-15 | Lock a local folder on Windows | User | FR-LCK-01 |
| UC-16 | Back up a protected local folder | User | FR-SYNC-08 |

Diagram: `docs/design/architecture.md`, section 3.

### 4.3 Detailed use cases

#### UC-01 Create account and set up vault

| | |
|---|---|
| Primary actor | User |
| Precondition | App installed; internet connection |
| Postcondition | Account exists; vault set up; this device trusted |

Main flow:

1. The user chooses **Create account** and enters email and password.
2. Firebase creates the account and sends a verification email.
3. The user opens the link; the app detects verification.
4. The app asks for a vault passphrase, explains it is different from the sign-in password, and
   checks its strength (FR-VLT-01).
5. The app creates the keys (encryption spec 4.5) and shows the recovery key with **Save** and
   **Print** buttons.
6. The user types back two random groups of the recovery key.
7. The app uploads the key bundle, registers the device and stores the master key in the device
   key store.
8. The app shows the empty vault and the security score.

Alternative flows:

- 3a. Not verified after 24 hours: the user can resend the email.
- 6a. Wrong groups typed: the app shows the recovery key again.
- 7a. Network fails: nothing is uploaded; the user retries; the generated keys are kept in memory
  until success or cancel.

#### UC-04 Sync a change to another device

| | |
|---|---|
| Primary actor | Desktop app (device A) |
| Secondary actor | Android app (device B) |
| Precondition | Both devices signed in, vault open on A |
| Postcondition | B shows the new version |

Main flow:

1. The user saves a file in the Secapper Vault folder on A.
2. A waits until the file has not changed for 2 seconds, encrypts it and uploads the chunks.
3. A completes the upload; the server publishes the version and adds a change to the feed.
4. The server notifies B over WebSocket (or FCM if B's app is closed).
5. B requests changes after its last sequence number and updates its list.
6. If the file is marked offline on B, B downloads and decrypts the new version.

Alternative flows:

- 2a. A goes offline: the upload resumes when A reconnects (FR-FIL-06).
- 3a. The file was also changed on B since A's last sync: the server accepts A's version; B, on
  its next upload, gets a conflict response and saves its copy as a conflicted copy (FR-SYNC-05).
- 4a. B is off: B catches up when it next connects (FR-SYNC-03).

#### UC-09 Respond to a ransomware attack

| | |
|---|---|
| Primary actor | Desktop app |
| Precondition | Ransomware protection on; at least one protected folder unlocked or vault folder present |
| Postcondition | Folders locked, uploads paused, user informed, restore offered |

Main flow:

1. Ransomware begins renaming and encrypting files in a watched folder.
2. The monitor collects activity each second and scores it with the rules and the classifier.
3. The score reaches Critical.
4. The app locks every unlocked local folder, pauses uploads from this PC and records the event.
5. The app alerts the user on the PC (in-app and tray) and on the user's other devices (push).
6. The app lists the affected files and offers **Restore previous versions**.
7. After the user removes the malware, they choose **Restore**; the app restores the last cloud
   versions from before the event and resumes sync.

Alternative flows:

- 3a. Score High but not Critical: steps 4 and 6 are skipped; the user is alerted and can lock
  manually.
- 7a. The user marks it a false alarm: sync resumes, nothing is restored, and the event is labelled
  for the model (FR-RAN-06).

#### UC-07 Open a locked folder

| | |
|---|---|
| Primary actor | User |
| Precondition | Vault open; folder is locked |
| Postcondition | Folder contents shown until the folder closes again |

Main flow:

1. The user opens the locked folder.
2. The app asks for the folder password.
3. The app derives the folder key and decrypts the names.
4. The app records a successful unlock and starts the folder's idle timer.

Alternative flows:

- 3a. Wrong password: the app records a failure. After 5 failures, the delays of FR-LCK-04 apply.
- 3b. The user chooses **Forgot password**: UC-08.

#### UC-10 Review an unusual sign-in alert

| | |
|---|---|
| Primary actor | User |
| Precondition | A sign-in scored above the alert threshold |
| Postcondition | Alert resolved as expected or not; device signed out if not |

Main flow:

1. The AI service scores a sign-in from a new device in another country at 03:00 as unusual.
2. The user's other devices show an alert with the reasons.
3. The user chooses **This wasn't me**.
4. The app signs that device out (FR-DEV-02) and recommends changing the sign-in password and
   turning on two-step sign-in.

Alternative flow:

- 3a. The user chooses **This was me**: the alert closes and the event is labelled as normal for
  the model.

---

## 5. Traceability to the proposal

| Proposal statement | Requirements |
|---|---|
| Store, encrypt, lock and access files from desktop and mobile using one account | FR-ACC-05, FR-VLT-03, FR-FIL-01..07, FR-LCK-02 |
| Private encrypted cloud workspace per user | FR-VLT-01..09, NFR-SEC-01..02 |
| Files synchronised across connected devices (real time) | FR-SYNC-01..03, FR-SYNC-05 |
| Secure file and folder locking | FR-LCK-01..08 |
| Cloud backup | FR-SYNC-06..08 |
| Protect locked folders from unauthorised access, changes and ransomware | FR-LCK-01..04, FR-RAN-01..07 |
| AI: improve file organisation | FR-AI-05 |
| AI: security recommendations | FR-AI-04 |
| AI: detect unusual behaviour | FR-AI-01..03 |
| AI: optimise storage | FR-AI-06 |
| Strong encryption, secure authentication, access control | FR-ACC-01..07, FR-VLT, NFR-SEC |
| Unauthorised access, data loss, cross-device access (problem statement) | FR-LCK, FR-SYNC-06..07, FR-ACC-05 |
| Tools, DBMS, platform | Constraint C1 |

---

## 6. Out of scope

| Item | Reason |
|---|---|
| iPhone / iOS app | Proposal names Android Studio; time |
| Web browser client | Not in the proposal; the shared Vue interface allows it later |
| Sharing files with other users, team workspaces | Needs key exchange between users; time |
| Paid plans and payments | Not needed for the FYP |
| Kernel-mode ransomware driver | Needs driver signing; user-mode monitoring is used instead |
| Hiding file sizes and folder structure from the server | Listed as a limit in the encryption spec |
| Server-side search in file contents | Contents are encrypted; search runs on the device by name |
