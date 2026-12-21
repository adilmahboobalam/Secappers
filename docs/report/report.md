# Secapper: An Intelligent Cross-Platform Encrypted Cloud Storage and Digital Vault with AI-Powered Smart Security

**Final Year Project Report**

| | |
|---|---|
| Project ID | FYP/BSCS/Spring-2027 |
| Project domain | Full-Stack Web and Mobile Development; Cross-Platform Application Development |
| Submitted by | Muhammad Adil [TO FILL: roll number] |
| | Muhammad Umair Makki [TO FILL: roll number] |
| Supervisor | Ms. Rabia Asif, Lecturer |
| FYP Coordinator | Mr. Muhammad Irfan Akram |
| Department | Department of Computer Science, Minhaj University Lahore |
| Degree | Bachelor of Science in Computer Science (BSCS) |
| Session | [TO FILL: session, for example 2023–2027] |
| Date of submission | [TO FILL: date] |

[TO FILL: university logo, if the department template requires it]

---

## Declaration

We, Muhammad Adil and Muhammad Umair Makki, declare that this project report and the software it
describes are our own work, carried out under the supervision of Ms. Rabia Asif. Where we have used
the work of others, such as published standards, open-source libraries and product documentation,
we have said so. This work has not been submitted for any other degree or qualification.

| Name | Roll number | Signature | Date |
|---|---|---|---|
| Muhammad Adil | [TO FILL] | [TO FILL: signature] | [TO FILL] |
| Muhammad Umair Makki | [TO FILL] | [TO FILL: signature] | [TO FILL] |

---

## Certificate of Approval

This is to certify that the final year project report titled **"Secapper: An Intelligent
Cross-Platform Encrypted Cloud Storage and Digital Vault with AI-Powered Smart Security"**,
submitted by Muhammad Adil and Muhammad Umair Makki, has been examined and found acceptable in
partial fulfilment of the requirements for the degree of Bachelor of Science in Computer Science.

| Role | Name | Signature | Date |
|---|---|---|---|
| Supervisor | Ms. Rabia Asif, Lecturer | [TO FILL] | [TO FILL] |
| FYP Coordinator | Mr. Muhammad Irfan Akram | [TO FILL] | [TO FILL] |
| Evaluation Committee Member 1 | [TO FILL] | [TO FILL] | [TO FILL] |
| Evaluation Committee Member 2 | [TO FILL] | [TO FILL] | [TO FILL] |
| Head of Department | [TO FILL] | [TO FILL] | [TO FILL] |

[TO FILL: replace this page with the department's official approval form if one is provided]

---

## Acknowledgements

We thank Allah Almighty for giving us the ability to complete this project. We are grateful to our
supervisor, Ms. Rabia Asif, for her guidance and feedback throughout the project, and to the FYP
Coordinator, Mr. Muhammad Irfan Akram, and the members of the evaluation committee for their
comments on the proposal and the design. We also thank the faculty of the Department of Computer
Science, Minhaj University Lahore, and our families for their support.

[TO FILL: any personal acknowledgements the students wish to add]

---

## Abstract

People keep important personal and professional files on more than one device. Folder-locker tools
usually protect files on one computer only, while common cloud storage services make files available
everywhere but hold the keys themselves and offer little protection against ransomware or account
misuse. Secapper addresses this gap. It is a cross-platform encrypted cloud storage system and
digital vault that one user reaches from a Windows desktop app and an Android app with a single
account.

Files and file names are encrypted on the user's device before upload, using AES-256-GCM in 4 MiB
chunks, with keys protected by an Argon2id-derived key from a vault passphrase that never leaves the
device. A printed recovery key gives a way back without giving the service provider a back door.
Vault folders can be locked with their own password, so they stay closed even when the vault is
open. A Node.js and TypeScript API server stores only ciphertext and metadata, keeps a change feed
for real-time synchronisation, keeps version history and a 30-day trash, and signals devices over a
WebSocket. The desktop app keeps the team's earlier Windows folder locker and adds a sync engine,
a cloud vault and ransomware response: a gradient-boosted classifier running on the PC detects
attacks, locks folders, pauses uploads, and restores the last good cloud versions. An AI module
adds per-user anomaly detection (Isolation Forest with rules), a security score with
recommendations, a storage report and an on-device file organiser.

Testing against a local server shows the server's 56 tests, the crypto and client suites and the
sync and ransomware tests passing, code coverage of 84–99% for the core components, and all
measured performance targets met on a PC. The system has not yet been deployed to Azure, Firebase
and MongoDB Atlas, and the AI models were trained on simulated data only.

**Keywords:** end-to-end encryption, cloud storage, file synchronisation, ransomware detection,
anomaly detection, Argon2id, AES-GCM, cross-platform applications.

---

## Table of Contents

[TO FILL: generate the table of contents in the word processor after the final formatting. The
chapters are: 1 Introduction; 2 Literature Review and Existing Systems; 3 Requirements; 4 System
Design; 5 Implementation; 6 Testing and Evaluation; 7 Conclusion and Future Work; References;
Appendix A Requirement Traceability Summary; Appendix B API Endpoint List; Appendix C Test
Summary.]

---

## List of Figures

| Figure | Title | Source file |
|---|---|---|
| Figure 1 | Secapper system overview | `docs/diagrams/1-system-overview.svg` |
| Figure 2 | How a file is encrypted and stored | `docs/diagrams/2-how-encryption-works.svg` |
| Figure 3 | Sync between devices | `docs/diagrams/3-sync-between-devices.svg` |
| Figure 4 | Ransomware response: detect, contain, alert, restore | `docs/diagrams/4-ransomware-response.svg` |
| Figure 5 | Development phases | `docs/diagrams/5-development-phases.svg` |
| Figure 6 | Detailed system architecture (Mermaid) | `docs/design/architecture.md`, section 1 |
| Figure 7 | Deployment diagram (Mermaid) | `docs/design/architecture.md`, section 2 |
| Figure 8 | Use case diagram (Mermaid) | `docs/design/architecture.md`, section 3 |
| Figure 9 | Entity-relationship diagram of the MongoDB collections (Mermaid) | `docs/design/architecture.md`, section 4.1 |
| Figure 10 | Desktop class diagram (Mermaid) | `docs/design/architecture.md`, section 5 |
| Figure 11 | Sequence diagrams: sign-up, upload, sync, conflict, ransomware, locked folder (Mermaid) | `docs/design/architecture.md`, section 6 |
| Figure 12 | State diagrams: vault on a device, sync engine (Mermaid) | `docs/design/architecture.md`, section 7 |
| Figure 13 | AI module data flow (Mermaid) | `docs/design/architecture.md`, section 9.1 |

Figures 6 to 13 are written in Mermaid and can be exported to PNG for the printed report
(`architecture.md` explains how). [TO FILL: add figure numbers for any screenshots that are
inserted.]

## List of Tables

[TO FILL: generate the list of tables in the word processor.]

---

## List of Abbreviations

| Abbreviation | Meaning |
|---|---|
| AAD | Additional Authenticated Data (input to AES-GCM that is authenticated but not encrypted) |
| ACL | Access Control List (Windows file permissions) |
| AES | Advanced Encryption Standard |
| AI | Artificial Intelligence |
| API | Application Programming Interface |
| APK | Android Package |
| ASVS | OWASP Application Security Verification Standard |
| CI | Continuous Integration |
| CSP | Content Security Policy |
| CSV | Comma-Separated Values |
| DPAPI | Windows Data Protection API |
| E2EE | End-to-End Encryption |
| ECDH | Elliptic-Curve Diffie–Hellman |
| ECDSA | Elliptic Curve Digital Signature Algorithm |
| ECIES | Elliptic Curve Integrated Encryption Scheme |
| FCM | Firebase Cloud Messaging |
| FR | Functional Requirement |
| FYP | Final Year Project |
| GCM | Galois/Counter Mode |
| HKDF | HMAC-based Key Derivation Function |
| HMAC | Hash-based Message Authentication Code |
| IDOR | Insecure Direct Object Reference |
| KEK | Key-Encryption Key |
| LFK | Locked-Folder Key |
| MFA | Multi-Factor Authentication |
| MK | Master Key |
| NFR | Non-Functional Requirement |
| NTFS | New Technology File System (Windows) |
| OAuth | Open Authorization |
| OWASP | Open Worldwide Application Security Project |
| PKCE | Proof Key for Code Exchange |
| RK | Recovery Key |
| SAS | Azure Shared Access Signature |
| SRS | Software Requirements Specification |
| TLS | Transport Layer Security |
| TOTP | Time-based One-Time Password |
| UI | User Interface |
| UUID | Universally Unique Identifier |
| WPF | Windows Presentation Foundation |

---

# Chapter 1: Introduction

## 1.1 Background

Most people now keep their documents, photos, scanned identity cards, bank statements and study or
work files in digital form. They also use more than one device: a computer for work and study, and a
phone that is always with them. Two kinds of tool are commonly used to look after these files.

The first kind is the **folder locker**: a desktop program that hides a folder or blocks access to it
with a password. These tools are simple and work offline, but they protect files on one computer
only. If the disk fails or the computer is lost, the files are gone, and the files cannot be opened
from a phone.

The second kind is **cloud storage**, such as Google Drive, Dropbox or OneDrive. These services keep
a copy of the user's files on the provider's servers and synchronise them between devices. They
protect data in transit and at rest, but in the usual configuration the provider holds the keys,
so the files can be read by anyone who gains access to the provider's systems or to the user's
account. They also have limited protection against ransomware on the user's own computer: if
ransomware encrypts a synchronised folder, the damaged files are uploaded like any other change.

The team had already built **SecApper Folder Locker 1.1**, a Windows desktop app of about 19,000
lines of code. It locks folders with Windows NTFS permissions, protects them with a Master PIN or
folder password, keeps a crash-safe lock journal and Recovery Center, watches for ransomware with
heuristic rules, and updates itself. It has no accounts, no cloud, no encryption of file contents,
no mobile app and no AI. Secapper is the project that turns this offline locker into a connected,
encrypted, cross-platform system.

## 1.2 Problem Statement

The approved proposal states the problem as follows. Existing file locker applications usually work
on only one device, while cloud storage services provide storage but lack strong security and smart
features. Users therefore face:

1. **Unauthorised access.** Files in ordinary cloud storage can be read by anyone who gains access to
   the account or to the provider's data. Files on a lost or shared computer can be read by anyone
   who uses it.
2. **Data loss.** Files on one computer can be lost through disk failure, theft or ransomware.
   Ransomware can also damage the cloud copies when it encrypts a synchronised folder.
3. **Difficulty accessing secured files across devices.** Files protected by a desktop locker cannot
   be opened from a phone, and there is no single account that ties the user's devices together.

The proposal also asks for smart features: help with organising files, advice on security,
detection of unusual behaviour and help with storage.

## 1.3 Aims and Objectives

The aim of the project is to build a secure cloud-based storage and digital vault system that lets a
user store, encrypt, lock and access personal and professional files from desktop and mobile devices
using one account, with an integrated AI module for security and file management.

The development plan (`docs/DEVELOPMENT_PLAN.md`, section 1) takes every promise in the proposal as a
requirement. These fifteen items, R1 to R15, are the project objectives against which the result is
judged in Chapter 7.

| # | Objective (from the proposal) |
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

The proposal also sets the academic objectives for the two semesters. The 7th semester covered
problem identification, the solution proposal, the SRS document and the proposal presentation. The
8th semester covers design-based implementation, testing and validation, this project report and
the final presentation.

## 1.4 Scope

**In scope:**

- A Windows 10 and 11 desktop app that keeps the existing local folder locker and adds sign-in, the
  encrypted cloud vault, a synchronised "Secapper Vault" folder, cloud backup of protected folders,
  locked vault folders, and ransomware detection, response and restore.
- An Android app with the same account and the same encryption format: browse, upload, take photos,
  preview, offline copies, version history, trash, locked folders, activity and insights.
- An API server that stores only ciphertext and metadata, and handles accounts, devices, items,
  versions, uploads, the change feed, activity, alerts and insights.
- An AI module: per-user unusual-activity detection, a ransomware classifier on the PC, a file
  organiser on the device, a security score with recommendations, and a storage report.
- Security hardening: two-step sign-in, rate limits, data isolation tests, a security review against
  OWASP ASVS Level 2, and signed update manifests.

**Out of scope** (SRS section 6): an iPhone app, a web browser client, sharing files between users or
team workspaces, paid plans, a kernel-mode ransomware driver, hiding file sizes and folder structure
from the server, and server-side search inside file contents.

## 1.5 Report Outline

Chapter 2 reviews existing cloud storage services, client-side encryption tools, folder lockers and
ransomware protection approaches. Chapter 3 summarises the requirements from the SRS. Chapter 4
describes the design: architecture, encryption, sync, API, data, AI and user interface. Chapter 5
describes how each component was implemented and which tools were used. Chapter 6 presents the
testing strategy, results, performance measurements and security review. Chapter 7 compares the
result with the objectives, states the limitations honestly and suggests future work. The
appendices give a requirement traceability summary, the API endpoint list and a test summary.

---

# Chapter 2: Literature Review and Existing Systems

This chapter looks at the kinds of system a user might use today to protect and share their files,
and at the main approaches to ransomware protection. The aim is to place Secapper among them, not to
rank commercial products. Product descriptions below are kept to well-known, general features;
details change often and should be checked against each vendor's current documentation.
[TO FILL: if the department requires dated citations for product features, add the vendor
documentation pages consulted and the date of access.]

## 2.1 Mainstream Cloud Storage Services

**Google Drive, Dropbox and Microsoft OneDrive** are the most widely used consumer cloud storage
services. They offer desktop and mobile apps, automatic synchronisation, version history, a recycle
bin and sharing. Data is encrypted in transit (TLS) and at rest on the provider's servers.

In their standard consumer configuration, however, the provider manages the encryption keys. This
lets the provider offer server-side features such as full-text search, previews and thumbnails, and
password resets that restore full access. It also means that the files can be read by the provider's
systems and by anyone who obtains the user's sign-in credentials. OneDrive's Personal Vault adds an
extra verification step for a protected area, and Microsoft 365 subscribers can restore a OneDrive to
an earlier point in time after a ransomware attack. These features raise the bar, but the keys are
still held by the provider.

## 2.2 End-to-End Encrypted Storage Services

**MEGA** and **Tresorit** are examples of services that encrypt data on the client so that the
provider cannot read it. They use a key derived from the user's password to protect the user's
account keys; losing the password and the recovery material means losing the data. Tresorit is aimed
mainly at business users. These services show that end-to-end encrypted storage with
synchronisation across desktop and mobile is practical, but they do not include folder locking on
the local computer, ransomware detection on the PC, or AI-based security advice.

## 2.3 Client-Side Encryption Layers

**Cryptomator** is an open-source tool that creates an encrypted "vault" inside a folder that any
cloud service then synchronises. It encrypts file contents and file names on the device, so the
cloud provider sees only ciphertext. **Boxcryptor** was a commercial tool with a similar idea; its
technology was acquired by Dropbox in 2022 and the standalone product was discontinued. These tools
prove the value of encrypting names as well as contents, but they rely on another provider for sync
and version history, and they do not add account-level security features such as device management,
two-step sign-in or unusual-activity alerts.

## 2.4 Folder Locker Tools

Windows folder locker programs protect a folder with a password, often by hiding it, changing its
permissions, or moving its contents into a protected container. The team's own SecApper Folder
Locker 1.1 belongs to this group, using NTFS permissions. Such tools are useful against casual
access on a shared computer, but:

- they work on one computer only and do not back up files;
- protection based only on permissions does not encrypt the data, so someone with administrator
  rights or physical access to the disk can bypass it;
- they have no account and no way to reach the files from a phone.

## 2.5 Ransomware Protection Approaches

Ransomware encrypts a victim's files and demands payment for the key. Protection approaches seen in
products and research fall into a few groups:

1. **Access control.** Microsoft Defender's Controlled Folder Access, for example, allows only trusted
   programs to change files in protected folders. This is effective but can block legitimate
   programs and needs careful configuration.
2. **Behaviour monitoring.** The monitor watches file system activity for patterns typical of
   ransomware: many files rewritten in a short time, file extensions changed, file contents replaced
   with high-entropy (random-looking) data, and file headers that no longer match the file type.
   Research systems such as CryptoLock [12], UNVEIL [13] and ShieldFS [14] use indicators of this kind.
3. **Machine-learning classifiers** trained on features of file activity, which can combine many weak
   signals and reduce false alarms compared with fixed thresholds.
4. **Recovery from backups and versions.** Even with perfect detection, a few files may be damaged
   before the attack is stopped. Version history kept somewhere the ransomware cannot change is what
   makes full recovery possible.

Secapper combines behaviour monitoring, a trained classifier on the PC, automatic containment (lock
folders and pause uploads) and restore from cloud versions that the PC cannot overwrite.

## 2.6 Anomaly Detection for Account Security

Online services commonly warn users about sign-ins from new devices or unusual places. A general
technique for this kind of problem is unsupervised anomaly detection. **Isolation Forest** [10]
isolates unusual points with random splits; points that are isolated after few splits are likely to
be anomalies. It needs no labelled attacks, which suits per-user behaviour where each user's
"normal" is different. **Gradient boosting** [11] builds an ensemble of small decision trees and is a
strong general method for supervised classification on tabular features, which suits the
ransomware windows.

## 2.7 Comparison

The table compares the groups of systems on the features Secapper targets. It describes the typical
consumer offering of each group, not every plan or setting.

| Feature | Mainstream cloud (Drive, Dropbox, OneDrive) | E2EE cloud (MEGA, Tresorit) | Encryption layer (Cryptomator) | Folder locker | Secapper |
|---|---|---|---|---|---|
| Sync across desktop and mobile | Yes | Yes | Through another cloud | No | Yes |
| Provider cannot read contents | No (provider keys) | Yes | Yes | n/a (local) | Yes |
| File names encrypted | No | Yes | Yes | No | Yes |
| Version history and trash | Yes | Yes | From the underlying cloud | No | Yes |
| Folders that need a separate password | Partly (OneDrive Personal Vault) | Varies | Separate vaults | Yes, one PC | Yes, on every device |
| Local folder lock on Windows | No | No | No | Yes | Yes |
| Ransomware detection on the PC | Limited | No | No | Some products | Yes, with automatic containment |
| Restore of files changed during an attack | Some plans | Version history | From the underlying cloud | No | Yes, one action |
| Unusual sign-in or activity alerts | Yes | Varies | No | No | Yes, per-user model |
| Security score and advice | Varies | Varies | No | No | Yes |

## 2.8 Summary

No single tool in the groups above combines end-to-end encryption, cross-device sync, local folder
locking, ransomware detection with restore, and AI-based security advice in one account. This is the
gap the proposal identified and the one Secapper sets out to fill. Secapper does not try to match
large services on scale or sharing; it focuses on one user's private vault.

---

# Chapter 3: Requirements

The full requirements are in the Software Requirements Specification (`docs/srs/SRS.md`, version 0.1,
based on IEEE Std 830-1998 [16]). This chapter summarises them.

## 3.1 Users and Operating Environment

The SRS identifies three user classes: **individual users** (students or private persons storing
personal documents, photos and IDs), **professional users** (freelancers or small-business users
with work files on PC and phone), and **administrators** (the team operating the cloud services, with
no access to vault contents). All users have the same features; there is no file sharing between
users in this version.

| Item | Requirement |
|---|---|
| Desktop | Windows 10 (21H2 or later) or Windows 11, 64-bit; NTFS; Microsoft Edge WebView2 Runtime; 4 GB RAM |
| Mobile | Android 9 (API 28) or later; 3 GB RAM; Android System WebView 120 or later |
| Server | Azure App Service (Linux, Node.js 22 LTS) |
| AI service | Azure App Service or Container Apps (Python 3.12) |
| Database | MongoDB Atlas |
| File storage | Azure Blob Storage |
| Network | HTTPS (TLS 1.2 or later) and secure WebSocket |

## 3.2 Constraints and Assumptions

The main constraints are: the tools and services named in the proposal (C1); the server must never
receive plaintext contents, names, passphrases or recovery keys (C2); only standard, published
algorithms (C3); free or student tiers with a default quota of 1 GB per user (C4); two developers
and about 22 weeks (C5); and the existing desktop app's behaviour and tests must keep working (C6).

The SRS assumes Capacitor for the Android app, Firebase Authentication for sign-in (email and
password, Google, and TOTP two-step sign-in), a separate Python AI service, and "Secapper" as the
product name.

## 3.3 Functional Requirements

The SRS has 69 functional requirements in ten areas, each with a priority: **M** (must have),
**S** (should have) or **C** (could have).

| Area | IDs | Count | Summary |
|---|---|---|---|
| Accounts and sign-in | FR-ACC-01 to 08 | 8 | Email and password account with verification; Google sign-in; password reset; TOTP two-step sign-in; same account on PC and phone; account deletion; failed sign-in limits; local-only mode on desktop |
| Vault and encryption | FR-VLT-01 to 09 | 9 | Vault passphrase; recovery key shown once and confirmed; on-device encryption of contents and names; open on a new device; change passphrase; recover; new recovery key; auto-lock; tamper detection |
| Files and folders | FR-FIL-01 to 09 | 9 | Folders and uploads up to 2 GB; browse, search, sort; preview; download, rename, move; 30-day trash; resumable transfers; Android picker, gallery, camera and share; offline files; quota |
| Synchronisation and backup | FR-SYNC-01 to 10 | 10 | Vault folder; changes within 10 seconds; offline catch-up; changed chunks only; conflicted copies; 10 versions or 30 days; restore versions; cloud backup of protected folders; pause and Wi-Fi only; never delete local files without confirmation |
| Locking | FR-LCK-01 to 08 | 8 | Existing local lock; vault folders with their own password; idle close; growing delays after wrong passwords; recovery-key opening; remove lock; file locks; Android screenshot blocking |
| Ransomware protection | FR-RAN-01 to 07 | 7 | Monitor folders; alert; lock and pause on critical events; restore files changed during the event; remote panic lock; false alarm feedback; safe attack simulator |
| AI module | FR-AI-01 to 08 | 8 | Per-user anomaly score; re-ask passphrase on high score; ransomware classifier; security score and recommendations; on-device organiser; storage report; no contents or names to the AI; explanations and per-feature off switches |
| Devices | FR-DEV-01 to 04 | 4 | Device list; remote sign-out; new-device alerts; rename |
| Activity and audit | FR-ACT-01 to 04 | 4 | Record events; view, filter, export CSV; keep local log; 12-month retention |
| Existing desktop features | FR-DSK-01 to 02 | 2 | Recovery Center, Explorer menu, tray, Start with Windows, updates; signed update manifest |

The SRS also lists sixteen use cases (UC-01 to UC-16), from "Create account and set up vault" to
"Back up a protected local folder". The use case diagram is Figure 8.

## 3.4 Non-Functional Requirements

| Group | IDs | Key targets |
|---|---|---|
| Security | NFR-SEC-01 to 07 | Encryption spec and shared test vectors; token on every request and per-user data isolation; storage links valid at most 15 minutes for one blob; 60 requests per minute per device, stricter on key endpoints; no secrets in the repository; OWASP ASVS 4.0 Level 2; no secrets in logs |
| Performance | NFR-PER-01 to 06 | Open vault < 2 s on a PC, < 4 s on a phone; encryption overhead ≤ 20%; 1,000-item list < 1 s; API p95 < 300 ms at 50 concurrent users; ransomware stopped < 5 s; idle desktop < 250 MB and < 2% CPU |
| Reliability | NFR-REL-01 to 03 | No data loss on interrupted uploads; crash-safe local lock journal; 99% server availability during evaluation |
| Usability | NFR-USA-01 to 03 | New user set up and first upload in under 5 minutes (5 test users); plain error messages; English interface |
| Portability and maintainability | NFR-POR-01, NFR-MNT-01 to 03 | Shared interface code; CI builds and tests every push; 70% coverage for crypto, sync and API; API contract kept in step with the code |

## 3.5 Traceability to the Proposal

SRS section 5 maps every statement in the proposal to requirements. For example, "secure file and
folder locking" maps to FR-LCK-01 to 08, "cloud backup" to FR-SYNC-06 to 08, and "AI: detect unusual
behaviour" to FR-AI-01 to 03. Appendix A of this report extends that table with the implementation
status of each area.

---

# Chapter 4: System Design

The design documents are `docs/design/architecture.md`, `docs/design/encryption-spec.md`,
`docs/api/openapi.yaml` and the diagrams in `docs/diagrams/`. This chapter summarises them and notes
where the built system differs from the Phase 1 design.

## 4.1 Architecture

Secapper has five parts (Figure 1, `docs/diagrams/1-system-overview.svg`; detailed view in Figure 6).

| Part | Technology | Role |
|---|---|---|
| Desktop app | WPF on .NET 8 hosting a Vue 3 interface in WebView2 | Local folder locking and ransomware protection (existing), plus sign-in, cloud vault, sync and encryption |
| Android app | Vue 3 in Capacitor 8, with an Android Studio project | The vault on the phone |
| API server | Node.js, Express, TypeScript | Accounts, devices, encrypted metadata, uploads, versions, change feed, realtime notices, activity, alerts, insights |
| AI service | Python, FastAPI, scikit-learn | Per-user unusual-activity scoring |
| Cloud services | Firebase Authentication (and Cloud Messaging); MongoDB Atlas; Azure Blob Storage | Sign-in; metadata; encrypted file chunks |

Each cloud service named in the proposal has one clear job: **Firebase** signs users in (and is
planned to send push messages), **Azure** stores encrypted chunks and hosts the API, and **MongoDB
Atlas** stores metadata.

Three design rules shape the architecture:

1. **The server only ever sees ciphertext.** Encryption and decryption happen in the apps. The API
   stores encrypted names, wrapped keys, sizes and timestamps.
2. **File bytes do not pass through the API.** Devices upload and download encrypted chunks directly
   to and from Blob Storage using short-lived links that the API signs, valid for at most 15 minutes
   and for one blob path.
3. **The realtime channel only signals.** All data comes through the REST API, so a missed message
   only delays sync until the next pull.

The deployment design (Figure 7) places the API and the AI service on Azure App Service, with
GitHub Actions building and testing on every push. Local, staging and production environments
are defined. In this project the system was run and tested only in the local environment
(section 6.1).

## 4.2 Encryption Design

The encryption format is defined once, in `docs/design/encryption-spec.md` (format version 1), and
implemented twice: in C# for the desktop and in TypeScript for the phone. Both implementations must
reproduce the same test vectors byte for byte (`docs/design/crypto-test-vectors.json`, produced by
`tools/crypto-vectors/generate.mjs`). Figure 2 (`docs/diagrams/2-how-encryption-works.svg`) shows
the idea in simple form.

### 4.2.1 Goals

- End-to-end encryption: the server, Azure, MongoDB and Firebase see only ciphertext, wrapped keys
  and sizes.
- One account on many devices: the vault opens on a new device with the passphrase alone.
- Recovery without a back door: a printed recovery key can restore access; nobody else can.
- Locked folders stay locked on every device.
- Tamper evidence: any change, reorder, truncation or swap of stored ciphertext is detected.

The spec also states what it does **not** protect: file sizes, item counts, folder structure and
access times are visible to the server; a device that is compromised while the vault is open is not
protected; and data cannot be recovered if both the passphrase and the recovery key are lost.

### 4.2.2 Primitives

| Purpose | Algorithm | Parameters |
|---|---|---|
| Passphrase to key | Argon2id (RFC 9106 [1]) | 64 MiB memory, 3 passes, parallelism 1, 32-byte output, 16-byte random salt |
| Key from key | HKDF-SHA256 (RFC 5869 [2]) | Empty salt, fixed ASCII labels |
| Encryption | AES-256-GCM (NIST SP 800-38D [3]) | 12-byte nonce, 16-byte tag |
| Duplicate detection | HMAC-SHA256 (RFC 2104 [4]) | Keyed with the user's dedup key |
| Sealing to the recovery key | ECDH P-256 + HKDF-SHA256 + AES-256-GCM (ECIES) | 65-byte uncompressed points |

Passphrases are normalised to Unicode NFC before use, so the same passphrase typed on Windows and on
Android gives the same key. P-256 was chosen instead of X25519 because .NET 8 on Windows has no
built-in X25519. No custom cryptography is used (constraint C3).

### 4.2.3 Key Hierarchy

- A random 256-bit **master key (MK)** is created on the first device at vault setup.
- The **vault passphrase** goes through Argon2id to give a key-encryption key (KEK), which wraps MK.
- A random 256-bit **recovery key (RK)** is shown once to the user as 56 Crockford Base32 characters
  (52 for the key plus a 4-character checksum) in 14 groups of four. HKDF of RK gives a second
  key-encryption key that wraps another copy of MK.
- A **recovery key pair** (P-256) is created. Its public key is stored in plain form; its private key
  is wrapped with the recovery key. This lets the app seal locked-folder keys to the recovery key
  without the user typing it (section 4.2.6).
- Three **subkeys** are derived from MK with HKDF: one wraps file keys, one encrypts names, and one
  keys the duplicate-detection hash.

The server stores only the **key bundle**: the KDF parameters and salt, the two wrapped copies of MK,
the recovery public key and the wrapped recovery private key. The user's Firebase ID is bound into
every wrapping as additional authenticated data (AAD), so a wrapped key from one account is not
accepted for another.

### 4.2.4 Files and Names

- Each item (file or folder) has a random UUID. Each file has one or more immutable versions, each
  with its own UUID and its own random 256-bit **file key**, so a key is never used for two
  different plaintexts.
- **Names** are encrypted with the metadata key and bound to the item's ID, so the server cannot
  swap names between items.
- **Contents** are split into 4 MiB chunks. Each chunk is encrypted with AES-256-GCM under the file
  key, with a counter nonce and an AAD that contains the version ID, the chunk index and an
  "is last" flag. This stops chunks being reordered, moved between versions or dropped from the
  end.
- **Version restore** creates a new version that reuses the old chunks and file key, so nothing is
  uploaded again.
- The **duplicate hash** is an HMAC of the whole plaintext under the user's dedup key, so the server
  can group identical files of one user without learning anything about their contents.

The storage overhead is small: 16 bytes per chunk, or 4 KiB for a 1 GiB file.

### 4.2.5 Device Key Storage

On Windows, MK is kept on disk only if the user chooses "keep unlocked on this PC"; it is then
protected with DPAPI in the current user's scope. Otherwise the vault needs the passphrase each
time it opens. On Android, when fingerprint unlock is turned on, MK is kept in the app's secure
storage, which encrypts it with a key held in the Android Keystore. The app shows the phone's
fingerprint (or screen lock) prompt before it reads MK. The prompt is a check in the app: the
Keystore key itself does not require the fingerprint, and nothing about the fingerprint is sent to
or checked by the server. Folder keys and key-encryption keys are kept in memory only and are never
written to disk. Signing a device out deletes its stored MK.

### 4.2.6 Locked Vault Folders

A locked folder needs its own password even when the vault is open (R5, R7). The design, as built
in Phase 8, is:

- Each locked folder has its own random 256-bit **folder key (LFK)**.
- LFK is wrapped by a key derived with Argon2id from the **folder password** and a fresh salt.
- LFK is also **sealed to the account's recovery public key** with ECIES: an ephemeral P-256 key
  pair, ECDH with the recovery public key, HKDF, and AES-256-GCM. The sealed key is 125 bytes. The
  recovery key can therefore open any locked folder if its password is forgotten.
- Inside the folder, every descendant's name and file key is **re-wrapped** under subkeys derived
  from LFK instead of MK. File contents are not re-encrypted, because the file keys do not change.
  The server applies the whole re-wrap in one request.
- **Locks are not nested**, and moving an item across a lock boundary is refused with
  `409 lock_boundary`.
- An opened locked folder **closes after 5 minutes idle**, when the app locks, or when the user
  closes it. After **5 wrong passwords**, the device waits 30 seconds before the next try, doubling
  each time up to 15 minutes.
- **Closed locked folders are not synced to PCs**, so their files never appear in the plain Vault
  folder on disk.

A new recovery key can be created at any time while the vault is open. This replaces the recovery
key pair, re-wraps MK and the recovery private key, and re-seals every locked-folder key to the new
recovery public key, so the old recovery key stops working (FR-VLT-07).

### 4.2.7 Threat Summary

| Attacker | Can | Cannot |
|---|---|---|
| Someone with the database or blob storage | See sizes, counts, folder structure, timestamps, device names | Read contents or names; open locked folders; guess passphrases cheaply (64 MiB of memory per guess) |
| A malicious or hacked server | Withhold items, serve old versions, delete data | Change contents or names without detection; move chunks between files |
| A thief with a locked phone or PC | — | Open the vault without the passphrase, or without the phone's fingerprint or screen lock when fingerprint unlock is on, or the Windows sign-in when "keep unlocked on this PC" is on |
| Ransomware on an unlocked PC | Encrypt local files, which may then sync | Change older cloud versions; the user restores them |
| Someone who learns the Firebase password | Sign in and see what the server sees | Open the vault, because the passphrase is separate and never sent |

## 4.3 Synchronisation Design

Figure 3 (`docs/diagrams/3-sync-between-devices.svg`) shows how a change reaches other devices.
The detailed sequence and state diagrams are in Figures 11 and 12.

- **Vault folder.** The desktop app has a "Secapper Vault" folder. Files added, changed or deleted
  there are synced. Any locally protected folder can also be backed up to the cloud in the same
  encrypted way.
- **Change feed.** Every change to a user's vault gets a per-user sequence number. A device asks for
  "everything after N", so a device that was offline catches up when it reconnects.
- **Realtime.** Open devices hold a WebSocket to `/v1/realtime`. After authenticating with the
  Firebase ID token and device ID, they receive `changes`, `alert`, `command` and `device_revoked`
  messages. These carry no file data or names. A device that is not connected polls the feed instead.
- **Uploads.** A local change is uploaded once the file has not changed for 2 seconds. Each change
  uploads the whole file again as a new version, with a new file key, in 4 MiB chunks. Chunks
  belong to one version, so unchanged chunks are not reused; uploading only the changed chunks
  (FR-SYNC-04) is future work. A transfer can be paused and resumed, and a chunk that fails on a
  network error, a `5xx` answer or `429` is retried on its own. A version becomes current only when
  all its chunks are complete, so an interrupted upload never replaces a good version
  (NFR-REL-01).
- **Conflicts.** Each upload states the version it was based on. If another device has already
  published a newer version, the server answers `409 version_conflict`; the second device keeps its
  copy as "(conflicted copy — device, date)" and downloads the current version.
- **Versions and trash.** The last 10 versions of each file, plus every version from the last
  30 days, are kept. Deleted items stay in the trash for 30 days. Chunks are freed only when no
  remaining version uses them.
- **Safety rule.** Sync never deletes a local file unless the cloud confirms the deletion came from
  another of the user's devices, and a device whose sync is paused never deletes (FR-SYNC-10).
- **Pause.** Sync can be paused by the user, by ransomware detection, or when the quota is full.

## 4.4 Ransomware Response Design

Figure 4 (`docs/diagrams/4-ransomware-response.svg`) shows the four stages: detect, contain, alert,
restore.

1. **Detect.** The PC watches unlocked protected folders and, while sync runs, the synced Vault
   folder and backed-up folders. Files that sync itself writes are ignored, so downloads do not
   look like an attack. File activity is grouped into 10-second windows and scored by the classifier (section 4.7), with the older rules
   used to explain an alert.
2. **Contain.** A critical score locks every unlocked local folder (NTFS permissions) and pauses
   uploads from that PC, so damaged files do not replace good cloud copies.
3. **Alert.** The alert is shown in the app and the Windows tray and is sent to the server, which
   tells the user's other devices.
4. **Restore.** After a High or Critical detection the PC records the time of the attack. A restore
   plan lists the files in the Vault and in backed-up folders that changed since then, and puts back
   the newest cloud version from before the attack for each. Files that appeared during the attack
   are moved to the Windows Recycle Bin rather than deleted. Sync then resumes.

Pausing sync first is what makes restore possible: older cloud versions cannot be changed from the
PC.

## 4.5 API Design

The API is described in `docs/api/openapi.yaml` (OpenAPI 3.1, version 0.1.0). It is versioned under
`/v1`. Its main design points are:

- **Authentication.** Every request except `GET /v1/health` carries a Firebase ID token. Vault
  requests (`/v1/items`, `/v1/uploads`, `/v1/changes`) also need a registered, not-revoked device ID
  in `X-Device-Id`, so a device signed out remotely loses access at once.
- **Isolation.** Every query is limited to the caller's user ID. Another user's IDs answer `404`,
  never `403`, so the API does not reveal that they exist.
- **Rate limits.** 60 requests per minute per device; 10 per minute per user on vault key changes;
  30 failed (`401`) requests per minute per address before the address is blocked for the rest of
  the minute.
- **Errors.** Every error has a stable `code` for programs and a `message` for people, such as
  `version_conflict`, `quota_exceeded`, `lock_boundary` and `rate_limited`.
- **Validation.** Every body and query is validated with zod; JSON bodies are limited to 2 MB.

The endpoint groups are Health, Account, Devices, Items, Locks, Transfers, Versions, Sync,
Activity and Insights. Appendix B lists every endpoint.

## 4.6 Database Design

MongoDB stores the metadata (Figure 9). The built server uses nine collections:

| Collection | Holds |
|---|---|
| `users` | Account: email, display name, key bundle (wrapped keys only), quota and usage, change sequence, two-step sign-in flag, deletion request |
| `devices` | Signed-in devices: name, platform, app version, sync position, sync paused, last seen, country, revoked time |
| `items` | Files and folders: parent, type, encrypted name, nearest lock, lock envelope (locked folders only), current version, size, trash dates |
| `versions` | File versions: size, chunk count and size, wrapped file key, duplicate hash, creating device, upload state |
| `uploads` | Uploads in progress: received chunks, expiry |
| `changes` | The change feed: user, sequence number, item, operation, device, time |
| `commands` | Commands to a device: remote panic lock, sign-out or "enter the passphrase again", with delivery time and result |
| `activity` | Activity records: type, device, time, and optional item, count, bytes and country |
| `alerts` | Security alerts: kind, score, severity, reasons, status |

Indexes support listing a folder, rebuilding the change feed, version history, the duplicate
report and the device list. A 365-day TTL index on activity implements the 12-month retention
(FR-ACT-04), and a TTL index on uploads cleans up abandoned uploads. These nine collections are
the ones in `server/src/db.ts`. There is no collection for model parameters: the AI service fits
the per-user model on the history windows sent with each request and keeps it only in memory.

The desktop app also keeps its local SQLite database (`locker.db`) for its existing settings and
lock journal, extended with account, sync and queue data.

## 4.7 AI Module Design

The server cannot read file contents, so the AI works on **activity and metadata**, and anything
that needs names or contents runs **on the device** (FR-AI-07). Figure 13 shows the data flow.

| Model | Purpose | Where it runs | Technique |
|---|---|---|---|
| Unusual behaviour | Flag unusual sign-ins, downloads, deletes and unlock failures | AI service, called by the API server | Isolation Forest per user over 12 features, combined with fixed rules; rules only for the first 14 days |
| Ransomware | Spot ransomware in 10-second windows of file activity | On the PC, in C# | Gradient-boosted trees (150 trees, depth 3) over 13 window features; the trees are stored as JSON and built into the app |
| File organiser | Suggest a category, folder and tags for each file | On the device (desktop and phone), in TypeScript | Multinomial Naive Bayes over name tokens, extension and size bucket |
| Security score and recommendations | Score from 0 to 100 with a ranked to-do list | API server | Weighted rules over account posture and alerts |
| Storage report | Duplicates, largest files, unused files, quota forecast | API server | Duplicate hashes and usage statistics |

**Organiser data.** The organiser reads only the vault's file names and sizes, after the app has
decrypted the names on the device. It walks the vault folders (up to 2,000 files) and never reads
file contents. Names never leave the device. The only thing sent to the server is the number of ID
and finance files that are outside the suggested folders, which the security score uses.

**Thresholds.** For unusual activity, a score of 0.6 raises an alert, 0.7 makes it high, and 0.8
also makes every device ask for the vault passphrase again (FR-AI-02). For ransomware, a model
probability of 0.6 or more raises an alert and 0.9 or more is critical.

**Explanations and control.** Each alert and recommendation carries plain-language reasons, and the
user can turn off each AI feature separately (FR-AI-08). Answers to alerts ("this was me", "this
wasn't me", false alarm) are stored as labels; "this wasn't me" on a sign-in alert signs that device
out.

**Security score.** The score starts at 100 and subtracts weighted gaps, for example no two-step
sign-in, recovery key not confirmed, devices inactive for over 30 days still signed in, open high
alerts, sensitive files outside locked folders, ransomware protection off, or an out-of-date app.
Each deduction becomes one recommendation, ranked by its weight.

## 4.8 User Interface Design

The proposal named Figma for interface design. During Phase 1 the team instead produced simple
SVG diagrams (`docs/diagrams/`) and Mermaid diagrams, and designed the screens directly in code,
reusing the existing desktop app's design system (colours, type and components in Vue and
Tailwind). This saved time and kept a single source of truth for the look of both apps.

- **Desktop** keeps its sidebar, top bar and page layout and adds Sign in, Cloud Vault, Devices,
  Activity, Insights, Version history and Trash pages.
  [SCREENSHOT: desktop dashboard showing sync state and security score]
  [SCREENSHOT: desktop Cloud Vault page with a folder list, a locked folder and an upload in
  progress]
- **Android** uses bottom navigation with Vault, Activity, Insights and Settings tabs; Offline files
  and Trash open from Settings.
  [SCREENSHOT: Android Vault tab with folders and files]
  [SCREENSHOT: Android Insights tab with the security score and storage report]
- Every destructive action asks for confirmation and names what will be affected.

The original plan was one shared Vue interface package for both platforms. Chapter 5 explains why
the phone has its own screens.

---

# Chapter 5: Implementation

Figure 5 (`docs/diagrams/5-development-phases.svg`) shows the phases. The work was done in nine
phases, from Phase 0 (clean-up) to Phase 8 (report and release).

| Phase | Work | Result |
|---|---|---|
| 0. Clean-up | Repaired git, cleaned the repository, fixed the ransomware alert wiring, fixed the update manifest, set up CI | Done |
| 1. Design and SRS | SRS, architecture, encryption spec with test vectors, API contract, diagrams | Done (simple diagrams instead of Figma) |
| 2. Backend | API server, MongoDB models, device registration, storage links | Done; not deployed to Azure |
| 3. Encryption and desktop vault | C# and TypeScript crypto libraries; desktop sign-in, passphrase, recovery key, encrypted upload and download | Done; tested against a local server |
| 4. Sync | Vault folder, change feed, realtime, conflicts, versions, trash, folder backups, pause | Done; tested with two simulated PCs |
| 5. Android app | Capacitor app, TypeScript cloud client | Done; tested in a browser; APK not yet built |
| 6. AI module | Activity log, alerts, anomaly model, ransomware classifier, organiser, security score, storage report | Done; trained on simulated data |
| 7. Hardening and testing | Two-step sign-in, stricter rate limits, WebView hardening, isolation tests, coverage and performance | Done |
| 8. Report and release | Locked vault folders, new recovery key, ransomware restore panel and safe attack simulation, ransomware watching of the synced folders, Google sign-in, account deletion, signed update manifests, refusal of common passphrases, desktop idle auto-lock, transfer pause, resume and retry, device list, search, sort, filter and Move, recovery key type-back, desktop change of passphrase, Android privacy screen, Wi-Fi option and share-in, this report | In progress |

## 5.1 Clean-up of the Existing Desktop App (Phase 0)

The development plan (section 2.1) recorded problems in the existing code. The main ones fixed
were: a broken git repository with no commits; `node_modules` and build leftovers not ignored;
ransomware alerts that never reached the Vue interface because the only subscriber was unused dead
code; and an update manifest whose version did not match its installer. The plan also recorded a
plain-text recovery code, weak password and PIN minimums, and the foreground window being reported
as the cause of file changes; these were addressed in later phases as part of the vault and the
ransomware work.

## 5.2 API Server (`server/`)

The server is written in TypeScript on Node.js with Express 5. Its main libraries are the official
`mongodb` driver, `@azure/storage-blob` for SAS links, `firebase-admin` for token checks, `ws` for
the realtime channel, `zod` for validation, `helmet` for security headers and `express-rate-limit`.

| File | Role |
|---|---|
| `src/app.ts`, `src/server.ts` | Express app and entry point |
| `src/config.ts` | Environment settings, checked at start-up; refuses development settings in production |
| `src/auth.ts` | Firebase or development token check; device check |
| `src/db.ts` | Collections and indexes |
| `src/storage.ts` | Azure SAS links, or local signed links for development |
| `src/feed.ts` | Change feed and response shapes |
| `src/realtime.ts` | WebSocket channel |
| `src/retention.ts` | Hourly clean-up: trash, old versions, deleted accounts |
| `src/routes/` | Account, devices, items, uploads, changes, activity, alerts, insights |

**Development mode.** `npm run dev:local` starts the server with an in-memory MongoDB, chunks stored
on disk and a development sign-in that accepts any email. The `/v1/dev/*` routes copy the steps of
Firebase sign-in and two-step sign-in so that the clients can be tested without a Firebase project.
In production the server refuses development sign-in, local storage, and an AI service without a
token.

**Locked folders.** `PUT /v1/items/{id}/lock` locks a folder or changes its password; the request
carries the lock envelope and the re-wrapped names and file keys of every descendant, and the server
applies them atomically. `GET /v1/items/{id}/subtree-keys` returns every name and wrapped file key
under a folder, so the client can re-wrap them. `DELETE /v1/items/{id}/lock` removes the lock.

**Account deletion.** Deleting an account requires a recent sign-in. The user is warned that
deletion is permanent and that all data is removed within 30 days. From that moment the account
cannot be used (`403 account_deleted`), and the hourly job removes all its data and stored blobs.

**Retention.** The hourly sweep enforces the version rule (last 10 versions plus 30 days), purges
items that have been in the trash for 30 days, and frees chunks only when no remaining version
reads them.

## 5.3 Encryption Libraries

**TypeScript (`packages/crypto`).** Uses only WebCrypto and `hash-wasm` (for Argon2id), so the same
code runs in the Android WebView and in browsers. Its main functions are `createVault`,
`unlockWithPassphrase`, `unlockWithRecoveryKey`, `rewrapMasterKey`, `deriveSubkeys`,
`encryptName`/`decryptName`, `wrapFileKey`/`unwrapFileKey`, `encryptFile`/`decryptFile`,
`dedupHash`, `formatRecoveryKey`/`parseRecoveryKey` and `sealToPublicKey`/`openSealed`.

**C# (`src/SecApper.Crypto`).** Uses .NET 8's built-in AES-GCM, HKDF, HMAC and ECDH, with
`Konscious.Security.Cryptography.Argon2` for Argon2id, and DPAPI for the device key store.

**Shared test vectors.** `tools/crypto-vectors/generate.mjs` generates
`docs/design/crypto-test-vectors.json`, covering the passphrase KEK (with a non-ASCII character to
test NFC), master-key wrapping, the recovery key and its display format, subkeys, names, file keys,
chunks, the duplicate hash and locked folders. Both libraries reproduce every vector and reject
tampered values. This is what guarantees that a file encrypted on the PC opens on the phone and the
other way round.

**Key algorithm: sealing a chunk.** For chunk `i` of a version, the nonce is four zero bytes followed
by `i` as a 64-bit big-endian integer, and the AAD is the label `SCP1CHNK`, the version ID, `i` as a
32-bit integer and a one-byte last-chunk flag. The blob is the AES-GCM ciphertext and tag. On
download, the client checks every tag, checks that exactly `chunkCount` chunks were read, and that
the last one carries the last-chunk flag.

## 5.4 Desktop Application

The desktop app is a WPF application on .NET 8 that hosts a Vue 3, TypeScript, Pinia and Tailwind
interface in WebView2. The interface talks to .NET through a JSON bridge
(`VueBridgeController.cs`), extended with `auth`, `vault`, `sync`, `devices` and `ai` action groups.

| Project | Role |
|---|---|
| `SecApper.FolderLocker` | WPF host, WebView2, tray, bridge controllers (`VueBridgeController`, `CloudBridgeController`), sync host |
| `SecApper.Security` | Existing local folder lock (NTFS ACLs), PIN and passwords, recovery, ransomware monitoring and classifier, update checks and signing |
| `SecApper.Crypto` | Encryption format v1 |
| `SecApper.Cloud` | Cloud client: sign-in, keys, items, uploads, downloads, versions, devices, alerts |
| `SecApper.Sync` | Sync engine |
| `SecApper.Updater` | Self-updater |

**Hardening (Phase 7).** The WebView2 bridge now accepts messages only from the app's own origin,
and the WebView cannot navigate away from the app; external `https` links open in the user's
browser. The release build no longer falls back to a local development server, and the page has a
Content Security Policy.

**Signed update manifests (FR-DSK-02).** The update manifest (`latest.json`) is now signed with
ECDSA P-256 over every manifest field: version, release date, download URL, installer SHA-256,
mandatory flag, minimum supported version and release notes. The app checks the signature against a
public key built into the app before it trusts the manifest, and then checks the installer's
SHA-256. The release tool `tools/release/update-signing.mjs` creates the key pair, fills in the
installer hash, signs the manifest and verifies it. The private key is kept outside the repository.

**Sign in with Google.** The desktop uses the loopback OAuth flow for native apps with PKCE
(RFC 8252 [7], RFC 7636 [8]): it opens the system browser, receives the result on a local port, and
exchanges it with Firebase (`signInWithIdp`). This is built but needs Google client IDs to be
configured; it has not yet been tried with a real Google account.

**Other Phase 8 additions on the desktop.** All of these were built and tested in Phase 8:

- **Passphrase rules.** Common passphrases are refused (FR-VLT-01). The same word list is used in
  C# (`CommonPassphrases.cs`) and in the TypeScript client.
- **Recovery key type-back.** At set-up the user must type back two groups of the recovery key,
  chosen at random (FR-VLT-02).
- **Change passphrase** from the desktop, without re-uploading files (FR-VLT-05).
- **Idle auto-lock.** The vault locks after 1 to 120 idle minutes (default 15). It does not
  auto-lock when the user chose "keep unlocked on this PC" (FR-VLT-08).
- **Vault screen.** Search, sort and filter by type in the open folder, and a Move dialog
  (FR-FIL-02, FR-FIL-04).
- **Transfers.** Uploads and downloads can be paused and resumed. A piece that fails on a network
  error, a `5xx` answer or `429` is retried on its own, with growing waits (FR-FIL-06).
- **Devices.** A device list with type, app version, approximate country and last activity, with
  rename and remote sign-out (FR-DEV-01, 02, 04).

[SCREENSHOT: desktop sign-in screen with email, password and "Sign in with Google"]
[SCREENSHOT: desktop vault setup showing the recovery key and the type-back step]

## 5.5 Sync Engine (`src/SecApper.Sync`)

The sync engine implements the design in section 4.3. Its parts are the Vault folder watcher, an
upload queue that survives restarts, the change-feed reader, the conflict handler and the realtime
client. Each local change waits until the file has been quiet for 2 seconds; it is then encrypted,
uploaded chunk by chunk and completed. Remote changes are pulled when a `changes` notice arrives,
on a timer, or on reconnect. Version restore and the 30-day trash are available from the desktop
interface, and any locally protected folder can be backed up to the cloud.

**Locked folders on the PC.** A closed locked folder is not synced to the PC at all, so its
decrypted files never sit in the plain Vault folder. Tests check this behaviour (section 6.2).

**Ransomware restore (FR-RAN-04).** When the monitor reports a High or Critical detection, the PC
records the time. The restore plan lists every Vault and backed-up file changed since that time.
For each, it puts back the newest cloud version from before the attack; files that only appeared
during the attack are moved to the Recycle Bin. Sync then resumes.

[SCREENSHOT: desktop ransomware alert with the list of affected files and the Restore button]
[SCREENSHOT: desktop Version history dialog for one file]

## 5.6 Ransomware Detection and the Attack Simulator

The existing monitor (`FileSystemWatcher` with heuristic rules) was extended with content signals:
the rise in file entropy and file headers that no longer match the file type. These and other
signals form 13 features per 10-second window, which the gradient-boosted classifier scores on the
PC (`RansomwareClassifier.cs`, with the model exported from Python as JSON). The classifier was
compared with the old rules on simulated data (section 6.4): the old rules raised many false alarms
on normal work, so the app alerts on the model, and the rules only explain an alert and act as a
fallback if the model file cannot be loaded.

**Watching the synced folders (FR-RAN-01).** While sync runs, the monitor also watches the synced
Vault folder and the backed-up folders. Files that sync itself is writing are ignored for a short
time, so downloads do not look like an attack.

**Restore panel (FR-RAN-04).** The Ransomware Protection page shows the files changed since a
detection and restores them with one action (section 5.5).

**Safe attack simulator (FR-RAN-07).** For demonstrations and evaluation, the simulator creates
40 sample files in a temporary folder, then overwrites them with random bytes and renames them with
a `.x7f2a` extension until the detector fires. It does not lock or pause anything, and it deletes the
folder afterwards. In the automated test it is caught in under 5 seconds.

[SCREENSHOT: the attack simulator running, with the detection time shown]

## 5.7 Android Application (`mobile/`)

The Android app is a Vue 3 and Tailwind web app inside a Capacitor 8 Android project. It uses
`packages/crypto` for encryption, `packages/cloud` (the TypeScript cloud client) for all server
calls, and `packages/organiser` for the file organiser.

**Change from the plan.** The plan was one shared Vue interface package for desktop and phone. In
practice the desktop screens are about Windows folder locking, which has no meaning on a phone, so
the phone has its own screens. It shares the encryption, the client logic and the design colours
with the desktop instead. This means NFR-POR-01 is only partly met (Chapter 7).

**Features.** Sign-in, vault setup and recovery; unlock with the passphrase, fingerprint or phone PIN;
browse folders; take a photo and upload photos, videos and files; preview photos, video, audio and
text in the app; version history and restore; encrypted offline copies; trash; locked folders;
activity with filter and CSV export; security alerts; insights with security score, storage report
and organiser suggestions; Panic Lock of the user's PC from the phone.

**Security features.** The vault locks when the app leaves the screen (immediately, or after 1, 5 or
15 minutes). Screenshots, screen recording and app-switcher previews are blocked with
`FLAG_SECURE` through the privacy-screen plugin (FR-LCK-08). App data is excluded from Android
backups. A release build allows only `https`.

**Phase 8 additions.** An "Update offline copies" pause switch and an "Only on Wi-Fi" switch
(FR-SYNC-09); sign in with Google through the native Credential Manager plugin and Firebase
`signInWithIdp` (built, but needs the Firebase keys and has not been tried with a real Google
account); refusal of common passphrases and type-back of two recovery key groups at set-up; search,
sort, filter and Move in the vault screen; pause, resume and per-piece retry of transfers; a device
list with type, app version and country, with rename and remote sign-out; and **share-in**, so
files can be shared into Secapper from other apps through a small native plugin
(`ShareInPlugin.java`). Share-in is built but not yet tested, because it needs the APK.

**Not done.** The APK has not been built yet, so the app was tested in a browser against the local
server; share-in is untested for the same reason; push notifications wait for the Firebase project.
Fingerprint unlock keeps the vault key in Keystore-backed secure storage and shows the fingerprint
prompt before reading it. The Keystore key itself does not require the fingerprint (section 4.2.5).

[SCREENSHOT: Android sign-in and unlock screens]
[SCREENSHOT: Android locked folder password prompt]
[SCREENSHOT: Android Settings with "Update offline copies" and "Only on Wi-Fi" switches]

## 5.8 AI Service and Models (`ai/`)

The AI module is written in Python 3.12 with scikit-learn, NumPy and FastAPI.

- `python -m secapper_ai.train_ransomware` trains the ransomware classifier on simulated windows,
  writes the model and a vectors file, and copies the model into the desktop app.
- `python -m secapper_ai.organiser` trains the organiser on simulated file-name patterns and
  writes its model (JSON) into `packages/organiser`.
- `python -m secapper_ai.eval_anomaly` evaluates the unusual-activity detector.

The **vectors files** hold inputs with the Python model's answers. The C# and TypeScript tests check
that they give the same answers, so a retrained model cannot drift silently from the apps.

The **scoring service** exposes `GET /health` and `POST /v1/anomaly/score`, which takes the user's
history windows and the new window and returns a score from 0 to 1, the method used and plain
reasons. It fits a per-user Isolation Forest on the history it receives and keeps it only in a
memory cache, so no model is stored in the database. It requires a shared token (`X-AI-Token`).
The API server calls it only when `AI_SERVICE_URL` is set; otherwise, or if the service does not
answer within 4 seconds, the server scores with the same rules in TypeScript, so alerts keep working. The service is not yet deployed,
so all tests used the built-in rules.

The security score, recommendations and storage report are plain rules in the API server
(`server/src/routes/insights.ts`).

## 5.9 Two-Step Sign-In and Rate Limits (Phase 7)

Two-step sign-in uses TOTP (RFC 6238 [6]: 30-second steps, 6 digits, one step of tolerance,
constant-time comparison) through Firebase Authentication. The development server copies Firebase's
steps so that it can be tested without Google's servers. Turning it off needs the password and a
current code, and five wrong codes end a pending sign-in. Rate limits were added on vault key
changes and failed sign-ins (section 4.5).

## 5.10 Tools and Technologies

| Area | Proposed | Used |
|---|---|---|
| Code editor | Visual Studio Code | Visual Studio Code |
| Version control | Git and GitHub | Git and GitHub, with GitHub Actions CI |
| Mobile IDE | Android Studio | Android Studio project created with Capacitor; APK not yet built |
| Design | Figma | Replaced by simple SVG diagrams (`docs/diagrams/`) and Mermaid diagrams; screens designed in code |
| Authentication | Firebase | Firebase Authentication code paths built; development sign-in used for testing |
| Cloud storage and hosting | Azure | Azure Blob Storage SAS links built; local signed storage used for testing; not deployed to App Service |
| Database | MongoDB Atlas | MongoDB driver and indexes built; in-memory MongoDB used for testing; not deployed to Atlas |
| Platform | Windows 10 and 11 | Windows desktop app (tested on Windows 10 Pro, version 1909); Android app added |
| Desktop | — | .NET 8, WPF, WebView2, SQLite, xUnit |
| Interface | — | Vue 3, TypeScript, Pinia, Tailwind CSS, Vite |
| Mobile | — | Capacitor 8 with biometric, secure storage, privacy screen, filesystem and share plugins |
| Server | — | Node.js, Express 5, TypeScript, zod, ws, helmet |
| AI | — | Python 3.12, scikit-learn, NumPy, FastAPI, uvicorn |
| Installer | — | Inno Setup script (`installer/SecApperFolderLocker.iss`) |

---

# Chapter 6: Testing and Evaluation

## 6.1 Strategy and Environment

The SRS (section 3.5) defined the methods: unit tests (crypto with test vectors, sync, API handlers,
AI features), integration tests (API against a test database), system tests (scenarios across
devices), security tests (access control per endpoint, tampering, OWASP ASVS), performance tests
against NFR-PER, AI evaluation on labelled simulated data, and a usability test with five users.

All automated testing ran on one laptop: Windows 10 Pro, version 1909 (build 18363), 8 logical
processors, 16 GB RAM (about 2 GB free during the runs), Node 24.18, .NET 8 and Python 3.12. This
Windows version is older than the SRS minimum (21H2), so the app also runs there, but a test on a
current Windows 10 or 11 is still needed. The live tests used the local
API (`npm run dev:local`), which provides an in-memory MongoDB, local blob storage and development
sign-in. **Firebase, Azure and a real Android phone were not used.** The phone app was tested in a
browser.

## 6.2 Test Results

The Phase 7 test report (`docs/testing/test-report.md`, run on 21 December 2026) gives the following
results.

| Suite | Kind | Tests | Result | Line coverage |
|---|---|---|---|---|
| API server (`server/test`) | Integration, in-memory MongoDB | 53 | All pass | 91.7% (branches 82.1%) |
| Crypto, TypeScript (`packages/crypto`) | Unit, shared vectors | 14 | All pass | 99.0% |
| Crypto, C# (`SecApper.Crypto.Tests`) | Unit, shared vectors, performance budgets | 16 | All pass | 96.6% |
| Cloud client, TypeScript (`packages/cloud`) | System, against the local API | 7 | All pass | 99.7% (branches 69.4%) |
| Organiser (`packages/organiser`) | Unit | 2 | All pass | 91.7% |
| Desktop cloud (`SecApper.Cloud.Tests`) | System, against the local API | 6 | All pass | 53.4% |
| Sync engine (`SecApper.Sync.Tests`) | System, two simulated PCs | 10 | All pass | 84.1% |
| Desktop app (`SecApper.FolderLocker.Tests`) | Unit and integration, including a real folder attack | 75 | All pass | Not measured |
| AI (`ai/tests`) | Unit, model checks | 11 | All pass | Not measured |
| Desktop and phone interfaces | Build and type check | — | Build | — |
| API contract (`openapi.yaml`) | Redocly lint | — | Valid, 21 warnings (no 4xx response listed) | — |

After Phase 8 the suites were run again with the new tests:

| Suite | Phase 7 | Phase 8 |
|---|---|---|
| API server | 53 pass | 56 of 56 pass |
| Cloud client, TypeScript (live) | 7 pass | 10 of 10 pass, plus 2 passphrase tests |
| Crypto, TypeScript | 14 pass | 15 of 15 pass |
| Organiser | 2 pass | 2 of 2 pass |
| Desktop cloud, C# (`SecApper.Cloud.Tests`) | 6 pass | 27 of 27 pass (includes auto-lock and common passphrases) |
| Ransomware monitoring (`RansomwareMonitoringTests` in `SecApper.FolderLocker.Tests`) | — | 7 of 7 pass |
| Ransomware simulator, restore and locked-folder sync tests | — | Pass |

The Phase 8 tests cover the new features: account deletion (`403 account_deleted` at once, then
the clean-up job removes the data and files), common passphrases, idle auto-lock, transfer pause,
resume and retry of a lost piece, locked folders and the new recovery key, and ransomware watching
of the synced folders with sync's own writes ignored.

[TO FILL: final test counts for `SecApper.FolderLocker.Tests`, `SecApper.Sync.Tests`,
`SecApper.Crypto.Tests` and `ai/tests` after Phase 8, if they changed]

The coverage figures above are from the Phase 7 run and were not re-measured after Phase 8.

**Coverage target (NFR-MNT-02): met.** The target is 70% or more for the crypto libraries, the sync
engine and the API. Measured: crypto 99.0% (TypeScript) and 96.6% (C#), sync 84.1%, API 91.7%. The
desktop cloud client is at 53.4% because its Firebase paths need a Firebase project; it is not one of
the components NFR-MNT-02 names.

### 6.2.1 What the Security Tests Cover

| Area | Checks |
|---|---|
| Two-step sign-in (FR-ACC-04) | RFC 6238 test vector; turning it on; sign-in stops at the second step; 5 wrong codes give `429`; a forged pending credential is refused; turning it off needs a recent sign-in; the same flow through the phone and desktop clients and a browser check of the phone app |
| Rate limits (NFR-SEC-04) | Key changes limited per user; per-device limit; failed sign-ins from one address block that address; development sign-in limit |
| Data isolation (NFR-SEC-02) | A second user gets `404` (or `400` for a bad body) on 15 of the first user's endpoints; lists, the change feed, activity and alerts never show the other user's data |
| Remote sign-out | A signed-out device's next call answers `401 device_revoked` and its realtime socket closes with code 4003 |
| Tampering (NFR-SEC-01, FR-VLT-09) | Flipped bits in ciphertext, tags, nonces and AAD are rejected; moved, truncated and wrongly named chunks are rejected |

### 6.2.2 Problems Found by Testing and Fixed

| Where | Problem | Fix |
|---|---|---|
| Phone app | At start-up the session was sometimes read before the secure-storage key prefix was set, so a signed-in phone showed the sign-in screen after a restart | Every secure-storage call waits for the prefix |
| Phone app | Actions that return nothing (turning on two-step sign-in, Panic Lock, changing the passphrase and others) did their work, but the screen treated them as failed | A `succeeded()` helper used by those screens |
| Desktop app | Bridge, navigation and Content Security Policy findings F1 to F3 | See section 6.5 |
| Test setup | The local API's sign-in limit made client suites fail when run together | Higher limit in local development only; production keeps 10 |

## 6.3 Performance Against Targets

Measured with `packages/cloud/bench/perf.ts`, `SecApper.Crypto.Tests/PerformanceTests.cs`, the
ransomware end-to-end test and the built desktop app. Client, API and database ran on the same
laptop, which makes the API figures pessimistic.

| Requirement | Target | Measured | Result |
|---|---|---|---|
| NFR-PER-01 Open the vault (Argon2id, 64 MiB, 3 passes) | < 2 s on a PC, < 4 s on a phone | PC: 0.33 s median (C#), 0.40 s (TypeScript). Phone: not measured | Met on PC |
| NFR-PER-02 Encryption overhead on transfers | ≤ 20% | C#: sealing 32 MiB takes 170 ms (188 MiB/s), 6.3% of sending it at 100 Mbit/s, mostly the duplicate hash (150 ms). TypeScript: 306 ms, 11.4% at 100 Mbit/s, 2.3% at 20 Mbit/s | Met |
| NFR-PER-03 Folder of 1,000 items appears | < 1 s | 0.43 s first load; 0.55 s median of later loads (API call plus decrypting every name) | Met |
| NFR-PER-04 API p95, 50 users at once | < 300 ms | p95 234 ms (p50 64 ms, p99 321 ms); 8,055 requests in 30 s (268 per second); no errors. Slowest endpoint: change feed from the start, p95 329 ms | Met overall |
| NFR-PER-05 Ransomware detected and stopped | < 5 s | 0.25 s from the start of a simulated attack on a real folder (model probability 1.00) | Met |
| NFR-PER-06 Desktop app at idle | < 250 MB, < 2% CPU | 0.07% CPU over 60 s; private memory 48 MB for the app and 223 MB including its 6 WebView2 processes | Met |

FR-SYNC-02 (a change appears on other online devices within 10 seconds) is covered by the sync
tests with two simulated PCs against the local server, not over the internet.
[TO FILL: measured sync delay between the two simulated PCs, if recorded]

## 6.4 AI Model Evaluation

All models were trained and evaluated on **simulated** data. There is no real user data or real
malware in the repository. The reports are in `ai/reports/`.

**Ransomware classifier.** Training used 7,900 simulated 10-second windows; testing used 7,900
different windows (5,500 normal and 2,400 attack). Normal workloads included photo imports,
unzipping, compiling, Office saves, bulk renames and mass deletes. Attacks included in-place
encryption, encrypt and rename, copy-encrypt-delete, intermittent encryption and slow attacks.

| Detector | Recall | Precision | False positives |
|---|---|---|---|
| Model, p ≥ 0.6 (alert) | 0.999 | 1.000 | 0 |
| Model, p ≥ 0.9 (critical) | 0.997 | 1.000 | 0 |
| Old rules only | 0.623 | 0.391 | 2,326 |

Trained without any slow attacks, the model still caught 89.5% of them. The target was recall of at
least 0.95 with no more than one false positive per 10 hours. These near-perfect numbers show that
the simulated attacks are easy to separate from the simulated normal work; they are an upper bound,
not a promise for real malware.

**Unusual-activity detector.** 60 simulated users, each with 30 days of history and then normal
windows, a sign-in from the user's own new phone, and injected unusual sessions.

| Detector | Precision | Recall | False alerts |
|---|---|---|---|
| Isolation Forest + rules (used) | 0.886 | 0.957 | 37 of 3,660 |
| Rules only (first 14 days) | 1.000 | 0.897 | 0 of 3,660 |

The target was precision of at least 0.8 at recall of at least 0.7: met. A sign-in from the user's
own new phone was correctly treated as normal in 81.7% of cases, so some legitimate new devices will
raise an alert; the user can answer "this was me".

**File organiser.** Tested on 62 simulated naming patterns in 7 categories.

| Test set | Accuracy |
|---|---|
| New names of known patterns (7,000) | 0.995 |
| Patterns held out of training (7,000) | 0.512 |
| Held-out patterns where the app would suggest (known word, confidence ≥ 0.8; 38% of names) | 0.742 |

The target of 0.85 is met only for names of known kinds. For this reason the app suggests a folder
only when it recognises a word and is confident, and nothing moves until the user accepts.

**End to end.** On a real Windows folder, the desktop test encrypts files in place and the app
locks within five seconds (0.25 s measured), and the Phase 8 attack simulator is caught in under
5 seconds.

## 6.5 Security Review

The security review (`docs/testing/security-review.md`) checked the system against the OWASP ASVS
4.0 Level 2 chapters that apply [9].

**Problems found and fixed:**

| # | Problem | Fix |
|---|---|---|
| F1 | The WebView2 bridge accepted messages from any page | Messages accepted only from the app's own origin; the WebView cannot leave the app |
| F2 | Release builds without their files loaded `http://localhost:5173`, which any local program could serve | The fallback exists only in Debug builds |
| F3 | The desktop page had no Content Security Policy | CSP added |
| F4 | No limit on failed sign-ins; key changes had only the general limit | Per-address and per-user limits |
| F5 | No second sign-in factor | TOTP two-step sign-in |

**Controls checked** include access control on the server for every route, per-user isolation
(IDOR), anti-automation, the second factor, session ending on remote sign-out, short-lived tokens,
the cryptography, key storage on devices, no secrets in logs, encryption of sensitive data, TLS,
signed storage links with path checks, input validation, HTTP security headers and build
configuration.

**Result.** NFR-SEC-01 to 05 and NFR-SEC-07 are met. NFR-SEC-06 is met apart from dependency
updates.

**Open items.** Four dependency advisories need major-version upgrades, which were proposed but not
applied:

| Package | Advisory | Exposure | Proposed action |
|---|---|---|---|
| `mongodb` 6.x | Critical: SRV lookup can send traffic outside the expected domain | Only with `mongodb+srv://` (Atlas) connection strings | Upgrade to 7.x before using Atlas |
| `zod` 3.x | High: memory use on very large constrained lists | Bounded by the 2 MB body limit and rate limits | Upgrade to 4.x |
| `firebase-admin` 13.x | Moderate, through Google Cloud libraries | Affected functions not called | Upgrade to 14.x |
| `SQLitePCLRaw` 2.1.6 (desktop) | High: SQLite engine advisory | Local database holds only settings and the lock journal | Pin 2.1.11 or later |

**Accepted risks.** A malicious server could serve old ciphertext (rollback), because nothing proves
a version is the newest; a compromised device with the vault open can read it; and the development
server checks no passwords, but refuses to start in production.

## 6.6 Requirement Coverage Summary

| Area | Built and tested locally | Built, needs real services to test | Not done or partly done |
|---|---|---|---|
| FR-ACC | 04, 05, 06, 07 (server side), 08 | 01 (email verification), 02 (Google: needs the Firebase keys), 03 (password reset), 07 (Firebase lockout) | — |
| FR-VLT | 01 to 09 | — | — |
| FR-FIL | 01 to 06, 09; 07 picker, gallery and camera (in a browser) | 07 share-in: built, not yet tested on a device; 08 on a real phone | — |
| FR-SYNC | 01 to 03, 05 to 08, 10 | 09 on a real phone | 04 (changed chunks only, could-have): not done; each change uploads the whole file as a new version |
| FR-LCK | 01 to 06 | 08 on a real phone | 07 (file-level locks, could-have): not confirmed |
| FR-RAN | 01 to 07 | Push of the alert to a closed phone | — |
| FR-AI | 01 to 08 (rules in the server; AI service tested separately) | 01 through the deployed AI service | — |
| FR-DEV | 01 to 04 | — | — |
| FR-ACT | 01 to 04 | — | — |
| FR-DSK | 01, 02 | — | — |
| NFR-SEC | 01 to 05, 07 | — | 06: dependency upgrades open |
| NFR-PER | 02 to 06; 01 on PC | 01 on a phone | — |
| NFR-REL | 01, 02 | 03 (needs deployment) | — |
| NFR-USA | 02, 03 | — | 01: usability test with 5 users not reported |
| NFR-POR / NFR-MNT | MNT-01, MNT-02 | — | POR-01 partly (separate phone screens); MNT-03 lint only |

The Phase 8 work moved these requirements to met, each built and tested in this phase: FR-VLT-01
(common passphrases refused), FR-VLT-02 (type back two groups of the recovery key), FR-VLT-05
(change passphrase on the desktop), FR-VLT-08 (desktop idle auto-lock, 1–120 minutes, default 15),
FR-FIL-02 and FR-FIL-04 (search, sort, filter and Move in both vault screens), FR-FIL-06 (pause,
resume and per-piece retry), FR-DEV-01, 02 and 04 (device list, remote sign-out and rename on both
apps), FR-ACC-06 (account deletion), FR-RAN-01 (watching the synced folders), FR-RAN-04 (restore
panel), FR-RAN-07 (safe attack simulation) and FR-DSK-02 (signed update manifests). FR-ACC-02
(Google) is built but needs the Firebase keys. The share-in part of FR-FIL-07 is built, not yet
tested on a device.

[TO FILL: confirm the status of FR-LCK-07, NFR-USA-01 and NFR-MNT-03 before
submission; if the usability test with five users is carried out, add its results here]

---

# Chapter 7: Conclusion and Future Work

## 7.1 Achievements Against the Objectives

| # | Objective | Outcome |
|---|---|---|
| R1 | One account from desktop and mobile | **Achieved.** The same account and vault work on the Windows app and the Android app at the same time; tested with both clients against the local server. |
| R2 | Private encrypted cloud workspace per user | **Achieved in design and code, tested locally.** Every query is limited to the caller; the server stores only ciphertext. Not yet on Azure and Atlas. |
| R3 | Store, encrypt, lock and access files | **Achieved.** Contents and names encrypted on the device with AES-256-GCM; one format, two implementations, shared test vectors. |
| R4 | Real-time sync across devices | **Achieved, tested locally.** Change feed, WebSocket notices, conflicts and offline catch-up; tested with two simulated PCs and with the phone client. Push to a closed phone waits for Firebase. |
| R5 | Secure file and folder locking | **Achieved for folders.** The local NTFS lock is kept, and vault folders can be locked with their own password on every device. Locking single files was a could-have and is not confirmed. |
| R6 | Cloud backup | **Achieved.** Vault folder sync, backup of protected folders, 10 versions or 30 days of history, and a 30-day trash. |
| R7 | Locked folders protected from access, changes and ransomware | **Achieved, tested locally.** Detection in 0.25 s on a real folder, automatic lock and pause, restore of files changed during the attack, and a safe simulator. |
| R8 | AI: file organisation | **Achieved with limits.** On-device Naive Bayes organiser; accurate on known naming patterns, weak on unseen ones, so it suggests only when confident. |
| R9 | AI: security recommendations | **Achieved.** Security score from 0 to 100 with ranked, explained recommendations. |
| R10 | AI: detect unusual behaviour | **Achieved with limits.** Per-user Isolation Forest with rules (precision 0.886, recall 0.957 on simulated users); the AI service is not deployed, so the server's rules were used in tests. |
| R11 | AI: optimise storage | **Achieved.** Storage report with duplicates, largest and unused files and a quota forecast. |
| R12 | Strong encryption, secure authentication, access control | **Achieved, with open items.** Argon2id, AES-256-GCM, ECIES recovery, TOTP two-step sign-in, rate limits, isolation tests, ASVS L2 review. Four dependency upgrades remain. |
| R13 | Tools: Android Studio, VS Code, Git and GitHub, Figma | **Mostly.** VS Code, Git, GitHub and GitHub Actions used; the Android Studio project exists but the APK is not built yet; Figma was replaced by simple diagrams. |
| R14 | Firebase, Azure, MongoDB Atlas | **Code ready, not deployed.** All three are integrated in code; testing used local substitutes. |
| R15 | Windows 10 and 11, plus mobile | **Achieved for Windows 10** (test machine: Windows 10 Pro, version 1909, build 18363); Windows 11 [TO FILL: confirm whether tested]. Android tested in a browser only. |

In short, the core of the proposal (end-to-end encryption, sync, locking, ransomware protection and
the AI features) is built and tested against a local server. What remains is mainly deployment and
testing on real cloud services and a real phone.

## 7.2 Limitations

The following limitations are stated plainly:

1. **Not deployed.** The API, the AI service and the data are not yet on Azure, Firebase and MongoDB
   Atlas. All tests ran against a local server with an in-memory MongoDB, local blob storage and
   development sign-in, so real email verification, password reset, Firebase lockout and TOTP
   with Google's servers are untested.
2. **No APK yet.** The Android app has been tested in a browser. Fingerprint unlock, the Keystore,
   screenshot blocking and vault opening time on a mid-range phone have not been checked on a device.
3. **Keys and deployment needed.** Sign in with Google is built on both platforms but needs the
   Google client IDs configured and has not been tried with a real Google account. Push
   notifications need the Firebase project. The AI service needs to be deployed.
4. **Simulated AI data.** All three models were trained and evaluated on simulated data. The results
   are an upper bound and may not hold for real users or real malware.
5. **Dependency upgrades.** Upgrades to `mongodb`, `zod`, `firebase-admin` and `SQLitePCLRaw` are
   proposed but not applied, because they are major versions.
6. **Installer.** The installer must still be compiled with Inno Setup.
7. **Encryption limits by design.** The server can see file sizes, counts, folder structure and
   times. A malicious server could serve an older version without detection. Data is lost if the
   user loses both the vault passphrase and the recovery key.
8. **Fingerprint unlock** keeps the vault key in Keystore-backed secure storage behind a
   fingerprint prompt in the app. The Keystore key itself does not require the fingerprint.
9. **Interface sharing.** The phone has its own screens rather than sharing the desktop's, so the
   shared-interface goal (NFR-POR-01) is only partly met.
10. **Usability test.** The five-user usability test (NFR-USA-01) has not been reported.
    [TO FILL: update if carried out]
11. **Whole-file uploads.** Every change uploads the whole file as a new version. Uploading only
    the changed chunks (FR-SYNC-04, a could-have) was not built.
12. **Share-in on Android** is built as native code but cannot be tested until the APK is built.

## 7.3 Future Work

- Deploy to Azure App Service, Azure Blob Storage, MongoDB Atlas and Firebase, apply the four
  dependency upgrades first, and repeat the tests and performance measurements over the internet
  with the database on its own server.
- Build and sign the APK, test on real phones, and measure vault opening time on a mid-range phone.
- Configure Google client IDs and test Google sign-in; add Firebase Cloud Messaging for push alerts.
- Deploy the AI service and collect real (consenting) usage data to re-evaluate the models.
- Bind the Android vault key to a Keystore key that itself requires biometric authentication.
- Upload only the changed chunks of a file, and reuse identical chunks across versions
  (FR-SYNC-04).
- Add a signed log of the vault tree so clients can detect a server serving old versions.
- Consider the out-of-scope items: an iPhone app, a web client and sharing between users.
- Compile the installer with Inno Setup, publish a signed update manifest, and prepare the user
  manual and demonstration video.

## 7.4 Conclusion

Secapper turns a single-PC folder locker into a cross-platform encrypted vault. A user can keep files
on a Windows PC and an Android phone under one account, with contents and names encrypted on the
device, folders locked with their own passwords on every device, version history to recover from
mistakes and ransomware, and AI features that warn about unusual activity and give practical advice.
Testing against a local server shows the design works and meets its measured performance and
coverage targets. The main remaining step is moving from the local test setup to the real cloud
services named in the proposal.

---

# References

[1] A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, "Argon2 Memory-Hard Function for Password
Hashing and Proof-of-Work Applications," RFC 9106, IETF, September 2021.

[2] H. Krawczyk and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF),"
RFC 5869, IETF, May 2010.

[3] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and
GMAC," NIST Special Publication 800-38D, November 2007.

[4] H. Krawczyk, M. Bellare and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication,"
RFC 2104, IETF, February 1997.

[5] National Institute of Standards and Technology, "Digital Signature Standard (DSS)," FIPS 186-5,
February 2023.

[6] D. M'Raihi, S. Machani, M. Pei and J. Rydell, "TOTP: Time-Based One-Time Password Algorithm,"
RFC 6238, IETF, May 2011.

[7] W. Denniss and J. Bradley, "OAuth 2.0 for Native Apps," RFC 8252 (BCP 212), IETF, October 2017.

[8] N. Sakimura, J. Bradley and N. Agarwal, "Proof Key for Code Exchange by OAuth Public Clients,"
RFC 7636, IETF, September 2015.

[9] OWASP Foundation, "Application Security Verification Standard 4.0," 2019 (version 4.0.3, 2021).

[10] F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation Forest," in Proc. 8th IEEE International
Conference on Data Mining (ICDM), 2008, pp. 413–422.

[11] J. H. Friedman, "Greedy Function Approximation: A Gradient Boosting Machine," The Annals of
Statistics, vol. 29, no. 5, pp. 1189–1232, 2001.

[12] N. Scaife, H. Carter, P. Traynor and K. R. B. Butler, "CryptoLock (and Drop It): Stopping
Ransomware Attacks on User Data," in Proc. IEEE 36th International Conference on Distributed
Computing Systems (ICDCS), 2016.

[13] A. Kharraz, S. Arshad, C. Mulliner, W. Robertson and E. Kirda, "UNVEIL: A Large-Scale, Automated
Approach to Detecting Ransomware," in Proc. 25th USENIX Security Symposium, 2016.

[14] A. Continella, A. Guagnelli, G. Zingaro, G. De Pasquale, A. Barenghi, S. Zanero and F. Maggi,
"ShieldFS: A Self-healing, Ransomware-aware Filesystem," in Proc. 32nd Annual Computer Security
Applications Conference (ACSAC), 2016.

[15] F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," Journal of Machine Learning
Research, vol. 12, pp. 2825–2830, 2011.

[16] IEEE, "IEEE Recommended Practice for Software Requirements Specifications," IEEE Std 830-1998.

[17] I. Fette and A. Melnikov, "The WebSocket Protocol," RFC 6455, IETF, December 2011.

[18] OpenAPI Initiative, "OpenAPI Specification, Version 3.1.0," 2021.

[TO FILL: format the references in the style the department requires, and add any vendor
documentation pages used for Chapter 2 with access dates]

---

# Appendix A: Requirement Traceability Summary

| Proposal statement | Objective | Requirements | Main components | Evidence | Status |
|---|---|---|---|---|---|
| Store, encrypt, lock and access files from desktop and mobile using one account | R1, R3 | FR-ACC-05, FR-VLT-03, FR-FIL-01 to 07, FR-LCK-02 | Both apps, `packages/crypto`, `SecApper.Crypto`, `packages/cloud`, `SecApper.Cloud` | Crypto vectors; cloud client and desktop cloud live tests | Done, local |
| Private encrypted cloud workspace per user | R2 | FR-VLT-01 to 09, NFR-SEC-01, 02 | API server, encryption spec | Isolation tests on 15 endpoints; tamper tests | Done, local |
| Files synchronised across devices in real time | R4 | FR-SYNC-01 to 03, 05 | `SecApper.Sync`, `/v1/changes`, `/v1/realtime` | Sync tests with two simulated PCs | Done, local |
| Secure file and folder locking | R5 | FR-LCK-01 to 08 | `SecApper.Security`, locked vault folders | Desktop tests; locked-folder sync tests | Folders done; file locks not confirmed |
| Cloud backup | R6 | FR-SYNC-06 to 08 | Sync engine, retention job | Sync tests | Done, local |
| Protect locked folders from access, changes and ransomware | R7 | FR-LCK-01 to 04, FR-RAN-01 to 07 | Monitor, classifier, response, restore, simulator | Real folder attack test (0.25 s); simulator test (< 5 s); restore tests | Done |
| AI: file organisation | R8 | FR-AI-05 | `packages/organiser` | Organiser evaluation and unit tests | Done, with limits |
| AI: security recommendations | R9 | FR-AI-04 | `server/src/routes/insights.ts` | `server/test/ai.test.ts` | Done |
| AI: unusual behaviour | R10 | FR-AI-01 to 03 | AI service, server rules, PC classifier | Anomaly and ransomware evaluations | Done; service not deployed |
| AI: optimise storage | R11 | FR-AI-06 | Storage report | Server tests | Done |
| Strong encryption, secure authentication, access control | R12 | FR-ACC-01 to 07, FR-VLT, NFR-SEC | All | Security review; security tests | Done; 4 upgrades open |
| Tools, data services, platform | R13 to R15 | Constraint C1 | — | Section 5.10 | Partly (see 7.1) |

# Appendix B: API Endpoint List

From `docs/api/openapi.yaml`. Every endpoint except health needs a Firebase ID token; vault
endpoints also need `X-Device-Id`.

| Group | Method and path | Purpose |
|---|---|---|
| Health | `GET /v1/health` | Service health |
| Development only | `POST /v1/dev/sign-in`, `POST /v1/dev/refresh` | Development sign-in and token refresh (`AUTH_MODE=dev`) |
| | `POST /v1/dev/mfa/sign-in`, `/v1/dev/mfa/enroll/start`, `/v1/dev/mfa/enroll/finalize`, `/v1/dev/mfa/withdraw` | Copies of Firebase's two-step sign-in steps |
| Account | `POST /v1/account` | Create the Secapper profile after Firebase sign-up |
| | `GET /v1/account`, `PATCH /v1/account` | Read the account; update profile settings |
| | `DELETE /v1/account` | Request account deletion |
| | `GET /v1/account/keys`, `PUT /v1/account/keys` | Read the key bundle; store the first bundle |
| | `PUT /v1/account/keys/passphrase` | Replace the passphrase wrapping (change passphrase or finish recovery) |
| | `PUT /v1/account/keys/recovery` | Replace the recovery key |
| | `GET /v1/account/usage` | Storage used and quota |
| Devices | `GET /v1/devices`, `POST /v1/devices` | List devices; register this device |
| | `PATCH /v1/devices/me` | Heartbeat, sync position, push token, sync pause |
| | `PATCH /v1/devices/{deviceId}`, `DELETE /v1/devices/{deviceId}` | Rename a device; sign a device out |
| | `POST /v1/devices/{deviceId}/commands` | Send a command (remote panic lock) |
| | `GET /v1/devices/me/commands`, `POST /v1/devices/me/commands/{commandId}/ack` | Commands waiting for this device; confirm one |
| Items | `GET /v1/items` | List a folder |
| | `POST /v1/items/folders` | Create a folder |
| | `GET /v1/items/{itemId}`, `PATCH /v1/items/{itemId}` | Get one item; rename or move |
| | `DELETE /v1/items/{itemId}` | Move to trash, or delete forever |
| | `POST /v1/items/{itemId}/restore` | Restore from trash |
| Locks | `PUT /v1/items/{itemId}/lock`, `DELETE /v1/items/{itemId}/lock` | Lock a folder or change its password; remove a lock |
| | `GET /v1/items/{itemId}/subtree-keys` | Every name and wrapped file key under a folder |
| Transfers | `POST /v1/uploads` | Start an upload (new file or new version) |
| | `GET /v1/uploads/{uploadId}`, `DELETE /v1/uploads/{uploadId}` | Upload status for resuming; cancel |
| | `POST /v1/uploads/{uploadId}/complete` | Finish an upload and publish the version |
| | `GET /v1/items/{itemId}/versions/{versionId}/download` | Links to download a version's chunks |
| Versions | `GET /v1/items/{itemId}/versions` | Version history |
| | `POST /v1/items/{itemId}/versions/{versionId}/restore` | Make an old version current again |
| Sync | `GET /v1/changes` | Change feed |
| Activity | `GET /v1/activity`, `POST /v1/activity` | Activity log; report device-only events |
| | `GET /v1/activity/export` | Export activity as CSV |
| | `GET /v1/alerts`, `POST /v1/alerts` | List alerts; raise an alert from a device |
| | `PATCH /v1/alerts/{alertId}` | Answer an alert |
| Insights | `GET /v1/insights/security` | Security score and recommendations |
| | `POST /v1/insights/recommendations/{recommendationId}/dismiss` | Hide a recommendation for 30 days |
| | `GET /v1/insights/storage` | Storage report |
| Realtime | `wss://<host>/v1/realtime` | Signals `changes`, `alert`, `command`, `device_revoked`; close codes 4001, 4003, 4008, 4009 |

# Appendix C: Test Summary

| Suite | Location | Kind | Latest result | Coverage (Phase 7) |
|---|---|---|---|---|
| API server | `server/test` | Integration, in-memory MongoDB | 56 of 56 pass (Phase 8) | 91.7% lines, 82.1% branches |
| Crypto, TypeScript | `packages/crypto` | Unit, shared vectors | 15 of 15 pass (Phase 8) | 99.0% |
| Crypto, C# | `src/SecApper.Crypto.Tests` | Unit, vectors, performance | 16 pass (Phase 7) [TO FILL: Phase 8 count] | 96.6% |
| Cloud client, TypeScript | `packages/cloud` | System, live local API | 10 of 10 live pass, plus 2 passphrase tests (Phase 8) | 99.7% lines, 69.4% branches |
| Organiser | `packages/organiser` | Unit | 2 of 2 pass (Phase 8) | 91.7% |
| Desktop cloud, C# | `src/SecApper.Cloud.Tests` | System, live local API, plus passphrase cases | 27 of 27 pass, including auto-lock (Phase 8) | 53.4% |
| Sync engine | `src/SecApper.Sync.Tests` | System, two simulated PCs | 10 pass (Phase 7); locked-folder sync tests pass (Phase 8) [TO FILL: Phase 8 count] | 84.1% |
| Desktop app | `src/SecApper.FolderLocker.Tests` | Unit and integration, real folder attack | 75 pass (Phase 7); ransomware monitoring 7 of 7 pass, simulator and restore tests pass (Phase 8) [TO FILL: Phase 8 count] | Not measured |
| AI | `ai/tests` | Unit, model checks | 11 pass (Phase 7) | Not measured |
| Interfaces | Desktop and phone | Build and type check | Build | — |
| API contract | `docs/api/openapi.yaml` | Redocly lint | Valid, 21 warnings | — |

Commands to run the main suites are given in `docs/testing/test-report.md`, section 1.

[TO FILL: screenshot or export of the final CI run on GitHub Actions, if the department asks for
evidence]
