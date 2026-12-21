# Secapper 2.0: final presentation (slide outline)

About 15 slides for a 15 to 20 minute talk plus the live demo ([../demo-script.md](../demo-script.md)).
Each slide: title, what is on it, and speaker notes. Figures are in [../diagrams](../diagrams).
Numbers come from [../testing/test-report.md](../testing/test-report.md) and the Phase 8 runs.

| # | Title | On the slide | Speaker notes |
|---|---|---|---|
| 1 | Secapper | Project title, subtitle "Encrypted cloud storage and digital vault with AI-powered smart security", team (Muhammad Adil, Muhammad Umair Makki), supervisor Ms. Rabia Asif, FYP/BSCS/Spring-2027, Minhaj University Lahore, logo | Introduce the team and the one-line idea. |
| 2 | The problem | Three icons: cloud providers can read your files; folder lockers protect one PC only; ransomware encrypts local files and the sync copies them | Why ordinary cloud storage and folder lockers are not enough. |
| 3 | What we built | One account on Windows and Android; files encrypted on the device; sync; locked folders; ransomware detection and restore; AI insights | The pitch in one slide. |
| 4 | Objectives | R1–R15 from the proposal grouped into five: cross-platform vault, encryption and access control, sync and backup, ransomware protection, AI | Map back to the approved proposal. |
| 5 | Architecture | Diagram 1-system-overview.svg | Desktop (WPF + Vue in WebView2), Android (Capacitor + Vue), Node/Express API, MongoDB, Azure Blob, Firebase Auth, Python AI service. The server never sees keys or names. |
| 6 | How encryption works | Diagram 2-how-encryption-works.svg; key facts: Argon2id (64 MiB) → key encryption key; AES-256-GCM per 4 MB chunk; per-file keys; names encrypted; recovery key sealed with ECDH P-256 | Two secrets: account password signs in, vault passphrase makes the keys. Same format byte-for-byte in C# and TypeScript (shared test vectors). |
| 7 | Locked folders | Folder key, wrapped by the folder password and sealed to the recovery key; closes after 5 idle minutes; wrong tries slow down; not kept on PCs while closed | A second lock inside the vault for the most sensitive files. |
| 8 | Sync between devices | Diagram 3-sync-between-devices.svg; versions, 30-day trash, conflict copies, realtime channel, Wi-Fi-only on the phone, pause and resume | The PC keeps a Vault folder in step with the cloud. |
| 9 | Ransomware response | Diagram 4-ransomware-response.svg; detected in 0.25 s; lockdown; sync paused; other devices alerted; restore the files changed during the attack; safe attack simulation | Show the restore panel screenshot. |
| 10 | AI and insights | Unusual-activity alerts (per-user Isolation Forest, or rules), ransomware classifier on the PC, security score with recommendations, storage report, on-device organiser; each feature can be turned off | Models trained on simulated data; the organiser runs on the device because the server cannot read files. |
| 11 | Android app | Phone screenshots: vault, locked folder prompt, insights, settings | Fingerprint unlock, offline copies, screenshots blocked, share into Secapper. |
| 12 | Testing | Big numbers: server 56 tests; cloud clients live tests; desktop and sync suites; coverage 91.7% server lines; p95 234 ms with 50 users; unlock 0.33 s | Unit, integration, live end-to-end against a local server, load and security tests; CI on every push. |
| 13 | Security review | OWASP ASVS-based review: rate limits, device checks, signed update manifests, WebView locked to the app's own page; open items: four dependency upgrades | Honest about what is left. |
| 14 | Demo | "Live demo" divider | Switch to the demo script. |
| 15 | Limitations and future work | Not yet deployed to Azure/Firebase/Atlas; APK and installer to be built; push notifications; AI models on real data; iOS and macOS; usability study | What we would do next. |
| 16 | Thank you | Questions; repository and documents | |
