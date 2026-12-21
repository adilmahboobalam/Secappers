# SecApper Folder Locker (the Windows part of Secapper)

> This is the original README of the Windows folder locker that Secapper 2.0 grew from. It still describes the local NTFS locking, Explorer integration, ransomware monitor, recovery center and updater accurately. For Secapper as a whole start at the [main README](../README.md).

<p align="center">
  <img src="../src/SecApper.FolderLocker/Resources/logo.png" alt="SecApper logo" width="220" />
</p>

<p align="center">
  <strong>SECURE YOUR WORLD</strong><br />
  <em>Offline-first folder protection and ransomware monitoring for Windows 10 and Windows 11</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20(x64)-122D55.svg" alt="Platform" />
  <img src="https://img.shields.io/badge/.NET-8.0--windows-512BD4.svg" alt=".NET 8" />
  <img src="https://img.shields.io/badge/Storage-SQLite-0E2547.svg" alt="SQLite" />
  <img src="https://img.shields.io/badge/Security-Native%20NTFS%20ACL-C5202B.svg" alt="NTFS ACL" />
  <img src="https://img.shields.io/badge/UI-Vue%203%20%2B%20WPF-42B883.svg" alt="Vue and WPF" />
</p>

## Overview

SecApper is a Windows desktop security application that combines:

- Native NTFS Access Control List (ACL) folder protection
- Password and Master PIN authentication
- Windows Explorer context-menu and double-click integration
- Real-time ransomware-style file activity monitoring
- Crash-safe recovery and permission restoration
- A local SQLite audit trail and application database
- Checked, integrity-verifying software updates
- A modern Vue 3 interface hosted inside WPF by Microsoft WebView2

SecApper is designed to keep folder protection and monitoring available without cloud services. Internet access is only needed for update checks and update downloads.

## Implemented Features

### NTFS folder protection

- Locks folders with native Windows filesystem access rules.
- Denies read and execute, modify, list, create, delete, subdirectory deletion, and permission-change rights for restricted Windows principals.
- Backs up the original Security Descriptor Definition Language (SDDL), owner, group, inheritance state, and backup hash before locking.
- Verifies the filesystem state after applying the lock.
- Automatically attempts to roll back permissions if locking or verification fails.
- Restores the original ACL or uses a rule-removal/DACL fallback when normal restoration fails.
- Applies a locked-folder desktop icon and removes or restores that icon with the protection state.
- Prevents protected folders from being placed inside Windows or SecApper system directories.
- Rejects duplicate paths and folders nested inside or above an already registered folder.

### Authentication

- Folder passwords require at least six characters.
- Password credentials use PBKDF2-HMAC-SHA256 with 310,000 iterations, a 32-byte random salt, and fixed-time hash comparison.
- A Master PIN can unlock folders and protect newly registered folders.
- Master PINs require 4–32 characters, are PBKDF2-hashed, and can be changed after verifying the current PIN.
- Failed unlock attempts are recorded in the local security event log.
- The password supplied for a folder and the Master PIN are both accepted during unlock.

### Windows Explorer integration

- Adds **Lock with SecApper** and **Unlock with SecApper** Explorer context-menu entries.
- Registers app paths and optional Start With Windows behavior.
- Detects access-denied dialogs created by Windows Explorer after a locked folder is double-clicked.
- Supports both Windows 10 and Windows 11 foreground and top-level dialog layouts.
- Dismisses recognized Explorer dialogs and opens a centered SecApper unlock dialog.
- Tracks the Explorer window opened after a folder unlock.
- Automatically re-locks a folder when its tracked Explorer window closes.
- Uses a light foreground-window polling loop rather than system-wide UI hooks.

### Ransomware and suspicious activity protection

- Watches every registered folder while it is **unlocked** (locked folders are already write-protected by their deny rules). Watchers start with the app and follow each lock and unlock.
- Uses `FileSystemWatcher` with subdirectory monitoring for file changes, creation, deletion, renaming, writes, and size changes.
- Evaluates the activity collected each second.
- Detects mass modifications, rapid renaming, suspicious extensions, and unusual activity volume.
- Calculates threat level and threat indicators through a configurable scoring service.
- Shows live alerts in the app and the system tray, at most one per folder every 30 seconds.
- On a **Critical** alert, automatically locks every unlocked folder.
- Records the foreground process when a threat is raised (this is a hint, not proof of the cause).
- Can be switched on and off from the Ransomware Protection page.
- Stores ransomware alerts and process details in the security event database.
- Provides a global **Panic Lock** that locks every registered folder.
- Provides separate **Lock All** behavior for currently unlocked folders.
- Ignores `desktop.ini` changes generated for folder icons.

### Recovery Center

- Maintains an operation journal for lock and unlock transitions.
- Marks incomplete, interrupted, and transient states for recovery.
- Detects discrepancies between database status and actual NTFS filesystem access.
- Identifies missing folders and marks their status as `Missing`.
- Repairs protection by reapplying and verifying the locked ACL.
- Restores access using the latest saved permission backup.
- Supports permission backup verification and database consistency checks.
- Migrates legacy database copies from `%ProgramData%\SecApper\FolderLocker` into the current user data location.

### Security event audit

- Records folder locks, unlocks, failed unlocks, ACL failures, recovery actions, panic locks, and ransomware alerts.
- Stores severity, folder ID, process name/path/PID, description, action taken, and timestamp.
- Provides searchable, filterable event views in the dashboard UI.
- Supports clearing event history and exporting events as CSV.

### Dashboard and application interface

The Vue interface is organized into:

- **Dashboard** — security overview and shortcut actions
- **Folder Locker** — add and lock folders
- **Protected Folders** — list, inspect, unlock, open, and remove protection
- **Ransomware Protection** — status and protection controls
- **Security Events** — audit event review and export
- **Recovery** — inconsistency scan and repair tools
- **Updates** — update check, download, and installation
- **Settings** — application preferences and system integration
- **About** — application identity and version information

Additional interface behavior includes:

- First-run setup and dynamic setup wizard
- Profile name and application preference storage
- Master PIN setup, verification, and replacement
- Toast notifications, loading/empty/error states, confirmation dialogs, and folder detail dialogs
- Hash-history navigation using Vue Router
- Browser fallback state for UI development outside WebView2

### System tray and background operation

- Runs as a single application instance using a named mutex.
- Minimizes window closure to the tray instead of ending the application.
- Provides Open, Lock All, Panic Lock, and Exit actions.
- Keeps Explorer monitoring and ransomware monitoring running in the background.
- Supports `--background`, `--unlock`, and pending-command startup handling.
- Displays tray notifications for auto-lock and other application actions.
- Handles startup and unhandled application exceptions in the tray process.

### Live updates

- Checks a JSON manifest for newer semantic versions.
- Supports startup, daily, and weekly automatic-check frequency settings.
- Allows a manual update check and a configurable manifest URL.
- Requires HTTPS for remote manifests and update packages; loopback/file URLs are allowed for testing.
- Detects and rejects HTML, malformed JSON, invalid manifests, and unavailable servers.
- Downloads updates asynchronously with progress reporting.
- Verifies the downloaded package SHA-256 value before installation.
- Provides a standalone `SecApper.Updater.exe` bootstrap process.
- Backs up existing application files before extraction/replacement.
- Restores the previous files if package replacement fails.
- Restarts SecApper after a successful update.
- Stores update packages and updater logs outside the protected application database.

## Application Architecture

```text
SecApperFolderLocker.sln
|
|-- src/
|   |-- SecApper.Security/
|   |   |-- Data/          # SQLite database and schema migration
|   |   |-- Models/        # Folder, event, policy, backup, journal, settings models
|   |   |-- Security/      # ACL, lock/unlock, password, PIN, permission backup
|   |   |-- Ransomware/    # FileSystemWatcher, threat scoring, process context
|   |   |-- Recovery/      # Crash-state scanning and permission recovery
|   |   |-- Services/      # Path validation and folder icon services
|   |   \-- Updates/       # Manifest parsing, downloads, SHA-256, semantic versions
|   |
|   |-- SecApper.Updater/  # Standalone ZIP/EXE replacement and rollback process
|   |
|   \-- SecApper.FolderLocker/
|       |-- App.xaml.cs    # Single-instance startup and exception handling
|       |-- MainWindow.xaml # WPF host for WebView2
|       |-- Services/      # Vue-to-.NET bridge, tray, Explorer, access monitor
|       |-- Views/         # Native WPF dialogs
|       |-- ViewModels/    # Dialog and view-model support
|       |-- Resources/     # Icons and branding
|       \-- wwwroot/       # Built Vue application
|
|-- src/SecApper.FolderLocker.Tests/
|   # xUnit unit and integration coverage
|
|-- installer/
|   |-- SecApperFolderLocker.iss
|   \-- output/
|
|-- src/                 # Vue source files
|   |-- components/
|   |-- composables/
|   |-- router/
|   |-- services/
|   |-- stores/
|   |-- types/
|   \-- views/
|
|-- latest.json           # Public update manifest
|-- UPDATE_RELEASE_GUIDE.md
\-- run.bat
```

## Technology Stack

| Area | Technology |
|---|---|
| Desktop host | WPF on .NET 8 (`net8.0-windows`) |
| Embedded UI | Vue 3.5, TypeScript 5.7, Vite 6, Pinia |
| Styling | Tailwind CSS 3 |
| Icons | Lucide Vue Next |
| Native bridge | WebView2 plus JSON messages |
| Persistence | Microsoft.Data.Sqlite |
| Windows security | `System.Security.AccessControl` and NTFS ACL APIs |
| Ransomware heuristics | `FileSystemWatcher` and process context inspection |
| Updates | `HttpClient`, SHA-256, semantic version parsing |
| Installer | Inno Setup 6 |
| Tests | xUnit, Microsoft.NET.Test.Sdk |

## Data and Storage

The default application database is:

```text
%LOCALAPPDATA%\SecApper\FolderLocker\locker.db
```

It stores registered folders, password/PIN credentials, original ACL backups, protection policies, security events, operation journal entries, setup state, and application settings.

Additional locations include:

```text
%LOCALAPPDATA%\SecApper\FolderLocker\logs\
%LOCALAPPDATA%\SecApper\FolderLocker\updates\
%LOCALAPPDATA%\SecApper\FolderLocker\pending_command.txt
%CommonProgramData%\SecApper\FolderLocker\icons\
```

The database service can migrate legacy data from:

```text
%CommonProgramData%\SecApper\FolderLocker\locker.db
```

`SecApper` does not require cloud telemetry or a remote account. Folder names and security events remain in local storage.

## Prerequisites

- Windows 10 or Windows 11 x64
- NTFS-formatted target folders
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) with Windows desktop development support
- Node.js for editing or rebuilding the Vue frontend
- Microsoft Edge WebView2 Runtime
- Inno Setup 6 for installer builds

## Build and Run

### Restore and build the full solution

```powershell
dotnet restore SecApperFolderLocker.sln
dotnet build SecApperFolderLocker.sln -c Release
```

### Build the Vue frontend

```powershell
npm install
npm run build
```

The frontend build writes to:

```text
src\SecApper.FolderLocker\wwwroot\
```

### Run tests

```powershell
dotnet test SecApperFolderLocker.sln -c Release
```

The test project contains 50 xUnit test methods across:

- Master PIN behavior
- Password and ACL security
- Folder path validation
- Folder icon and desktop integration
- Database CRUD and migration
- Lock/unlock and auto-lock behavior
- Explorer integration
- Recovery journal behavior
- Threat scoring
- Ransomware folder monitoring and alert cooldown
- Update manifest and SHA-256 verification

### Run a completed build

From the repository root:

```bat
run.bat
```

`run.bat` looks for a published executable or a matching Debug/Release build output and starts it.

## Publishing

### Publish the desktop application

```powershell
dotnet publish src\SecApper.FolderLocker\SecApper.FolderLocker.csproj `
  -c Release -r win-x64 --self-contained true -o publish
```

The application project is configured as a self-contained Windows executable with `RuntimeIdentifier=win-x64` and `SelfContained=true`.

Publish the updater too if creating an update package:

```powershell
dotnet publish src\SecApper.Updater\SecApper.Updater.csproj `
  -c Release -r win-x64 --self-contained true -o publish
```

### Build the installer

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\SecApperFolderLocker.iss
```

The installer script outputs:

```text
installer\output\SecApperFolderLockerSetup_v1.1.0.exe
```

The installer can create a desktop icon, Explorer context-menu entries, and Start With Windows registration. It requires an uninstall confirmation when a database exists.

## Usage

1. Start SecApper and complete the first-run setup.
2. Configure a Master PIN or use a folder-specific password.
3. Open **Folder Locker**, browse to an NTFS folder, and confirm the protection.
4. Use **Protected Folders** or a locked folder's Explorer context menu to unlock it.
5. Double-clicking a locked folder in Explorer opens the SecApper unlock prompt.
6. Closing the tracked Explorer window automatically re-locks the folder.
7. Use **Panic Lock** or the tray menu to immediately lock all protected folders.
8. Use **Recovery** when a folder state differs from the physical ACL state.
9. Use **Updates** to check, download, verify, and install a newer release.

## Security Considerations

- Folder protection is enforced by Windows NTFS ACLs; it is not a hide-only or rename-only feature.
- Locking does not move or delete files.
- Administrator-level tools may still be able to change filesystem permissions or recover data if the Windows account has sufficient OS-level privileges.
- The built-in protection is intended for local access control and ransomware friction, not as a substitute for full disk encryption or enterprise endpoint security.
- Password and PIN hashes are derived using PBKDF2-SHA256 and local random salts.
- Update package verification uses SHA-256 integrity checking. It does not provide a separate public-key signature verification mechanism.
- Core folder, password, recovery, and monitoring operations work offline.

## Release Configuration

Update these locations together when changing the application version:

- `src/SecApper.FolderLocker/SecApper.FolderLocker.csproj`
- `src/SecApper.Security/SecApper.Security.csproj`
- `src/SecApper.Updater/SecApper.Updater.csproj`
- `installer/SecApperFolderLocker.iss`
- `latest.json`

The updater compares semantic versions, checks a SHA-256 checksum, and downloads the package URL declared by the manifest.

See [UPDATE_RELEASE_GUIDE.md](../UPDATE_RELEASE_GUIDE.md) for the release workflow.

## License

Copyright © 2026 SecApper. All rights reserved.

This project is protected by a proprietary commercial cybersecurity software license.
