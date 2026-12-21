# Secapper 2.0: deployment and release guide

How to put Secapper online and build the files users install: the API server, the Windows
installer and the signed Android APK. Everything below that needs a key or an account is
optional during development: without it the apps fall back to the local development server
(`npm run dev:local`), development sign-in and local file storage.

Never commit a key, a password, `google-services.json`, a keystore or a `.pem` file. `.gitignore`
already excludes `*.pem`, `.env` files and `mobile/.env.local`.

## Contents

1. [What you need](#1-what-you-need)
2. [Cloud services](#2-cloud-services)
3. [Deploy the API server](#3-deploy-the-api-server)
4. [Deploy the AI service (optional)](#4-deploy-the-ai-service-optional)
5. [Point the apps at the server](#5-point-the-apps-at-the-server)
6. [Sign in with Google](#6-sign-in-with-google)
7. [Update signing key](#7-update-signing-key)
8. [Build the Windows installer](#8-build-the-windows-installer)
9. [Build the signed Android APK](#9-build-the-signed-android-apk)
10. [Publish an update](#10-publish-an-update)
11. [Release checklist](#11-release-checklist)

## 1. What you need

| For | Tool |
|---|---|
| Server, phone web part, tools | Node.js 22 or later |
| Desktop app | .NET 8 SDK, Windows 10 or 11 |
| Installer | Inno Setup 6 (`ISCC.exe`) |
| APK | Android Studio (Android SDK platform 36, JDK 17 or later) |
| AI service | Python 3.11 or later |
| Hosting | Firebase project, MongoDB Atlas cluster, Azure Storage account, Azure App Service (or any Node host with HTTPS) |

## 2. Cloud services

### Firebase (accounts)

1. Create a Firebase project. In **Authentication › Sign-in method**, turn on **Email/Password**.
   Turn on **Google** too if you want Google sign-in (section 6).
2. Two-step sign-in with an authenticator app needs **Identity Platform**: in Google Cloud for the
   same project, upgrade Authentication to Identity Platform and turn on **Multi-factor
   authentication › TOTP**.
3. **Project settings › General**: note the **Web API key** (the apps use it) and the project ID.
4. **Project settings › Service accounts › Generate new private key**: a JSON file for the server.
   Keep it secret.
5. **Authentication › Templates**: set the sender name and the action URL for email verification
   and password reset if you want your own domain.

### MongoDB Atlas (database)

1. Create a cluster (M0 is enough for the demo; transactions need a replica set, which every Atlas
   cluster is).
2. Create a database user with read and write on database `secapper`.
3. **Network access**: allow the App Service's outbound addresses (or 0.0.0.0/0 for a demo only).
4. Copy the `mongodb+srv://` connection string.

### Azure Storage (encrypted files)

1. Create a Storage account (StorageV2, locally redundant is enough). Keep **Allow blob public
   access** off.
2. Create a container named `vault` (private).
3. Note the account name and an access key.
4. **Resource sharing (CORS)** for Blob service, needed by the phone which uploads straight to
   storage: allowed origins `https://localhost` and `capacitor://localhost`, methods GET, PUT,
   HEAD, OPTIONS, allowed headers `*`, exposed headers `ETag`.

## 3. Deploy the API server

The server reads its settings from environment variables (see `server/src/config.ts`). In
production it refuses to start with development sign-in or local storage.

| Variable | Value |
|---|---|
| `NODE_ENV` | `production` |
| `PORT` | set by the host (App Service sets it) |
| `PUBLIC_URL` | the server's HTTPS address, e.g. `https://api.secapper.app` |
| `MONGODB_URI` | the Atlas connection string |
| `MONGODB_DB` | `secapper` |
| `AUTH_MODE` | `firebase` |
| `FIREBASE_PROJECT_ID` | the Firebase project ID |
| `FIREBASE_SERVICE_ACCOUNT_JSON` | the whole service-account JSON, on one line |
| `STORAGE_MODE` | `azure` |
| `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_KEY` | from the Storage account |
| `AZURE_STORAGE_CONTAINER` | `vault` |
| `CORS_ORIGINS` | leave empty unless a web front end calls the API |
| `AI_SERVICE_URL`, `AI_SERVICE_TOKEN` | optional, section 4 |
| `LATEST_APP_VERSION` | `2.0.0` (shown in the security score) |
| `DEFAULT_QUOTA_BYTES` | optional, default 1 GiB per account |

Build and start:

```powershell
cd server
npm ci
npm run build
npm start
```

On Azure App Service (Linux, Node 22): deploy the `server` folder (for example with
`az webapp up` or a GitHub Actions workflow), set the variables above under **Configuration**,
set the startup command to `npm start`, and turn on **HTTPS only**. The health check path is
`/v1/health`.

Check it: `https://<your server>/v1/health` answers `{"status":"ok", ...}` with `"authMode":"firebase"`.

The server runs two hourly jobs itself: it empties trash older than 30 days and removes the data
of accounts deleted by their owners (FR-ACC-06).

## 4. Deploy the AI service (optional)

Without it the server uses built-in rules for unusual activity. With it, each account gets its own
Isolation Forest model (see `ai/README.md`).

```powershell
cd ai
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
$env:AI_SERVICE_TOKEN = '<a long random value>'
.venv\Scripts\python -m uvicorn secapper_ai.app:app --host 0.0.0.0 --port 8000
```

Host it where only the API server can reach it (a second App Service with access restrictions,
or a container), and set `AI_SERVICE_URL` and the same `AI_SERVICE_TOKEN` on the API server.

## 5. Point the apps at the server

### Windows

The desktop app reads environment variables first, then
`%LOCALAPPDATA%\SecApper\Cloud\settings.json`:

```json
{
  "apiUrl": "https://api.secapper.app",
  "firebaseApiKey": "<Firebase Web API key>",
  "googleClientId": "<Desktop OAuth client ID, section 6>",
  "googleClientSecret": "<that client's secret>"
}
```

Environment variable equivalents: `SECAPPER_API_URL`, `SECAPPER_FIREBASE_API_KEY`,
`SECAPPER_GOOGLE_CLIENT_ID`, `SECAPPER_GOOGLE_CLIENT_SECRET`. To ship these with the installer,
add the file to `installer/SecApperFolderLocker.iss` so it is copied to that folder on install.

### Android

Build-time settings in `mobile/.env.local`:

```text
VITE_SECAPPER_API_URL=https://api.secapper.app
VITE_FIREBASE_API_KEY=<Firebase Web API key>
VITE_GOOGLE_WEB_CLIENT_ID=<Web OAuth client ID, section 6>
```

Users can still change the server on the sign-in screen (**Server › Change**).

## 6. Sign in with Google

Optional (FR-ACC-02). The button appears only when the keys below are set; until then both apps
offer email and password only.

1. Firebase **Authentication › Sign-in method › Google**: turn it on. Firebase creates a
   **Web client** OAuth ID in the same Google Cloud project; copy it (shown under *Web SDK
   configuration*).
2. Google Cloud **APIs & Services › Credentials**:
   - **Create credentials › OAuth client ID › Desktop app**, named *Secapper Windows*. Its ID and
     secret go in the desktop `settings.json` (section 5). Google treats a desktop app's secret
     as public; the app uses PKCE and a one-time `127.0.0.1` port (RFC 8252).
   - **Create credentials › OAuth client ID › Android**, package `app.secapper.mobile`, with the
     SHA-1 of your release key (section 9: `keytool -list -v -keystore secapper-release.jks`).
     Add the debug key's SHA-1 too if you test debug builds.
   - In Firebase **Authentication › Settings › Authorised domains**, `localhost` must be listed
     (it is by default).
3. Android needs the native sign-in plugin, because Google does not allow its sign-in page inside
   an app's web view. Install a version of `@capgo/capacitor-social-login` that supports
   Capacitor 8, then sync:

   ```powershell
   cd mobile
   npm install @capgo/capacitor-social-login
   npx cap sync android
   ```

   `mobile/src/lib/google.ts` already calls it; the button shows once the plugin and
   `VITE_GOOGLE_WEB_CLIENT_ID` are both there.
4. Test: sign in with a Google account on both apps, then turn on two-step sign-in and sign in
   with Google again: it asks for the code.

## 7. Update signing key

The desktop app only installs updates whose manifest (`latest.json`) is signed by the release key
(FR-DSK-02). Make the key once and keep the private half off the repository, backed up:

```powershell
node tools/release/update-signing.mjs keygen D:\SecapperKeys
```

It writes `D:\SecapperKeys\update-signing-private.pem` and prints a public key. Paste the public
key into `src/SecApper.Security/Updates/UpdateSigning.cs`:

```csharp
public const string EmbeddedPublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...";
```

From that build on, the app refuses unsigned or changed manifests, and an installer whose SHA-256
differs from the signed one. Builds with an empty key (development) accept unsigned manifests.

## 8. Build the Windows installer

1. Set the version (2.0.0 for this release) in `src/SecApper.FolderLocker/SecApper.FolderLocker.csproj`
   and in `installer/SecApperFolderLocker.iss` (`MyAppVersion`).
2. Build the screens and publish the app and the updater:

   ```powershell
   npm ci
   npm run build
   dotnet publish src\SecApper.FolderLocker\SecApper.FolderLocker.csproj -c Release -r win-x64 --self-contained true -o publish
   dotnet publish src\SecApper.Updater\SecApper.Updater.csproj -c Release -r win-x64 --self-contained true -o publish
   ```

3. Compile the installer:

   ```powershell
   & "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\SecApperFolderLocker.iss
   ```

   Output: `installer\output\SecApperFolderLockerSetup_v2.0.0.exe`.
4. Optional: sign the installer and the executables with a code-signing certificate
   (`signtool sign /fd SHA256 /tr <timestamp URL> /td SHA256 ...`), so Windows SmartScreen shows
   your name. Without it, users see "Windows protected your PC" and choose **More info › Run
   anyway**.

## 9. Build the signed Android APK

1. Set the version in `mobile/android/app/build.gradle`: `versionCode 2` (raise it by one for
   every release) and `versionName "2.0.0"`.
2. Make the release key once (keep it and its passwords safe: every future update must be signed
   with the same key):

   ```powershell
   keytool -genkeypair -v -keystore D:\SecapperKeys\secapper-release.jks -alias secapper -keyalg RSA -keysize 4096 -validity 10000
   ```

3. Build the web part for release (HTTPS only, no plain `http`) and copy it into the Android
   project:

   ```powershell
   cd mobile
   npm ci
   $env:SECAPPER_RELEASE = "1"; npm run sync
   ```

4. Build and sign. Either in Android Studio: **Build › Generate Signed App Bundle / APK › APK**,
   choose the keystore and alias, build variant **release**. Or from the command line, with the
   signing settings passed in (nothing written to files in the repository):

   ```powershell
   cd android
   .\gradlew assembleRelease `
     "-Pandroid.injected.signing.store.file=D:\SecapperKeys\secapper-release.jks" `
     "-Pandroid.injected.signing.store.password=<store password>" `
     "-Pandroid.injected.signing.key.alias=secapper" `
     "-Pandroid.injected.signing.key.password=<key password>"
   ```

   Output: `mobile\android\app\build\outputs\apk\release\app-release.apk`.
5. Check the signature, then install it on a phone:

   ```powershell
   & "$env:LOCALAPPDATA\Android\Sdk\build-tools\36.0.0\apksigner.bat" verify --print-certs app\build\outputs\apk\release\app-release.apk
   adb install -r app\build\outputs\apk\release\app-release.apk
   ```

6. On the phone, check: sign-in, unlock with fingerprint, upload, a locked folder, that a
   screenshot is refused, and that the app shows a blank card in the recent-apps list.

For Google Play, build an App Bundle instead (`.\gradlew bundleRelease`) and use Play App
Signing.

## 10. Publish an update

1. Upload the new installer where users can download it over HTTPS (for example a GitHub
   Release).
2. Edit `latest.json`: `version`, `releaseDate`, `downloadUrl`, `releaseNotes`, `mandatory`,
   `minSupportedVersion`.
3. Sign it, which also fills in the installer's SHA-256:

   ```powershell
   node tools/release/update-signing.mjs sign latest.json D:\SecapperKeys\update-signing-private.pem installer\output\SecApperFolderLockerSetup_v2.0.0.exe
   node tools/release/update-signing.mjs verify latest.json <public key>
   ```

4. Publish `latest.json` at the manifest address the app uses (Settings › Updates).

Any edit to `latest.json` after signing breaks the signature: sign again after every change.

## 11. Release checklist

- [ ] All tests pass: `npm test` in `server`, `packages/crypto`, `packages/cloud` (live tests with
      `SECAPPER_TEST_API_URL`), `dotnet test` for the solution, `pytest` in `ai`.
- [ ] Versions are 2.0.0 everywhere (csproj files, `package.json`, `installer/*.iss`,
      `build.gradle`, `latest.json`).
- [ ] Server `/v1/health` is up on HTTPS; sign-up, email verification and password reset emails
      arrive.
- [ ] `UpdateSigning.EmbeddedPublicKey` is set and `latest.json` is signed.
- [ ] Installer built and tested on a clean Windows 10 and Windows 11.
- [ ] APK signed with the release key, `apksigner verify` passes, tested on a phone.
- [ ] Google sign-in tested on both apps (if turned on).
- [ ] Dependency upgrades reviewed (mongodb, zod and firebase-admin on the server; SQLite on the
      desktop: see `docs/testing/security-review.md`).
- [ ] Keys and keystores backed up somewhere other than the development PC.
