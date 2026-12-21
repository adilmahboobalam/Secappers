# Secapper for Android (Phase 5)

The phone app: the same account, the same encryption and the same vault as the Windows app. It is
a [Capacitor](https://capacitorjs.com) app: a Vue 3 web app inside an Android project that is
built in Android Studio.

| What | Where |
|---|---|
| Screens (Vue 3 + Tailwind, desktop colours) | `src/` |
| Encryption, shared with the desktop format | [`packages/crypto`](../packages/crypto) |
| Cloud client: sign-in, keys, files, versions, realtime, activity and insights | [`packages/cloud`](../packages/cloud) |
| File organiser model | [`packages/organiser`](../packages/organiser) |
| Android Studio project | `android/` |

## What it does

- Sign in or create an account; set up the vault and save the recovery key. Unlock with the
  passphrase, or with the fingerprint or the phone's PIN. Recover with the recovery key.
- Browse folders, take a photo, upload photos, videos and files. Everything is encrypted on the
  phone first (AES-256-GCM in 4 MB chunks); the server only sees ciphertext.
- Open photos, videos, audio and text inside the app. Open other files with another app, or save
  a decrypted copy to `Documents/Secapper`.
- Version history: see who changed a file and when, open an old version, restore it.
- Keep files offline. They stay encrypted on the phone and open without a connection.
- Trash: restore, or delete for good (files are removed after 30 days anyway).
- Changes from the PC appear at once (realtime channel); the list also refreshes when the app
  comes back to the screen.
- Security: the vault locks when the app leaves the screen (right away, or after 1, 5 or 15
  minutes); screenshots and screen recording are blocked; the app is blank in the recent-apps list;
  app data is excluded from Android backups. **Panic Lock** your PC from the phone (Settings, Your
  devices), and a Panic Lock sent to the phone locks it and turns fingerprint unlock off.
- Tabs: Vault, Activity, Insights, Settings. Offline files and Trash open from Settings.
- Activity: everything that happened on the account, from every device, with a filter and CSV
  export. Security alerts (unusual activity, a new device, ransomware stopped on the PC) appear at
  the top and as a message at once; "This wasn't me" signs that device out. When the account looks
  at risk, the phone locks and asks for the passphrase (fingerprint unlock turns off).
- Insights: security score with advice, storage report (duplicates, largest, unused files, when
  space runs out), and the file organiser, which reads names on the phone and suggests folders;
  nothing moves until you accept. Each smart feature can be turned off.

## Run it in a browser (quickest)

```powershell
cd server; npm run dev:local          # API on http://localhost:8080
cd mobile; npm install; npm run dev   # app on http://localhost:5174
```

Use a phone-sized window (browser developer tools, device toolbar). Fingerprint unlock, the
share sheet and screenshot blocking only work on a phone.

## Build and run on a phone

Needs Android Studio (or the Android SDK with platform 36 and JDK 17+).

```powershell
cd mobile
npm install
npm run android       # builds the web part, copies it into android/, opens Android Studio
```

In Android Studio press **Run** with a phone connected (USB debugging on) or an emulator.

The phone must reach the API. For the local development server on your PC, start it with the
address the phone uses, so file links point there:

```powershell
cd server
$env:PUBLIC_URL = "http://192.168.1.20:8080"   # your PC's Wi-Fi address; http://10.0.2.2:8080 for the emulator
npm run dev:local
```

Then, on the app's sign-in screen, tap **Server › Change** and enter the same address. Allow port
8080 through Windows Firewall if the phone cannot connect.

Development builds may use plain `http` for this. For a release build, which allows only `https`:

```powershell
$env:SECAPPER_RELEASE = "1"; npm run sync
```

Build-time settings (in `mobile/.env.local`, not committed):

```text
VITE_SECAPPER_API_URL=https://api.example.com   # default server for new installs
VITE_FIREBASE_API_KEY=...                       # Firebase sign-in; without it, development sign-in
```

## Not done yet

- **Push notifications (Firebase Cloud Messaging)** need the Firebase project
  (`google-services.json`); they come with the Azure/Firebase deployment. Until then the phone
  hears about changes while the app is open, and catches up when it is opened.
- **Fingerprint unlock is a gate, not a cryptographic binding.** The vault key is stored with a
  key from the Android Keystore (`@aparajita/capacitor-secure-storage`), and the app shows the
  fingerprint prompt before reading it. A Keystore key that itself requires the fingerprint would
  be stronger; noted for Phase 7 (hardening).
- Large files are decrypted in memory to be opened (fine for photos and documents; videos of
  several hundred MB may be slow on older phones).
