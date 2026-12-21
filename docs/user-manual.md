# Secapper 2.0 User Manual

This manual explains how to use Secapper on a Windows PC and on an Android phone. It is written for everyday users. Button and screen names are shown in quotation marks exactly as they appear in the app.

## Contents

1. [About Secapper](#1-about-secapper)
2. [Installing Secapper](#2-installing-secapper)
3. [Your account](#3-your-account)
4. [The Cloud Vault on your PC](#4-the-cloud-vault-on-your-pc)
5. [Locked folders in the vault](#5-locked-folders-in-the-vault)
6. [The Android app](#6-the-android-app)
7. [Locking folders on Windows](#7-locking-folders-on-windows)
8. [Ransomware protection](#8-ransomware-protection)
9. [Insights](#9-insights)
10. [Troubleshooting and FAQ](#10-troubleshooting-and-faq)

---

## 1. About Secapper

Secapper keeps your files safe in three ways:

- **Cloud Vault.** Your files are encrypted on your PC or phone before they are uploaded. They sync between all your devices.
- **Folder locking.** On Windows, you can lock ordinary folders on your PC so that other users and programs cannot open them. You can also put a separate password on folders inside the vault.
- **Smart security.** The PC watches for ransomware. Secapper warns you about unusual activity on your account and suggests ways to improve your security.

### Two secrets, not one

Secapper uses two different secrets. Keep them apart.

| Secret | What it does | If you forget it |
|---|---|---|
| **Account password** | Signs you in to your Secapper account. | Use "Forgot password?" to reset it by email. Your files are not affected. |
| **Vault passphrase** | Encrypts and opens your files. It never leaves your devices. | Use your recovery key. Secapper cannot reset it for you. |

### The recovery key

When you create your vault, Secapper shows you a **recovery key**. It is the only way back into your vault if you forget your vault passphrase. It can also open a locked folder whose password you have forgotten.

- The recovery key is shown **only once**. Write it on paper or keep it in a password manager.
- To make a new recovery key, see [Make a new recovery key](#make-a-new-recovery-key). The old key stops working at once.

### Nobody else can read your files

Your files, and the names of your files and folders, are encrypted on your device. The Secapper server only stores encrypted data. Nobody, including the server and the people who run it, can read your files without your vault passphrase or your recovery key.

This also means that if you lose **both** your passphrase and your recovery key, your files cannot be recovered by anyone.

---

## 2. Installing Secapper

### Windows (10 or 11)

1. Run the installer, for example `SecApperFolderLockerSetup_v2.0.0.exe`.
2. Choose the options you want:
   - "Add 'Lock with SecApper' and 'Unlock' to Windows Explorer context menu"
   - "Start SecApper automatically with Windows"
   - A desktop icon.
3. Finish the installer. SecApper opens.
4. The first time, a setup wizard asks for your display name, a security level and an optional **Master PIN**. You can skip the wizard and change these later in "Settings".

You can use folder locking and ransomware protection without an account. You need an account only for the Cloud Vault and Insights.

The PC connects to the Secapper server that was set up with your copy of the app. You do not need to enter a server address on the PC.

### Android

The Android app is installed from an APK file (it is not in the Play Store).

1. Copy the APK file to your phone, or download it from the link you were given.
2. Open the file. Android may say that installing from this source is not allowed.
3. Tap "Settings" in that message and turn on "Allow from this source" for the app you used to open the file (for example your browser or file manager).
4. Go back and tap "Install".
5. Open Secapper.

### Choosing the server on the phone

The phone must know where the Secapper server is.

1. On the sign-in screen, tap the "Server" line at the bottom. It shows the current address.
2. Tap "Change".
3. Type the server address, for example `https://api.secapper.app`.
   - For a server running on your own PC, use the PC's Wi-Fi address, for example `http://192.168.1.20:8080`.
4. Tap "Save server".

Changing the server signs you out on the phone and removes files kept offline.

---

## 3. Your account

On the PC, account screens are in "Cloud Vault" in the left menu. On the phone, they are the first screens you see.

### Create an account

1. On the PC, open "Cloud Vault" and click "New here? Create an account". On the phone, tap "New here? Create an account".
2. Enter your "Email" and an "Account password" (at least 8 characters).
3. Click "Create account".
4. If your copy uses real email, you see "We sent a verification link to ...". Open the link in the email, then sign in.

### Sign in

1. Enter your "Email" and "Account password".
2. Click "Sign in".
3. If two-step sign-in is on, enter the 6-digit code from your authenticator app and click "Verify".

**Development server.** If the app says "Development server: any email signs in, the password is not checked", it is connected to a test server. Do not store real files there. Email verification and "Forgot password?" are not available on a test server.

### Forgot your account password

1. On the sign-in screen, type your email.
2. Click "Forgot password?".
3. Open the link in the email and choose a new password.

Resetting the account password does not change your vault passphrase or your files.

### Continue with Google

The "Continue with Google" button appears only when your copy of Secapper is set up for Google sign-in. If you do not see it, use email and password.

- On the PC, your browser opens. Sign in with Google there, then come back to Secapper.
- On the phone, choose your Google account in the window that opens.

### Two-step sign-in

Two-step sign-in adds a code from an authenticator app (for example Google Authenticator, Microsoft Authenticator or Authy) to every new sign-in.

To turn it on, on the PC:

1. Open "Insights", then the "Security" tab.
2. Next to "Two-step sign-in is off", click "Turn on".
3. In your authenticator app, add an account and choose "enter a setup key". Type the key that Secapper shows.
4. Enter the code the app shows and click "Turn on".

To turn it on, on the phone:

1. Open "Settings" and tap "Two-step sign-in".
2. Tap "Open in authenticator app", or type the setup key into the app.
3. Enter the "Code from the app" and tap "Turn on".

To turn it off, click or tap "Turn off", enter your "Account password" and a current code, then confirm with "Turn off".

### Sign out

- **PC:** in "Cloud Vault", click "Sign out". Your Vault folder stays on the PC.
- **Phone:** in "Settings", tap "Sign out of this phone". Files kept offline are removed from the phone. Your cloud files stay.

### Delete your account

Deleting your account cannot be undone.

1. **PC:** open "Insights" > "Security" and click "Delete account…". **Phone:** open "Settings" and tap "Delete account".
2. Read the list of what will happen.
3. Confirm with your account password (or with Google, if you use Google sign-in). If two-step sign-in is on, also enter a code.
4. Type `DELETE` in the box and click "Delete my account".

What happens:

- You are signed out on every PC and phone at once. The account cannot be used again.
- All encrypted files, versions, the trash, devices and activity history are deleted from the server **within 30 days**.
- Files already on your PCs (your Vault folder and backed-up folders) **stay on those PCs**.
- Files kept offline on the phone are removed. Save anything you want to keep first.

---

## 4. The Cloud Vault on your PC

Open "Cloud Vault" from the left menu.

### Set up your vault

The first time you sign in, you create your vault.

1. Under "Choose your vault passphrase", type a "Vault passphrase" of at least 10 characters. A few random words work well. Use something different from your account password.
2. Type it again in "Type it again".
3. Click "Create vault".
4. The "Save your recovery key" screen appears. Click "Copy" or "Print", or write the key down.
5. Tick "I have saved my recovery key somewhere safe".
6. Type the two groups of the key that Secapper asks for (for example "Group 3" and "Group 9"). This checks you really have the key. Capitals and dashes do not matter.
7. Click "Open my vault".

Your passphrase must have at least 10 characters, and very common passphrases such as "password123" are refused.

### Unlock and lock the vault

To unlock:

1. Enter your "Vault passphrase" under "Unlock your vault".
2. Optional: tick "Keep the vault unlocked on this PC (protected by your Windows account)". You will not need the passphrase on this PC again until you lock the vault.
3. Click "Unlock".

To lock, click "Lock vault" at the top of the page. Sync stops until you unlock again.

The vault also locks itself when the app has not been used for a while. Choose the time in "Lock after" at the bottom of the sync card: 1, 5, 15 (the default) or 30 minutes, 1 hour or 2 hours. It does not lock itself if you chose "Keep the vault unlocked on this PC".

### Change your passphrase

Click "Change passphrase" at the top of the Cloud Vault page. Type your current passphrase, then the new one twice, and click to save. Your files are not encrypted again, and your recovery key keeps working. Your other devices ask for the new passphrase the next time they unlock.

### Upload files

1. Open the folder you want.
2. Click "Upload files" and choose one or more files.
3. A bar shows "Encrypting and uploading ...". When it finishes you see "Uploaded".

Files can be up to 2 GB each. If the connection drops, each piece is tried again a few times before the upload stops.

To pause all uploads and downloads, click "Pause transfers". They continue from where they stopped when you click "Resume transfers".

### Find files

Above the list:

- **Search this folder**: type part of a name.
- **Type**: show only folders, documents, images, videos, audio, archives or other files.
- **Sort**: by name, date modified or size, ascending or descending. Folders always stay at the top.

### Folders

- To create a folder, click "New folder" and type a "Folder name".
- To open a folder, click its name.
- To go back, click a folder name in the path at the top (it starts with "Vault").

### Rename, download and delete

Each item has small buttons on the right. Hover over a button to see its name.

- "Rename": type the new name.
- "Download": choose where to save the file. It is decrypted on your PC.
- "Move to trash": the item goes to the trash and "can be restored for 30 days".

### Move files

Click the "Move to…" button on a file or folder, open the folder you want, and click "Move here". You can also move them inside your **Vault folder** in File Explorer (see below). The move is copied to the cloud and your other devices. Files are not uploaded again.

Items cannot be moved into or out of a locked folder. See [Locked folders in the vault](#5-locked-folders-in-the-vault).

### Versions and restore

Secapper keeps the last 10 versions of a file, and every version from the last 30 days.

1. Click the "Versions" button of a file.
2. The list shows each version with its date, size and the device that made it. The newest is marked "Current".
3. Click "Restore" next to the version you want. It becomes the newest version. Your other devices get it on their next sync.

### Trash

1. Click "Trash".
2. To bring an item back, click "Restore".
3. To delete an item for good, click "Delete forever" and confirm. This cannot be undone.
4. Click "Back to vault" to return.

Deleted items stay in the trash for 30 days, then they are removed.

### The Vault folder

When your vault is unlocked, the PC keeps a folder called **Secapper Vault** in your user folder (for example `C:\Users\<you>\Secapper Vault`). Files you add, change or delete there sync to the cloud and to your other devices.

The box at the top of the Cloud Vault page shows the sync state:

| Label | Meaning |
|---|---|
| "Up to date" | Everything is synced. |
| "Syncing…" | Files are being uploaded or downloaded. |
| "Sync paused" | You or Secapper paused sync. |
| "Offline" | No connection. Changes are kept and sync resumes by itself. |
| "Sync problem" | Something could not sync. Open "... item(s) could not sync" to see which files and why. |
| "Vault locked" | Unlock the vault to sync. |

Buttons in this box:

- "Open folder" opens the Vault folder in File Explorer.
- "Sync now" checks for changes straight away.
- "Pause" stops sync. "Resume" starts it again.

A Wi-Fi icon shows whether live updates are on. When they are off, Secapper checks once a minute.

When a file is deleted on another device, the PC copy goes to the **Recycle Bin**, not straight away for good. If many files are deleted at once, Secapper pauses sync so nothing is lost. If you meant to delete them, click "Resume". If not, restore them first.

### Back up other folders

You can back up any folder on your PC, such as a protected folder. Backups are encrypted and kept in "PC Backups" in your vault, with version history.

1. Under "Backed-up folders", click "Back up a folder".
2. Pick a protected folder from the list, or click "Choose another folder…".
3. You see "Backup turned on".

To stop a backup, click the X next to the folder and confirm. The copy in the cloud stays. If a backed-up folder is locked or missing, it shows "(waiting: locked or not found)".

### Conflicts

If the same file is changed on two devices before they sync, Secapper keeps both. The PC's copy is renamed, for example `report (conflicted copy — DESKTOP-1, 2027-03-02).docx`, and both copies are uploaded. Open both, keep the one you want and delete the other.

### Make a new recovery key

Do this if your recovery key may be lost or seen by someone.

1. Open any locked folders first.
2. Click "New recovery key" at the top of the Cloud Vault page and confirm.
3. Save the new key as you did at setup. The old key stops working.

On the phone, tap "Settings" > "New recovery key".

---

## 5. Locked folders in the vault

A locked folder has its own password, on top of your vault passphrase. Everything inside is encrypted again with the folder's own key. The password works on all your devices.

### Lock a folder

1. Click the "Lock with a password" button next to a folder.
2. Enter a "New folder password" (at least 8 characters) and type it again.
3. Click "Lock folder".

The folder now shows a small lock. Its contents leave the Vault folder on your PCs.

### Open and close a locked folder

1. Click the locked folder.
2. Enter the "Folder password" and click "Open".

The folder stays open on this device for **5 minutes after you last use it**, then closes by itself. To close it sooner, click "Close <folder name>" at the top (on the phone, tap "Close").

Items inside a closed locked folder show "Open the folder to see it".

### Wrong passwords

After 5 wrong passwords, Secapper makes you wait before the next try, for example "Too many wrong passwords. Try again in 30 seconds." The wait doubles after each further mistake, up to 15 minutes. Wrong attempts are recorded in your activity log.

### Forgot the folder password

1. Click the folder, then "Forgot it? Use your recovery key".
2. Enter your "Recovery key" and a "New folder password".
3. Click "Save password". The folder opens.

### Change the password

1. Open the folder first.
2. Click "Change folder password".
3. Enter the new password twice and click "Save password".

### Remove the lock

1. Open the folder first.
2. Click "Remove the lock" and confirm.
3. The folder becomes an ordinary vault folder again and returns to the Vault folder on your PCs.

### Rules for locked folders

- You cannot lock a folder that is inside a locked folder ("This folder is inside a locked folder already.").
- Items cannot be moved into or out of a locked folder. Download and upload them instead.
- While a locked folder is closed, its files are not kept on your PCs. They are kept only in the cloud, encrypted.

---

## 6. The Android app

### Set up and unlock

The first time, you create or enter your vault passphrase:

- **New vault:** follow "Create your vault passphrase", tap "Create vault", then save your recovery key ("Copy" or "Save or share"), type the two groups of it that are asked for, tick the box and tap "Open my vault".
- **Existing vault:** enter your "Vault passphrase" and tap "Unlock".

To use your fingerprint next time, tick "Use fingerprint next time" before you tap "Unlock". After that, tap "Unlock with fingerprint" on the lock screen. You can also turn this on or off in "Settings" ("Fingerprint unlock").

If you forget your passphrase, tap "Forgot your passphrase?", enter your recovery key and a new passphrase, and tap "Recover my vault".

### The main screens

The bottom bar has four tabs: "Vault", "Activity", "Insights" and "Settings". The top bar shows "Live" when connected and "Offline" when not. The lock button locks the vault at once.

### Browse and add files

- Tap a folder to open it. Tap a name in the path at the top to go back.
- Tap the **+** button, then choose "Take a photo", "Photos and videos", "Files" or "New folder".
- Files are encrypted on the phone before they are uploaded. While uploads run, tap "Pause" to stop them for now and "Resume" to continue from where they stopped.
- Use "Search this folder" to find a file by name, and the sort button next to it to sort by name, date or size or show only one type of file.

### Share into Secapper

In another app (Photos, Files, WhatsApp and so on), tap Share and choose Secapper. Pick the folder that is open now or the Vault, and tap "Upload". If the vault is locked, the files wait until you unlock it.

### Open, share and save a file

1. Tap a file. It is downloaded and decrypted on the phone.
2. Images, videos, audio and text files show a preview.
3. Tap "Open with…" to open or share the file with another app.
4. Tap "Save to phone" to save a decrypted copy to your phone.

### More actions

Tap the three dots next to an item. You can choose "Open", "Keep offline", "Version history", "Lock with a password", "Rename", "Move to…" and "Move to trash". For a locked folder you also see "Change folder password" and "Remove the lock".

### Keep files offline

1. Tap the three dots next to a file and tap "Keep offline".
2. The file is saved on the phone, still encrypted. It opens only when the vault is unlocked.
3. To see these files, open "Settings" > "Kept offline on this phone".
4. To stop keeping a file offline, tap "Kept offline (tap to remove)", or the X in the offline list.

If the server cannot be reached, tap "Open offline files" to open your offline copies.

Two switches in "Settings" > "Your files" control offline copies:

- **"Update offline copies"**: when on, newer versions from your other devices replace your offline copies. When off, offline copies keep the version they have.
- **"Only on Wi-Fi"**: offline copies update only on Wi-Fi, to save mobile data. Files you upload or open still use mobile data.

### Trash on the phone

Open "Settings" > "Trash". Each item shows how many days are left. Tap the restore button to bring it back, or the bin button to delete it for good.

### Locked folders on the phone

Locked folders work as on the PC (see [section 5](#5-locked-folders-in-the-vault)). Tap a locked folder and enter its password. It closes after 5 minutes without use.

### Privacy on the phone

- Screenshots and screen recording are blocked while Secapper is open.
- "Lock when I leave the app" sets when the vault locks after you switch away: "Right away", "After 1 minute", "After 5 minutes" or "After 15 minutes".
- "Lock now" locks the vault at once.
- "Change vault passphrase" changes your passphrase without encrypting your files again. Type the new one twice. Your recovery key still works.
- "Pause transfers" in "Your files" stops uploads and downloads until you turn it off.

### Your devices and Panic Lock

"Settings" > "Your devices" lists every PC and phone signed in to your account, with its type, Secapper version, when it was last active and roughly where (the country). On the PC the same list is in "Insights" > security tab, under "Your devices".

Tap (or click) a device to rename it. To sign out another device, choose "Sign out" and confirm: it must sign in and open the vault again, and its files are not deleted.

If a device is lost or stolen, tap "Panic Lock" next to it and confirm. On that device:

- A PC locks all its protected folders and closes its vault.
- A phone closes its vault and turns off fingerprint unlock.

The device needs the vault passphrase to open again.

---

## 7. Locking folders on Windows

These features lock ordinary folders on your PC using Windows permissions. They work without a Secapper account.

### Set a Master PIN

The Master PIN can unlock any protected folder, even if you forget that folder's own password.

1. Open "Settings" > "Security".
2. Next to "Master Administrative PIN", click "Set Up PIN" (or "Change PIN").
3. Enter a PIN of 4 to 8 digits and click "Save PIN".

### Protect (lock) a folder

1. Click "Protect Folder" on the "Dashboard", "Folder Locker" or "Protected Folders" page.
2. Type the "Folder Path" or click "Browse".
3. By default the folder is "Secured with Master PIN". To use a separate password, click "Use a custom password instead →" and enter it twice (at least 4 characters).
4. Click "Protect Folder".

The folder is locked. Other users and programs cannot open it.

You can also right-click a folder in File Explorer and choose "SecApper Folder Locker", if you chose this option during installation.

### Unlock a folder

Do one of these:

- In SecApper, click "Unlock" on the folder card.
- In File Explorer, double-click the locked folder. A window "Unlock Protected Folder" opens. This needs "Windows Explorer Double-Click Interception" to be on in "Settings" > "Security".
- In File Explorer, right-click the folder and choose "Unlock with SecApper".

Enter your Master PIN or the folder password and click "Unlock" (or "Unlock Folder" in the pop-up window).

### Lock it again

Click "Lock" on the folder card, or use the tray menu (below).

### Manage protected folders

Open "Protected Folders". You can filter by "All", "Locked" and "Unlocked" and search by name or path. The menu of each folder card has "Unlock Folder" or "Lock Folder", "Open in Explorer", "Security Details" and "Remove Protection".

"Remove Protection" restores the normal Windows permissions. It asks for the password. The folder and its files are **not** deleted.

### Lock everything at once

- "Emergency Lock All" on the "Dashboard" locks every unlocked folder.
- In the system tray icon menu, "Lock All" locks every folder, and "Panic Lock" locks every folder and also closes the Cloud Vault.

### Tray, startup and updates

- **Tray.** When "Minimize to System Tray" is on, closing the window keeps SecApper running in the notification area. Folder protection and ransomware monitoring keep working. Right-click the tray icon for "Open SecApper", "Lock All", "Panic Lock" and "Exit".
- **Start with Windows.** Turn on "Start with Windows" in "Settings" > "General".
- **Updates.** Open "Updates" and click "Check for Updates". If a new version is ready, click "Update Now". Your locked folders, passwords and logs are kept. Automatic checks are set in "Settings" > "Updates".

### Security Events and Recovery

- "Security Events" lists every lock, unlock and alert on this PC. You can "Export CSV" or "Clear History".
- "Recovery" checks that your locked folders are still in the right state. Click "Run Recovery Check". If a problem is found, click "Repair Protection" or "Restore Access".

---

## 8. Ransomware protection

Ransomware is malware that scrambles your files and asks for money. Secapper watches for it on your PC.

### What it watches

Secapper watches your **unlocked protected folders**, and your synced **Vault folder** and backed-up folders, for signs of ransomware, such as many files changed or renamed in a few seconds, file extensions being changed, and mass deletion.

To turn monitoring on or off, open "Ransomware Protection" and click "Enable Monitoring" or "Pause Monitoring". You can also use the "Ransomware Monitoring" switch in "Settings" > "Ransomware".

### What happens when an attack is detected

- You see an alert in the app and a Windows notification.
- For a serious alert, **sync is paused**, so damaged files do not replace your good cloud copies.
- For a critical alert, **all unlocked protected folders are locked** at once.
- Your **other devices get an alert** ("Ransomware stopped"). Folder names and paths stay on the PC.

You can also click "Emergency Panic Lock" at any time to lock all folders.

### Restore files changed during the attack

After an alert, the "Ransomware Protection" page shows the panel "Restore files changed during the attack".

1. First remove the malware, for example with a full Microsoft Defender scan.
2. Look at the lists:
   - "file(s) to put back": files that changed. Each shows the version that will be restored.
   - "file(s) that appeared (to the Recycle Bin)": new files that appeared during the attack. These are moved to the Recycle Bin.
3. Click "Restore previous versions". Sync starts again when the restore is done.

If the alert was wrong, click "It was a false alarm". Nothing is restored and sync starts again.

Only files in your **Vault folder** and **backed-up folders** can be restored. Back up your protected folders (see [Back up other folders](#back-up-other-folders)) to make them restorable. Folders that are locked or missing are listed as "Not checked". Unlock them and open the page again.

### Test the protection safely

You can see the protection work without risk.

1. On "Ransomware Protection", find "Test the protection safely".
2. Click "Run attack simulation".

Secapper creates a test folder of 40 sample files and scrambles and renames them like ransomware would. Only that test folder is touched. Nothing is locked or paused, and the folder is deleted afterwards. The result shows how quickly the attack was caught and how many files were changed first.

---

## 9. Insights

On the PC, open "Insights" (you must be signed in with the vault unlocked). It has the tabs "Security", "Activity", "Storage", "Organise files" and "Smart features". On the phone, use the "Activity" and "Insights" tabs.

### Activity log

The activity log lists sign-ins, vault opens, uploads, downloads, deletions, restores, lock changes, wrong passwords, alerts and device changes, with time and device.

- Use the "Show only" list to choose one kind of activity, or "Everything".
- Click "Show older" to see more.
- Click "Export CSV" (on the phone, the export button) to save the log as a spreadsheet file.

The log is kept for one year. File names are not in the log.

### Alerts

Alerts appear at the top of "Security" on the PC and under "Needs your attention" on the phone. Kinds are "Unusual activity", "Ransomware stopped" and "New device". Each alert lists its reasons.

- Click "This was me" if you did it. Secapper learns that this is normal for you.
- Click "This wasn't me" if you did not. You may be asked to sign out the device it came from. Then change your account password.

If Secapper sees very unusual activity, it may ask you to enter your vault passphrase again on a device.

### Security score

The "Security" tab (PC) or "Security score" section (phone) shows a score out of 100 and a list of advice, such as "Turn on two-step sign-in" or "Turn on ransomware protection". Each item shows how many points it adds and why it matters. Click an item to go to the fix. Click the X to hide it (it still counts until fixed).

### Storage report

"Storage" shows how much space you use, when you may run out, and the space used by old versions and the trash. It also lists "Duplicates", "Largest files" and files "Not opened for six months".

### File organiser

"Organise files" suggests a folder for each file based on its name. File names are read on your device and never leave it.

1. Click "Suggest folders".
2. For each suggestion, click "Move" to accept or the X to skip.

Nothing moves until you accept.

### Turn smart features off

In "Smart features", untick any of: "Unusual activity alerts", "Security score and advice", "Storage report" and "File organiser". These features use activity times, sizes and devices, never file contents.

If your server has no separate AI service, unusual activity is checked by built-in rules instead. The features look the same to you.

---

## 10. Troubleshooting and FAQ

**I forgot my vault passphrase.**
Use your recovery key. On the PC, click "Forgot your passphrase? Use your recovery key", enter the key and a new passphrase, then click "Recover and set passphrase". On the phone, tap "Forgot your passphrase?". Use the new passphrase on all your devices.

**I lost my recovery key and forgot my passphrase.**
Your files cannot be recovered. Nobody, including Secapper, can open them. If you are still signed in with the vault unlocked on a device, download your files now and make a new recovery key.

**I forgot a locked folder's password.**
Open the folder and choose "Forgot it? Use your recovery key".

**I forgot the password of a locked folder on my PC (Windows folder locking).**
Unlock it with your Master PIN.

**I cannot sign in.**
- Check your email and account password. Use "Forgot password?" if needed.
- "Too many sign-in attempts. Wait a minute and try again." means you must wait before trying again.
- If two-step sign-in is on, check that your phone's clock is correct, then enter a fresh code.
- On the phone, check the "Server" address on the sign-in screen.
- If the phone says "Cannot reach the Secapper server", check your connection. Files kept offline still open.

**I did not get the verification or reset email.**
Check your spam folder. On a development server, no emails are sent.

**Sync is paused after an alert.**
Ransomware protection paused sync to protect your cloud copies. Open "Ransomware Protection" and either restore your files or click "It was a false alarm". If the PC is clean, you can also click "Resume" on the Cloud Vault page.

**Sync says many files were deleted and paused.**
If you meant to delete them, click "Resume". If not, restore the files from the Recycle Bin or the vault trash first.

**The PC says "This PC was signed out of Secapper from another of your devices."**
Someone marked an alert as "This wasn't me", or the device was signed out. Sign in again and check "Insights".

**My vault locked by itself.**
Another of your devices sent a Panic Lock, or Secapper saw unusual activity on your account. Enter your vault passphrase to continue.

**The update check says the manifest is not signed.**
The message "Security error: the update manifest is not signed by Secapper's release key, so it was ignored." means the update could not be proven to come from Secapper, so it was not installed. Your current version keeps working. Try again later or download the installer from the official link.

**A file shows "(conflicted copy — ...)" in its name.**
It was changed on two devices at the same time. Both copies are kept. Keep the one you want.

**Where are my files after I delete my account?**
They stay in your Vault folder and backed-up folders on your PCs. Files kept offline on the phone are removed. The cloud copies are deleted within 30 days.
