# Secapper 2.0: demo script

A 12 to 15 minute live demo for the final evaluation, also the shot list for the demo video. Two
presenters: **A** drives the Windows PC, **B** drives the Android phone (or the phone app in a
browser if no APK is ready).

## Before the demo (15 minutes earlier)

1. Start the server: `cd server; $env:PUBLIC_URL = "http://<PC Wi-Fi address>:8080"; npm run dev:local`
   (or use the deployed server).
2. PC: start Secapper, sign out of any old account. Make sure **Ransomware Protection** is on.
3. Phone: install the APK, set **Server › Change** to the same address, sign out of any old
   account.
4. Prepare on the PC desktop: a folder `Demo files` with a PDF, two photos and a text file
   `Notes.txt`.
5. Install an authenticator app on B's phone (Google or Microsoft Authenticator).
6. Close every other app, turn off notifications, set the PC display to 125% or more so the
   audience can read it.

Use a fresh test email such as `demo1@example.test` each time.

## Script

| # | Time | Who | Do | Say |
|---|---|---|---|---|
| 1 | 0:00 | A | Show the title slide, then the Dashboard. | "Secapper is a private cloud vault: files are encrypted on the device before they leave it. Today: one account on a PC and a phone, sync, locked folders, ransomware recovery and the AI insights." |
| 2 | 0:45 | A | **Cloud Vault › New here? Create an account**, then create the vault with a passphrase. | "Two secrets: the account password signs in; the vault passphrase makes the keys and never leaves the PC." |
| 3 | 1:45 | A | Show the recovery key screen, tick "saved", open the vault. | "The recovery key is shown once. It is the only way back if the passphrase is forgotten. Nobody, including us, can reset it." |
| 4 | 2:15 | A | Upload the `Demo files` folder. Open the server's blob storage folder (or Azure portal) and open one stored file in Notepad. | "This is what the server stores: random bytes. The names are encrypted too." |
| 5 | 3:00 | B | Sign in on the phone with the same account, unlock with the passphrase, turn on fingerprint unlock. | "Same account on Android. The phone downloads the encrypted key bundle and opens it with the passphrase." |
| 6 | 3:45 | B | Open the PDF and a photo. Take a screenshot: it is refused. | "Previews are decrypted in memory. Screenshots and the recent-apps preview are blocked while Secapper is open." |
| 7 | 4:15 | B | Upload a photo from the phone. | |
| 8 | 4:30 | A | The photo appears on the PC within a few seconds, and in the PC's Vault folder in File Explorer. | "Realtime sync: the server only tells the PC that something changed; the PC downloads and decrypts it." |
| 9 | 5:00 | A | Make a folder `Taxes`, upload a file into it, then **Lock** it with a folder password. Open it again with the password, then **Close Taxes**. | "A locked folder has its own key. Without its password even an unlocked vault shows only 'Locked'. It closes after five idle minutes and is not kept on PCs while closed." |
| 10 | 6:15 | B | Tap `Taxes` on the phone: it asks for the folder password. Type a wrong one, then the right one. | "Wrong passwords are slowed down: after five tries the wait doubles." |
| 11 | 7:00 | A | **Ransomware Protection › Run attack simulation**. Read the result. | "This writes 40 sample files and scrambles and renames them like ransomware. It is caught in well under a second, the test folder is deleted, and nothing real is touched." |
| 12 | 7:45 | A | Show that `Demo files` is in the PC's Vault folder and synced. In PowerShell run `.\tools\demo\attack-demo-folder.ps1 -Folder "$env:USERPROFILE\Secapper Vault\Demo files"` and type the folder name. Secapper alerts within a second. | "On a real attack the PC locks protected folders and pauses sync, so the cloud keeps the good versions." |
| 13 | 8:45 | B | Show the alert on the phone: **Ransomware stopped on <PC>**. | "Every other device is told at once." |
| 14 | 9:15 | A | Show **Restore files changed during the attack**: the list, then **Restore previous versions**. Open `Notes.txt`: the text is back. | "The restore puts back the newest version from before the attack and moves files that appeared during it to the Recycle Bin. Then sync resumes." |
| 15 | 10:15 | A | **Insights › Security**: score and recommendations. Turn on **Two-step sign-in** with B's authenticator app. Show the score going up. | "The AI part: activity patterns per user, recommendations, and a security score." |
| 16 | 11:15 | A | **Insights › Activity**: filter, export CSV. **Storage**: largest files and duplicates. **Organiser**: suggested folders. | "The organiser runs on the device, because the server cannot read the files." |
| 17 | 12:00 | B | **Settings › Your devices**: show both devices; **Panic Lock** the PC. | "A lost or stolen PC can be locked from the phone." |
| 18 | 12:30 | A | The PC vault and folders are locked. Unlock with the passphrase. | |
| 19 | 13:00 | A | Back to the slides: architecture, testing results, limitations, future work. | |

## If something goes wrong

- **Phone cannot reach the server:** check the address on the phone, the PC firewall (allow
  port 8080) and that both are on the same Wi-Fi. Fall back to the phone app in a browser on the
  PC (`cd mobile; npm run dev`, `http://localhost:5174`).
- **Sync is slow:** press refresh in the Cloud Vault; realtime needs the WebSocket to the
  server.
- **Simulation not detected:** Ransomware Protection is off; turn it on and run it again.
- **A step fails live:** move on and show it in the demo video.

## Demo video

Record the same script with OBS Studio at 1920×1080, the phone shown with `scrcpy` next to the PC
screen. Keep it under 10 minutes by cutting the waits. Add captions for the "Say" column.
