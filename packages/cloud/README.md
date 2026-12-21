# @secapper/cloud

The Secapper cloud client in TypeScript, used by the Android app. It makes the same calls, with
the same encryption, as the desktop's C# client (`src/SecApper.Cloud`), so files written by one
are read by the other.

```ts
import { SecapperClient, MemorySessionStore } from '@secapper/cloud';

const client = new SecapperClient({
  settings: { apiUrl: 'http://localhost:8080' },   // add firebaseApiKey for Firebase sign-in
  store: new MemorySessionStore(),                   // the app keeps it in the Android Keystore
  deviceName: 'Pixel 8', platform: 'android', appVersion: '2.0.0',
});
await client.signIn(email, password);
await client.unlock(passphrase);
const files = await client.list(null);
await client.upload(photoBlob, null, 'IMG_0001.jpg');
const blob = await client.download(files[0].itemId);
```

Also: vault setup and recovery, passphrase change, folders, rename, move, trash, versions and
restore, encrypted offline copies (`fetchSealed` / `open`), devices and Panic Lock, and the
realtime channel (`RealtimeConnection`).

## Tests

They run against a real local API:

```powershell
cd server; $env:PORT = "8091"; npm run dev:local
cd packages/cloud; $env:SECAPPER_TEST_API_URL = "http://localhost:8091"; npm test
```
