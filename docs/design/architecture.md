# Secapper — Architecture and Design

Status: draft for Phase 1 review. Requirement IDs refer to [`docs/srs/SRS.md`](../srs/SRS.md).
Diagrams are written in Mermaid, so GitHub and VS Code draw them, and they can be exported to
PNG for the report (`npx @mermaid-js/mermaid-cli -i architecture.md`).

---

## 1. System architecture

```mermaid
flowchart TB
    subgraph PC["Windows PC"]
        direction TB
        DUI["Vue 3 interface<br/>(shared package)"]
        DHOST["WPF host + WebView2<br/>bridge"]
        DSEC["SecApper.Security<br/>local lock · ransomware · recovery"]
        DCRY["SecApper.Crypto<br/>encryption spec v1"]
        DSYNC["SecApper.Sync<br/>vault folder · queue · change feed"]
        DUI <--> DHOST
        DHOST --> DSEC & DCRY & DSYNC
        DSYNC --> DCRY
    end

    subgraph PHONE["Android phone"]
        direction TB
        MUI["Vue 3 interface<br/>(shared package)"]
        MCAP["Capacitor shell<br/>Keystore · biometrics · camera"]
        MCRY["packages/crypto<br/>encryption spec v1"]
        MUI <--> MCAP
        MUI --> MCRY
    end

    subgraph AZ["Microsoft Azure"]
        API["Secapper API<br/>Node.js · Express · TypeScript<br/>App Service"]
        AI["AI service<br/>Python · FastAPI · scikit-learn"]
        BLOB[("Blob Storage<br/>encrypted chunks")]
    end

    subgraph EXT["Other cloud services"]
        FBA["Firebase Authentication"]
        FCM["Firebase Cloud Messaging"]
        MDB[("MongoDB Atlas<br/>metadata · activity")]
    end

    PC -- "HTTPS + WSS<br/>Firebase ID token" --> API
    PHONE -- "HTTPS + WSS<br/>Firebase ID token" --> API
    PC -- "sign in" --> FBA
    PHONE -- "sign in" --> FBA
    PC -- "PUT/GET chunks<br/>(SAS links)" --> BLOB
    PHONE -- "PUT/GET chunks<br/>(SAS links)" --> BLOB
    API -- "verify tokens" --> FBA
    API --> MDB
    API -- "issue SAS links" --> BLOB
    API -- "push" --> FCM
    FCM -.-> PHONE
    API -- "internal HTTP" --> AI
    AI --> MDB
```

### 1.1 Responsibilities

| Component | Does | Never does |
|---|---|---|
| Vue interface | All screens on both platforms; calls a `Platform` adapter for native features | Hold keys in `localStorage` |
| Desktop host | Bridge to .NET services (existing, extended with `auth`, `vault`, `sync`, `devices`, `ai` actions) | — |
| Crypto libraries | Everything in the encryption spec | Send keys or plaintext over the network |
| Sync engine | Watches the vault folder, queues uploads, applies the change feed, handles conflicts | Delete local files on its own judgement (FR-SYNC-10) |
| API | Accounts, devices, items, versions, change feed, SAS links, activity, realtime notices | See plaintext; serve another user's data |
| AI service | Unusual-activity scoring (per-user Isolation Forest plus rules). The ransomware classifier runs on the PC; the security score, recommendations and storage report are rules in the API | Receive names or contents (FR-AI-07); talk to clients directly |
| Blob Storage | Stores encrypted chunks | — |
| MongoDB | Stores metadata, change feed, activity and alerts (no model parameters: the anomaly model is built from the history sent with each request) | — |
| Firebase | Sign-in, tokens, MFA, push | — |

### 1.2 Repository layout (as built)

```text
Secappers/
├── src/                         desktop: Vue 3 interface and the .NET solution
│   ├── SecApper.FolderLocker/   WPF host, WebView2, bridge
│   ├── SecApper.Security/       local lock, ransomware monitor and classifier, updates
│   ├── SecApper.Crypto/         C# encryption spec v1
│   ├── SecApper.Cloud/          C# cloud client
│   ├── SecApper.Sync/           sync engine
│   ├── SecApper.Updater/
│   └── *.Tests/
├── mobile/                      Capacitor Android app with its own Vue 3 screens
├── packages/
│   ├── crypto/                  TypeScript encryption spec v1
│   ├── cloud/                   TypeScript cloud client
│   └── organiser/               on-device file organiser
├── server/                      API
├── ai/                          AI service, training scripts, models, reports
├── docs/
├── tools/
└── installer/
```

The Phase 1 plan moved the desktop into `apps/` and the Vue interface into a shared `packages/ui`.
This was not done: the desktop stays in `src/`, and the phone has its own screens, sharing the
encryption, the cloud client and the design colours instead. There is no `packages/ui`.

---

## 2. Deployment

```mermaid
flowchart LR
    subgraph Users
        W["Windows 10/11<br/>Inno Setup installer"]
        A["Android 9+<br/>signed APK"]
    end
    subgraph Azure["Azure (student subscription)"]
        AS1["App Service (Linux)<br/>secapper-api"]
        AS2["App Service / Container App<br/>secapper-ai"]
        ST["Storage account<br/>container: vault"]
        KV["App configuration<br/>secrets"]
    end
    subgraph Google["Google Firebase"]
        AUTH["Authentication"]
        MSG["Cloud Messaging"]
    end
    ATLAS[("MongoDB Atlas<br/>M0 cluster")]
    GH["GitHub Actions"]

    W & A --> AS1
    W & A --> ST
    AS1 --> AS2 & ST & ATLAS & AUTH & MSG
    AS2 --> ATLAS
    AS1 & AS2 -.-> KV
    GH -- "deploy on push to main" --> AS1 & AS2
    GH -- "build installer + APK" --> W & A
```

| Environment | Branch | Data |
|---|---|---|
| Local | any | MongoDB in Docker or Atlas dev cluster, Azurite for Blob Storage, Firebase emulator |
| Staging | `development` | Separate Atlas database, storage container and Firebase project |
| Production (evaluation) | `main` | Real services |

---

## 3. Use case diagram

Mermaid has no use case diagram type; this flowchart uses the same notation (actors on the
outside, use cases as rounded boxes, the system boundary as a box).

```mermaid
flowchart LR
    U(("👤 User"))
    RW(("☣ Ransomware"))
    AIS(("🤖 AI service"))
    FB(("🔑 Firebase"))

    subgraph S["Secapper"]
        UC01(["UC-01 Create account and set up vault"])
        UC02(["UC-02 Open vault on a new device"])
        UC03(["UC-03 Upload a file"])
        UC04(["UC-04 Sync a change"])
        UC05(["UC-05 Restore a version"])
        UC06(["UC-06 Lock a vault folder"])
        UC07(["UC-07 Open a locked folder"])
        UC08(["UC-08 Recover with recovery key"])
        UC09(["UC-09 Respond to ransomware"])
        UC10(["UC-10 Review unusual sign-in"])
        UC11(["UC-11 Follow recommendations"])
        UC12(["UC-12 Clean up storage"])
        UC13(["UC-13 Accept organisation suggestions"])
        UC14(["UC-14 Sign out a lost device"])
        UC15(["UC-15 Lock a local folder"])
        UC16(["UC-16 Back up a local folder"])
    end

    U --- UC01 & UC02 & UC03 & UC05 & UC06 & UC07 & UC08
    U --- UC10 & UC11 & UC12 & UC13 & UC14 & UC15 & UC16
    UC03 -. "«include»" .-> UC04
    UC16 -. "«include»" .-> UC04
    UC07 -. "«extend» forgot password" .-> UC08
    RW --- UC09
    UC09 -. "«include»" .-> UC05
    AIS --- UC10 & UC11 & UC12
    FB --- UC01 & UC02
```

---

## 4. Data model

### 4.1 Entity-relationship diagram (MongoDB collections)

```mermaid
erDiagram
    USER ||--o{ DEVICE : "signs in on"
    USER ||--o{ ITEM : owns
    USER ||--o{ CHANGE : "has feed"
    USER ||--o{ ACTIVITY : generates
    USER ||--o{ ALERT : receives
    ITEM ||--o{ ITEM : "contains (parentId)"
    ITEM ||--o{ VERSION : "has"
    VERSION ||--o| UPLOAD : "being uploaded by"
    DEVICE ||--o{ ACTIVITY : performs
    DEVICE ||--o{ COMMAND : "receives"
    ALERT }o--o{ ACTIVITY : "explains"

    USER {
        string _id PK "Firebase UID"
        string email
        string displayName
        object keyBundle "wrapped keys only (spec 4.4)"
        long quotaBytes
        long usedBytes
        long changeSeq "last change sequence number"
        bool mfaEnabled
        date createdAt
        date deleteRequestedAt
    }
    DEVICE {
        uuid _id PK
        string userId FK
        string name
        string platform "windows | android"
        string appVersion
        string pushToken "FCM, android only"
        long lastSyncSeq
        bool syncPaused
        date lastSeenAt
        string lastCountry
        date revokedAt
        date createdAt
    }
    ITEM {
        uuid _id PK "itemId"
        string userId FK
        uuid parentId FK "null = vault root"
        string type "file | folder"
        string encName "envelope, base64url"
        uuid lockId "nearest locked folder, or null"
        object lock "only on locked folders: kdf, wrappedFolderKey, sealedFolderKey"
        uuid currentVersionId FK
        long size
        long seq "change sequence of last update"
        date deletedAt "in trash"
        date purgeAfter
        date createdAt
        date updatedAt
    }
    VERSION {
        uuid _id PK "versionId"
        uuid itemId FK
        string userId FK
        long size
        int chunkCount
        int chunkSize "4194304"
        string wrappedFileKey
        string dedupHash
        uuid createdByDevice FK
        string state "uploading | complete"
        date createdAt
    }
    UPLOAD {
        uuid _id PK
        uuid versionId FK
        string userId FK
        int[] receivedChunks
        date expiresAt
    }
    CHANGE {
        string userId PK
        long seq PK
        uuid itemId FK
        string op "create | update | move | rename | trash | restore | purge | lock | unlock"
        uuid deviceId FK
        date at
    }
    ACTIVITY {
        objectId _id PK
        string userId FK
        uuid deviceId FK
        string type "sign_in | vault_open | upload | download | delete | restore | lock | unlock_failed | threat | ..."
        uuid itemId
        int count
        long bytes
        string country
        date at
    }
    ALERT {
        uuid _id PK
        string userId FK
        string kind "anomaly | ransomware | new_device"
        float score
        string severity
        string[] reasons
        string status "open | confirmed | dismissed"
        date createdAt
    }
    COMMAND {
        uuid _id PK
        uuid deviceId FK
        string type "panic_lock | sign_out | require_passphrase"
        date createdAt
        date deliveredAt
    }
```

### 4.2 Indexes

| Collection | Index | Why |
|---|---|---|
| items | `{userId, parentId, deletedAt}` | List a folder |
| items | `{userId, seq}` | Change feed rebuild |
| versions | `{itemId, createdAt: -1}` | Version history |
| versions | `{userId, dedupHash}` | Duplicate report |
| changes | `{userId, seq}` unique | Change feed |
| activity | `{userId, at: -1}` and TTL 365 days on `at` | Activity page, retention (FR-ACT-04) |
| uploads | TTL on `expiresAt` | Clean up abandoned uploads |
| devices | `{userId, revokedAt}` | Device list |

### 4.3 Access control rule

Every query includes `userId = token.uid`. This is enforced in one repository layer, not in each
handler, and an automated test calls every endpoint with a second user's IDs and expects 404
(NFR-SEC-02).

### 4.4 Local desktop data (existing SQLite, schema version 3)

New tables beside the existing six: `Account` (signed-in user and device ID), `SyncItems` (local
path ↔ itemId, last synced version and hash), `UploadQueue` (pending work, survives restarts),
`KeyStore` (DPAPI-protected master key). The existing tables are unchanged.

---

## 5. Class diagram — desktop

New and changed parts only. Existing classes not shown keep their current design.

```mermaid
classDiagram
    direction LR

    class IVaultCrypto {
        <<interface>>
        +CreateKeyBundle(passphrase) KeyBundleResult
        +OpenMasterKey(bundle, passphrase) byte[]
        +EncryptName(itemId, name, keys) string
        +DecryptName(itemId, envelope, keys) string
        +NewFileKey(versionId, keys) FileKeyResult
        +EncryptChunk(fk, versionId, index, isLast, plain) byte[]
        +DecryptChunk(fk, versionId, index, isLast, blob) byte[]
        +DedupHash(stream, keys) byte[]
    }
    class VaultCrypto
    class KeySet {
        +byte[] FileKeyWrapKey
        +byte[] MetadataKey
        +byte[] DedupKey
        +FromMaster(mk)$ KeySet
        +Dispose()
    }
    class IDeviceKeyStore {
        <<interface>>
        +Save(mk)
        +Load() byte[]
        +Clear()
    }
    class DpapiKeyStore

    class IApiClient {
        <<interface>>
        +GetChanges(since) ChangePage
        +StartUpload(request) UploadSession
        +CompleteUpload(id) VersionInfo
        +GetDownloadLinks(versionId) ChunkLinks
    }
    class ApiClient
    class AuthService {
        +SignIn(email, password)
        +GetIdToken() string
        +SignOut()
    }
    class RealtimeClient {
        +event ChangesAvailable
        +event CommandReceived
        +Connect()
    }

    class SyncEngine {
        +Start()
        +Pause(reason)
        +Resume()
        +ApplyRemoteChanges()
        +EnqueueLocalChange(path)
    }
    class VaultFolderWatcher
    class UploadQueue
    class ConflictResolver {
        +Resolve(local, remote) Resolution
    }

    class RansomwareProtectionService {
        +RefreshMonitoringAsync()
        +event ThreatDetected
    }
    class ThreatResponseService {
        +OnThreat(alert)
        +RestoreBefore(time, items)
    }

    IVaultCrypto <|.. VaultCrypto
    IDeviceKeyStore <|.. DpapiKeyStore
    IApiClient <|.. ApiClient
    VaultCrypto ..> KeySet
    ApiClient --> AuthService : token
    SyncEngine --> IApiClient
    SyncEngine --> IVaultCrypto
    SyncEngine --> VaultFolderWatcher
    SyncEngine --> UploadQueue
    SyncEngine --> ConflictResolver
    SyncEngine --> RealtimeClient
    ThreatResponseService --> RansomwareProtectionService
    ThreatResponseService --> SyncEngine : pause / restore
    ThreatResponseService --> IApiClient : report alert
```

---

## 6. Sequence diagrams

### 6.1 Sign-up and vault setup (UC-01)

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as App (desktop or Android)
    participant FB as Firebase Auth
    participant API as Secapper API
    participant DB as MongoDB

    U->>App: email, password
    App->>FB: createUser
    FB-->>App: user, sends verification email
    U->>FB: opens verification link
    App->>FB: reload user (emailVerified = true)
    App->>API: POST /v1/account (ID token)
    API->>FB: verify token
    API->>DB: insert user
    U->>App: vault passphrase
    Note over App: Create MK, RK, recovery key pair, salt<br/>KEK = Argon2id(passphrase, salt)<br/>wrap MK with KEK and RKEK (spec 4)
    App-->>U: show recovery key
    U->>App: types back 2 groups
    App->>API: PUT /v1/account/keys (key bundle)
    API->>DB: store wrapped keys
    App->>API: POST /v1/devices
    Note over App: Store MK in DPAPI / Keystore
    App-->>U: empty vault + security score
```

### 6.2 Upload (UC-03)

```mermaid
sequenceDiagram
    autonumber
    participant App
    participant API as Secapper API
    participant DB as MongoDB
    participant BL as Azure Blob

    Note over App: versionId = uuid, FK = random(32)<br/>wrappedFileKey, encName, dedupHash
    App->>API: POST /v1/uploads {parentId, encName, size, chunkCount, wrappedFileKey, dedupHash}
    API->>DB: check quota, create item (if new) + version(state=uploading) + upload
    API-->>App: uploadId, versionId, SAS links for chunks 0..n
    loop each chunk i
        Note over App: blob_i = AES-GCM(FK, nonce_i, chunk_i, aad_i)
        App->>BL: PUT {userId}/{versionId}/{i}
        BL-->>App: 201
    end
    App->>API: POST /v1/uploads/{id}/complete
    API->>BL: check all chunks exist with expected sizes
    API->>DB: version.state = complete, item.currentVersionId, seq++, insert change
    API-->>App: version
    API--)API: notify user's other devices (WebSocket / FCM)
```

`GET /v1/uploads/{id}` lists the chunks the server has received. The built apps retry a failed
chunk (network errors, 5xx and 429) and can pause and resume a transfer (FR-FIL-06); an upload cut
off by an app restart starts again as a new version. Each change uploads the whole file as a new
version with its own file key, so chunks belong to one version; uploading only changed chunks
(FR-SYNC-04) is future work. An unfinished upload never becomes the current version (NFR-REL-01).

### 6.3 Sync between devices (UC-04)

```mermaid
sequenceDiagram
    autonumber
    participant A as Device A (PC)
    participant API as Secapper API
    participant B as Device B (phone)
    participant FCM as Firebase Cloud Messaging

    A->>API: complete upload (change seq = 42)
    alt B has the app open
        API--)B: WebSocket {"type":"changes","latestSeq":42}
    else B's app is closed
        API->>FCM: data message {latestSeq: 42}
        FCM--)B: wake
    end
    B->>API: GET /v1/changes?since=41
    API-->>B: [ {seq 42, itemId, op: update, item} ], nextSeq 42
    Note over B: decrypt name, update list<br/>download new version if marked offline
    B->>API: PATCH /v1/devices/me {lastSyncSeq: 42}
```

### 6.4 Conflict

```mermaid
sequenceDiagram
    autonumber
    participant A as Device A
    participant API
    participant B as Device B

    Note over A,B: both edit report.docx based on version v1
    A->>API: POST /v1/uploads {itemId, baseVersionId: v1}
    API-->>A: ok → v2 becomes current
    B->>API: POST /v1/uploads {itemId, baseVersionId: v1}
    API-->>B: 409 version_conflict {currentVersionId: v2}
    Note over B: rename local copy to<br/>"report (conflicted copy — Phone, 2027-03-02).docx"
    B->>API: POST /v1/uploads {parentId, new item}
    B->>API: download v2 into report.docx
```

### 6.5 Ransomware response (UC-09)

```mermaid
sequenceDiagram
    autonumber
    participant RW as Ransomware
    participant FS as File system
    participant MON as RansomwareProtectionService
    participant TR as ThreatResponseService
    participant SYNC as SyncEngine
    participant API
    participant PH as User's phone

    RW->>FS: rename + encrypt files
    FS-->>MON: FileSystemWatcher events
    MON->>MON: score window (rules + classifier)
    MON-->>TR: ThreatDetected (Critical)
    par
        TR->>SYNC: Pause("ransomware")
        TR->>FS: lock all unlocked folders (ACL)
        TR->>API: POST /v1/alerts {kind: ransomware, affected items, startedAt}
    end
    API--)PH: push "Ransomware blocked on DESKTOP-1"
    TR-->>TR: show alert + affected files
    Note over TR: user removes malware, clicks Restore
    TR->>API: GET versions created before startedAt
    TR->>SYNC: restore those versions, Resume()
```

Pausing sync first matters: the encrypted (damaged) files must not become the current cloud
versions. Anything uploaded in the seconds before detection is still recoverable because older
versions are kept (FR-SYNC-06).

### 6.6 Opening a locked folder on another device (UC-07)

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as Android app
    participant API

    U->>App: open "Personal IDs" (locked)
    App->>API: GET /v1/items/{id}
    API-->>App: item.lock {kdf, wrappedFolderKey}
    U->>App: folder password
    Note over App: folderKEK = Argon2id(password, salt)<br/>LFK = open(wrappedFolderKey)
    alt wrong password
        App->>API: POST /v1/activity {type: unlock_failed, itemId}
        App-->>U: "Wrong password" (+ delay after 5 failures)
    else correct
        App->>API: GET /v1/items?parentId={id}
        Note over App: decrypt names with HKDF(LFK, metadata)
        App-->>U: folder contents (closes after 5 min idle)
    end
```

---

## 7. State diagrams

### 7.1 Vault on a device

```mermaid
stateDiagram-v2
    [*] --> SignedOut
    SignedOut --> NoVault: sign in (no key bundle)
    SignedOut --> VaultLocked: sign in (bundle exists, key stored)
    SignedOut --> NeedsPassphrase: sign in on new device
    NoVault --> VaultOpen: set up vault (UC-01)
    NeedsPassphrase --> VaultOpen: correct passphrase
    NeedsPassphrase --> VaultOpen: recovery key + new passphrase
    VaultLocked --> VaultOpen: PIN / biometrics
    VaultOpen --> VaultLocked: idle timeout / app closed
    VaultOpen --> NeedsPassphrase: high anomaly score (FR-AI-02)
    VaultOpen --> SignedOut: sign out / remote sign-out
    VaultLocked --> SignedOut: remote sign-out
```

### 7.2 Sync engine

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Pulling: change notice / timer / reconnect
    Idle --> Pushing: local change settled (2 s)
    Pulling --> Idle: up to date
    Pushing --> Idle: queue empty
    Pushing --> Conflict: 409 version_conflict
    Conflict --> Pushing: conflicted copy created
    Idle --> Offline: network lost
    Pulling --> Offline: network lost
    Pushing --> Offline: network lost
    Offline --> Pulling: network back
    Idle --> Paused: user / ransomware / quota full
    Pushing --> Paused: ransomware
    Paused --> Pulling: resume
```

---

## 8. Realtime channel

`wss://<api>/v1/realtime`, first message `{"type":"auth","token":"<Firebase ID token>"}`.
Server messages:

| `type` | Payload | Client action |
|---|---|---|
| `changes` | `{latestSeq}` | Pull `/v1/changes` |
| `alert` | `{alertId, kind, severity, summary}` | Show alert, refresh security page |
| `command` | `{commandId, type: "panic_lock" \| "sign_out"}` | Carry out, then `POST /v1/devices/me/commands/{id}/ack` |
| `quota` | `{usedBytes, quotaBytes}` | Update storage display |

The channel only signals; all data comes through the REST API, so a missed message just delays
sync until the next pull (every 60 seconds while open).

---

## 9. AI module design

### 9.1 Data flow

```mermaid
flowchart LR
    subgraph Device
        R["Rules + classifier<br/>ransomware (local)"]
        O["Organiser<br/>categories, tags (local)"]
    end
    ACT[("activity")] --> FE["Feature extraction<br/>per event and per hour"]
    FE --> IF["Isolation Forest<br/>per user"]
    IF --> SC["Scorer"]
    SC --> AL[("alerts")]
    ACC[("account, devices,<br/>items: sizes, hashes")] --> REC["Recommendation rules<br/>+ weights"]
    AL --> REC
    REC --> SS["Security score<br/>+ ranked actions"]
    ACC --> STO["Storage report<br/>duplicates, large, stale, forecast"]
    R -- "threat events" --> ACT
```

### 9.2 Models

| Model | Input features | Training | Output |
|---|---|---|---|
| Unusual behaviour (Isolation Forest, per user) | 12 features per hourly window: hour of day (cyclic), weekday, new device, new country, failed unlocks, downloads and bytes downloaded, deletes, uploads, and how long the device has been active | Not stored: the AI service fits a forest on the user's history windows sent with each request (cached in memory) once 14 days of history exist; rules before that | Anomaly score 0–1 and the top contributing features (reasons) |
| Ransomware (gradient boosting) | per window: events by type, rename ratio, new-extension ratio, mean entropy change, header mismatch ratio, distinct files, burst rate | Offline in Python (scikit-learn), on labelled simulated attacks and normal workloads; exported as JSON trees (`ai/models/ransomware-model.json`), embedded in `SecApper.Security` and evaluated in C# on the PC (no ONNX) | Probability; Critical ≥ 0.9, High ≥ 0.6 |
| Organiser (on device) | name tokens, extension and size bucket of the decrypted vault file names (no contents) | Small multinomial Naive Bayes trained offline on simulated file-name patterns, shipped as JSON in `packages/organiser` | Category + confidence |

### 9.3 Security score

Start at 100 and subtract weighted gaps: no two-step sign-in (−20), recovery key not confirmed
(−20), weak or reused passphrase signals (−15), device inactive > 30 days still signed in (−5 each,
max −15), open high alerts (−10 each, max −20), sensitive category files outside locked folders
(−10), ransomware protection off (−15), app out of date (−5). Each deduction is one recommendation,
ranked by its weight.

### 9.4 Evaluation plan (for the report)

| Model | Metric | Target |
|---|---|---|
| Ransomware classifier | Recall on simulated attacks; false positives per hour on normal workloads (compiling code, photo import, unzip) | Recall ≥ 0.95; ≤ 1 false positive per 10 hours |
| Anomaly detector | Precision and recall on injected unusual sessions in a recorded 30-day trace | Precision ≥ 0.8 at recall ≥ 0.7 |
| Organiser | Accuracy on a held-out labelled set | ≥ 0.85 |
| End to end | Time from attack start to folders locked (NFR-PER-05) | ≤ 5 s |
