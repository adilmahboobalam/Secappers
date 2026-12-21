# Secapper API server

Node.js + Express + TypeScript server for accounts, devices, the encrypted vault and sync.
It follows [`docs/api/openapi.yaml`](../docs/api/openapi.yaml). It only ever stores ciphertext:
names, file keys and file chunks are encrypted on the device
([`docs/design/encryption-spec.md`](../docs/design/encryption-spec.md)).

## Run it

Needs Node 22+ and a MongoDB replica set (MongoDB Atlas, or a local `mongod --replSet rs0`).

```powershell
cd server
npm install
Copy-Item .env.example .env   # then fill in the values
npm run dev
```

`AUTH_MODE=dev` and `STORAGE_MODE=local` let you run without Firebase or Azure. Both are refused
when `NODE_ENV=production`.

**No accounts at all:** `npm run dev:local` starts the API with an in-memory MongoDB, chunks on disk
and development sign-in (any email, password not checked). Data is lost when it stops. The desktop
app connects to `http://localhost:8080` by default.

## Test it

```powershell
npm test
```

Tests start the real app against an in-memory MongoDB (downloaded on the first run) and local
chunk storage, and call it over HTTP.

## What is built

| Area | Endpoints |
|---|---|
| Health | `GET /v1/health` |
| Account and keys | `POST/GET/PATCH/DELETE /v1/account`, `GET/PUT /v1/account/keys`, `PUT /v1/account/keys/passphrase`, `PUT /v1/account/keys/recovery`, `GET /v1/account/usage` |
| Devices | `GET/POST /v1/devices`, `PATCH /v1/devices/me`, `GET /v1/devices/me/commands`, `POST /v1/devices/me/commands/{id}/ack`, `PATCH/DELETE /v1/devices/{id}`, `POST /v1/devices/{id}/commands` |
| Items | `GET /v1/items`, `POST /v1/items/folders`, `GET/PATCH/DELETE /v1/items/{id}`, `POST /v1/items/{id}/restore` |
| Locked folders (Phase 8) | `GET /v1/items/{id}/subtree-keys`, `PUT/DELETE /v1/items/{id}/lock` |
| Transfers | `POST /v1/uploads`, `GET/DELETE /v1/uploads/{id}`, `POST /v1/uploads/{id}/complete`, `GET /v1/items/{id}/versions/{vid}/download` |
| Versions | `GET /v1/items/{id}/versions`, `POST /v1/items/{id}/versions/{vid}/restore` |
| Sync | `GET /v1/changes` |
| Realtime (Phase 4) | WebSocket `/v1/realtime` (protocol in the description of [openapi.yaml](../docs/api/openapi.yaml)) |
| Activity and alerts (Phase 6) | `GET/POST /v1/activity`, `GET /v1/activity/export`, `GET/POST /v1/alerts`, `PATCH /v1/alerts/{id}` |
| Insights (Phase 6) | `GET /v1/insights/security`, `POST /v1/insights/recommendations/{id}/dismiss`, `GET /v1/insights/storage` |
| Two-step sign-in, development server only (Phase 7) | `/v1/dev/mfa/*` (Firebase does this in production) |

Phase 4 added the realtime channel (`src/realtime.ts`) and retention (`src/retention.ts`): a file
keeps its last 10 versions plus every version from the last 30 days, and an hourly sweep deletes
items that have been in the trash for 30 days. Stored chunks are freed only when no remaining
version reads them.

The same hourly job removes accounts whose owners deleted them (Phase 8): every request for such
an account gets `403 account_deleted` at once, and the job deletes its items, versions, stored
files, devices and history.

Not built yet: push notifications (they need the Firebase project), and trimming the change feed
after 90 days and abandoned upload chunks (upload sessions themselves expire).

## Layout

```
src/
  server.ts        entry point
  app.ts           Express app (used by the tests too)
  config.ts        environment settings, checked at start-up
  auth.ts          Firebase / dev token check, device check
  db.ts            MongoDB collections and indexes
  storage.ts       Azure Blob Storage SAS links, or local signed links
  schemas.ts       request validation shared by the routes
  feed.ts          change feed and response shapes
  errors.ts        error responses
  routes/          account, devices, items, uploads, changes
test/              API tests
```
