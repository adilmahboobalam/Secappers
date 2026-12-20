// MongoDB collections and indexes. Model: docs/design/architecture.md, section 4.
import { MongoClient, type ClientSession, type Collection, type Db } from 'mongodb';

export interface KdfParams {
  algorithm: 'argon2id';
  version: 19;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  salt: string;
}

export interface KeyBundle {
  formatVersion: 1;
  kdf: KdfParams;
  wrappedMasterKey: string;
  wrappedMasterKeyRecovery: string;
  recoveryPublicKey: string;
  wrappedRecoveryPrivateKey: string;
}

export interface AiFeatureSettings {
  anomalyDetection: boolean;
  recommendations: boolean;
  storageReport: boolean;
  organiser: boolean;
}

export interface UserDoc {
  _id: string; // Firebase UID
  email: string;
  displayName?: string;
  keyBundle?: KeyBundle;
  quotaBytes: number;
  usedBytes: number;
  changeSeq: number;
  mfaEnabled: boolean;
  aiFeatures: AiFeatureSettings;
  createdAt: Date;
  updatedAt: Date;
  deleteRequestedAt?: Date | null;
}

export type Platform = 'windows' | 'android';

export interface DeviceDoc {
  _id: string;
  userId: string;
  name: string;
  platform: Platform;
  appVersion: string;
  pushToken?: string;
  lastSyncSeq: number;
  syncPaused: boolean;
  lastSeenAt: Date;
  lastCountry?: string;
  revokedAt?: Date | null;
  createdAt: Date;
}

export interface FolderLock {
  kdf: KdfParams;
  wrappedFolderKey: string;
  sealedFolderKey: string;
}

export interface ItemDoc {
  _id: string;
  userId: string;
  parentId: string | null;
  type: 'file' | 'folder';
  encName: string;
  lockId: string | null;
  lock?: FolderLock;
  currentVersionId: string | null;
  size: number;
  seq: number;
  deletedAt: Date | null;
  purgeAfter: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface VersionDoc {
  _id: string;
  itemId: string;
  userId: string;
  size: number;
  chunkCount: number;
  chunkSize: number;
  wrappedFileKey: string;
  dedupHash?: string;
  /** Version whose stored chunks this one reads (set by version restore); otherwise its own ID. */
  blobVersionId: string;
  createdByDeviceId: string;
  state: 'uploading' | 'complete';
  createdAt: Date;
}

export interface UploadDoc {
  _id: string;
  userId: string;
  itemId: string;
  versionId: string;
  deviceId: string;
  isNewItem: boolean;
  parentId: string | null;
  encName?: string;
  baseVersionId?: string;
  size: number;
  chunkCount: number;
  wrappedFileKey: string;
  dedupHash?: string;
  expiresAt: Date;
  createdAt: Date;
}

export type ChangeOp = 'create' | 'update' | 'rename' | 'move' | 'trash' | 'restore' | 'purge' | 'lock' | 'unlock';

export interface ChangeDoc {
  userId: string;
  seq: number;
  itemId: string;
  op: ChangeOp;
  deviceId: string | null;
  at: Date;
}

export interface CommandDoc {
  _id: string;
  userId: string;
  deviceId: string;
  type: 'panic_lock' | 'sign_out';
  createdAt: Date;
  deliveredAt: Date | null;
  result: 'done' | 'failed' | null;
  detail?: string;
}

export interface Collections {
  users: Collection<UserDoc>;
  devices: Collection<DeviceDoc>;
  items: Collection<ItemDoc>;
  versions: Collection<VersionDoc>;
  uploads: Collection<UploadDoc>;
  changes: Collection<ChangeDoc>;
  commands: Collection<CommandDoc>;
}

export interface Database {
  client: MongoClient;
  db: Db;
  col: Collections;
  /** Runs `fn` in a transaction (MongoDB Atlas and replica sets support this). */
  transaction<T>(fn: (session: ClientSession) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export async function connectDatabase(uri: string, dbName: string): Promise<Database> {
  const client = new MongoClient(uri, { appName: 'secapper-server' });
  await client.connect();
  const db = client.db(dbName);

  const col: Collections = {
    users: db.collection<UserDoc>('users'),
    devices: db.collection<DeviceDoc>('devices'),
    items: db.collection<ItemDoc>('items'),
    versions: db.collection<VersionDoc>('versions'),
    uploads: db.collection<UploadDoc>('uploads'),
    changes: db.collection<ChangeDoc>('changes'),
    commands: db.collection<CommandDoc>('commands'),
  };

  await Promise.all([
    col.devices.createIndex({ userId: 1, revokedAt: 1 }),
    col.items.createIndex({ userId: 1, parentId: 1, deletedAt: 1 }),
    col.items.createIndex({ userId: 1, deletedAt: 1 }),
    col.versions.createIndex({ itemId: 1, createdAt: -1 }),
    col.versions.createIndex({ userId: 1, dedupHash: 1 }),
    col.uploads.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    col.changes.createIndex({ userId: 1, seq: 1 }, { unique: true }),
    col.commands.createIndex({ deviceId: 1, deliveredAt: 1 }),
  ]);

  return {
    client,
    db,
    col,
    async transaction(fn) {
      const session = client.startSession();
      try {
        let result!: Awaited<ReturnType<typeof fn>>;
        await session.withTransaction(async () => {
          result = await fn(session);
        });
        return result;
      } finally {
        await session.endSession();
      }
    },
    close: () => client.close(),
  };
}
