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
  /** What the apps report about the account's protection (security score, FR-AI-04). */
  posture?: AccountPosture;
  /** Recommendation ID -> hidden until (FR-AI-04: hide for 30 days). */
  hiddenRecommendations?: Record<string, Date>;
  createdAt: Date;
  updatedAt: Date;
  deleteRequestedAt?: Date | null;
}

export interface AccountPosture {
  recoveryKeyConfirmed?: boolean;
  /** Coarse strength the app measured when the passphrase was set; the passphrase itself never leaves the device. */
  passphraseStrength?: 'weak' | 'fair' | 'strong';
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
  /** Desktop: ransomware protection switched on. */
  ransomwareProtection?: boolean;
  /** Files the organiser put in a sensitive category (IDs, finance) that are not in a locked folder. */
  sensitiveUnlocked?: number;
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
  /** Last download (storage report: files not used for 6 months). */
  lastAccessedAt?: Date;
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

export type CommandType = 'panic_lock' | 'sign_out' | 'require_passphrase';

export interface CommandDoc {
  _id: string;
  userId: string;
  deviceId: string;
  type: CommandType;
  createdAt: Date;
  deliveredAt: Date | null;
  result: 'done' | 'failed' | null;
  detail?: string;
}

export const ACTIVITY_TYPES = [
  'sign_in', 'vault_open', 'vault_open_failed', 'upload', 'download', 'rename', 'move', 'trash', 'restore', 'purge',
  'version_restore', 'folder_lock', 'folder_unlock', 'folder_unlock_failed', 'local_lock', 'local_unlock',
  'local_unlock_failed', 'threat_detected', 'device_added', 'device_revoked', 'passphrase_changed', 'recovery_used',
  'mfa_changed',
] as const;
export type ActivityType = (typeof ACTIVITY_TYPES)[number];

export interface ActivityDoc {
  _id?: import('mongodb').ObjectId;
  userId: string;
  deviceId: string | null;
  type: ActivityType;
  itemId?: string;
  count?: number;
  bytes?: number;
  country?: string;
  at: Date;
}

export type AlertKind = 'anomaly' | 'ransomware' | 'new_device';
export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface AlertDoc {
  _id: string;
  userId: string;
  kind: AlertKind;
  severity: Severity;
  score?: number;
  status: 'open' | 'confirmed' | 'dismissed';
  reasons: string[];
  deviceId?: string;
  startedAt: Date;
  affectedItemIds?: string[];
  actionsTaken?: string[];
  /** Anomaly alerts: the activity window that was scored, kept as the label for the model (FR-AI-01). */
  window?: Record<string, unknown>;
  method?: string;
  resolvedAt?: Date;
  createdAt: Date;
}

export interface Collections {
  users: Collection<UserDoc>;
  devices: Collection<DeviceDoc>;
  items: Collection<ItemDoc>;
  versions: Collection<VersionDoc>;
  uploads: Collection<UploadDoc>;
  changes: Collection<ChangeDoc>;
  commands: Collection<CommandDoc>;
  activity: Collection<ActivityDoc>;
  alerts: Collection<AlertDoc>;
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
    activity: db.collection<ActivityDoc>('activity'),
    alerts: db.collection<AlertDoc>('alerts'),
  };

  await Promise.all([
    col.devices.createIndex({ userId: 1, revokedAt: 1 }),
    col.items.createIndex({ userId: 1, parentId: 1, deletedAt: 1 }),
    col.items.createIndex({ userId: 1, deletedAt: 1 }),
    col.items.createIndex({ purgeAfter: 1 }, { partialFilterExpression: { purgeAfter: { $type: 'date' } } }),
    col.versions.createIndex({ itemId: 1, createdAt: -1 }),
    col.versions.createIndex({ userId: 1, dedupHash: 1 }),
    col.uploads.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    col.changes.createIndex({ userId: 1, seq: 1 }, { unique: true }),
    col.commands.createIndex({ deviceId: 1, deliveredAt: 1 }),
    col.activity.createIndex({ userId: 1, at: -1 }),
    col.activity.createIndex({ userId: 1, deviceId: 1, at: -1 }),
    // Activity is kept for 12 months (FR-ACT-04).
    col.activity.createIndex({ at: 1 }, { expireAfterSeconds: 365 * 24 * 3600 }),
    col.alerts.createIndex({ userId: 1, createdAt: -1 }),
    col.alerts.createIndex({ userId: 1, status: 1 }),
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
