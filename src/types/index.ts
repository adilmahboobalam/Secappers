export type FolderStatus =
  | 'Unlocked'
  | 'Locking'
  | 'Locked'
  | 'Unlocking'
  | 'RecoveryRequired'
  | 'Error'
  | 'Inconsistent'
  | 'Missing';

export type IconStatus = 'Default' | 'LockedIconApplied' | 'Failed';

export type ProtectionMode = 'None' | 'Locked' | 'Protected' | 'LockedAndProtected';

export type EventSeverity = 'Info' | 'Warning' | 'High' | 'Critical';

export type ThreatLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface FolderRecord {
  id: string;
  folderPath: string;
  folderName: string;
  status: FolderStatus;
  createdAt: string;
  updatedAt: string;
  lastLockedAt?: string;
  lastUnlockedAt?: string;
  protectionMode: ProtectionMode;
  iconStatus: IconStatus;
  originalAclBackupId?: string;
}

export interface SecurityEvent {
  id: string;
  folderId?: string;
  folderName?: string;
  eventType: string;
  processName?: string;
  processPath?: string;
  processId?: number;
  description: string;
  createdAt: string;
  severity: EventSeverity;
  actionTaken: string;
}

export interface ProtectionPolicy {
  id: string;
  folderId: string;
  protectionEnabled: boolean;
  blockUnknownProcesses: boolean;
  massModificationThreshold: number;
  deleteProtection: boolean;
  renameProtection: boolean;
  extensionChangeProtection: boolean;
}

export interface RecoveryIssue {
  id: string;
  folderId?: string;
  folderPath: string;
  folderName: string;
  issueType: string;
  description: string;
  recommendedAction: string;
  canAutoRepair: boolean;
}

export interface RecoveryReport {
  databaseHealthy: boolean;
  permissionBackupsAvailable: boolean;
  foldersConsistent: boolean;
  recoveryServiceReady: boolean;
  issues: RecoveryIssue[];
  totalFoldersChecked: number;
  checkedAt: string;
}

export interface RansomwareStatus {
  active: boolean;
  threatLevel: ThreatLevel;
  monitoredFoldersCount: number;
  suspiciousEventsToday: number;
  blockedProcessesCount: number;
  monitoringEngine: 'FileSystemWatcher + Heuristic Threat Scorer';
  recentAlerts: SecurityEvent[];
}

/** Pushed by the native app as the `ransomwareAlert` event. */
export interface RansomwareAlertPayload {
  folderId: string;
  folderPath: string;
  folderName: string;
  score: number;
  threatLevel: ThreatLevel;
  indicators: string[];
  affectedFilesCount: number;
  processName?: string;
  autoLocked: boolean;
  lockedCount: number;
  detectedAt: string;
}

export interface SystemSecurityStatus {
  status: 'PROTECTED' | 'ATTENTION' | 'CRITICAL';
  statusText: string;
  isProtected: boolean;
  protectedFoldersCount: number;
  lockedFoldersCount: number;
  threatLevel: ThreatLevel;
  ransomwareActive: boolean;
  databaseHealthy: boolean;
  backupsAvailable: boolean;
  hasRecoveryIssues: boolean;
  masterPinConfigured: boolean;
  explorerIntegrationActive: boolean;
  version: string;
}

export interface UpdateInfo {
  currentVersion: string;
  availableVersion?: string;
  hasUpdate: boolean;
  releaseNotes?: string;
  mandatory?: boolean;
  status: 'Idle' | 'Checking' | 'Available' | 'Downloading' | 'Verifying' | 'Installing' | 'Ready' | 'Error';
  downloadProgress: number;
  statusMessage?: string;
  lastChecked?: string;
}

export interface AppSettings {
  autoCheckUpdates: boolean;
  updateFrequency: 'Daily' | 'Weekly' | 'Manual';
  ransomwareProtectionEnabled: boolean;
  massModificationThreshold: number;
  explorerIntegrationEnabled: boolean;
  masterPinConfigured: boolean;
  darkMode: boolean;
  startWithWindows: boolean;
  minimizeToTray: boolean;
}

export type SecurityTier = 'Relaxed' | 'Standard' | 'Maximum';

export interface UserProfile {
  userName: string;
  userRole: string;
  avatar: string;
  securityTier: SecurityTier;
  installationId: string;
  setupDate?: string;
  isCompleted: boolean;
}

export interface SetupInitialData {
  suggestedUsername: string;
  machineName: string;
  osVersion: string;
  installationId: string;
  hasMasterPin: boolean;
}

export interface CompleteSetupPayload {
  userName: string;
  userRole: string;
  avatar: string;
  securityTier: SecurityTier;
  masterPin?: string;
  darkMode: boolean;
  autoLockOnWindowClose?: boolean;
  ransomwareThreshold?: number;
  recoveryCode: string;
}


// --- Cloud vault (Phase 3) ---

export interface CloudStatus {
  signedIn: boolean;
  email: string | null;
  vaultSetUp: boolean;
  vaultUnlocked: boolean;
  apiUrl: string;
  usesFirebase: boolean;
  /** Sign in with Google is set up (googleClientId in the cloud settings). */
  usesGoogle?: boolean;
}

export interface CloudSignInResult {
  signedIn: boolean;
  needsEmailVerification: boolean;
  vaultSetUp: boolean;
  /** The password was right; the authenticator code is needed next. */
  mfaRequired?: boolean;
}

export interface MfaSetup {
  secretKey: string;
  otpauthUrl: string;
  codeLength: number;
}

export interface VaultItem {
  itemId: string;
  parentId: string | null;
  type: 'file' | 'folder';
  name: string;
  nameUnreadable: boolean;
  size: number;
  currentVersionId: string | null;
  updatedAt: string;
  deletedAt: string | null;
  /** The locked folder whose key encrypts this item, or null. */
  lockId: string | null;
  /** This folder has its own password (FR-LCK-02). */
  locked: boolean;
  /** Inside a locked folder that is not open: the name is hidden. */
  sealed: boolean;
}

// ---- Activity, alerts and insights (Phase 6) ----

export interface ActivityEntry {
  activityId: string;
  type: string;
  at: string;
  deviceId?: string;
  deviceName?: string;
  itemId?: string;
  country?: string;
  count?: number;
  bytes?: number;
}

export type AlertKind = 'anomaly' | 'ransomware' | 'new_device';
export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface SecurityAlert {
  alertId: string;
  kind: AlertKind;
  severity: AlertSeverity;
  score?: number;
  status: 'open' | 'confirmed' | 'dismissed';
  reasons: string[];
  deviceId?: string;
  startedAt: string;
  actionsTaken: string[];
  createdAt: string;
}

export interface Recommendation {
  id: string;
  title: string;
  reason: string;
  impact: number;
  action: string;
}

export interface SecurityInsights {
  score: number;
  recommendations: Recommendation[];
  hiddenCount: number;
  openAlerts: number;
  computedAt: string;
}

export interface StorageInsights {
  usage: { quotaBytes: number; usedBytes: number; fileCount: number; versionBytes: number; trashBytes: number };
  duplicates: Array<{ itemIds: string[]; size: number; reclaimableBytes: number }>;
  largest: Array<{ itemId: string; size: number }>;
  stale: Array<{ itemId: string; size: number; lastUsedAt: string }>;
  oldVersionBytes: number;
  forecast: { fullAt: string | null; dailyGrowthBytes: number };
  computedAt: string;
}

export interface AiFeatures {
  anomalyDetection: boolean;
  recommendations: boolean;
  storageReport: boolean;
  organiser: boolean;
}

export interface CloudAccount {
  email: string;
  mfaEnabled: boolean;
  quotaBytes: number;
  usedBytes: number;
  aiFeatures: AiFeatures;
  posture: { recoveryKeyConfirmed?: boolean; passphraseStrength?: 'weak' | 'fair' | 'strong' };
}

export interface CloudAlertEvent {
  alertId: string;
  kind: AlertKind;
  severity: AlertSeverity;
  summary: string;
}

export interface CloudTransferEvent {
  direction: 'upload' | 'download';
  name?: string;
  chunksDone?: number;
  chunkCount?: number;
  done?: boolean;
}

export interface CloudUploadResult {
  cancelled: boolean;
  uploaded: VaultItem[];
  failed: Array<{ name: string; error: string }>;
}

// --- Sync (Phase 4) ---

export interface SyncProblem {
  path: string;
  message: string;
  at: string;
}

export interface SyncFolderInfo {
  rootId: string;
  kind: 'vault' | 'backup';
  localPath: string;
  available: boolean;
}

export interface SyncStatus {
  state: 'stopped' | 'idle' | 'syncing' | 'paused' | 'offline' | 'error' | 'locked';
  message: string | null;
  lastSyncedAt: string | null;
  currentFile: string | null;
  realtimeConnected: boolean;
  uploaded: number;
  downloaded: number;
  paused: boolean;
  problems: SyncProblem[];
  folders: SyncFolderInfo[];
}

export interface FileVersion {
  versionId: string;
  size: number;
  createdAt: string;
  isCurrent: boolean;
  deviceName: string;
}

// ---- Ransomware restore and attack simulation (Phase 8) ----

export interface RestoreItem {
  rootId: string;
  rootKind: 'vault' | 'backup';
  relativePath: string;
  localPath: string;
  itemId: string | null;
  versionId: string | null;
  versionCreatedAt: string | null;
  /** restore: put back the version from before the attack; remove: appeared during it (to the Recycle Bin). */
  action: 'restore' | 'remove';
}

export interface RestorePlan {
  since: string;
  items: RestoreItem[];
  unavailable: string[];
}

export interface RestoreResult {
  restored: number;
  removed: number;
  problems: { path: string; message: string }[];
}

export interface SimulationResult {
  detected: boolean;
  secondsToDetect: number;
  score: number;
  level: string;
  indicators: string[];
  filesInFolder: number;
  filesAttacked: number;
  testFolder: string;
}

/** One of the account's signed-in devices (FR-DEV-01). */
export interface CloudDevice {
  deviceId: string;
  name: string;
  platform: 'windows' | 'android';
  current: boolean;
  lastSeenAt: string;
  lastSyncSeq: number;
  syncPaused: boolean;
  appVersion: string | null;
  /** Approximate location: country of the last request, when the host reports it. */
  lastCountry: string | null;
  createdAt: string | null;
}
