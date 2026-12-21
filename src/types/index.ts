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
}

export interface CloudSignInResult {
  signedIn: boolean;
  needsEmailVerification: boolean;
  vaultSetUp: boolean;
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
