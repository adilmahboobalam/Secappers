// Same labels as ACTIVITY_LABELS in packages/cloud (the phone app), for the desktop screens.

/** Plain-language labels for activity types, shared by the desktop and phone screens. */
export const ACTIVITY_LABELS: Record<string, string> = {
  sign_in: 'Signed in',
  vault_open: 'Opened the vault',
  vault_open_failed: 'Wrong vault passphrase',
  upload: 'Uploaded a file',
  download: 'Downloaded a file',
  rename: 'Renamed an item',
  move: 'Moved an item',
  trash: 'Moved to trash',
  restore: 'Restored from trash',
  purge: 'Deleted for good',
  version_restore: 'Restored an older version',
  folder_lock: 'Locked a folder',
  folder_unlock: 'Unlocked a folder',
  folder_unlock_failed: 'Wrong folder password',
  local_lock: 'Locked a folder on the PC',
  local_unlock: 'Unlocked a folder on the PC',
  local_unlock_failed: 'Wrong password for a PC folder',
  threat_detected: 'Ransomware activity stopped',
  device_added: 'New device added',
  device_revoked: 'Device signed out',
  passphrase_changed: 'Changed the vault passphrase',
  recovery_used: 'Used the recovery key',
  mfa_changed: 'Changed two-step sign-in',
};

/** Activity types worth a warning colour in lists. */
export const WARNING_ACTIVITY = new Set(['vault_open_failed', 'folder_unlock_failed', 'local_unlock_failed', 'threat_detected', 'device_revoked', 'recovery_used']);
