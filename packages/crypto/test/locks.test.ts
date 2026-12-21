// Higher-level flows built on the primitives: locked folders and a new recovery key.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import * as sc from '../src/index';

describe('locked folders', () => {
  it('opens with the password or the recovery key, and survives a password change and a new recovery key', async () => {
    const userId = 'user-lock';
    const folderId = '6f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0';
    const vault = await sc.createVault(userId, 'correct horse battery staple');
    const { lock, folderKey } = await sc.createFolderLock(folderId, 'folder password 1', vault.bundle.recoveryPublicKey);

    assert.deepEqual(await sc.openFolderLock(folderId, lock, 'folder password 1'), folderKey);
    await assert.rejects(sc.openFolderLock(folderId, lock, 'wrong password'), sc.DecryptError);
    await assert.rejects(sc.openFolderLock('00000000-0000-4000-8000-000000000000', lock, 'folder password 1'), sc.DecryptError);

    const pair = await sc.openRecoveryKeyPair(userId, vault.bundle, vault.recoveryKeyText);
    assert.deepEqual(await sc.openFolderWithRecovery(folderId, lock, pair), folderKey);

    const relocked = await sc.relockFolder(folderId, folderKey, 'new folder password', lock.sealedFolderKey);
    assert.deepEqual(await sc.openFolderLock(folderId, relocked, 'new folder password'), folderKey);
    await assert.rejects(sc.openFolderLock(folderId, relocked, 'folder password 1'), sc.DecryptError);

    const fresh = await sc.replaceRecoveryKey(userId, vault.masterKey, [{ itemId: folderId, folderKey }]);
    const bundle2 = { ...vault.bundle, ...fresh.request };
    assert.deepEqual(await sc.unlockWithRecoveryKey(userId, bundle2, fresh.recoveryKeyText), vault.masterKey);
    const pair2 = await sc.openRecoveryKeyPair(userId, bundle2, fresh.recoveryKeyText);
    const lock2 = { ...lock, sealedFolderKey: fresh.request.sealedFolderKeys[0]!.sealedFolderKey };
    assert.deepEqual(await sc.openFolderWithRecovery(folderId, lock2, pair2), folderKey);
    await assert.rejects(sc.unlockWithRecoveryKey(userId, bundle2, vault.recoveryKeyText), sc.DecryptError, 'the old key stops working');
  });
});
