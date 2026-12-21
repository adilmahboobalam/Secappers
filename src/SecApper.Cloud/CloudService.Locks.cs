// Locked folders (spec 6, FR-LCK-02..06) and a new recovery key (FR-VLT-07). A locked folder has
// its own key; everything inside is encrypted with it. The key is opened with the folder's
// password, kept in memory while the folder is open, and wiped when it closes.
using System.Security.Cryptography;
using System.Text.Json;
using SecApper.Crypto;

namespace SecApper.Cloud;

public sealed partial class CloudService
{
    /// <summary>How long an opened locked folder stays open without use (FR-LCK-03).</summary>
    public static TimeSpan FolderIdleTimeout { get; set; } = TimeSpan.FromMinutes(5);

    private sealed class OpenFolder(byte[] folderKey, Subkeys keys)
    {
        public byte[] FolderKey { get; } = folderKey;
        public Subkeys Keys { get; } = keys;
        public DateTimeOffset LastUsed { get; set; } = DateTimeOffset.UtcNow;
    }

    private readonly Dictionary<string, OpenFolder> _openFolders = new();
    private readonly Dictionary<string, (int Count, DateTimeOffset Until)> _folderFailures = new();
    private readonly object _foldersLock = new();

    /// <summary>Raised when a locked folder closes (by the user, the idle timer or locking the vault).</summary>
    public event Action<string>? FolderClosed;

    public bool IsFolderOpen(string folderId)
    {
        lock (_foldersLock) return _openFolders.ContainsKey(folderId) && !Expired(folderId);
    }

    /// <summary>Puts a password on a folder. Everything inside is re-encrypted with the folder's own key.</summary>
    public async Task<VaultItem> LockFolderAsync(string folderId, string password, CancellationToken ct = default)
    {
        CheckFolderPassword(password);
        var vaultKeys = RequireUnlocked();
        var raw = await GetRawAsync(folderId, ct);
        if (raw.GetProperty("type").GetString() != "folder") throw new AuthException("Only folders can be locked.", "not_a_folder");
        if (LockOf(raw) is not null) throw new AuthException("This folder is already locked.", "already_locked");
        if (LockIdOf(raw) is not null) throw new AuthException("This folder is inside a locked folder already.", "inside_locked");

        var bundle = await GetBundleAsync(ct);
        var (folderLock, folderKey) = await Task.Run(() => FolderLocks.Create(folderId, password, bundle.RecoveryPublicKey), ct);
        var folderKeys = Subkeys.Derive(folderKey);
        var rewrap = await RewrapAsync(folderId, vaultKeys, folderKeys, ct);
        var item = await CallAsync(HttpMethod.Put, $"/v1/items/{folderId}/lock", new { @lock = folderLock, rewrap }, ct: ct);
        KeepOpen(folderId, folderKey, folderKeys);
        return ItemFrom(item!.Value);
    }

    /// <summary>Opens a locked folder on this PC. After 5 wrong passwords the waits grow from 30 s to 15 min (FR-LCK-04).</summary>
    public async Task OpenFolderAsync(string folderId, string password, CancellationToken ct = default)
    {
        RequireUnlocked();
        lock (_foldersLock)
        {
            if (_folderFailures.TryGetValue(folderId, out var f) && f.Until > DateTimeOffset.UtcNow)
                throw new AuthException($"Too many wrong passwords. Try again in {Math.Ceiling((f.Until - DateTimeOffset.UtcNow).TotalSeconds)} seconds.", "too_many_attempts");
        }
        var folderLock = LockOf(await GetRawAsync(folderId, ct)) ?? throw new AuthException("This folder is not locked.", "not_locked");
        byte[] folderKey;
        try
        {
            folderKey = await Task.Run(() => FolderLocks.Open(folderId, folderLock, password), ct);
        }
        catch (DecryptException)
        {
            lock (_foldersLock)
            {
                int count = (_folderFailures.TryGetValue(folderId, out var f) ? f.Count : 0) + 1;
                var wait = count < 5 ? TimeSpan.Zero : TimeSpan.FromSeconds(Math.Min(15 * 60, 30 * Math.Pow(2, count - 5)));
                _folderFailures[folderId] = (count, DateTimeOffset.UtcNow + wait);
            }
            ReportActivity("folder_unlock_failed", folderId);
            throw new AuthException("Wrong folder password.", "wrong_folder_password");
        }
        lock (_foldersLock) _folderFailures.Remove(folderId);
        KeepOpen(folderId, folderKey, Subkeys.Derive(folderKey));
        ReportActivity("folder_unlock", folderId);
    }

    /// <summary>Opens a locked folder with the recovery key and sets a new folder password (FR-LCK-05).</summary>
    public async Task RecoverFolderAsync(string folderId, string recoveryKeyText, string newPassword, CancellationToken ct = default)
    {
        CheckFolderPassword(newPassword);
        RequireUnlocked();
        var folderLock = LockOf(await GetRawAsync(folderId, ct)) ?? throw new AuthException("This folder is not locked.", "not_locked");
        var bundle = await GetBundleAsync(ct);
        byte[] folderKey;
        try
        {
            folderKey = FolderLocks.OpenWithRecoveryKey(_session!.UserId, bundle, recoveryKeyText, folderId, folderLock);
        }
        catch (FormatException ex)
        {
            throw new AuthException(ex.Message, "bad_recovery_key");
        }
        catch (DecryptException)
        {
            throw new AuthException("This recovery key does not belong to this vault.", "wrong_recovery_key");
        }
        var relocked = await Task.Run(() => FolderLocks.Relock(folderId, folderKey, newPassword, folderLock.SealedFolderKey), ct);
        await CallAsync(HttpMethod.Put, $"/v1/items/{folderId}/lock", new { @lock = relocked }, ct: ct);
        lock (_foldersLock) _folderFailures.Remove(folderId);
        KeepOpen(folderId, folderKey, Subkeys.Derive(folderKey));
        ReportActivity("recovery_used", folderId);
    }

    /// <summary>A new password for an open locked folder.</summary>
    public async Task ChangeFolderPasswordAsync(string folderId, string newPassword, CancellationToken ct = default)
    {
        CheckFolderPassword(newPassword);
        var open = RequireOpen(folderId);
        var folderLock = LockOf(await GetRawAsync(folderId, ct)) ?? throw new AuthException("This folder is not locked.", "not_locked");
        var relocked = await Task.Run(() => FolderLocks.Relock(folderId, open.FolderKey, newPassword, folderLock.SealedFolderKey), ct);
        await CallAsync(HttpMethod.Put, $"/v1/items/{folderId}/lock", new { @lock = relocked }, ct: ct);
    }

    /// <summary>Removes the password from an open locked folder (FR-LCK-06).</summary>
    public async Task<VaultItem> RemoveFolderLockAsync(string folderId, CancellationToken ct = default)
    {
        var open = RequireOpen(folderId);
        var rewrap = await RewrapAsync(folderId, open.Keys, RequireUnlocked(), ct);
        var item = await CallAsync(HttpMethod.Delete, $"/v1/items/{folderId}/lock", new { rewrap }, ct: ct);
        CloseFolder(folderId);
        return ItemFrom(item!.Value);
    }

    /// <summary>Closes a locked folder on this PC; its key is wiped.</summary>
    public void CloseFolder(string folderId)
    {
        OpenFolder? f;
        lock (_foldersLock)
        {
            if (!_openFolders.Remove(folderId, out f)) return;
        }
        Wipe(f);
        FolderClosed?.Invoke(folderId);
    }

    public void CloseAllFolders()
    {
        string[] ids;
        lock (_foldersLock) ids = _openFolders.Keys.ToArray();
        foreach (var id in ids) CloseFolder(id);
    }

    /// <summary>Closes folders left unused for <see cref="FolderIdleTimeout"/>. The app calls this on a timer.</summary>
    public void CloseIdleFolders()
    {
        string[] idle;
        lock (_foldersLock) idle = _openFolders.Keys.Where(Expired).ToArray();
        foreach (var id in idle) CloseFolder(id);
    }

    /// <summary>
    /// A new recovery key (FR-VLT-07). The old one stops working. Every locked folder must be open,
    /// because its key is sealed again for the new recovery key. Returns the new key, shown once.
    /// </summary>
    public async Task<string> ReplaceRecoveryKeyAsync(CancellationToken ct = default)
    {
        RequireUnlocked();
        var locked = await LockedFolderIdsAsync(ct);
        var closed = locked.Where(id => !IsFolderOpen(id)).ToList();
        if (closed.Count > 0)
            throw new AuthException($"Open your locked folders first ({closed.Count} still closed): their keys are sealed again for the new recovery key.", "folders_closed");
        List<(string, byte[])> keys;
        lock (_foldersLock) keys = locked.Select(id => (id, _openFolders[id].FolderKey)).ToList();
        var fresh = FolderLocks.ReplaceRecoveryKey(_session!.UserId, _masterKey!, keys);
        await CallAsync(HttpMethod.Put, "/v1/account/keys/recovery", new
        {
            wrappedMasterKeyRecovery = fresh.WrappedMasterKeyRecovery,
            recoveryPublicKey = fresh.RecoveryPublicKey,
            wrappedRecoveryPrivateKey = fresh.WrappedRecoveryPrivateKey,
            sealedFolderKeys = fresh.SealedFolderKeys.Select(s => new { itemId = s.ItemId, sealedFolderKey = s.SealedFolderKey }),
        }, needsDevice: false, ct: ct);
        await ReportPostureAsync(recoveryKeyConfirmed: false, ct: ct);
        return fresh.RecoveryKeyText;
    }

    // ---- Helpers ----------------------------------------------------------------------

    /// <summary>IDs of every locked folder, trash included. Locks are not nested, so locked folders are not walked into.</summary>
    private async Task<List<string>> LockedFolderIdsAsync(CancellationToken ct)
    {
        var ids = new HashSet<string>();
        async Task Walk(string? parentId, bool trashed)
        {
            string? cursor = null;
            do
            {
                string q = trashed ? "?trashed=true&limit=500" : parentId is null ? "?limit=500" : $"?parentId={parentId}&limit=500";
                if (cursor is not null) q += $"&cursor={cursor}";
                var page = (await CallAsync(HttpMethod.Get, $"/v1/items{q}", ct: ct))!.Value;
                foreach (var i in page.GetProperty("data").EnumerateArray())
                {
                    string id = i.GetProperty("itemId").GetString()!;
                    if (LockOf(i) is not null) ids.Add(id);
                    else if (!trashed && i.GetProperty("type").GetString() == "folder") await Walk(id, false);
                }
                cursor = page.GetProperty("nextCursor").GetString();
            } while (cursor is not null);
        }
        await Walk(null, false);
        await Walk(null, true);
        return ids.ToList();
    }

    /// <summary>Every name and file key inside a folder, decrypted with <paramref name="from"/> and encrypted with <paramref name="to"/>.</summary>
    private async Task<object> RewrapAsync(string folderId, Subkeys from, Subkeys to, CancellationToken ct)
    {
        var keys = (await CallAsync(HttpMethod.Get, $"/v1/items/{folderId}/subtree-keys", ct: ct))!.Value;
        var items = new List<object>();
        foreach (var i in keys.GetProperty("items").EnumerateArray())
        {
            string id = i.GetProperty("itemId").GetString()!;
            string name;
            try
            {
                name = FileCrypto.DecryptName(from.MetadataKey, id, i.GetProperty("encName").GetString()!);
            }
            catch (Exception ex) when (ex is DecryptException or FormatException)
            {
                throw new AuthException("An item inside cannot be decrypted, so the folder was not changed.", "unreadable");
            }
            items.Add(new { itemId = id, encName = FileCrypto.EncryptName(to.MetadataKey, id, name) });
        }
        var versions = new List<object>();
        foreach (var v in keys.GetProperty("versions").EnumerateArray())
        {
            string vid = v.GetProperty("versionId").GetString()!;
            byte[] fk = FileCrypto.UnwrapFileKey(from.FileKeyWrapKey, vid, v.GetProperty("wrappedFileKey").GetString()!);
            versions.Add(new { versionId = vid, wrappedFileKey = FileCrypto.WrapFileKey(to.FileKeyWrapKey, vid, fk) });
            CryptographicOperations.ZeroMemory(fk);
        }
        return new { items, versions };
    }

    private void KeepOpen(string folderId, byte[] folderKey, Subkeys keys)
    {
        OpenFolder? old;
        lock (_foldersLock)
        {
            _openFolders.Remove(folderId, out old);
            _openFolders[folderId] = new OpenFolder(folderKey, keys);
        }
        if (old is not null) Wipe(old);
    }

    private bool Expired(string folderId) =>
        _openFolders.TryGetValue(folderId, out var f) && DateTimeOffset.UtcNow - f.LastUsed > FolderIdleTimeout;

    private OpenFolder RequireOpen(string folderId)
    {
        RequireUnlocked();
        CloseIdleFolders();
        lock (_foldersLock)
        {
            if (!_openFolders.TryGetValue(folderId, out var f)) throw new AuthException("Open the locked folder first.", "folder_locked");
            f.LastUsed = DateTimeOffset.UtcNow;
            return f;
        }
    }

    /// <summary>Keys for items of a lock context (null: the vault). Throws if that locked folder is not open.</summary>
    private Subkeys KeysFor(string? lockId) => lockId is null ? RequireUnlocked() : RequireOpen(lockId).Keys;

    private Subkeys? KeysOrNull(string? lockId)
    {
        if (lockId is null) return _subkeys;
        lock (_foldersLock)
        {
            if (!_openFolders.TryGetValue(lockId, out var f) || Expired(lockId)) return null;
            f.LastUsed = DateTimeOffset.UtcNow;
            return f.Keys;
        }
    }

    private VaultItem ItemFrom(JsonElement raw) => ToItem(raw, KeysOrNull(LockIdOf(raw)));

    private async Task<JsonElement> GetRawAsync(string itemId, CancellationToken ct) =>
        (await CallAsync(HttpMethod.Get, $"/v1/items/{itemId}", ct: ct))!.Value;

    private async Task<string?> LockIdOfAsync(string itemId, CancellationToken ct) => LockIdOf(await GetRawAsync(itemId, ct));

    /// <summary>The lock context for new items in <paramref name="parentId"/>.</summary>
    private async Task<string?> ContextOfAsync(string? parentId, CancellationToken ct)
    {
        if (parentId is null) return null;
        var p = await GetRawAsync(parentId, ct);
        return LockOf(p) is not null ? parentId : LockIdOf(p);
    }

    private static string? LockIdOf(JsonElement raw) =>
        raw.TryGetProperty("lockId", out var l) && l.ValueKind == JsonValueKind.String ? l.GetString() : null;

    private static FolderLock? LockOf(JsonElement raw) =>
        raw.TryGetProperty("lock", out var l) && l.ValueKind == JsonValueKind.Object ? l.Deserialize<FolderLock>(ApiClient.Json) : null;

    private static void Wipe(OpenFolder f)
    {
        CryptographicOperations.ZeroMemory(f.FolderKey);
        CryptographicOperations.ZeroMemory(f.Keys.FileKeyWrapKey);
        CryptographicOperations.ZeroMemory(f.Keys.MetadataKey);
        CryptographicOperations.ZeroMemory(f.Keys.DedupKey);
    }

    private static void CheckFolderPassword(string password)
    {
        if (password.Length < 8) throw new AuthException("Use a folder password of at least 8 characters.", "weak_password");
    }
}
