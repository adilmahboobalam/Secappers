// Calls used by the sync engine (Phase 4): the change feed, whole-vault listing, moves, version
// history and the device's sync position. Names and file keys are still encrypted and decrypted
// only here, on the PC.
using System.Security.Cryptography;
using System.Text.Json;
using SecApper.Crypto;

namespace SecApper.Cloud;

/// <summary>One entry of the change feed. <see cref="Item"/> is the item's state now (null once purged).</summary>
public sealed record VaultChange(long Seq, string ItemId, string Op, string? DeviceId, DateTimeOffset At, VaultItem? Item);

public sealed record ChangePage(IReadOnlyList<VaultChange> Changes, long LatestSeq, bool HasMore);

/// <summary>The whole vault (not in the trash) as of change <see cref="Seq"/> or later.</summary>
public sealed record VaultSnapshot(long Seq, IReadOnlyList<VaultItem> Items);

public sealed record FileVersion(string VersionId, long Size, DateTimeOffset CreatedAt, string CreatedByDeviceId, bool IsCurrent);

public sealed record DeviceCommand(string CommandId, string Type);

public sealed partial class CloudService
{
    /// <summary>Changes after <paramref name="since"/>. Throws code <c>feed_expired</c> if this PC is too far behind.</summary>
    public async Task<ChangePage> GetChangesAsync(long since, CancellationToken ct = default)
    {
        RequireUnlocked();
        var page = (await CallAsync(HttpMethod.Get, $"/v1/changes?since={since}&limit=500", ct: ct))!.Value;
        var changes = new List<VaultChange>();
        foreach (var c in page.GetProperty("changes").EnumerateArray())
        {
            changes.Add(new VaultChange(
                c.GetProperty("seq").GetInt64(),
                c.GetProperty("itemId").GetString()!,
                c.GetProperty("op").GetString()!,
                c.TryGetProperty("deviceId", out var d) ? d.GetString() : null,
                c.GetProperty("at").GetDateTimeOffset(),
                c.TryGetProperty("item", out var i) ? ItemFrom(i) : null));
        }
        return new ChangePage(changes, page.GetProperty("latestSeq").GetInt64(), page.GetProperty("hasMore").GetBoolean());
    }

    /// <summary>
    /// Lists every folder and file outside the trash. <see cref="VaultSnapshot.Seq"/> is read first,
    /// so following the feed from it afterwards misses nothing (changes seen twice are harmless).
    /// </summary>
    public async Task<VaultSnapshot> GetSnapshotAsync(CancellationToken ct = default)
    {
        RequireUnlocked();
        var account = (await CallAsync(HttpMethod.Get, "/v1/account", ct: ct))!.Value;
        long seq = account.GetProperty("latestSeq").GetInt64();

        var all = new List<VaultItem>();
        var folders = new Queue<string?>();
        folders.Enqueue(null);
        while (folders.Count > 0)
        {
            string? parent = folders.Dequeue();
            IReadOnlyList<VaultItem> children;
            try
            {
                children = await ListAsync(parent, ct: ct);
            }
            catch (CloudApiException ex) when (ex.Code == "not_found" && parent is not null)
            {
                continue; // deleted while listing; the feed will say so
            }
            foreach (var child in children)
            {
                all.Add(child);
                if (child.Type == "folder" && !child.Locked) folders.Enqueue(child.ItemId); // locked contents are not synced
            }
        }
        return new VaultSnapshot(seq, all);
    }

    /// <summary>Creates a folder with a given ID (the sync engine records the ID before the call).</summary>
    public async Task<VaultItem> CreateFolderAsync(string itemId, string? parentId, string name, CancellationToken ct = default)
    {
        RequireUnlocked();
        var keys = KeysFor(await ContextOfAsync(parentId, ct));
        var json = await CallAsync(HttpMethod.Post, "/v1/items/folders",
            new { itemId, parentId, encName = FileCrypto.EncryptName(keys.MetadataKey, itemId, CheckName(name)) }, ct: ct);
        return ItemFrom(json!.Value);
    }

    /// <summary>Moves an item to another folder (null = vault root) and optionally renames it.</summary>
    public async Task<VaultItem> MoveAsync(string itemId, string? newParentId, string? newName = null, CancellationToken ct = default)
    {
        RequireUnlocked();
        var body = new Dictionary<string, object?> { ["parentId"] = newParentId };
        if (newName is not null) body["encName"] = FileCrypto.EncryptName(KeysFor(await LockIdOfAsync(itemId, ct)).MetadataKey, itemId, CheckName(newName));
        var json = await CallAsync(HttpMethod.Patch, $"/v1/items/{itemId}", body, ct: ct);
        return ItemFrom(json!.Value);
    }

    public async Task<VaultItem> GetItemAsync(string itemId, CancellationToken ct = default)
    {
        RequireUnlocked();
        return ItemFrom((await CallAsync(HttpMethod.Get, $"/v1/items/{itemId}", ct: ct))!.Value);
    }

    // ---- Version history (FR-SYNC-06, FR-SYNC-07) ----------------------------------

    public async Task<IReadOnlyList<FileVersion>> ListVersionsAsync(string itemId, CancellationToken ct = default)
    {
        var item = await GetItemAsync(itemId, ct);
        var page = (await CallAsync(HttpMethod.Get, $"/v1/items/{itemId}/versions", ct: ct))!.Value;
        return page.GetProperty("data").EnumerateArray()
            .Select(v => new FileVersion(
                v.GetProperty("versionId").GetString()!,
                v.GetProperty("size").GetInt64(),
                v.GetProperty("createdAt").GetDateTimeOffset(),
                v.GetProperty("createdByDeviceId").GetString()!,
                v.GetProperty("versionId").GetString() == item.CurrentVersionId))
            .ToList();
    }

    /// <summary>Makes an old version the current one again, as a new version. Nothing is uploaded again.</summary>
    public async Task<string> RestoreVersionAsync(string itemId, string versionId, CancellationToken ct = default)
    {
        RequireUnlocked();
        var keys = KeysFor(await LockIdOfAsync(itemId, ct));
        var page = (await CallAsync(HttpMethod.Get, $"/v1/items/{itemId}/versions", ct: ct))!.Value;
        var old = page.GetProperty("data").EnumerateArray()
            .FirstOrDefault(v => v.GetProperty("versionId").GetString() == versionId);
        if (old.ValueKind != JsonValueKind.Object) throw new AuthException("That version no longer exists.", "not_found");

        // The file key is bound to its version ID, so it is wrapped again for the new version.
        string newVersionId = Guid.NewGuid().ToString();
        byte[] fileKey = FileCrypto.UnwrapFileKey(keys.FileKeyWrapKey, versionId, old.GetProperty("wrappedFileKey").GetString()!);
        try
        {
            await CallAsync(HttpMethod.Post, $"/v1/items/{itemId}/versions/{versionId}/restore", new
            {
                newVersionId,
                wrappedFileKey = FileCrypto.WrapFileKey(keys.FileKeyWrapKey, newVersionId, fileKey),
            }, ct: ct);
            return newVersionId;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    // ---- This device ------------------------------------------------------------------

    /// <summary>Tells the server how far this PC has synced (shown on the devices page).</summary>
    public Task ReportSyncPositionAsync(long lastSyncSeq, bool paused, CancellationToken ct = default) =>
        CallAsync(HttpMethod.Patch, "/v1/devices/me", new { lastSyncSeq, syncPaused = paused }, ct: ct);

    /// <summary>Commands sent to this PC from another device that it has not carried out yet.</summary>
    public async Task<IReadOnlyList<DeviceCommand>> GetPendingCommandsAsync(CancellationToken ct = default)
    {
        var page = (await CallAsync(HttpMethod.Get, "/v1/devices/me/commands", ct: ct))!.Value;
        return page.GetProperty("data").EnumerateArray()
            .Select(c => new DeviceCommand(c.GetProperty("commandId").GetString()!, c.GetProperty("type").GetString()!))
            .ToList();
    }

    public Task AcknowledgeCommandAsync(string commandId, bool done, string? detail = null, CancellationToken ct = default) =>
        CallAsync(HttpMethod.Post, $"/v1/devices/me/commands/{commandId}/ack",
            detail is null ? new { result = done ? "done" : "failed" } : new { result = done ? "done" : "failed", detail }, ct: ct);

    /// <summary>A current ID token, for the realtime channel's sign-in message.</summary>
    public Task<string> GetIdTokenAsync(CancellationToken ct = default) => IdTokenAsync(ct);
}

public sealed record DeviceInfo(string DeviceId, string Name, string Platform, bool Current, DateTimeOffset LastSeenAt, long LastSyncSeq, bool SyncPaused,
    string? AppVersion = null, string? LastCountry = null, DateTimeOffset? CreatedAt = null);

public sealed partial class CloudService
{
    /// <summary>The user's signed-in devices (to show which device made a version).</summary>
    public async Task<IReadOnlyList<DeviceInfo>> ListDevicesAsync(CancellationToken ct = default)
    {
        var page = (await CallAsync(HttpMethod.Get, "/v1/devices", ct: ct))!.Value;
        return page.GetProperty("data").EnumerateArray()
            .Select(d => new DeviceInfo(
                d.GetProperty("deviceId").GetString()!,
                d.GetProperty("name").GetString()!,
                d.GetProperty("platform").GetString()!,
                d.GetProperty("current").GetBoolean(),
                d.GetProperty("lastSeenAt").GetDateTimeOffset(),
                d.GetProperty("lastSyncSeq").GetInt64(),
                d.GetProperty("syncPaused").GetBoolean(),
                d.TryGetProperty("appVersion", out var v) ? v.GetString() : null,
                d.TryGetProperty("lastCountry", out var c) ? c.GetString() : null,
                d.TryGetProperty("createdAt", out var at) ? at.GetDateTimeOffset() : null))
            .ToList();
    }

    /// <summary>Renames one of the user's devices (FR-DEV-04).</summary>
    public async Task RenameDeviceAsync(string deviceId, string name, CancellationToken ct = default)
    {
        string n = name.Trim();
        if (n.Length is 0 or > 80) throw new ArgumentException("Use a device name of 1 to 80 characters.");
        await CallAsync(HttpMethod.Patch, $"/v1/devices/{Uri.EscapeDataString(deviceId)}", new { name = n }, ct: ct);
    }

    /// <summary>
    /// Signs a device out remotely (FR-DEV-02). It loses its stored keys the next time it connects
    /// and must sign in and open the vault again. Signing out this PC itself is SignOutAsync.
    /// </summary>
    public async Task SignOutDeviceAsync(string deviceId, CancellationToken ct = default) =>
        await CallAsync(HttpMethod.Delete, $"/v1/devices/{Uri.EscapeDataString(deviceId)}", ct: ct);
}
