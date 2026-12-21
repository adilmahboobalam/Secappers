// Desktop side of the Secapper cloud vault (Phase 3): sign-in, vault keys, encrypted folders and
// manual upload/download. Everything is encrypted here before it leaves the PC
// (docs/design/encryption-spec.md); the server only stores ciphertext.
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SecApper.Crypto;

namespace SecApper.Cloud;

public sealed record CloudStatus(bool SignedIn, string? Email, bool VaultSetUp, bool VaultUnlocked, string ApiUrl, bool UsesFirebase);

public sealed record SignInResult(bool SignedIn, bool NeedsEmailVerification, bool VaultSetUp);

public sealed record VaultItem(
    string ItemId, string? ParentId, string Type, string Name, bool NameUnreadable,
    long Size, string? CurrentVersionId, DateTimeOffset UpdatedAt, DateTimeOffset? DeletedAt,
    string? DedupHash = null);

/// <summary>A version that finished uploading.</summary>
public sealed record UploadedVersion(string ItemId, string VersionId, long Size, string DedupHash);

public sealed record TransferProgress(string ItemId, int ChunksDone, int ChunkCount);

public sealed partial class CloudService : IDisposable
{
    private readonly CloudSettings _settings;
    private readonly AuthClient _auth;
    private readonly ApiClient _api;
    private readonly ISessionStore _store;
    private readonly string _deviceName;
    private readonly string _appVersion;
    private readonly SemaphoreSlim _tokenLock = new(1, 1);

    private Session? _session;
    private byte[]? _masterKey;
    private Subkeys? _subkeys;
    private bool? _vaultSetUp;

    public CloudService(CloudSettings settings, HttpClient http, ISessionStore store, string deviceName, string appVersion)
    {
        _settings = settings;
        _auth = new AuthClient(http, settings);
        _api = new ApiClient(http, settings);
        _store = store;
        _deviceName = deviceName;
        _appVersion = appVersion;
        _session = store.Load();
        if (_session?.RememberedMasterKey is { } mk) SetKeys(Base64Url.Decode(mk));
    }

    public bool IsSignedIn => _session?.DeviceId is not null;
    public bool IsUnlocked => _masterKey is not null;
    public string? UserId => _session?.UserId;
    public string? DeviceId => _session?.DeviceId;
    public string DeviceName => _deviceName;
    public string ApiBaseUrl => _settings.ApiBaseUrl;

    /// <summary>Raised when this PC is signed out, by the user or remotely (FR-DEV-02).</summary>
    public event Action? SignedOut;

    /// <summary>Raised when the vault is locked (keys forgotten).</summary>
    public event Action? VaultLocked;

    /// <summary>Raised when the vault is opened (set up, unlocked or recovered).</summary>
    public event Action? VaultUnlocked;

    // ---- Status and sign-in -------------------------------------------------

    public async Task<CloudStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (IsSignedIn && _vaultSetUp is null)
        {
            try
            {
                var acc = await CallAsync(HttpMethod.Get, "/v1/account", ct: ct);
                _vaultSetUp = acc!.Value.GetProperty("vaultSetUp").GetBoolean();
            }
            catch (CloudApiException ex) when (ex.Code == "offline")
            {
                // Offline: report what is known.
            }
        }
        return new CloudStatus(IsSignedIn, _session?.Email, _vaultSetUp ?? false, IsUnlocked, _settings.ApiBaseUrl, _settings.UsesFirebase);
    }

    public async Task<SignInResult> SignUpAsync(string email, string password, CancellationToken ct = default)
    {
        if (password.Length < 8) throw new AuthException("Choose a password of at least 8 characters.", "weak_password");
        var auth = await _auth.SignUpAsync(email, password, ct);
        if (_settings.UsesFirebase)
        {
            await _auth.SendEmailVerificationAsync(auth.IdToken, ct);
            return new SignInResult(false, true, false);
        }
        return await CompleteSignInAsync(auth, ct);
    }

    public async Task<SignInResult> SignInAsync(string email, string password, CancellationToken ct = default) =>
        await CompleteSignInAsync(await _auth.SignInAsync(email, password, ct), ct);

    public Task SendPasswordResetAsync(string email, CancellationToken ct = default) => _auth.SendPasswordResetAsync(email, ct);

    private async Task<SignInResult> CompleteSignInAsync(AuthResult auth, CancellationToken ct)
    {
        var previous = _store.Load();
        var session = new Session
        {
            UserId = auth.UserId,
            Email = auth.Email,
            IdToken = auth.IdToken,
            RefreshToken = auth.RefreshToken,
            IdTokenExpiresAt = auth.ExpiresAt,
            // Same account on this PC again: keep the device registration.
            DeviceId = previous?.UserId == auth.UserId ? previous.DeviceId : null,
        };
        LockVault();
        _session = session;

        JsonElement account;
        try
        {
            account = (await CallAsync(HttpMethod.Post, "/v1/account", new { }, needsDevice: false, ct: ct))!.Value;
        }
        catch (CloudApiException ex) when (ex.Code == "email_not_verified")
        {
            _session = null;
            return new SignInResult(false, true, false);
        }
        _vaultSetUp = account.GetProperty("vaultSetUp").GetBoolean();

        if (session.DeviceId is not null)
        {
            try
            {
                await CallAsync(HttpMethod.Patch, "/v1/devices/me", new { appVersion = _appVersion }, forgetIfRevoked: false, ct: ct);
            }
            catch (CloudApiException ex) when (ex.Code == "device_revoked")
            {
                session.DeviceId = null;
            }
        }
        if (session.DeviceId is null)
        {
            var device = await CallAsync(HttpMethod.Post, "/v1/devices",
                new { name = _deviceName, platform = "windows", appVersion = _appVersion }, needsDevice: false, ct: ct);
            session.DeviceId = device!.Value.GetProperty("deviceId").GetString();
        }
        _store.Save(session);
        return new SignInResult(true, false, _vaultSetUp.Value);
    }

    public async Task SignOutAsync(CancellationToken ct = default)
    {
        if (_session?.DeviceId is { } id)
        {
            try
            {
                await CallAsync(HttpMethod.Delete, $"/v1/devices/{id}", ct: ct);
            }
            catch (CloudApiException)
            {
                // Signing out locally must work offline too.
            }
        }
        LockVault();
        _session = null;
        _vaultSetUp = null;
        _store.Clear();
        SignedOut?.Invoke();
    }

    // ---- Vault keys -----------------------------------------------------------

    /// <summary>Creates the vault keys. Returns the recovery key, which is shown once.</summary>
    public async Task<string> SetUpVaultAsync(string passphrase, CancellationToken ct = default)
    {
        RequireSignedIn();
        CheckPassphrase(passphrase);
        var vault = VaultKeys.Create(_session!.UserId, passphrase);
        await CallAsync(HttpMethod.Put, "/v1/account/keys", vault.Bundle, needsDevice: false, ct: ct);
        _vaultSetUp = true;
        SetKeys(vault.MasterKey);
        await ReportPostureAsync(recoveryKeyConfirmed: false, passphraseStrength: PassphraseStrength(passphrase), ct: ct);
        return vault.RecoveryKeyText;
    }

    public async Task UnlockAsync(string passphrase, bool rememberOnThisPc, CancellationToken ct = default)
    {
        var bundle = await GetBundleAsync(ct);
        byte[] mk;
        try
        {
            mk = await Task.Run(() => VaultKeys.UnlockWithPassphrase(_session!.UserId, bundle, passphrase), ct);
        }
        catch (DecryptException)
        {
            ReportActivity("vault_open_failed");
            throw new AuthException("Wrong vault passphrase.", "wrong_passphrase");
        }
        SetKeys(mk);
        Remember(rememberOnThisPc);
        ReportActivity("vault_open");
    }

    /// <summary>Opens the vault with the recovery key and sets a new passphrase.</summary>
    public async Task RecoverAsync(string recoveryKeyText, string newPassphrase, CancellationToken ct = default)
    {
        CheckPassphrase(newPassphrase);
        var bundle = await GetBundleAsync(ct);
        byte[] mk;
        try
        {
            mk = await Task.Run(() => VaultKeys.UnlockWithRecoveryKey(_session!.UserId, bundle, recoveryKeyText), ct);
        }
        catch (FormatException ex)
        {
            throw new AuthException(ex.Message, "bad_recovery_key");
        }
        catch (DecryptException)
        {
            throw new AuthException("This recovery key does not belong to this vault.", "wrong_recovery_key");
        }
        await ReplacePassphraseAsync(bundle, mk, newPassphrase, ct);
        SetKeys(mk);
        Remember(false);
        ReportActivity("recovery_used");
        await ReportPostureAsync(passphraseStrength: PassphraseStrength(newPassphrase), ct: ct);
    }

    public async Task ChangePassphraseAsync(string current, string next, CancellationToken ct = default)
    {
        CheckPassphrase(next);
        var bundle = await GetBundleAsync(ct);
        byte[] mk;
        try
        {
            mk = await Task.Run(() => VaultKeys.UnlockWithPassphrase(_session!.UserId, bundle, current), ct);
        }
        catch (DecryptException)
        {
            throw new AuthException("The current passphrase is wrong.", "wrong_passphrase");
        }
        await ReplacePassphraseAsync(bundle, mk, next, ct);
        SetKeys(mk);
        await ReportPostureAsync(passphraseStrength: PassphraseStrength(next), ct: ct);
    }

    private async Task ReplacePassphraseAsync(KeyBundle bundle, byte[] mk, string passphrase, CancellationToken ct)
    {
        var (kdf, wrapped) = await Task.Run(() => VaultKeys.RewrapMasterKey(_session!.UserId, mk, passphrase), ct);
        await CallAsync(HttpMethod.Put, "/v1/account/keys/passphrase", new
        {
            kdf = KdfParamsDto.From(kdf),
            wrappedMasterKey = wrapped,
            expectedWrappedMasterKey = bundle.WrappedMasterKey,
        }, needsDevice: false, ct: ct);
    }

    /// <summary>Forgets the keys in memory and on this PC. Cloud files stay as they are.</summary>
    public void LockVault()
    {
        bool wasUnlocked = _masterKey is not null;
        ClearKeysInMemory();
        if (_session?.RememberedMasterKey is not null)
        {
            _session.RememberedMasterKey = null;
            _store.Save(_session);
        }
        if (wasUnlocked) VaultLocked?.Invoke();
    }

    private void ClearKeysInMemory()
    {
        if (_masterKey is not null) CryptographicOperations.ZeroMemory(_masterKey);
        if (_subkeys is not null)
        {
            CryptographicOperations.ZeroMemory(_subkeys.FileKeyWrapKey);
            CryptographicOperations.ZeroMemory(_subkeys.MetadataKey);
            CryptographicOperations.ZeroMemory(_subkeys.DedupKey);
        }
        _masterKey = null;
        _subkeys = null;
    }

    private void SetKeys(byte[] masterKey)
    {
        bool wasLocked = _masterKey is null;
        if (_masterKey is not null && !ReferenceEquals(_masterKey, masterKey)) ClearKeysInMemory();
        _masterKey = masterKey;
        _subkeys = Subkeys.Derive(masterKey);
        if (wasLocked) VaultUnlocked?.Invoke();
    }

    private void Remember(bool remember)
    {
        if (_session is null) return;
        _session.RememberedMasterKey = remember && _masterKey is not null ? Base64Url.Encode(_masterKey) : null;
        _store.Save(_session);
    }

    private async Task<KeyBundle> GetBundleAsync(CancellationToken ct)
    {
        RequireSignedIn();
        try
        {
            var json = await CallAsync(HttpMethod.Get, "/v1/account/keys", needsDevice: false, ct: ct);
            return json!.Value.Deserialize<KeyBundle>(ApiClient.Json)!;
        }
        catch (CloudApiException ex) when (ex.Code == "vault_not_set_up")
        {
            throw new AuthException("Set up the vault first.", "vault_not_set_up");
        }
    }

    private static void CheckPassphrase(string passphrase)
    {
        if (passphrase.Length < 10)
            throw new AuthException("Use a vault passphrase of at least 10 characters. A few random words work well.", "weak_passphrase");
    }

    // ---- Files and folders ------------------------------------------------------

    public async Task<IReadOnlyList<VaultItem>> ListAsync(string? parentId, bool trashed = false, CancellationToken ct = default)
    {
        var keys = RequireUnlocked();
        var items = new List<VaultItem>();
        string? cursor = null;
        do
        {
            string q = trashed ? "?trashed=true" : parentId is null ? "?" : $"?parentId={parentId}";
            if (cursor is not null) q += $"&cursor={cursor}";
            var page = (await CallAsync(HttpMethod.Get, $"/v1/items{q}&limit=500".Replace("?&", "?"), ct: ct))!.Value;
            foreach (var i in page.GetProperty("data").EnumerateArray()) items.Add(ToItem(i, keys));
            cursor = page.GetProperty("nextCursor").GetString();
        } while (cursor is not null);
        return items
            .OrderByDescending(i => i.Type == "folder")
            .ThenBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    public async Task<VaultItem> CreateFolderAsync(string? parentId, string name, CancellationToken ct = default)
    {
        var keys = RequireUnlocked();
        name = CheckName(name);
        string itemId = Guid.NewGuid().ToString();
        var json = await CallAsync(HttpMethod.Post, "/v1/items/folders",
            new { itemId, parentId, encName = FileCrypto.EncryptName(keys.MetadataKey, itemId, name) }, ct: ct);
        return ToItem(json!.Value, keys);
    }

    public async Task<VaultItem> RenameAsync(string itemId, string newName, CancellationToken ct = default)
    {
        var keys = RequireUnlocked();
        var json = await CallAsync(HttpMethod.Patch, $"/v1/items/{itemId}",
            new { encName = FileCrypto.EncryptName(keys.MetadataKey, itemId, CheckName(newName)) }, ct: ct);
        return ToItem(json!.Value, keys);
    }

    public async Task TrashAsync(string itemId, CancellationToken ct = default)
    {
        RequireUnlocked();
        await CallAsync(HttpMethod.Delete, $"/v1/items/{itemId}", ct: ct);
    }

    public async Task RestoreAsync(string itemId, CancellationToken ct = default)
    {
        RequireUnlocked();
        await CallAsync(HttpMethod.Post, $"/v1/items/{itemId}/restore", ct: ct);
    }

    public async Task DeleteForeverAsync(string itemId, CancellationToken ct = default)
    {
        RequireUnlocked();
        await CallAsync(HttpMethod.Delete, $"/v1/items/{itemId}?permanent=true", ct: ct);
    }

    /// <summary>Encrypts a local file and uploads it as a new vault file.</summary>
    public async Task<VaultItem> UploadFileAsync(string localPath, string? parentId, IProgress<TransferProgress>? progress = null, CancellationToken ct = default)
    {
        var keys = RequireUnlocked();
        var uploaded = await UploadNewFileAsync(localPath, parentId, Path.GetFileName(localPath), progress, ct);
        var item = await CallAsync(HttpMethod.Get, $"/v1/items/{uploaded.ItemId}", ct: ct);
        return ToItem(item!.Value, keys);
    }

    /// <summary>Uploads a local file as a new vault file named <paramref name="name"/>.</summary>
    public Task<UploadedVersion> UploadNewFileAsync(string localPath, string? parentId, string name, IProgress<TransferProgress>? progress = null, CancellationToken ct = default) =>
        UploadCoreAsync(localPath, Guid.NewGuid().ToString(), parentId, CheckName(name), baseVersionId: null, progress, ct);

    /// <summary>
    /// Uploads a local file as the next version of <paramref name="itemId"/>. Fails with
    /// <see cref="CloudApiException"/> code <c>version_conflict</c> when the cloud's current version is
    /// no longer <paramref name="baseVersionId"/>: someone changed the file meanwhile (FR-SYNC-05).
    /// </summary>
    public Task<UploadedVersion> UploadNewVersionAsync(string localPath, string itemId, string baseVersionId, IProgress<TransferProgress>? progress = null, CancellationToken ct = default) =>
        UploadCoreAsync(localPath, itemId, parentId: null, name: null, baseVersionId, progress, ct);

    /// <summary>The keyed duplicate hash of a local file (matches <see cref="VaultItem.DedupHash"/> for the same content).</summary>
    public async Task<string> ComputeDedupHashAsync(string localPath, CancellationToken ct = default)
    {
        var keys = RequireUnlocked();
        await using var stream = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, useAsync: true);
        return await DedupHashAsync(stream, keys, ct);
    }

    private static async Task<string> DedupHashAsync(Stream stream, Subkeys keys, CancellationToken ct)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keys.DedupKey);
        var buffer = new byte[1 << 20];
        int n;
        while ((n = await stream.ReadAsync(buffer, ct)) > 0) hmac.AppendData(buffer, 0, n);
        return Base64Url.Encode(hmac.GetHashAndReset());
    }

    private async Task<UploadedVersion> UploadCoreAsync(
        string localPath, string itemId, string? parentId, string? name, string? baseVersionId,
        IProgress<TransferProgress>? progress, CancellationToken ct)
    {
        var keys = RequireUnlocked();
        string versionId = Guid.NewGuid().ToString();
        byte[] fileKey = FileCrypto.NewFileKey();
        try
        {
            await using var stream = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
            long size = stream.Length;
            if (size > 2L * 1024 * 1024 * 1024) throw new AuthException("Files can be up to 2 GB.", "file_too_large");
            int chunkCount = FileCrypto.ChunkCountFor(size);

            // The duplicate hash needs the whole file, so it is computed in a first pass.
            string dedup = await DedupHashAsync(stream, keys, ct);
            stream.Position = 0;

            var body = new Dictionary<string, object?>
            {
                ["itemId"] = itemId,
                ["versionId"] = versionId,
                ["size"] = size,
                ["chunkCount"] = chunkCount,
                ["wrappedFileKey"] = FileCrypto.WrapFileKey(keys.FileKeyWrapKey, versionId, fileKey),
                ["dedupHash"] = dedup,
            };
            if (baseVersionId is null)
            {
                body["parentId"] = parentId;
                body["encName"] = FileCrypto.EncryptName(keys.MetadataKey, itemId, name!);
            }
            else
            {
                body["baseVersionId"] = baseVersionId;
            }

            var start = (await CallAsync(HttpMethod.Post, "/v1/uploads", body, ct: ct))!.Value;
            string uploadId = start.GetProperty("uploadId").GetString()!;

            var links = ReadLinks(start);
            int done = 0;
            await foreach (var (index, sealedChunk) in FileCrypto.EncryptStreamAsync(stream, size, fileKey, versionId, ct: ct))
            {
                if (!links.TryGetValue(index, out string? url))
                {
                    // Links come 100 at a time; ask for the next ones.
                    links = ReadLinks((await CallAsync(HttpMethod.Get, $"/v1/uploads/{uploadId}", ct: ct))!.Value);
                    url = links[index];
                }
                await _api.PutChunkAsync(url, sealedChunk, ct);
                progress?.Report(new TransferProgress(itemId, ++done, chunkCount));
            }

            await CallAsync(HttpMethod.Post, $"/v1/uploads/{uploadId}/complete", ct: ct);
            return new UploadedVersion(itemId, versionId, size, dedup);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    /// <summary>Downloads and decrypts the current version of a vault file to <paramref name="destinationPath"/>.</summary>
    public async Task DownloadFileAsync(string itemId, string destinationPath, IProgress<TransferProgress>? progress = null, CancellationToken ct = default)
    {
        RequireUnlocked();
        var item = (await CallAsync(HttpMethod.Get, $"/v1/items/{itemId}", ct: ct))!.Value;
        if (!item.TryGetProperty("currentVersion", out var current)) throw new AuthException("This item is not a file.", "not_a_file");
        await DownloadVersionAsync(itemId, current.GetProperty("versionId").GetString()!, destinationPath, progress, ct);
    }

    /// <summary>
    /// Downloads and decrypts one version of a vault file. The file appears at
    /// <paramref name="destinationPath"/> only once it is complete and checked.
    /// </summary>
    public async Task DownloadVersionAsync(string itemId, string versionId, string destinationPath, IProgress<TransferProgress>? progress = null, CancellationToken ct = default)
    {
        var keys = RequireUnlocked();
        string tmp = destinationPath + ".secapper-download";
        byte[]? fileKey = null;
        try
        {
            await using (var output = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            {
                int from = 0, count = 1;
                long written = 0, size = 0;
                while (from < count)
                {
                    var page = (await CallAsync(HttpMethod.Get, $"/v1/items/{itemId}/versions/{versionId}/download?from={from}", ct: ct))!.Value;
                    count = page.GetProperty("chunkCount").GetInt32();
                    size = page.GetProperty("size").GetInt64();
                    string chunksVersionId = page.GetProperty("chunksVersionId").GetString()!;
                    fileKey ??= FileCrypto.UnwrapFileKey(keys.FileKeyWrapKey, versionId, page.GetProperty("wrappedFileKey").GetString()!);

                    foreach (var link in page.GetProperty("chunks").EnumerateArray())
                    {
                        int index = link.GetProperty("index").GetInt32();
                        byte[] sealedChunk = await _api.GetChunkAsync(link.GetProperty("url").GetString()!, ct);
                        byte[] plain = FileCrypto.DecryptChunk(fileKey, chunksVersionId, index, index == count - 1, sealedChunk);
                        await output.WriteAsync(plain, ct);
                        written += plain.Length;
                        CryptographicOperations.ZeroMemory(plain);
                        from = index + 1;
                        progress?.Report(new TransferProgress(itemId, from, count));
                    }
                }
                if (written != size) throw new DecryptException("The downloaded file is incomplete.");
            }
            File.Move(tmp, destinationPath, overwrite: true);
        }
        catch
        {
            if (File.Exists(tmp)) File.Delete(tmp);
            throw;
        }
        finally
        {
            if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    // ---- Helpers ------------------------------------------------------------------

    private static Dictionary<int, string> ReadLinks(JsonElement upload) =>
        upload.GetProperty("links").EnumerateArray()
            .ToDictionary(l => l.GetProperty("index").GetInt32(), l => l.GetProperty("url").GetString()!);

    private static string CheckName(string name)
    {
        name = name.Trim();
        if (name.Length == 0 || System.Text.Encoding.UTF8.GetByteCount(name) > 255 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new AuthException("Use a name of 1 to 255 characters without \\ / : * ? \" < > |.", "bad_name");
        return name;
    }

    private static VaultItem ToItem(JsonElement i, Subkeys keys)
    {
        string itemId = i.GetProperty("itemId").GetString()!;
        string name;
        bool unreadable = false;
        try
        {
            name = FileCrypto.DecryptName(keys.MetadataKey, itemId, i.GetProperty("encName").GetString()!);
        }
        catch (Exception ex) when (ex is DecryptException or FormatException)
        {
            name = "(name cannot be decrypted)";
            unreadable = true;
        }
        var version = i.TryGetProperty("currentVersion", out var v) ? v : (JsonElement?)null;
        return new VaultItem(
            itemId,
            i.GetProperty("parentId").GetString(),
            i.GetProperty("type").GetString()!,
            name,
            unreadable,
            version?.GetProperty("size").GetInt64() ?? 0,
            version?.GetProperty("versionId").GetString(),
            i.GetProperty("updatedAt").GetDateTimeOffset(),
            i.GetProperty("deletedAt").ValueKind == JsonValueKind.Null ? null : i.GetProperty("deletedAt").GetDateTimeOffset(),
            version is { } cv && cv.TryGetProperty("dedupHash", out var dh) ? dh.GetString() : null);
    }

    private void RequireSignedIn()
    {
        if (_session is null) throw new AuthException("Sign in first.", "unauthenticated");
    }

    private Subkeys RequireUnlocked()
    {
        RequireSignedIn();
        return _subkeys ?? throw new AuthException("Unlock the vault first.", "vault_locked");
    }

    private async Task<string> IdTokenAsync(CancellationToken ct)
    {
        RequireSignedIn();
        await _tokenLock.WaitAsync(ct);
        try
        {
            var s = _session!;
            if (s.IdToken is null || s.IdTokenExpiresAt <= DateTimeOffset.UtcNow)
            {
                var fresh = await _auth.RefreshAsync(s, ct);
                s.IdToken = fresh.IdToken;
                s.RefreshToken = fresh.RefreshToken ?? s.RefreshToken;
                s.IdTokenExpiresAt = fresh.ExpiresAt;
                _store.Save(s);
            }
            return s.IdToken;
        }
        finally
        {
            _tokenLock.Release();
        }
    }

    private async Task<JsonElement?> CallAsync(HttpMethod method, string path, object? body = null, bool needsDevice = true, bool forgetIfRevoked = true, CancellationToken ct = default)
    {
        string token = await IdTokenAsync(ct);
        try
        {
            return await _api.SendAsync(method, path, token, needsDevice ? _session!.DeviceId : null, body, ct);
        }
        catch (CloudApiException ex) when (ex.Status == HttpStatusCode.Unauthorized && ex.Code == "unauthenticated")
        {
            // The token was revoked or expired early: refresh once and retry.
            _session!.IdToken = null;
            token = await IdTokenAsync(ct);
            return await _api.SendAsync(method, path, token, needsDevice ? _session!.DeviceId : null, body, ct);
        }
        catch (CloudApiException ex) when (ex.Code == "device_revoked" && forgetIfRevoked)
        {
            // Signed out from another device (FR-DEV-02): forget everything on this PC.
            LockVault();
            _session = null;
            _vaultSetUp = null;
            _store.Clear();
            SignedOut?.Invoke();
            throw new AuthException("This PC was signed out of Secapper. Sign in again.", "device_revoked");
        }
    }

    public static string DefaultDeviceName() => Environment.MachineName.Length > 80 ? Environment.MachineName[..80] : Environment.MachineName;

    public void Dispose()
    {
        ClearKeysInMemory();
        _tokenLock.Dispose();
    }
}
