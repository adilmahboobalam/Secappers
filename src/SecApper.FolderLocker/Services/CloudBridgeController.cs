using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using SecApper.Cloud;
using SecApper.Sync;

namespace SecApper.FolderLocker.Services;

/// <summary>
/// Bridge actions for the cloud vault ("cloud.*"). Every value the screens send or receive here is
/// plaintext only inside this PC; CloudService encrypts before anything reaches the server.
/// </summary>
public sealed class CloudBridgeController(Window window, CloudService cloud, SyncHost sync, Action<string, object> sendEvent)
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    /// <summary>Forgets the vault keys in memory and on this PC (Panic Lock).</summary>
    public void LockVault() => cloud.LockVault();

    /// <summary>Reports this PC's ransomware protection setting for the security score.</summary>
    public void ReportRansomwareProtection(bool on) => sync.ReportRansomwareProtection(on);

    public static bool Handles(string action) => action.StartsWith("cloud.", StringComparison.Ordinal);

    /// <summary>Runs a cloud action. Results use camelCase names, like the rest of the bridge.</summary>
    /// <summary>For Google's token exchange during Google sign-in.</summary>
    private static readonly System.Net.Http.HttpClient GoogleHttp = new() { Timeout = TimeSpan.FromSeconds(30) };

    public async Task<object?> DispatchAsync(string action, JsonElement payload) =>
        JsonSerializer.SerializeToElement(await RunAsync(action, payload), WebJson);

    private async Task<object?> RunAsync(string action, JsonElement payload)
    {
        string Str(string name) =>
            payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String
                ? p.GetString() ?? "" : "";
        string? OptStr(string name) => Str(name) is { Length: > 0 } s ? s : null;
        bool Bool(string name) =>
            payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.True;
        bool Has(string name) => payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty(name, out _);

        try
        {
            switch (action)
            {
                case "cloud.status":
                    return await cloud.GetStatusAsync();

                case "cloud.signUp":
                    return await cloud.SignUpAsync(Str("email"), Str("password"));

                case "cloud.signIn":
                    return await cloud.SignInAsync(Str("email"), Str("password"));

                case "cloud.signInWithGoogle":
                    // Opens the browser and waits until the user has signed in there (up to 5 minutes).
                    return await cloud.SignInWithGoogleAsync(GoogleHttp);

                case "cloud.deleteAccount":
                {
                    // FR-ACC-06: proved again with the password (or Google), and a code if two-step sign-in is on.
                    await cloud.DeleteAccountAsync(OptStr("password"), OptStr("code"), GoogleHttp);
                    return true;
                }

                case "cloud.completeMfa":
                    return await cloud.CompleteMfaSignInAsync(Str("code"));

                case "cloud.mfaStart":
                    return await cloud.StartMfaEnrollmentAsync();

                case "cloud.mfaFinish":
                    await cloud.FinishMfaEnrollmentAsync(Str("code"));
                    return true;

                case "cloud.mfaDisable":
                    await cloud.DisableMfaAsync(Str("password"), Str("code"));
                    return true;

                case "cloud.resetPassword":
                    await cloud.SendPasswordResetAsync(Str("email"));
                    return true;

                case "cloud.signOut":
                    await cloud.SignOutAsync();
                    return true;

                case "cloud.setupVault":
                    return new { recoveryKey = await cloud.SetUpVaultAsync(Str("passphrase")) };

                case "cloud.unlock":
                    await cloud.UnlockAsync(Str("passphrase"), Bool("remember"));
                    return true;

                case "cloud.recover":
                    await cloud.RecoverAsync(Str("recoveryKey"), Str("newPassphrase"));
                    return true;

                case "cloud.changePassphrase":
                    await cloud.ChangePassphraseAsync(Str("currentPassphrase"), Str("newPassphrase"));
                    return true;

                case "cloud.lock":
                    cloud.LockVault();
                    return true;

                case "cloud.list":
                    return await cloud.ListAsync(OptStr("parentId"), Bool("trashed"));

                case "cloud.createFolder":
                    return await cloud.CreateFolderAsync(OptStr("parentId"), Str("name"));

                case "cloud.rename":
                    return await cloud.RenameAsync(Str("itemId"), Str("name"));

                case "cloud.trash":
                    await cloud.TrashAsync(Str("itemId"));
                    return true;

                case "cloud.restore":
                    await cloud.RestoreAsync(Str("itemId"));
                    return true;

                case "cloud.deleteForever":
                    await cloud.DeleteForeverAsync(Str("itemId"));
                    return true;

                case "cloud.upload":
                    return await UploadAsync(OptStr("parentId"));

                case "cloud.download":
                    return await DownloadAsync(Str("itemId"), Str("name"));

                // ---- Restore after a ransomware attack (FR-RAN-04) ----

                case "cloud.restorePlan":
                    return await RequireEngine().PlanRestoreAsync(DateTimeOffset.Parse(Str("since")));

                case "cloud.restoreAfterAttack":
                {
                    // Planned again here, so what is restored is what is on disk now.
                    var engine = RequireEngine();
                    var plan = await engine.PlanRestoreAsync(DateTimeOffset.Parse(Str("since")));
                    return await engine.RestoreAsync(plan);
                }

                // ---- Locked folders and a new recovery key (Phase 8) ----

                case "cloud.lockFolder":
                    return await cloud.LockFolderAsync(Str("itemId"), Str("password"));

                case "cloud.openFolder":
                    await cloud.OpenFolderAsync(Str("itemId"), Str("password"));
                    return true;

                case "cloud.closeFolder":
                    cloud.CloseFolder(Str("itemId"));
                    return true;

                case "cloud.recoverFolder":
                    await cloud.RecoverFolderAsync(Str("itemId"), Str("recoveryKey"), Str("newPassword"));
                    return true;

                case "cloud.changeFolderPassword":
                    await cloud.ChangeFolderPasswordAsync(Str("itemId"), Str("newPassword"));
                    return true;

                case "cloud.removeFolderLock":
                    return await cloud.RemoveFolderLockAsync(Str("itemId"));

                case "cloud.folderOpen":
                    return cloud.IsFolderOpen(Str("itemId"));

                case "cloud.newRecoveryKey":
                    return await cloud.ReplaceRecoveryKeyAsync();

                // ---- Sync, backups and versions (Phase 4) ----

                case "cloud.syncStatus":
                    return sync.Engine?.Status ?? new SyncStatus("stopped",
                        cloud.IsUnlocked ? "Sync is starting." : "Unlock the vault to sync.", null, null, false, 0, 0, false, [], []);

                case "cloud.syncNow":
                    RequireEngine().RequestSync();
                    return true;

                case "cloud.syncPause":
                    RequireEngine().Pause("Paused by you.");
                    return true;

                case "cloud.syncResume":
                    RequireEngine().Resume();
                    return true;

                case "cloud.openVaultFolder":
                {
                    string folder = RequireEngine().VaultFolder;
                    if (!Directory.Exists(folder)) throw new InvalidOperationException($"The Vault folder was not found at {folder}.");
                    Process.Start(new ProcessStartInfo("explorer.exe", $"\"{folder}\"") { UseShellExecute = true });
                    return true;
                }

                case "cloud.addBackup":
                    return await AddBackupAsync(OptStr("path"));

                case "cloud.removeBackup":
                    await RequireEngine().RemoveBackupFolderAsync(Str("rootId"));
                    return true;

                case "cloud.versions":
                    return await VersionsAsync(Str("itemId"));

                case "cloud.restoreVersion":
                    await cloud.RestoreVersionAsync(Str("itemId"), Str("versionId"));
                    sync.Engine?.RequestSync();
                    return true;

                case "cloud.move":
                    return await cloud.MoveAsync(Str("itemId"), OptStr("parentId"), OptStr("name"));

                // ---- Devices (FR-DEV-01, 02, 04) ----

                case "cloud.devices":
                    return await cloud.ListDevicesAsync();

                case "cloud.renameDevice":
                    await cloud.RenameDeviceAsync(Str("deviceId"), Str("name"));
                    return true;

                case "cloud.signOutDevice":
                    await cloud.SignOutDeviceAsync(Str("deviceId"));
                    return true;

                // ---- Pause and resume transfers (FR-FIL-06) ----

                case "cloud.pauseTransfers":
                    cloud.PauseTransfers();
                    return true;

                case "cloud.resumeTransfers":
                    cloud.ResumeTransfers();
                    return true;

                case "cloud.transfersPaused":
                    return cloud.TransfersPaused;

                // ---- Auto-lock (FR-VLT-08) ----

                case "cloud.userActive":
                    cloud.NoteUse();
                    return true;

                case "cloud.autoLockMinutes":
                    return cloud.AutoLockMinutes;

                case "cloud.setAutoLockMinutes":
                    cloud.AutoLockMinutes = payload.GetProperty("minutes").GetInt32();
                    cloud.NoteUse();
                    return cloud.AutoLockMinutes;

                case "cloud.item":
                    return await cloud.GetItemAsync(Str("itemId"));

                // ---- Activity, alerts and insights (Phase 6) ----

                case "cloud.account":
                    return await cloud.GetAccountAsync();

                case "cloud.setAiFeatures":
                {
                    var features = new Dictionary<string, bool>();
                    if (payload.TryGetProperty("features", out var f) && f.ValueKind == JsonValueKind.Object)
                        foreach (var p in f.EnumerateObject())
                            if (p.Value.ValueKind is JsonValueKind.True or JsonValueKind.False) features[p.Name] = p.Value.GetBoolean();
                    return await cloud.SetAiFeaturesAsync(features);
                }

                case "cloud.confirmRecoveryKey":
                    await cloud.ReportPostureAsync(recoveryKeyConfirmed: true);
                    return true;

                case "cloud.activity":
                    return await cloud.ListActivityAsync(OptStr("type"), OptStr("cursor"));

                case "cloud.exportActivity":
                    return await ExportActivityAsync();

                case "cloud.alerts":
                    return await cloud.ListAlertsAsync(OptStr("status"));

                case "cloud.resolveAlert":
                    return await cloud.ResolveAlertAsync(Str("alertId"), Str("status"));

                case "cloud.securityInsights":
                    return await cloud.GetSecurityInsightsAsync();

                case "cloud.dismissRecommendation":
                    await cloud.DismissRecommendationAsync(Str("id"));
                    return true;

                case "cloud.storageInsights":
                    return await StorageInsightsAsync();

                case "cloud.reportSensitive":
                    if (Has("count") && payload.GetProperty("count").TryGetInt32(out int count) && count >= 0)
                        await cloud.ReportDeviceAsync(sensitiveUnlocked: count);
                    return true;

                default:
                    throw new InvalidOperationException($"Unrecognized bridge action: {action}");
            }
        }
        catch (AuthException ex)
        {
            throw new InvalidOperationException(ex.Message, ex);
        }
        catch (CloudApiException ex)
        {
            throw new InvalidOperationException(ex.Message, ex);
        }
    }

    /// <summary>Saves the activity log as a CSV file where the user chooses.</summary>
    private async Task<object> ExportActivityAsync()
    {
        string? target = null;
        await window.Dispatcher.InvokeAsync(() =>
        {
            var dialog = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save your Secapper activity log",
                FileName = $"secapper-activity-{DateTime.Now:yyyy-MM-dd}.csv",
                Filter = "CSV file (*.csv)|*.csv",
                OverwritePrompt = true,
            };
            if (dialog.ShowDialog(window) == true) target = dialog.FileName;
        });
        if (target is null) return new { cancelled = true };
        await File.WriteAllTextAsync(target, await cloud.ExportActivityCsvAsync());
        return new { cancelled = false, path = target };
    }

    /// <summary>The storage report, with file names decrypted on this PC (the server only has item ids).</summary>
    private async Task<object> StorageInsightsAsync()
    {
        var report = await cloud.GetStorageInsightsAsync();
        var ids = new HashSet<string>();
        void Collect(JsonElement e)
        {
            if (e.ValueKind == JsonValueKind.Object)
            {
                foreach (var p in e.EnumerateObject())
                {
                    if (p.Name is "itemId" && p.Value.ValueKind == JsonValueKind.String) ids.Add(p.Value.GetString()!);
                    else if (p.Name is "itemIds" && p.Value.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var i in p.Value.EnumerateArray())
                        {
                            if (i.ValueKind == JsonValueKind.String) ids.Add(i.GetString()!);
                        }
                    }
                    else
                    {
                        Collect(p.Value);
                    }
                }
            }
            else if (e.ValueKind == JsonValueKind.Array)
            {
                foreach (var i in e.EnumerateArray()) Collect(i);
            }
        }
        Collect(report);
        var names = new Dictionary<string, string>();
        foreach (string id in ids.Take(200))
        {
            try
            {
                var item = await cloud.GetItemAsync(id);
                names[id] = item.NameUnreadable ? "(name unavailable)" : item.Name;
            }
            catch (Exception ex) when (ex is CloudApiException or AuthException or System.Security.Cryptography.CryptographicException)
            {
                names[id] = "(name unavailable)";
            }
        }
        return new { report, names };
    }

    private SyncEngine RequireEngine() =>
        sync.Engine ?? throw new InvalidOperationException("Sync is not running. Unlock the vault first.");

    /// <summary>Backs up a folder (FR-SYNC-08): the one given, or one the user picks.</summary>
    private async Task<object> AddBackupAsync(string? path)
    {
        var engine = RequireEngine();
        if (path is null)
        {
            await window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = new Microsoft.Win32.OpenFolderDialog
                {
                    Title = "Choose a folder to back up, encrypted, to your Secapper vault",
                };
                if (dialog.ShowDialog(window) == true) path = dialog.FolderName;
            });
            if (path is null) return new { cancelled = true };
        }
        var folder = await engine.AddBackupFolderAsync(path);
        return new { cancelled = false, folder };
    }

    /// <summary>A file's versions, newest first, with the name of the device that made each one.</summary>
    private async Task<object> VersionsAsync(string itemId)
    {
        var versions = await cloud.ListVersionsAsync(itemId);
        Dictionary<string, string> names = [];
        try
        {
            names = (await cloud.ListDevicesAsync()).ToDictionary(d => d.DeviceId, d => d.Name);
        }
        catch (CloudApiException)
        {
            // Names are only a help.
        }
        return versions.Select(v => new
        {
            v.VersionId,
            v.Size,
            v.CreatedAt,
            v.IsCurrent,
            deviceName = names.TryGetValue(v.CreatedByDeviceId, out var n) ? n : "A signed-out device",
        }).ToList();
    }

    /// <summary>Lets the user pick files, then encrypts and uploads them one by one.</summary>
    private async Task<object> UploadAsync(string? parentId)
    {
        string[] files = [];
        await window.Dispatcher.InvokeAsync(() =>
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Choose files to encrypt and upload to your Secapper vault",
                Multiselect = true,
                CheckFileExists = true,
            };
            if (dialog.ShowDialog(window) == true) files = dialog.FileNames;
        });

        var uploaded = new List<VaultItem>();
        var failed = new List<object>();
        foreach (string file in files)
        {
            string name = Path.GetFileName(file);
            var progress = new Progress<TransferProgress>(p => sendEvent("cloudTransfer", new
            {
                direction = "upload",
                name,
                chunksDone = p.ChunksDone,
                chunkCount = p.ChunkCount,
            }));
            try
            {
                uploaded.Add(await cloud.UploadFileAsync(file, parentId, progress));
            }
            catch (Exception ex) when (ex is AuthException or CloudApiException or IOException or UnauthorizedAccessException)
            {
                failed.Add(new { name, error = ex.Message });
            }
        }
        sendEvent("cloudTransfer", new { direction = "upload", done = true });
        return new { cancelled = files.Length == 0, uploaded, failed };
    }

    /// <summary>Asks where to save, then downloads and decrypts the file there.</summary>
    private async Task<object> DownloadAsync(string itemId, string suggestedName)
    {
        string? target = null;
        await window.Dispatcher.InvokeAsync(() =>
        {
            var dialog = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save the decrypted file",
                FileName = suggestedName,
                OverwritePrompt = true,
            };
            if (dialog.ShowDialog(window) == true) target = dialog.FileName;
        });
        if (target is null) return new { cancelled = true };

        var progress = new Progress<TransferProgress>(p => sendEvent("cloudTransfer", new
        {
            direction = "download",
            name = suggestedName,
            chunksDone = p.ChunksDone,
            chunkCount = p.ChunkCount,
        }));
        await cloud.DownloadFileAsync(itemId, target, progress);
        sendEvent("cloudTransfer", new { direction = "download", done = true });
        return new { cancelled = false, path = target };
    }
}
