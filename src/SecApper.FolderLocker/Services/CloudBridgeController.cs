using System.IO;
using System.Text.Json;
using System.Windows;
using SecApper.Cloud;

namespace SecApper.FolderLocker.Services;

/// <summary>
/// Bridge actions for the cloud vault ("cloud.*"). Every value the screens send or receive here is
/// plaintext only inside this PC; CloudService encrypts before anything reaches the server.
/// </summary>
public sealed class CloudBridgeController(Window window, CloudService cloud, Action<string, object> sendEvent)
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    /// <summary>Forgets the vault keys in memory and on this PC (Panic Lock).</summary>
    public void LockVault() => cloud.LockVault();

    public static bool Handles(string action) => action.StartsWith("cloud.", StringComparison.Ordinal);

    /// <summary>Runs a cloud action. Results use camelCase names, like the rest of the bridge.</summary>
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
