using System.Text.Json;
using SecApper.Cloud;
using SecApper.Security.Models;
using SecApper.Security.Ransomware;
using SecApper.Sync;

namespace SecApper.FolderLocker.Services;

/// <summary>
/// Runs the sync engine while the cloud vault is unlocked (Phase 4), passes its status to the
/// screens and carries out commands sent to this PC from the user's other devices.
/// </summary>
public sealed class SyncHost : IAsyncDisposable
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    private readonly CloudService _cloud;
    private readonly Action<string, object> _sendEvent;
    private readonly Func<Task> _panicLock;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly HashSet<string> _handledCommands = [];
    private readonly object _gate = new();
    private readonly System.Threading.Timer _statusTimer;
    private SyncStatus? _pendingStatus;
    private bool _statusTimerArmed;

    public SyncHost(CloudService cloud, Action<string, object> sendEvent, Func<Task> panicLock)
    {
        _cloud = cloud;
        _sendEvent = sendEvent;
        _panicLock = panicLock;
        _statusTimer = new System.Threading.Timer(_ => FlushStatus());
        _cloud.VaultUnlocked += () => _ = StartAsync();
        _cloud.VaultLocked += () => _ = StopAsync();
        _cloud.SignedOut += () => _ = StopAsync();
        // Locked vault folders close after 5 idle minutes (FR-LCK-03); the page is told so it can leave them.
        _cloud.FolderClosed += id => _sendEvent("cloudFolderClosed", new { itemId = id });
        // Transfers paused or resumed (FR-FIL-06): every open screen shows the same state.
        _cloud.TransfersPausedChanged += paused => _sendEvent("cloudTransfersPaused", new { paused });
        _folderTimer = new System.Threading.Timer(_ =>
        {
            _cloud.CloseIdleFolders();
            // FR-VLT-08: the vault locks itself after the chosen time without use.
            try { _cloud.LockIfIdle(); } catch (Exception ex) { App.LogError("AutoLock", ex); }
        }, null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
    }

    private readonly System.Threading.Timer _folderTimer;

    public SyncEngine? Engine { get; private set; }

    /// <summary>
    /// Ransomware protection also watches the folders sync keeps (the Vault folder and backups),
    /// so an attack there is caught and can be restored (FR-RAN-01, FR-RAN-04).
    /// </summary>
    public IRansomwareProtectionService? Ransomware { get; set; }

    private string _watchedRoots = "";

    /// <summary>Tells ransomware protection which sync folders exist now; only when they changed.</summary>
    private void WatchSyncFolders(SyncEngine? engine)
    {
        var protection = Ransomware;
        if (protection is null) return;
        var roots = engine?.LocalRoots ?? [];
        string key = string.Join('|', roots.Select(r => r.RootId + '=' + r.LocalPath));
        lock (_gate)
        {
            if (key == _watchedRoots) return;
            _watchedRoots = key;
        }
        var folders = roots.Select(r => new FolderRecord
        {
            Id = RansomwareProtectionService.SyncFolderIdPrefix + r.RootId,
            FolderPath = r.LocalPath,
            FolderName = System.IO.Path.GetFileName(r.LocalPath.TrimEnd('\\')),
        }).ToList();
        _ = Task.Run(async () =>
        {
            try { await protection.SetSyncFoldersAsync(folders); }
            catch (Exception ex) { App.LogError("WatchSyncFolders", ex); }
        });
    }

    /// <summary>Whether ransomware protection is on here; reported for the security score.</summary>
    public Func<Task<bool>>? RansomwareProtectionOn { get; set; }

    /// <summary>Reports this PC's ransomware protection setting. Never fails.</summary>
    public void ReportRansomwareProtection(bool on)
    {
        if (!_cloud.IsSignedIn) return;
        _ = Task.Run(async () =>
        {
            try { await _cloud.ReportDeviceAsync(ransomwareProtection: on); }
            catch (Exception ex) when (ex is CloudApiException or AuthException) { }
        });
    }

    /// <summary>
    /// Tells the user's other devices that ransomware was stopped here (FR-RAN-02). Kept on this
    /// PC's own log if the server cannot be reached.
    /// </summary>
    public async Task RaiseRansomwareAlertAsync(string severity, double? score, DateTimeOffset startedAt,
        IReadOnlyList<string> reasons, IReadOnlyList<string> actionsTaken)
    {
        if (!_cloud.IsSignedIn) return;
        try
        {
            await _cloud.RaiseRansomwareAlertAsync(severity, score, startedAt, reasons, actionsTaken);
        }
        catch (Exception ex) when (ex is CloudApiException or AuthException)
        {
            App.LogError("RansomwareCloudAlert", ex);
        }
    }

    /// <summary>Starts sync now if the vault is already open (remembered on this PC).</summary>
    public Task InitializeAsync() => _cloud.IsUnlocked ? StartAsync() : Task.CompletedTask;

    public async Task StartAsync()
    {
        await _lifecycle.WaitAsync();
        try
        {
            if (Engine is not null || !_cloud.IsUnlocked) return;
            var engine = new SyncEngine(_cloud);
            engine.StatusChanged += QueueStatus;
            engine.StatusChanged += _ => WatchSyncFolders(Engine);
            engine.LocalWrite += path => Ransomware?.IgnoreLocalWrite(path);
            engine.CommandReceived += (id, type) => _ = HandleCommandAsync(id, type);
            engine.DeviceSignedOut += () => _ = SignedOutRemotelyAsync();
            engine.AlertReceived += (id, kind, severity, summary) =>
                _sendEvent("cloudAlert", new { alertId = id, kind, severity, summary });
            await engine.StartAsync();
            Engine = engine;
            WatchSyncFolders(engine);
        }
        catch (Exception ex)
        {
            App.LogError("SyncStart", ex);
            return;
        }
        finally
        {
            _lifecycle.Release();
        }

        if (RansomwareProtectionOn is { } on)
        {
            try { ReportRansomwareProtection(await on()); } catch (Exception ex) { App.LogError("ReportRansomwareProtection", ex); }
        }

        // Commands sent while this PC was off or offline.
        try
        {
            foreach (var cmd in await _cloud.GetPendingCommandsAsync()) await HandleCommandAsync(cmd.CommandId, cmd.Type);
        }
        catch (Exception ex) when (ex is CloudApiException or AuthException)
        {
            // Checked again at the next start; realtime delivers new ones meanwhile.
        }
    }

    public async Task StopAsync()
    {
        await _lifecycle.WaitAsync();
        try
        {
            if (Engine is null) return;
            var engine = Engine;
            Engine = null;
            await engine.DisposeAsync();
            QueueStatus(engine.Status);
            WatchSyncFolders(null);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>Pauses sync after a ransomware alert, so damaged files do not replace good cloud copies.</summary>
    public void PauseForThreat(string reason)
    {
        try
        {
            Engine?.Pause(reason);
        }
        catch (InvalidOperationException)
        {
            // Not running.
        }
    }

    private async Task HandleCommandAsync(string commandId, string type)
    {
        lock (_gate)
        {
            if (!_handledCommands.Add(commandId)) return;
        }
        bool done = false;
        string? detail = null;
        try
        {
            switch (type)
            {
                case "panic_lock":
                    await _panicLock();
                    done = true;
                    break;
                case "require_passphrase":
                    // Unusual activity on the account (FR-AI-03): forget the key kept on this PC, so the
                    // vault opens again only with the passphrase.
                    await Task.Yield();
                    _cloud.LockVault();
                    done = true;
                    _sendEvent("cloudLocked", new { reason = "Secapper saw unusual activity on your account. Enter your vault passphrase to continue." });
                    break;
                default:
                    detail = $"This app version does not know the command \"{type}\".";
                    break;
            }
        }
        catch (Exception ex)
        {
            App.LogError("RemoteCommand", ex);
            detail = ex.Message;
        }
        try
        {
            await _cloud.AcknowledgeCommandAsync(commandId, done, detail);
        }
        catch (Exception ex) when (ex is CloudApiException or AuthException)
        {
            // The other device shows it as delivered but not confirmed.
        }
        _sendEvent("cloudCommand", new { commandId, type, done });
    }

    private async Task SignedOutRemotelyAsync()
    {
        await _cloud.SignOutAsync(); // forgets the session and keys on this PC; raises SignedOut
        _sendEvent("cloudSignedOut", new { remote = true });
    }

    // Status changes come in bursts while files sync; the screens get at most four a second.
    private void QueueStatus(SyncStatus status)
    {
        lock (_gate)
        {
            _pendingStatus = status;
            if (_statusTimerArmed) return;
            _statusTimerArmed = true;
            _statusTimer.Change(250, Timeout.Infinite);
        }
    }

    private void FlushStatus()
    {
        SyncStatus? status;
        lock (_gate)
        {
            status = _pendingStatus;
            _pendingStatus = null;
            _statusTimerArmed = false;
        }
        if (status is not null) _sendEvent("syncStatus", JsonSerializer.SerializeToElement(status, WebJson));
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        await _statusTimer.DisposeAsync();
        await _folderTimer.DisposeAsync();
    }
}
