using System.Text.Json;
using SecApper.Cloud;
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
    }

    public SyncEngine? Engine { get; private set; }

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
            engine.CommandReceived += (id, type) => _ = HandleCommandAsync(id, type);
            engine.DeviceSignedOut += () => _ = SignedOutRemotelyAsync();
            await engine.StartAsync();
            Engine = engine;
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
    }
}
