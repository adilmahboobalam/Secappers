// The sync engine (Phase 4, FR-SYNC-01..10; architecture.md 3.4, 6.3, 6.4, 7.2).
//
// Each pass compares three views of every synced folder:
//   base   - each item as it was when last in step with the cloud (SyncState),
//   cloud  - the vault as the change feed describes it now,
//   local  - the folder on disk now.
// What differs from base changed on that side. Because every pass looks at everything, a missed
// file-watcher event or a crash part-way only delays sync; the next pass puts it right.
//
// Rules that keep data safe:
//  - A file is removed from this PC only when the cloud says it was deleted, and then it goes to
//    the Recycle Bin (FR-SYNC-10). A paused engine changes nothing.
//  - When both sides changed a file, both copies are kept (FR-SYNC-05).
//  - A folder that is missing or cannot be read is never taken to mean "everything was deleted".
//  - Many deletions at once (on either side) pause sync until the user confirms.
//  - A listing of the whole vault (first run, or after a long time offline) never deletes anything:
//    only the change feed is evidence that something was deleted.
using System.Security.Cryptography;
using System.Threading.Channels;
using SecApper.Cloud;

namespace SecApper.Sync;

public sealed class SyncOptions
{
    public string StateRoot { get; init; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecApper", "Sync");

    public string VaultFolder { get; init; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Secapper Vault");

    /// <summary>A file changed more recently than this is left until it settles (architecture.md 7.2).</summary>
    public TimeSpan SettleTime { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Pull at least this often even without realtime notices.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Run passes in the background (watchers, timer, realtime). Tests turn this off and call SyncNowAsync.</summary>
    public bool AutoSync { get; init; } = true;

    public bool UseRealtime { get; init; } = true;

    /// <summary>Where files deleted on another device go. Default: the Recycle Bin.</summary>
    public ILocalTrash? LocalTrash { get; init; }

    /// <summary>Deleting at least this many files, and at least <see cref="MassDeleteFraction"/> of a folder's files, pauses sync.</summary>
    public int MassDeleteMinimum { get; init; } = 20;

    public double MassDeleteFraction { get; init; } = 0.5;
}

public sealed record SyncProblem(string Path, string Message, DateTimeOffset At);

public sealed record SyncFolderInfo(string RootId, string Kind, string LocalPath, bool Available);

public sealed record SyncStatus(
    string State,
    string? Message,
    DateTimeOffset? LastSyncedAt,
    string? CurrentFile,
    bool RealtimeConnected,
    long Uploaded,
    long Downloaded,
    bool Paused,
    IReadOnlyList<SyncProblem> Problems,
    IReadOnlyList<SyncFolderInfo> Folders);

public sealed partial class SyncEngine : IAsyncDisposable
{
    private readonly CloudService _cloud;
    private readonly SyncOptions _o;
    private readonly ILocalTrash _trash;
    private readonly SemaphoreSlim _cycleLock = new(1, 1);
    private readonly Channel<bool> _wake = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private readonly Dictionary<string, FileSystemWatcher> _watchers = [];
    private readonly Dictionary<string, (long Size, long Ticks, string Sha)> _hashCache = new(PathRules.Comparer);
    private readonly List<SyncProblem> _problems = [];
    private readonly HashSet<string> _unavailableRoots = [];
    private readonly object _gate = new();

    private SyncState? _state;
    private RealtimeClient? _realtime;
    private CancellationTokenSource? _cts;
    private CancellationTokenSource? _cycleCts;
    private Task? _loop;
    private Timer? _debounce;
    private bool _debouncePending;
    private bool _again;
    private TimeSpan _againDelay;
    private bool _snapshotThisPass;
    private string _tempDir = "";
    private long _reportedSeq = -2;
    private bool? _reportedPaused;

    private string _stateName = "stopped";
    private string? _message;
    private DateTimeOffset? _lastSyncedAt;
    private string? _currentFile;
    private long _uploaded;
    private long _downloaded;

    public SyncEngine(CloudService cloud, SyncOptions? options = null)
    {
        _cloud = cloud;
        _o = options ?? new SyncOptions();
        _trash = _o.LocalTrash ?? new RecycleBinTrash(Path.Combine(_o.StateRoot, "Deleted files"));
    }

    public event Action<SyncStatus>? StatusChanged;

    /// <summary>
    /// Raised just before sync writes, moves or removes a local path, so ransomware protection does
    /// not take sync's own changes for an attack.
    /// </summary>
    public event Action<string>? LocalWrite;

    private void Touch(params string[] paths)
    {
        var handler = LocalWrite;
        if (handler is null) return;
        foreach (var p in paths) handler(p);
    }

    /// <summary>The local folders sync keeps: the Vault folder and backed-up folders.</summary>
    public IReadOnlyList<(string RootId, string LocalPath)> LocalRoots =>
        _state?.Roots.Select(r => (r.RootId, r.LocalPath)).ToList() ?? [];

    /// <summary>A command for this PC from another device: (commandId, type), e.g. panic_lock.</summary>
    public event Action<string, string>? CommandReceived;

    /// <summary>A security alert on the account, from the realtime channel: (alertId, kind, severity, summary).</summary>
    public event Action<string, string, string, string>? AlertReceived;

    /// <summary>This PC was signed out from another device; the app should forget the session.</summary>
    public event Action? DeviceSignedOut;

    public bool IsRunning => _state is not null;

    public string VaultFolder => _state?.Roots.FirstOrDefault(r => r.Kind == SyncRootKind.Vault)?.LocalPath ?? _o.VaultFolder;

    public SyncStatus Status
    {
        get
        {
            lock (_gate)
            {
                var folders = _state?.Roots
                    .Select(r => new SyncFolderInfo(r.RootId, r.Kind == SyncRootKind.Vault ? "vault" : "backup", r.LocalPath, !_unavailableRoots.Contains(r.RootId)))
                    .ToList() ?? [];
                return new SyncStatus(_stateName, _message, _lastSyncedAt, _currentFile, _realtime?.IsConnected ?? false,
                    _uploaded, _downloaded, _state?.Paused ?? false, _problems.ToList(), folders);
            }
        }
    }

    // ---- Start, stop, triggers -----------------------------------------------------

    public Task StartAsync()
    {
        if (_state is not null) return Task.CompletedTask;
        if (!_cloud.IsSignedIn || !_cloud.IsUnlocked) throw new InvalidOperationException("Sign in and unlock the vault first.");

        string dir = Path.Combine(_o.StateRoot, _cloud.UserId!);
        var state = SyncState.Load(Path.Combine(dir, "state.json"), _cloud.UserId!);
        _tempDir = Path.Combine(dir, "tmp");
        // Plaintext copies of files waiting to upload; a crash may leave some behind.
        if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true);
        Directory.CreateDirectory(_tempDir);

        if (!state.Roots.Any(r => r.Kind == SyncRootKind.Vault))
        {
            state.Roots.Insert(0, new SyncRoot { Kind = SyncRootKind.Vault, LocalPath = Path.GetFullPath(_o.VaultFolder) });
            // Created on the very first start only. If it disappears later, sync waits instead of
            // treating every file as deleted.
            Directory.CreateDirectory(_o.VaultFolder);
            state.Save();
        }
        _state = state;
        _cloud.VaultLocked += OnVaultClosed;
        _cloud.SignedOut += OnVaultClosed;
        SetState("idle", null);

        if (_o.AutoSync)
        {
            _cts = new CancellationTokenSource();
            foreach (var root in state.Roots) StartWatcher(root);
            if (_o.UseRealtime)
            {
                _realtime = new RealtimeClient(_cloud);
                _realtime.ChangesAvailable += seq =>
                {
                    if (seq > (_state?.LastSeq ?? -1)) RequestSync();
                };
                _realtime.CommandReceived += (id, type) => CommandReceived?.Invoke(id, type);
                _realtime.AlertReceived += (id, kind, severity, summary) => AlertReceived?.Invoke(id, kind, severity, summary);
                _realtime.DeviceSignedOut += () => DeviceSignedOut?.Invoke();
                _realtime.ConnectionChanged += _ => Publish();
                _realtime.Start();
            }
            var token = _cts.Token;
            _loop = Task.Run(() => LoopAsync(token));
            RequestSync();
        }
        return Task.CompletedTask;
    }

    public async Task StopAsync()
    {
        var state = _state;
        if (state is null) return;
        _cloud.VaultLocked -= OnVaultClosed;
        _cloud.SignedOut -= OnVaultClosed;
        _cts?.Cancel();
        _cycleCts?.Cancel();
        if (_loop is not null)
        {
            try { await _loop; } catch (OperationCanceledException) { }
        }
        if (_realtime is not null) await _realtime.DisposeAsync();
        _realtime = null;
        lock (_gate)
        {
            foreach (var w in _watchers.Values) w.Dispose();
            _watchers.Clear();
            _debounce?.Dispose();
            _debounce = null;
            _debouncePending = false;
        }
        await _cycleLock.WaitAsync();
        try
        {
            state.Save();
            _state = null;
        }
        finally
        {
            _cycleLock.Release();
        }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
        SetState("stopped", null);
    }

    private void OnVaultClosed() => _ = Task.Run(StopAsync);

    /// <summary>Asks for a sync pass now, or after <paramref name="delay"/> (local changes settle first).</summary>
    public void RequestSync(TimeSpan? delay = null)
    {
        if (delay is { } d && d > TimeSpan.Zero)
        {
            lock (_gate)
            {
                if (_debouncePending) return;
                _debounce ??= new Timer(_ =>
                {
                    lock (_gate) _debouncePending = false;
                    _wake.Writer.TryWrite(true);
                });
                _debouncePending = true;
                _debounce.Change(d, Timeout.InfiniteTimeSpan);
            }
        }
        else
        {
            _wake.Writer.TryWrite(true);
        }
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.WhenAny(_wake.Reader.WaitToReadAsync(ct).AsTask(), Task.Delay(_o.PollInterval, ct));
            if (ct.IsCancellationRequested) break;
            _wake.Reader.TryRead(out _);
            try
            {
                await SyncNowAsync(ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (CloudApiException ex) when (ex.Code == "offline")
            {
                SetState("offline", "Waiting for a connection. Changes are kept and sync resumes by itself.");
                RequestSync(TimeSpan.FromSeconds(15));
            }
            catch (AuthException ex) when (ex.Code is "device_revoked" or "vault_locked" or "unauthenticated")
            {
                SetState("stopped", ex.Message);
                if (ex.Code == "device_revoked") DeviceSignedOut?.Invoke();
                break;
            }
            catch (Exception ex)
            {
                SetState("error", ex.Message);
                RequestSync(TimeSpan.FromSeconds(30));
            }
        }
    }

    // ---- Pause, backups ----------------------------------------------------------------

    /// <summary>Stops all changes until <see cref="Resume"/> (user, ransomware alert, quota full).</summary>
    public void Pause(string reason)
    {
        var s = _state ?? throw new InvalidOperationException("Sync is not running.");
        lock (_gate)
        {
            s.Paused = true;
            s.PausedReason = reason;
        }
        _cycleCts?.Cancel(); // stop an upload in progress, so damaged files do not reach the cloud
        SetState("paused", reason);
        RequestSync();
    }

    public void Resume()
    {
        var s = _state ?? throw new InvalidOperationException("Sync is not running.");
        lock (_gate)
        {
            s.Paused = false;
            s.PausedReason = null;
            // Resuming after a mass-deletion pause means: yes, delete them.
            if (s.PendingMassDelete) s.AllowMassDelete = true;
            s.PendingMassDelete = false;
        }
        SetState("idle", null);
        RequestSync();
    }

    /// <summary>Backs up a folder on this PC to the cloud (FR-SYNC-08). The cloud copy is encrypted like the vault.</summary>
    public async Task<SyncFolderInfo> AddBackupFolderAsync(string localPath, CancellationToken ct = default)
    {
        var s = _state ?? throw new InvalidOperationException("Sync is not running.");
        string full = Path.GetFullPath(localPath).TrimEnd(Path.DirectorySeparatorChar);
        if (!Directory.Exists(full)) throw new DirectoryNotFoundException("That folder does not exist.");
        if (full.Length <= 3) throw new InvalidOperationException("Choose a folder, not a whole drive.");
        foreach (var r in s.Roots)
        {
            if (Overlaps(full, r.LocalPath)) throw new InvalidOperationException($"This folder overlaps a folder that is already synced ({r.LocalPath}).");
        }
        if (Overlaps(full, _o.StateRoot)) throw new InvalidOperationException("This folder cannot be backed up.");

        SyncRoot root;
        await _cycleLock.WaitAsync(ct);
        try
        {
            root = new SyncRoot { Kind = SyncRootKind.Backup, LocalPath = full };
            s.Roots.Add(root);
            s.Save();
        }
        finally
        {
            _cycleLock.Release();
        }
        if (_o.AutoSync) StartWatcher(root);
        RequestSync();
        Publish();
        return new SyncFolderInfo(root.RootId, "backup", full, true);
    }

    /// <summary>Stops backing up a folder. Its copy in the cloud stays.</summary>
    public async Task RemoveBackupFolderAsync(string rootId, CancellationToken ct = default)
    {
        var s = _state ?? throw new InvalidOperationException("Sync is not running.");
        await _cycleLock.WaitAsync(ct);
        try
        {
            var root = s.Roots.FirstOrDefault(r => r.RootId == rootId && r.Kind == SyncRootKind.Backup)
                ?? throw new InvalidOperationException("That backup folder was not found.");
            s.Roots.Remove(root);
            s.Base.Remove(rootId);
            s.Save();
            lock (_gate)
            {
                if (_watchers.Remove(rootId, out var w)) w.Dispose();
                _unavailableRoots.Remove(rootId);
            }
        }
        finally
        {
            _cycleLock.Release();
        }
        Publish();
    }

    private static bool Overlaps(string a, string b)
    {
        string x = Path.GetFullPath(a).TrimEnd('\\') + "\\", y = Path.GetFullPath(b).TrimEnd('\\') + "\\";
        return x.StartsWith(y, StringComparison.OrdinalIgnoreCase) || y.StartsWith(x, StringComparison.OrdinalIgnoreCase);
    }

    // ---- One pass ---------------------------------------------------------------------

    /// <summary>Runs one full sync pass now (waits for a pass already running).</summary>
    public async Task SyncNowAsync(CancellationToken ct = default)
    {
        var s = _state ?? throw new InvalidOperationException("Start sync first.");
        await _cycleLock.WaitAsync(ct);
        using var cycle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _cycleCts = cycle;
        try
        {
            if (!_cloud.IsUnlocked)
            {
                SetState("locked", "Unlock the vault to sync.");
                return;
            }
            _again = false;
            _againDelay = TimeSpan.Zero;
            _snapshotThisPass = false;
            lock (_gate) _problems.Clear();
            SetState(s.Paused ? "paused" : "syncing", s.PausedReason);

            await PullAsync(s, cycle.Token);
            if (!s.Paused)
            {
                foreach (var root in s.Roots.ToList())
                {
                    try
                    {
                        await SyncRootAsync(s, root, cycle.Token);
                        lock (_gate) _unavailableRoots.Remove(root.RootId);
                        if (_o.AutoSync) StartWatcher(root);
                    }
                    catch (RootUnavailableException ex)
                    {
                        lock (_gate) _unavailableRoots.Add(root.RootId);
                        AddProblem(root.LocalPath, ex.Message);
                    }
                    catch (MassDeleteException ex)
                    {
                        lock (_gate)
                        {
                            s.Paused = true;
                            s.PausedReason = ex.Message;
                            s.PendingMassDelete = true;
                        }
                        break;
                    }
                }
                s.AllowMassDelete = false;
            }
            s.Save();
            _lastSyncedAt = DateTimeOffset.Now;
            SetState(s.Paused ? "paused" : "idle", s.Paused ? s.PausedReason : null);
            await ReportPositionAsync(s, cycle.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && s.Paused)
        {
            // Paused part-way: what is done is recorded; the rest waits.
            s.Save();
            SetState("paused", s.PausedReason);
        }
        finally
        {
            _cycleCts = null;
            _currentFile = null;
            _cycleLock.Release();
        }
        if (_again && _o.AutoSync) RequestSync(_againDelay > TimeSpan.Zero ? _againDelay : TimeSpan.FromSeconds(1));
    }

    private async Task ReportPositionAsync(SyncState s, CancellationToken ct)
    {
        if (s.LastSeq == _reportedSeq && s.Paused == _reportedPaused) return;
        try
        {
            await _cloud.ReportSyncPositionAsync(Math.Max(0, s.LastSeq), s.Paused, ct);
            _reportedSeq = s.LastSeq;
            _reportedPaused = s.Paused;
        }
        catch (CloudApiException)
        {
            // Only informational (devices page); tried again after the next pass.
        }
    }

    // ---- Cloud side ------------------------------------------------------------------------

    private async Task PullAsync(SyncState s, CancellationToken ct)
    {
        if (s.LastSeq < 0)
        {
            await SnapshotAsync(s, ct);
            return;
        }
        while (true)
        {
            ChangePage page;
            try
            {
                page = await _cloud.GetChangesAsync(s.LastSeq, ct);
            }
            catch (CloudApiException ex) when (ex.Code is "feed_expired" or "validation_failed")
            {
                // Too far behind (or the server was reset): list the whole vault instead.
                await SnapshotAsync(s, ct);
                return;
            }
            foreach (var c in page.Changes)
            {
                if (c.Item is null) s.Cloud.Remove(c.ItemId);
                else s.Cloud[c.ItemId] = CloudEntry.From(c.Item);
            }
            s.LastSeq = page.LatestSeq;
            if (!page.HasMore) break;
        }
    }

    private async Task SnapshotAsync(SyncState s, CancellationToken ct)
    {
        var snap = await _cloud.GetSnapshotAsync(ct);
        s.Cloud = snap.Items.ToDictionary(i => i.ItemId, CloudEntry.From);
        s.LastSeq = snap.Seq;
        _snapshotThisPass = true;
    }

    /// <summary>Cloud items under a root by relative path (and back), as they should appear on disk.</summary>
    /// <param name="LockedRels">Locked folders: nothing inside them is synced either way.</param>
    private sealed record CloudTree(Dictionary<string, string> PathToId, Dictionary<string, string> IdToPath, List<string> LockedRels);

    private static CloudTree BuildCloudTree(SyncState s, SyncRoot root)
    {
        var children = s.Cloud
            .Where(kv => !kv.Value.InTrash)
            .GroupBy(kv => kv.Value.ParentId ?? "")
            .ToDictionary(g => g.Key, g => g
                .OrderBy(kv => kv.Value.Name, StringComparer.Ordinal)
                .ThenBy(kv => kv.Key, StringComparer.Ordinal)
                .ToList());
        var pathToId = new Dictionary<string, string>(PathRules.Comparer);
        var idToPath = new Dictionary<string, string>();
        var lockedRels = new List<string>();
        var queue = new Queue<(string? Id, string Rel)>();
        queue.Enqueue((root.CloudFolderId, ""));
        while (queue.TryDequeue(out var folder))
        {
            if (!children.TryGetValue(folder.Id ?? "", out var list)) continue;
            foreach (var (id, e) in list)
            {
                if (e.NameUnreadable || e.InLockedFolder) continue;
                string name = PathRules.LocalName(e.Name);
                if (PathRules.IsIgnored(name)) continue;
                // Backups of protected folders live in the vault but are not copied into Vault folders.
                if (root.Kind == SyncRootKind.Vault && folder.Id is null && name.Equals(PathRules.BackupsFolderName, StringComparison.OrdinalIgnoreCase)) continue;
                string rel = PathRules.Combine(folder.Rel, name);
                for (int n = 2; pathToId.ContainsKey(rel); n++) rel = PathRules.Combine(folder.Rel, PathRules.Numbered(name, n));
                pathToId[rel] = id;
                idToPath[id] = rel;
                if (e.IsFolder && !e.Locked) queue.Enqueue((id, rel));
                if (e.Locked) lockedRels.Add(rel);
            }
        }
        return new CloudTree(pathToId, idToPath, lockedRels);
    }

    /// <summary>Makes sure a backup folder has its cloud folder "PC Backups/&lt;PC&gt;/&lt;folder&gt;".</summary>
    private async Task EnsureBackupFolderAsync(SyncState s, SyncRoot root, CancellationToken ct)
    {
        if (root.CloudFolderId is { } existing && IsLive(s, existing)) return;

        // New, or its cloud folder was deleted: start again from what is on disk.
        s.BaseOf(root).Clear();
        string? parent = null;
        string[] names = [PathRules.BackupsFolderName, PathRules.LocalName(_cloud.DeviceName), PathRules.LocalName(Path.GetFileName(root.LocalPath))];
        for (int level = 0; level < names.Length; level++)
        {
            bool last = level == names.Length - 1;
            string name = names[level];
            string? found = null;
            for (int n = 1; ; n++)
            {
                string candidate = n == 1 ? name : PathRules.Numbered(name, n);
                found = s.Cloud.FirstOrDefault(kv => !kv.Value.InTrash && kv.Value.IsFolder && kv.Value.ParentId == parent &&
                    kv.Value.Name.Equals(candidate, StringComparison.OrdinalIgnoreCase)).Key;
                // Two backed-up folders with the same name each get their own cloud folder.
                bool takenByOtherRoot = found is not null && last && s.Roots.Any(r => r != root && r.CloudFolderId == found);
                if (found is not null && !takenByOtherRoot) break;
                if (found is null)
                {
                    var created = await _cloud.CreateFolderAsync(Guid.NewGuid().ToString(), parent, candidate, ct);
                    s.Cloud[created.ItemId] = CloudEntry.From(created);
                    found = created.ItemId;
                    break;
                }
            }
            parent = found;
        }
        root.CloudFolderId = parent;
        s.Save();
    }

    private static bool IsLive(SyncState s, string itemId)
    {
        for (string? id = itemId; id is not null;)
        {
            if (!s.Cloud.TryGetValue(id, out var e) || e.InTrash) return false;
            id = e.ParentId;
        }
        return true;
    }

    // ---- One folder ---------------------------------------------------------------------

    private async Task SyncRootAsync(SyncState s, SyncRoot root, CancellationToken ct)
    {
        if (!Directory.Exists(root.LocalPath))
        {
            throw new RootUnavailableException(root.Kind == SyncRootKind.Vault
                ? $"The Secapper Vault folder was not found at {root.LocalPath}. Sync is waiting; nothing in the cloud was changed."
                : $"The backup folder {root.LocalPath} was not found. Its cloud copy is kept.");
        }
        try
        {
            using var probe = Directory.EnumerateFileSystemEntries(root.LocalPath).GetEnumerator();
            probe.MoveNext();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            throw new RootUnavailableException($"{root.LocalPath} cannot be read right now (it may be locked). It is backed up again once it is unlocked.");
        }

        if (root.Kind == SyncRootKind.Backup) await EnsureBackupFolderAsync(s, root, ct);
        var baseMap = s.BaseOf(root);
        var tree = BuildCloudTree(s, root);
        bool twoWay = root.Kind == SyncRootKind.Vault;

        if (twoWay) await ApplyCloudMovesAsync(root, baseMap, tree, ct);
        await ApplyCloudEditsAndDeletesAsync(s, root, baseMap, tree, twoWay, ct);
        await TakeNewCloudItemsAsync(s, root, baseMap, tree, downloads: twoWay, ct);
        await PushLocalChangesAsync(s, root, baseMap, twoWay, tree.LockedRels, ct);
    }

    /// <summary>Renames and moves made in the cloud, applied to the folder (folders first).</summary>
    private async Task ApplyCloudMovesAsync(SyncRoot root, Dictionary<string, BaseEntry> baseMap, CloudTree tree, CancellationToken ct)
    {
        var ordered = baseMap.OrderBy(kv => kv.Value.IsFolder ? 0 : 1).ThenBy(kv => PathRules.Depth(kv.Key)).ToList();
        foreach (var (rel, b) in ordered)
        {
            if (!baseMap.TryGetValue(rel, out var current) || !ReferenceEquals(current, b)) continue; // moved with its folder
            if (!tree.IdToPath.TryGetValue(b.ItemId, out var target) || string.Equals(target, rel, StringComparison.Ordinal)) continue;
            await TryAsync(rel, () =>
            {
                ct.ThrowIfCancellationRequested();
                string from = PathRules.ToLocal(root.LocalPath, rel), to = PathRules.ToLocal(root.LocalPath, target);
                bool fromExists = b.IsFolder ? Directory.Exists(from) : File.Exists(from);
                bool caseOnly = PathRules.Comparer.Equals(rel, target);
                bool toExists = !caseOnly && (File.Exists(to) || Directory.Exists(to));
                if (!fromExists && toExists)
                {
                    Rekey(baseMap, rel, target); // already moved (an earlier pass stopped part-way)
                    return Task.CompletedTask;
                }
                if (!fromExists) return Task.CompletedTask; // deleted here: handled with local deletions
                if (toExists)
                {
                    if (baseMap.ContainsKey(target)) return Task.CompletedTask; // that item moves away first; next pass
                    SetAside(root, target);
                }
                Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                Touch(from, to, from + ".secapper-rename");
                MoveLocal(from, to, b.IsFolder, caseOnly);
                Rekey(baseMap, rel, target);
                return Task.CompletedTask;
            });
        }
    }

    /// <summary>New versions and deletions made in the cloud.</summary>
    private async Task ApplyCloudEditsAndDeletesAsync(SyncState s, SyncRoot root, Dictionary<string, BaseEntry> baseMap, CloudTree tree, bool twoWay, CancellationToken ct)
    {
        var goneFiles = new List<string>();
        foreach (var (rel, b) in baseMap.Where(kv => !kv.Value.IsFolder).ToList())
        {
            if (!tree.IdToPath.ContainsKey(b.ItemId))
            {
                // Gone from the cloud. A whole-vault listing is no proof of deletion, and a backup's
                // cloud copy is put back from the PC: either way the local file is simply uploaded again.
                if (_snapshotThisPass || !twoWay) baseMap.Remove(rel);
                else goneFiles.Add(rel);
                continue;
            }
            var ce = s.Cloud[b.ItemId];
            if (ce.VersionId is null || ce.VersionId == b.VersionId) continue;
            if (!twoWay)
            {
                // A backup follows the PC: upload the local file again on top of the cloud's version.
                b.VersionId = ce.VersionId;
                b.MtimeTicks = 0;
                b.Sha256 = null;
                continue;
            }
            await TryAsync(rel, async () =>
            {
                string local = PathRules.ToLocal(root.LocalPath, rel);
                if (File.Exists(local) && !await IsUnchangedAsync(local, b, ct)) SetAside(root, rel); // changed on both sides: keep both
                await DownloadAsync(root, baseMap, rel, b.ItemId, ce.VersionId, ct);
            });
        }

        if (goneFiles.Count > 0)
        {
            // Only files that are as they were synced are removed; edited ones are kept and uploaded again.
            var removable = new List<string>();
            foreach (var rel in goneFiles)
            {
                string local = PathRules.ToLocal(root.LocalPath, rel);
                if (File.Exists(local) && await IsUnchangedAsync(local, baseMap[rel], ct)) removable.Add(rel);
                else baseMap.Remove(rel);
            }
            CheckMassDelete(s, root, baseMap, removable.Count, "deleted on another device");
            foreach (var rel in removable)
            {
                await TryAsync(rel, () =>
                {
                    ct.ThrowIfCancellationRequested();
                    Touch(PathRules.ToLocal(root.LocalPath, rel));
                    _trash.Remove(PathRules.ToLocal(root.LocalPath, rel), isFolder: false);
                    baseMap.Remove(rel);
                    return Task.CompletedTask;
                });
            }
        }

        // Folders gone from the cloud, deepest first: removed when nothing of the user's is left in them.
        foreach (var (rel, b) in baseMap.Where(kv => kv.Value.IsFolder && !tree.IdToPath.ContainsKey(kv.Value.ItemId))
                     .OrderByDescending(kv => PathRules.Depth(kv.Key)).ToList())
        {
            if (twoWay && !_snapshotThisPass)
            {
                await TryAsync(rel, () =>
                {
                    string local = PathRules.ToLocal(root.LocalPath, rel);
                    if (Directory.Exists(local) && Directory.EnumerateFileSystemEntries(local).All(e => PathRules.IsIgnored(Path.GetFileName(e))))
                    {
                        Touch(local);
                        _trash.Remove(local, isFolder: true);
                    }
                    return Task.CompletedTask;
                });
            }
            baseMap.Remove(rel);
        }
    }

    /// <summary>Cloud items this folder does not have yet: downloaded, or matched to identical local files.</summary>
    private async Task TakeNewCloudItemsAsync(SyncState s, SyncRoot root, Dictionary<string, BaseEntry> baseMap, CloudTree tree, bool downloads, CancellationToken ct)
    {
        var tracked = baseMap.Values.Select(b => b.ItemId).ToHashSet();
        foreach (var (rel, id) in tree.PathToId.OrderBy(kv => PathRules.Depth(kv.Key)).ToList())
        {
            if (tracked.Contains(id)) continue;
            var ce = s.Cloud[id];
            await TryAsync(rel, async () =>
            {
                ct.ThrowIfCancellationRequested();
                string local = PathRules.ToLocal(root.LocalPath, rel);
                baseMap.TryGetValue(rel, out var other);
                if (ce.IsFolder)
                {
                    if (other is not null) return; // the place is taken by another synced item; settles next pass
                    if (Directory.Exists(local))
                    {
                        baseMap[rel] = new BaseEntry { ItemId = id, IsFolder = true };
                        return;
                    }
                    if (!downloads) return;
                    if (File.Exists(local)) SetAside(root, rel);
                    Touch(local);
                    Directory.CreateDirectory(local);
                    baseMap[rel] = new BaseEntry { ItemId = id, IsFolder = true };
                    return;
                }

                if (Directory.Exists(local))
                {
                    if (downloads) AddProblem(rel, "A folder on this PC has the same name as a file in the cloud. Rename one of them.");
                    return;
                }
                if (other is not null)
                {
                    if (!downloads) return;
                    // The place is taken by a different synced file (deleted in the cloud, then a new
                    // file with the same name): keep this PC's copy under another name.
                    if (File.Exists(local)) SetAside(root, rel);
                    baseMap.Remove(rel);
                }
                else if (File.Exists(local))
                {
                    // Same content already here (first sync, or after a reinstall): just remember it.
                    if (ce.DedupHash is not null && await _cloud.ComputeDedupHashAsync(local, ct) == ce.DedupHash)
                    {
                        var fi = new FileInfo(local);
                        baseMap[rel] = new BaseEntry
                        {
                            ItemId = id, VersionId = ce.VersionId, Size = fi.Length,
                            MtimeTicks = fi.LastWriteTimeUtc.Ticks, Sha256 = await HashAsync(local, ct),
                        };
                        return;
                    }
                    if (!downloads) return;
                    SetAside(root, rel);
                }
                if (!downloads || ce.VersionId is null) return;
                await DownloadAsync(root, baseMap, rel, id, ce.VersionId, ct);
            });
        }
    }

    /// <summary>Folders created, files renamed, deleted, edited and added on this PC.</summary>
    private async Task PushLocalChangesAsync(SyncState s, SyncRoot root, Dictionary<string, BaseEntry> baseMap, bool twoWay, List<string> lockedRels, CancellationToken ct)
    {
        var unreadable = new List<string>();
        var local = Scan(root, unreadable);
        // Files left inside a locked folder on the PC (edited before it was locked) stay where they
        // are: they are not uploaded, because the locked folder's key is not here.
        foreach (var rel in local.Keys.Where(r => lockedRels.Any(l => PathRules.IsInside(r, l))).ToList()) local.Remove(rel);
        unreadable.AddRange(lockedRels.Select(l => l)); // nothing inside counts as deleted either
        bool Readable(string rel) => !unreadable.Any(u => PathRules.Comparer.Equals(rel, u) || PathRules.IsInside(rel, u));
        bool Matches(string rel, BaseEntry b) => local.TryGetValue(rel, out var l) && l.IsFolder == b.IsFolder;

        // Something now of the other kind at a synced path (file ↔ folder): the old item is deleted first.
        foreach (var (rel, b) in baseMap.Where(kv => local.ContainsKey(kv.Key) && !Matches(kv.Key, kv.Value)).ToList())
        {
            await TryAsync(rel, async () =>
            {
                await TrashInCloudAsync(s, b, ct);
                RemoveWithChildren(baseMap, rel);
            });
        }

        var missing = baseMap.Where(kv => Readable(kv.Key) && !local.ContainsKey(kv.Key)).Select(kv => kv.Key).ToList();
        var added = local.Where(kv => !baseMap.ContainsKey(kv.Key)).Select(kv => kv.Key).ToHashSet(PathRules.Comparer);

        // 1. New folders, parents first.
        foreach (var rel in added.Where(r => local[r].IsFolder).OrderBy(PathRules.Depth).ToList())
        {
            await TryAsync(rel, async () =>
            {
                if (!TryParentId(root, baseMap, rel, out var parentId)) return;
                var item = await _cloud.CreateFolderAsync(Guid.NewGuid().ToString(), parentId, PathRules.Name(rel), ct);
                s.Cloud[item.ItemId] = CloudEntry.From(item);
                baseMap[rel] = new BaseEntry { ItemId = item.ItemId, IsFolder = true };
                added.Remove(rel);
            });
        }

        // 2. Renamed or moved files, recognised by their content: moved in the cloud, not uploaded again.
        var bySize = missing.Select(r => (Rel: r, B: baseMap[r]))
            .Where(x => !x.B.IsFolder && x.B.Sha256 is not null && IsLive(s, x.B.ItemId) && s.Cloud[x.B.ItemId].VersionId == x.B.VersionId)
            .GroupBy(x => x.B.Size)
            .ToDictionary(g => g.Key, g => g.ToList());
        foreach (var rel in added.Where(r => !local[r].IsFolder && bySize.ContainsKey(local[r].Size)).ToList())
        {
            if (IsSettling(local[rel])) continue;
            await TryAsync(rel, async () =>
            {
                string sha = await HashAsync(PathRules.ToLocal(root.LocalPath, rel), ct);
                var candidates = bySize[local[rel].Size];
                var match = candidates.FirstOrDefault(c => c.B.Sha256 == sha);
                if (match.Rel is null || !TryParentId(root, baseMap, rel, out var parentId)) return;
                string name = PathRules.Name(rel);
                var item = await _cloud.MoveAsync(match.B.ItemId, parentId,
                    string.Equals(name, PathRules.Name(match.Rel), StringComparison.Ordinal) ? null : name, ct);
                s.Cloud[item.ItemId] = CloudEntry.From(item);
                baseMap.Remove(match.Rel);
                match.B.MtimeTicks = local[rel].MtimeTicks;
                baseMap[rel] = match.B;
                candidates.Remove(match);
                missing.Remove(match.Rel);
                added.Remove(rel);
            });
        }

        // 3. Deleted on this PC: moved to the cloud trash (30 days), topmost item only.
        var top = new List<string>();
        foreach (var rel in missing.Where(baseMap.ContainsKey).OrderBy(PathRules.Depth))
        {
            if (!top.Any(t => PathRules.IsInside(rel, t))) top.Add(rel);
        }
        int deletedFiles = missing.Count(r => baseMap.TryGetValue(r, out var b) && !b.IsFolder);
        CheckMassDelete(s, root, baseMap, deletedFiles, "deleted on this PC");
        foreach (var rel in top)
        {
            var b = baseMap[rel];
            await TryAsync(rel, async () =>
            {
                await TrashInCloudAsync(s, b, ct);
                RemoveWithChildren(baseMap, rel);
            });
        }

        // 4. Edited and new files.
        foreach (var (rel, l) in local.Where(kv => !kv.Value.IsFolder).OrderBy(kv => kv.Key, PathRules.Comparer).ToList())
        {
            bool tracked = baseMap.TryGetValue(rel, out var b);
            if (tracked && (b!.IsFolder || (l.Size == b.Size && l.MtimeTicks == b.MtimeTicks))) continue;
            if (!tracked && !added.Contains(rel)) continue;
            if (IsSettling(l))
            {
                Again(_o.SettleTime);
                continue;
            }
            await TryAsync(rel, async () =>
            {
                var snap = await TakeSnapshotAsync(PathRules.ToLocal(root.LocalPath, rel), ct);
                if (snap is null)
                {
                    Again(TimeSpan.FromSeconds(5)); // still being written, or open in another program
                    return;
                }
                try
                {
                    SetCurrent(rel);
                    if (tracked) await UploadNewVersionAsync(s, root, baseMap, rel, b!, snap, twoWay, ct);
                    else await UploadNewFileAsync(s, root, baseMap, rel, snap, ct);
                }
                finally
                {
                    TryDelete(snap.TempPath);
                }
            });
        }
    }

    private async Task UploadNewVersionAsync(SyncState s, SyncRoot root, Dictionary<string, BaseEntry> baseMap, string rel, BaseEntry b, Snapshot snap, bool twoWay, CancellationToken ct)
    {
        if (snap.Sha256 == b.Sha256)
        {
            b.Size = snap.Size; // saved again without changes
            b.MtimeTicks = snap.MtimeTicks;
            return;
        }
        try
        {
            var up = await _cloud.UploadNewVersionAsync(snap.TempPath, b.ItemId, b.VersionId!, null, ct);
            b.VersionId = up.VersionId;
            b.Size = snap.Size;
            b.MtimeTicks = snap.MtimeTicks;
            b.Sha256 = snap.Sha256;
            if (s.Cloud.TryGetValue(b.ItemId, out var ce))
            {
                ce.VersionId = up.VersionId;
                ce.Size = up.Size;
                ce.DedupHash = up.DedupHash;
            }
            Interlocked.Increment(ref _uploaded);
        }
        catch (CloudApiException ex) when (ex.Code == "version_conflict")
        {
            if (twoWay)
            {
                // Changed on another device too (FR-SYNC-05): this PC's copy becomes the conflicted
                // copy and is uploaded as a new file; the cloud's version comes down to the original name.
                SetAside(root, rel);
            }
            else
            {
                var item = await _cloud.GetItemAsync(b.ItemId, ct);
                b.VersionId = item.CurrentVersionId;
            }
            Again(TimeSpan.Zero);
        }
        catch (CloudApiException ex) when (ex.Code is "not_found" or "conflict")
        {
            baseMap.Remove(rel); // deleted in the cloud meanwhile: uploaded as a new file next pass
            Again(TimeSpan.Zero);
        }
    }

    private async Task UploadNewFileAsync(SyncState s, SyncRoot root, Dictionary<string, BaseEntry> baseMap, string rel, Snapshot snap, CancellationToken ct)
    {
        if (!TryParentId(root, baseMap, rel, out var parentId)) return;
        string name = PathRules.Name(rel);
        var up = await _cloud.UploadNewFileAsync(snap.TempPath, parentId, name, null, ct);
        baseMap[rel] = new BaseEntry
        {
            ItemId = up.ItemId, VersionId = up.VersionId, Size = snap.Size, MtimeTicks = snap.MtimeTicks, Sha256 = snap.Sha256,
        };
        s.Cloud[up.ItemId] = new CloudEntry { ParentId = parentId, Name = name, VersionId = up.VersionId, Size = up.Size, DedupHash = up.DedupHash };
        Interlocked.Increment(ref _uploaded);
    }

    private async Task TrashInCloudAsync(SyncState s, BaseEntry b, CancellationToken ct)
    {
        if (!s.Cloud.TryGetValue(b.ItemId, out var ce) || ce.InTrash) return;
        try
        {
            await _cloud.TrashAsync(b.ItemId, ct);
        }
        catch (CloudApiException ex) when (ex.Code is "not_found" or "conflict")
        {
            // Already deleted or in the trash.
        }
        ce.InTrash = true;
    }

    private void CheckMassDelete(SyncState s, SyncRoot root, Dictionary<string, BaseEntry> baseMap, int deletions, string where)
    {
        if (s.AllowMassDelete || deletions < _o.MassDeleteMinimum) return;
        int files = baseMap.Values.Count(b => !b.IsFolder);
        if (deletions < _o.MassDeleteFraction * files) return;
        throw new MassDeleteException(
            $"{deletions} files in {root.LocalPath} were {where} at once. Sync is paused so nothing is lost. " +
            "If you meant to delete them, resume sync; otherwise restore them first.");
    }

    // ---- Local helpers ---------------------------------------------------------------------

    private sealed record LocalItem(bool IsFolder, long Size, long MtimeTicks);

    private sealed record Snapshot(string TempPath, long Size, long MtimeTicks, string Sha256);

    private static Dictionary<string, LocalItem> Scan(SyncRoot root, List<string> unreadable)
    {
        var result = new Dictionary<string, LocalItem>(PathRules.Comparer);
        void Walk(string dir, string rel)
        {
            List<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(dir).EnumerateFileSystemInfos().ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                unreadable.Add(rel); // nothing under here counts as deleted
                return;
            }
            foreach (var e in entries)
            {
                if (e.Attributes.HasFlag(FileAttributes.ReparsePoint) || PathRules.IsIgnored(e.Name)) continue;
                if (rel.Length == 0 && root.Kind == SyncRootKind.Vault && e.Name.Equals(PathRules.BackupsFolderName, StringComparison.OrdinalIgnoreCase)) continue;
                string r = PathRules.Combine(rel, e.Name);
                if (e is DirectoryInfo d)
                {
                    result[r] = new LocalItem(true, 0, 0);
                    Walk(d.FullName, r);
                }
                else if (e is FileInfo f)
                {
                    result[r] = new LocalItem(false, f.Length, f.LastWriteTimeUtc.Ticks);
                }
            }
        }
        Walk(root.LocalPath, "");
        return result;
    }

    private bool IsSettling(LocalItem l) => DateTime.UtcNow.Ticks - l.MtimeTicks < _o.SettleTime.Ticks;

    private async Task<bool> IsUnchangedAsync(string path, BaseEntry b, CancellationToken ct)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists || fi.Length != b.Size) return false;
        if (fi.LastWriteTimeUtc.Ticks == b.MtimeTicks) return true;
        if (b.Sha256 is null) return false;
        if (await HashAsync(path, ct) != b.Sha256) return false;
        b.MtimeTicks = fi.LastWriteTimeUtc.Ticks; // touched but not changed
        return true;
    }

    private async Task<string> HashAsync(string path, CancellationToken ct)
    {
        var fi = new FileInfo(path);
        if (_hashCache.TryGetValue(path, out var c) && c.Size == fi.Length && c.Ticks == fi.LastWriteTimeUtc.Ticks) return c.Sha;
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, useAsync: true);
        string sha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct));
        _hashCache[path] = (fi.Length, fi.LastWriteTimeUtc.Ticks, sha);
        return sha;
    }

    /// <summary>
    /// Copies a file aside before upload, so what is encrypted is one consistent version even if the
    /// file is saved again meanwhile. Null if it changed during the copy or cannot be read now.
    /// </summary>
    private async Task<Snapshot?> TakeSnapshotAsync(string path, CancellationToken ct)
    {
        var before = new FileInfo(path);
        if (!before.Exists) return null;
        string tmp = Path.Combine(_tempDir, Guid.NewGuid().ToString("N"));
        try
        {
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await using (var src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, useAsync: true))
            await using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            {
                var buffer = new byte[1 << 16];
                int n;
                while ((n = await src.ReadAsync(buffer, ct)) > 0)
                {
                    sha.AppendData(buffer, 0, n);
                    await dst.WriteAsync(buffer.AsMemory(0, n), ct);
                }
            }
            var after = new FileInfo(path);
            if (!after.Exists || after.Length != before.Length || after.LastWriteTimeUtc != before.LastWriteTimeUtc)
            {
                TryDelete(tmp);
                return null;
            }
            return new Snapshot(tmp, before.Length, before.LastWriteTimeUtc.Ticks, Convert.ToHexString(sha.GetHashAndReset()));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(tmp);
            return null;
        }
    }

    private async Task DownloadAsync(SyncRoot root, Dictionary<string, BaseEntry> baseMap, string rel, string itemId, string versionId, CancellationToken ct)
    {
        string local = PathRules.ToLocal(root.LocalPath, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(local)!);
        SetCurrent(rel);
        Touch(local);
        await _cloud.DownloadVersionAsync(itemId, versionId, local, null, ct);
        Touch(local); // a large file can take longer than the grace period
        var fi = new FileInfo(local);
        baseMap[rel] = new BaseEntry
        {
            ItemId = itemId, VersionId = versionId, Size = fi.Length, MtimeTicks = fi.LastWriteTimeUtc.Ticks, Sha256 = await HashAsync(local, ct),
        };
        Interlocked.Increment(ref _downloaded);
    }

    /// <summary>Renames this PC's file at <paramref name="rel"/> to a conflicted copy (it is uploaded as a new file).</summary>
    private void SetAside(SyncRoot root, string rel)
    {
        string local = PathRules.ToLocal(root.LocalPath, rel);
        string dir = Path.GetDirectoryName(local)!;
        string name = PathRules.ConflictedName(Path.GetFileName(local), _cloud.DeviceName, DateTimeOffset.Now);
        string target = Path.Combine(dir, name);
        for (int n = 2; File.Exists(target) || Directory.Exists(target); n++) target = Path.Combine(dir, PathRules.Numbered(name, n));
        Touch(local, target);
        if (Directory.Exists(local)) Directory.Move(local, target);
        else File.Move(local, target);
    }

    private static void MoveLocal(string from, string to, bool isFolder, bool caseOnly)
    {
        if (!isFolder)
        {
            File.Move(from, to);
            return;
        }
        if (caseOnly)
        {
            string step = from + ".secapper-rename";
            Directory.Move(from, step);
            Directory.Move(step, to);
        }
        else
        {
            Directory.Move(from, to);
        }
    }

    private static bool TryParentId(SyncRoot root, Dictionary<string, BaseEntry> baseMap, string rel, out string? parentId)
    {
        string parent = PathRules.Parent(rel);
        if (parent.Length == 0)
        {
            parentId = root.CloudFolderId;
            return true;
        }
        if (baseMap.TryGetValue(parent, out var p) && p.IsFolder)
        {
            parentId = p.ItemId;
            return true;
        }
        parentId = null;
        return false; // the folder is not in the cloud yet; next pass
    }

    /// <summary>Moves a base entry (and everything under it) to a new path.</summary>
    private static void Rekey(Dictionary<string, BaseEntry> baseMap, string from, string to)
    {
        foreach (var key in baseMap.Keys.Where(k => PathRules.Comparer.Equals(k, from) || PathRules.IsInside(k, from)).ToList())
        {
            var entry = baseMap[key];
            baseMap.Remove(key);
            baseMap[to + key[from.Length..]] = entry;
        }
    }

    private static void RemoveWithChildren(Dictionary<string, BaseEntry> baseMap, string rel)
    {
        foreach (var key in baseMap.Keys.Where(k => PathRules.Comparer.Equals(k, rel) || PathRules.IsInside(k, rel)).ToList()) baseMap.Remove(key);
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private void StartWatcher(SyncRoot root)
    {
        lock (_gate)
        {
            if (_watchers.ContainsKey(root.RootId) || !Directory.Exists(root.LocalPath)) return;
            try
            {
                var w = new FileSystemWatcher(root.LocalPath)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                void Changed(object? _, FileSystemEventArgs e)
                {
                    if (!PathRules.IsIgnored(Path.GetFileName(e.FullPath))) RequestSync(_o.SettleTime);
                }
                w.Created += Changed;
                w.Changed += Changed;
                w.Deleted += Changed;
                w.Renamed += Changed;
                w.Error += (_, _) => RequestSync(); // events were lost: a full pass finds everything
                w.EnableRaisingEvents = true;
                _watchers[root.RootId] = w;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                // Locked or missing folder: tried again after the next pass.
            }
        }
    }

    // ---- Problems and status ----------------------------------------------------------------

    /// <summary>Runs one item's step; a failure is recorded and the pass goes on with the next item.</summary>
    private async Task TryAsync(string rel, Func<Task> step)
    {
        var s = _state;
        if (s is not null && s.Paused) throw new OperationCanceledException("Sync was paused.");
        try
        {
            await step();
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or MassDeleteException)
                                   && !(ex is CloudApiException { Code: "offline" })
                                   && !(ex is AuthException { Code: "device_revoked" or "vault_locked" or "unauthenticated" }))
        {
            AddProblem(rel, ex switch
            {
                IOException or UnauthorizedAccessException => $"Could not use the file on this PC: {ex.Message}",
                _ => ex.Message,
            });
            Again(TimeSpan.FromSeconds(30));
        }
    }

    private void Again(TimeSpan delay)
    {
        _again = true;
        if (delay > _againDelay) _againDelay = delay;
    }

    private void AddProblem(string path, string message)
    {
        lock (_gate)
        {
            _problems.RemoveAll(p => p.Path == path);
            _problems.Add(new SyncProblem(path, message, DateTimeOffset.Now));
            if (_problems.Count > 50) _problems.RemoveAt(0);
        }
    }

    private void SetCurrent(string? rel)
    {
        _currentFile = rel;
        Publish();
    }

    private void SetState(string name, string? message)
    {
        lock (_gate)
        {
            _stateName = name;
            _message = message;
        }
        Publish();
    }

    private void Publish()
    {
        var handler = StatusChanged;
        if (handler is null) return;
        var status = Status;
        try { handler(status); } catch { /* a UI listener must not stop sync */ }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _cycleLock.Dispose();
    }

    private sealed class RootUnavailableException(string message) : Exception(message);

    private sealed class MassDeleteException(string message) : Exception(message);
}
