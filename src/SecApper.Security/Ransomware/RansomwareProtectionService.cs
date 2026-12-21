using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SecApper.Security.Data;
using SecApper.Security.Models;
using SecApper.Security.Security;

namespace SecApper.Security.Ransomware;

public class RansomwareProtectionService : IRansomwareProtectionService
{
    private readonly IDatabaseService _databaseService;
    private readonly IFolderLockService _folderLockService;
    private readonly IThreatScoringService _threatScoringService;
    private readonly IProcessMonitorService _processMonitorService;

    private readonly ConcurrentDictionary<string, (FileSystemWatcher Watcher, ProtectionPolicy Policy, FolderRecord Folder)> _monitoredFolders = new();
    private readonly ConcurrentQueue<FileActivityEvent> _eventQueue = new();
    private readonly ConcurrentDictionary<string, DateTime> _lastAlertAt = new();
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly Timer _evaluationTimer;
    private bool _isDisposed;

    public const string ProtectionEnabledSettingKey = "RansomwareProtectionEnabled";

    /// <summary>One alert per folder in this period, so a running attack does not raise an alert every second.</summary>
    public static readonly TimeSpan AlertCooldown = TimeSpan.FromSeconds(30);

    public event EventHandler<ThreatAlert>? ThreatDetected;

    public RansomwareProtectionService(
        IDatabaseService databaseService,
        IFolderLockService folderLockService,
        IThreatScoringService threatScoringService,
        IProcessMonitorService processMonitorService)
    {
        _databaseService = databaseService;
        _folderLockService = folderLockService;
        _threatScoringService = threatScoringService;
        _processMonitorService = processMonitorService;

        // Periodic evaluation every 1000ms
        _evaluationTimer = new Timer(EvaluateActivityEvents, null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    public void StartMonitoringFolder(FolderRecord folder, ProtectionPolicy? policy = null)
    {
        if (string.IsNullOrWhiteSpace(folder.FolderPath) || !Directory.Exists(folder.FolderPath))
            return;

        // Stop existing if any
        StopMonitoringFolder(folder.Id);

        policy ??= new ProtectionPolicy { FolderId = folder.Id };

        try
        {
            var watcher = new FileSystemWatcher(folder.FolderPath)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
                EnableRaisingEvents = true
            };

            watcher.Changed += (s, e) => EnqueueEvent(folder.FolderPath, e.FullPath, e.ChangeType);
            watcher.Created += (s, e) => EnqueueEvent(folder.FolderPath, e.FullPath, e.ChangeType);
            watcher.Deleted += (s, e) => EnqueueEvent(folder.FolderPath, e.FullPath, e.ChangeType);
            watcher.Renamed += (s, e) => EnqueueEvent(folder.FolderPath, e.FullPath, e.ChangeType, e.OldFullPath);

            _monitoredFolders[folder.Id] = (watcher, policy, folder);
        }
        catch
        {
            // Non-critical if watcher fails to start
        }
    }

    private void EnqueueEvent(string folderPath, string fullPath, WatcherChangeTypes changeType, string? oldPath = null)
    {
        // Ignore desktop.ini
        if (Path.GetFileName(fullPath).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
            return;

        // Changes sync itself makes (downloads, moves, conflict copies) are not an attack.
        if (IsSyncWrite(fullPath) || IsSyncWrite(oldPath))
            return;

        _eventQueue.Enqueue(new FileActivityEvent(folderPath, fullPath, changeType, DateTime.UtcNow, oldPath));
    }

    public void StopMonitoringFolder(string folderId)
    {
        if (_monitoredFolders.TryRemove(folderId, out var tuple))
        {
            try
            {
                tuple.Watcher.EnableRaisingEvents = false;
                tuple.Watcher.Dispose();
            }
            catch
            {
                // Cleanup
            }
        }
    }

    public void StopAllMonitoring()
    {
        foreach (var key in _monitoredFolders.Keys)
        {
            StopMonitoringFolder(key);
        }
    }

    public bool IsMonitoring(string folderId)
    {
        return _monitoredFolders.ContainsKey(folderId);
    }

    public int MonitoredFolderCount => _monitoredFolders.Count;

    public const string SyncFolderIdPrefix = "sync:";

    /// <summary>The Vault folder and backed-up folders, watched while sync runs.</summary>
    private volatile IReadOnlyList<FolderRecord> _syncFolders = [];

    /// <summary>Paths sync is writing, and until when their events are ignored.</summary>
    private readonly ConcurrentDictionary<string, DateTime> _syncWrites = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan SyncWriteGrace = TimeSpan.FromSeconds(30);

    public void IgnoreLocalWrite(string path)
    {
        if (string.IsNullOrEmpty(path)) return;
        _syncWrites[Path.GetFullPath(path).TrimEnd('\\')] = DateTime.UtcNow + SyncWriteGrace;
    }

    private bool IsSyncWrite(string? path)
    {
        if (string.IsNullOrEmpty(path) || _syncWrites.IsEmpty) return false;
        // Downloads are written next to the file first, then renamed over it.
        if (path.EndsWith(".secapper-download", StringComparison.OrdinalIgnoreCase)) return true;
        var now = DateTime.UtcNow;
        bool hit = false;
        foreach (var (p, until) in _syncWrites)
        {
            if (until < now)
            {
                _syncWrites.TryRemove(p, out _);
                continue;
            }
            // The path itself, or anything inside a folder that sync moves or removes.
            if (path.Equals(p, StringComparison.OrdinalIgnoreCase) || path.StartsWith(p + "\\", StringComparison.OrdinalIgnoreCase)) hit = true;
        }
        return hit;
    }

    public Task SetSyncFoldersAsync(IReadOnlyList<FolderRecord> folders)
    {
        _syncFolders = folders.Where(f => f.Id.StartsWith(SyncFolderIdPrefix, StringComparison.Ordinal)).ToList();
        return RefreshMonitoringAsync();
    }

    public async Task RefreshMonitoringAsync()
    {
        if (_isDisposed) return;

        await _refreshLock.WaitAsync();
        try
        {
            string enabled = await _databaseService.GetSettingAsync(ProtectionEnabledSettingKey, "true") ?? "true";
            if (!string.Equals(enabled, "true", StringComparison.OrdinalIgnoreCase))
            {
                StopAllMonitoring();
                return;
            }

            var folders = await _databaseService.GetAllFoldersAsync();
            var shouldWatch = folders
                .Where(f => f.Status == FolderStatus.Unlocked && Directory.Exists(f.FolderPath))
                .ToDictionary(f => f.Id);
            foreach (var f in _syncFolders)
            {
                if (Directory.Exists(f.FolderPath)) shouldWatch.TryAdd(f.Id, f);
            }

            foreach (var folderId in _monitoredFolders.Keys)
            {
                if (!shouldWatch.ContainsKey(folderId) && !AttackSimulator.IsSimulation(folderId))
                {
                    StopMonitoringFolder(folderId);
                }
            }

            foreach (var folder in shouldWatch.Values)
            {
                if (_monitoredFolders.ContainsKey(folder.Id)) continue;

                var policy = await _databaseService.GetPolicyForFolderAsync(folder.Id);
                if (policy != null && !policy.ProtectionEnabled) continue;

                StartMonitoringFolder(folder, policy);
            }
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private void EvaluateActivityEvents(object? state)
    {
        if (_isDisposed || _eventQueue.IsEmpty) return;

        DateTime windowStart = DateTime.UtcNow.AddSeconds(-10);
        var recentEvents = new List<FileActivityEvent>();

        while (_eventQueue.TryDequeue(out var evt))
        {
            if (evt.Timestamp >= windowStart)
            {
                recentEvents.Add(evt);
            }
        }

        if (recentEvents.Count == 0) return;

        // Group by folder path
        var grouped = recentEvents.GroupBy(e => e.FolderPath, StringComparer.OrdinalIgnoreCase);

        foreach (var group in grouped)
        {
            string folderPath = group.Key;
            var entry = _monitoredFolders.Values.FirstOrDefault(m => string.Equals(m.Folder.FolderPath, folderPath, StringComparison.OrdinalIgnoreCase));
            if (entry.Watcher == null) continue;

            var assessment = _threatScoringService.EvaluateEvents(group, entry.Policy);
            if (assessment.Score >= 50)
            {
                DateTime now = DateTime.UtcNow;
                if (_lastAlertAt.TryGetValue(entry.Folder.Id, out var last) && now - last < AlertCooldown)
                {
                    continue;
                }
                _lastAlertAt[entry.Folder.Id] = now;

                // Suspicious or high threat detected
                var (pName, pid, pPath) = _processMonitorService.GetCurrentActiveProcessContext();

                var alert = new ThreatAlert(
                    entry.Folder.Id,
                    entry.Folder.FolderPath,
                    assessment,
                    pName,
                    pid,
                    pPath,
                    DateTime.UtcNow);

                // Raise event to UI
                ThreatDetected?.Invoke(this, alert);

                // Asynchronously record security event (a simulation records its own result)
                if (!AttackSimulator.IsSimulation(entry.Folder.Id)) _ = Task.Run(async () =>
                {
                    await _databaseService.AddSecurityEventAsync(new SecurityEvent
                    {
                        FolderId = entry.Folder.Id,
                        EventType = "RansomwareSuspiciousActivity",
                        Severity = assessment.Level == ThreatLevel.Critical ? EventSeverity.Critical : EventSeverity.High,
                        ProcessName = pName,
                        ProcessPath = pPath,
                        ProcessId = pid,
                        Description = $"Ransomware indicators detected in {entry.Folder.FolderName}: {string.Join("; ", assessment.Indicators)}",
                        ActionTaken = "Alert dispatched to user"
                    });
                });
            }
        }
    }

    public async Task<int> LockAllFoldersAsync()
    {
        var folders = await _databaseService.GetAllFoldersAsync();
        int count = 0;
        foreach (var folder in folders)
        {
            if (folder.Status == FolderStatus.Unlocked)
            {
                var result = await _folderLockService.LockFolderAsync(folder.Id);
                if (result.Success)
                {
                    count++;
                }
            }
        }
        return count;
    }

    public async Task<int> PanicLockAllAsync()
    {
        var folders = await _databaseService.GetAllFoldersAsync();
        int count = 0;
        foreach (var folder in folders)
        {
            // Lock regardless of current status to ensure strict enforcement
            var result = await _folderLockService.LockFolderAsync(folder.Id);
            if (result.Success)
            {
                count++;
            }
        }

        await _databaseService.AddSecurityEventAsync(new SecurityEvent
        {
            EventType = "PanicLockTriggered",
            Severity = EventSeverity.Critical,
            Description = $"Emergency Panic Lock executed. Secured {count} folder(s).",
            ActionTaken = "Immediate lockdown of all registered folders"
        });

        return count;
    }

    public void Dispose()
    {
        if (_isDisposed) return;
        _isDisposed = true;
        _evaluationTimer.Dispose();
        StopAllMonitoring();
    }
}
