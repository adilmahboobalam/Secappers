using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using SecApper.Security.Models;

namespace SecApper.Security.Ransomware;

public enum ThreatLevel
{
    Low,
    Medium,
    High,
    Critical
}

public record ThreatAssessment(
    int Score,
    ThreatLevel Level,
    List<string> Indicators,
    int AffectedFilesCount,
    double? ModelProbability = null);

public record FileActivityEvent(
    string FolderPath,
    string FilePath,
    WatcherChangeTypes ChangeType,
    DateTime Timestamp,
    string? OldFilePath = null);

public record ThreatAlert(
    string FolderId,
    string FolderPath,
    ThreatAssessment Assessment,
    string? ProcessName,
    int? ProcessId,
    string? ProcessPath,
    DateTime Timestamp);

public interface IThreatScoringService
{
    ThreatAssessment EvaluateEvents(IEnumerable<FileActivityEvent> events, ProtectionPolicy policy);
}

public interface IProcessMonitorService
{
    (string? ProcessName, int? ProcessId, string? ProcessPath) GetCurrentActiveProcessContext();
}

public interface IRansomwareProtectionService : IDisposable
{
    event EventHandler<ThreatAlert>? ThreatDetected;
    void StartMonitoringFolder(FolderRecord folder, ProtectionPolicy? policy = null);
    void StopMonitoringFolder(string folderId);
    void StopAllMonitoring();
    bool IsMonitoring(string folderId);
    int MonitoredFolderCount { get; }

    /// <summary>
    /// Brings the watchers in line with the database: watches every registered folder that is
    /// unlocked and present on disk while protection is switched on, and stops the rest.
    /// Locked folders are not watched: their deny rules already block writes, and they also block
    /// the watcher itself. Call after any lock, unlock or setting change.
    /// </summary>
    Task RefreshMonitoringAsync();

    /// <summary>
    /// Folders that are not in the folder locker but must be watched too: the cloud Vault folder
    /// and backed-up folders that sync keeps (FR-RAN-01, FR-RAN-04). Replaces the previous list
    /// and refreshes the watchers. Ids start with <c>sync:</c>.
    /// </summary>
    Task SetSyncFoldersAsync(IReadOnlyList<FolderRecord> folders);

    /// <summary>
    /// Sync is about to write, move or remove this path (a file or a folder): its own changes are
    /// not counted as an attack for the next 30 seconds.
    /// </summary>
    void IgnoreLocalWrite(string path);

    Task<int> LockAllFoldersAsync();
    Task<int> PanicLockAllAsync();
}
