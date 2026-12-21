using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading.Tasks;
using SecApper.Security.Data;
using SecApper.Security.Models;
using SecApper.Security.Ransomware;
using SecApper.Security.Security;
using SecApper.Security.Services;
using Xunit;

namespace SecApper.FolderLocker.Tests;

/// <summary>
/// Which folders the ransomware monitor watches, and how often it alerts.
/// Watching is for unlocked folders only: a locked folder's deny rules block writes, and they
/// also stop the app from opening a watcher on it.
/// </summary>
public class RansomwareMonitoringTests : IDisposable
{
    private readonly string _testBaseDir;
    private readonly SqliteDatabaseService _db;
    private readonly FolderLockService _lockService;
    private readonly RansomwareProtectionService _ransomware;

    public RansomwareMonitoringTests()
    {
        _testBaseDir = Path.Combine(Path.GetTempPath(), "SecApperRansomware_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_testBaseDir);

        _db = new SqliteDatabaseService(Path.Combine(_testBaseDir, "test_locker.db"));
        var passwordService = new PasswordService();
        var aclService = new AclService();
        var backupService = new PermissionBackupService(aclService, _db);
        var iconService = new FolderIconService(Path.Combine(_testBaseDir, "test_locked.ico"));
        _lockService = new FolderLockService(_db, aclService, backupService, passwordService, iconService);
        _ransomware = new RansomwareProtectionService(_db, _lockService, new ThreatScoringService(), new ProcessMonitorService());
    }

    private async Task<FolderRecord> AddFolderAsync(string name, FolderStatus status = FolderStatus.Unlocked)
    {
        string path = Path.Combine(_testBaseDir, name);
        Directory.CreateDirectory(path);
        var hash = new PasswordService().HashPassword("TestPassword2026!");
        var folder = new FolderRecord
        {
            FolderPath = path,
            FolderName = name,
            Status = status,
            PasswordHash = hash.Hash,
            PasswordSalt = hash.Salt,
            PasswordAlgorithm = hash.Algorithm,
            PasswordIterations = hash.Iterations
        };
        await _db.AddFolderAsync(folder);
        return folder;
    }

    [Fact]
    public async Task Refresh_WatchesUnlockedFoldersOnly()
    {
        await _db.InitializeAsync();
        var open = await AddFolderAsync("OpenFolder");
        var locked = await AddFolderAsync("LockedFolder");
        Assert.True((await _lockService.LockFolderAsync(locked.Id)).Success);

        await _ransomware.RefreshMonitoringAsync();

        Assert.True(_ransomware.IsMonitoring(open.Id));
        Assert.False(_ransomware.IsMonitoring(locked.Id));
        Assert.Equal(1, _ransomware.MonitoredFolderCount);

        await _lockService.UnlockFolderAsync(locked.Id, "TestPassword2026!");
    }

    [Fact]
    public async Task Refresh_StopsWatchingAfterLock_AndResumesAfterUnlock()
    {
        await _db.InitializeAsync();
        var folder = await AddFolderAsync("Toggled");

        await _ransomware.RefreshMonitoringAsync();
        Assert.True(_ransomware.IsMonitoring(folder.Id));

        Assert.True((await _lockService.LockFolderAsync(folder.Id)).Success);
        await _ransomware.RefreshMonitoringAsync();
        Assert.False(_ransomware.IsMonitoring(folder.Id));

        Assert.True((await _lockService.UnlockFolderAsync(folder.Id, "TestPassword2026!")).Success);
        await _ransomware.RefreshMonitoringAsync();
        Assert.True(_ransomware.IsMonitoring(folder.Id));
    }

    [Fact]
    public async Task Refresh_WatchesNothing_WhenProtectionIsSwitchedOff()
    {
        await _db.InitializeAsync();
        var folder = await AddFolderAsync("Ignored");

        await _db.SetSettingAsync(RansomwareProtectionService.ProtectionEnabledSettingKey, "false");
        await _ransomware.RefreshMonitoringAsync();
        Assert.False(_ransomware.IsMonitoring(folder.Id));

        await _db.SetSettingAsync(RansomwareProtectionService.ProtectionEnabledSettingKey, "true");
        await _ransomware.RefreshMonitoringAsync();
        Assert.True(_ransomware.IsMonitoring(folder.Id));
    }

    [Fact]
    public async Task Refresh_SkipsFoldersMissingOnDisk()
    {
        await _db.InitializeAsync();
        var folder = await AddFolderAsync("Vanished");
        Directory.Delete(folder.FolderPath);

        await _ransomware.RefreshMonitoringAsync();

        Assert.False(_ransomware.IsMonitoring(folder.Id));
    }

    [Fact]
    public async Task SuspiciousBurst_RaisesOneAlert_WithinTheCooldown()
    {
        await _db.InitializeAsync();
        var folder = await AddFolderAsync("Attacked");
        await _ransomware.RefreshMonitoringAsync();

        var alerts = new ConcurrentBag<ThreatAlert>();
        _ransomware.ThreatDetected += (_, alert) => alerts.Add(alert);

        // Two waves of files with a known ransomware extension, a few seconds apart.
        for (int wave = 0; wave < 2; wave++)
        {
            for (int i = 0; i < 15; i++)
            {
                File.WriteAllText(Path.Combine(folder.FolderPath, $"file_{wave}_{i}.locked"), "x");
            }
            await Task.Delay(TimeSpan.FromSeconds(2.5));
        }

        Assert.Single(alerts);
        Assert.Equal(folder.Id, alerts.TryPeek(out var a) ? a.FolderId : null);
    }

    /// <summary>The Vault folder sync keeps is watched; sync's own writes there are not an attack, other writes are.</summary>
    [Fact]
    public async Task SyncFolder_IsWatched_IgnoresSyncsOwnWrites_AndCatchesAnAttack()
    {
        await _db.InitializeAsync();
        string vault = Path.Combine(_testBaseDir, "Secapper Vault");
        Directory.CreateDirectory(vault);
        await _ransomware.SetSyncFoldersAsync([new FolderRecord { Id = "sync:root1", FolderPath = vault, FolderName = "Secapper Vault" }]);
        await _ransomware.RefreshMonitoringAsync();
        Assert.True(_ransomware.IsMonitoring("sync:root1"), "refresh keeps the sync folder");

        var alerts = new ConcurrentBag<ThreatAlert>();
        _ransomware.ThreatDetected += (_, alert) => alerts.Add(alert);

        // Sync downloads a burst of files, including names that look like ransomware's.
        for (int i = 0; i < 30; i++)
        {
            string p = Path.Combine(vault, $"photo_{i}.locked");
            _ransomware.IgnoreLocalWrite(p);
            File.WriteAllBytes(p + ".secapper-download", System.Security.Cryptography.RandomNumberGenerator.GetBytes(4096));
            File.Move(p + ".secapper-download", p);
        }
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        Assert.Empty(alerts);

        // Something else does the same: that is an attack.
        for (int i = 0; i < 30; i++) File.WriteAllText(Path.Combine(vault, $"doc_{i}.locked"), "x");
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        Assert.Contains(alerts, al => al.FolderId == "sync:root1");

        await _ransomware.SetSyncFoldersAsync([]);
        Assert.False(_ransomware.IsMonitoring("sync:root1"));
    }

    [Fact]
    public async Task AttackSimulation_IsCaught_LeavesNothingBehind_AndSurvivesARefresh()
    {
        await _db.InitializeAsync();
        var events = await _db.GetRecentSecurityEventsAsync(100);
        string root = Path.Combine(_testBaseDir, "simulation");
        var run = AttackSimulator.RunAsync(_ransomware, root, fileCount: 40);
        await Task.Delay(1200);
        await _ransomware.RefreshMonitoringAsync(); // must not stop the simulation's watcher
        var result = await run;

        Assert.True(result.Detected, "the simulated attack must be detected");
        Assert.True(result.SecondsToDetect < 5, $"took {result.SecondsToDetect} s");
        Assert.True(result.Score >= 50);
        Assert.True(result.FilesAttacked < result.FilesInFolder || result.FilesAttacked == 40);
        Assert.False(Directory.Exists(result.TestFolder), "the test folder is removed");
        Assert.Equal(0, _ransomware.MonitoredFolderCount);
        Assert.Equal(events.Count, (await _db.GetRecentSecurityEventsAsync(100)).Count); // no false incident logged
    }

    public void Dispose()
    {
        _ransomware.Dispose();
        try
        {
            if (Directory.Exists(_testBaseDir))
            {
                Directory.Delete(_testBaseDir, true);
            }
        }
        catch
        {
            // A folder left locked by a failed test cannot be deleted; it lives under %TEMP%.
        }
    }
}
