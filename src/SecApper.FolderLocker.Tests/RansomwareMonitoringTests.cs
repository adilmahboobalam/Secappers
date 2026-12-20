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
