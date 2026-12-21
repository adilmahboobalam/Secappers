using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using SecApper.Cloud;
using SecApper.FolderLocker.Services;
using SecApper.FolderLocker.ViewModels;
using SecApper.FolderLocker.Views;
using SecApper.Security.Data;
using SecApper.Security.Models;
using SecApper.Security.Ransomware;
using SecApper.Security.Recovery;
using SecApper.Security.Security;
using SecApper.Security.Services;
using SecApper.Security.Updates;

namespace SecApper.FolderLocker;

public partial class MainWindow : Window
{
    private readonly IDatabaseService _db;
    private readonly IPasswordService _passwordService;
    private readonly IMasterPinService _masterPinService;
    private readonly IAclService _aclService;
    private readonly IPermissionBackupService _backupService;
    private readonly IFolderIconService _iconService;
    private readonly IFolderLockService _lockService;
    private readonly IRecoveryService _recoveryService;
    private readonly IThreatScoringService _threatScorer;
    private readonly IProcessMonitorService _processMonitor;
    private readonly IRansomwareProtectionService _ransomwareService;
    private readonly IFolderPathValidator _pathValidator;
    private readonly IExplorerIntegrationService _explorerService;
    private readonly SystemTrayService _trayService;
    private readonly IUpdateService _updateService;
    private readonly ILockedFolderAccessMonitorService _accessMonitor;
    private readonly IExplorerWindowMonitorService _explorerWindowMonitor;
    private CloudService? _cloud;
    private SyncHost? _sync;
    private UnlockDialog? _activeUnlockDialog;
    private string? _activeUnlockFolderId;
    private VueBridgeController? _bridge;
    private bool _isExplicitExit;

    public MainWindow()
    {
        InitializeComponent();

        // 1. Initialize Real Security Backend
        _db = new SqliteDatabaseService();
        try
        {
            _db.InitializeAsync().GetAwaiter().GetResult();
        }
        catch
        {
        }
        _passwordService = new PasswordService();
        _masterPinService = new MasterPinService(_db, _passwordService);
        _aclService = new AclService();
        _backupService = new PermissionBackupService(_aclService, _db);
        _iconService = new FolderIconService();
        _lockService = new FolderLockService(_db, _aclService, _backupService, _passwordService, _iconService, _masterPinService);
        _recoveryService = new RecoveryService(_db, _aclService, _iconService);
        _threatScorer = new ThreatScoringService();
        _processMonitor = new ProcessMonitorService();
        _ransomwareService = new RansomwareProtectionService(_db, _lockService, _threatScorer, _processMonitor);
        _pathValidator = new FolderPathValidator(AppDomain.CurrentDomain.BaseDirectory, Path.GetDirectoryName(_db.DatabasePath));
        _explorerService = new ExplorerIntegrationService();
        _trayService = new SystemTrayService();
        _updateService = new UpdateService(_db);

        // Ensure Windows Explorer context menus and startup registration are active according to settings
        try
        {
            string explorerEnabled = _db.GetSettingAsync("ExplorerIntegrationEnabled", "true").GetAwaiter().GetResult() ?? "true";
            if (explorerEnabled == "true")
            {
                _explorerService.EnableContextMenu();
            }

            string startWithWin = _db.GetSettingAsync("StartWithWindows", "true").GetAwaiter().GetResult() ?? "true";
            _explorerService.SetStartWithWindows(startWithWin == "true");
        }
        catch
        {
        }

        // 2. Active Explorer Window Tracking Service (Auto re-lock folder when Explorer window closes)
        _explorerWindowMonitor = new ExplorerWindowMonitorService(action => Dispatcher.Invoke(action));
        _explorerWindowMonitor.FolderWindowClosed += async (folderId, folderPath) =>
        {
            try
            {
                var folder = await _db.GetFolderByIdAsync(folderId);
                if (folder == null || folder.Status == FolderStatus.Locked)
                {
                    return;
                }

                var lockResult = await _lockService.LockFolderAsync(folderId);
                if (lockResult.Success)
                {
                    _accessMonitor?.UnsuppressFolder(folder.FolderPath);
                    _accessMonitor?.RefreshLockedFolders();
                    await RefreshRansomwareMonitoringAsync();

                    _trayService.ShowNotification(
                        "SecApper Auto-Lock",
                        $"Folder '{folder.FolderName}' has been automatically re-locked because its window was closed.");

                    _bridge?.SendEvent("folderChanged", new
                    {
                        id = folder.Id,
                        status = FolderStatus.Locked.ToString()
                    });

                    await _db.AddSecurityEventAsync(new SecurityEvent
                    {
                        FolderId = folder.Id,
                        EventType = "AutoLockOnWindowClose",
                        Severity = EventSeverity.Info,
                        Description = $"Folder '{folder.FolderName}' automatically re-locked because its Windows Explorer window was closed.",
                        ActionTaken = "Auto-Locked"
                    });
                }
            }
            catch
            {
            }
        };

        // 3. Active Explorer Double-Click Interceptor
        _accessMonitor = new LockedFolderAccessMonitorService(_db, action => Dispatcher.BeginInvoke(action));
        try
        {
            string explorerEnabled = _db.GetSettingAsync("ExplorerIntegrationEnabled", "true").GetAwaiter().GetResult() ?? "true";
            _accessMonitor.IsEnabled = (explorerEnabled == "true");
        }
        catch { }
        _accessMonitor.FolderUnlockRequested += async folder =>
        {
            try
            {
                await PromptUnlockPopupAsync(folder);
            }
            catch (Exception ex)
            {
                App.LogError("FolderUnlockRequested", ex);
                _accessMonitor.IsPromptActive = false;
            }
        };
        if (_accessMonitor.IsEnabled)
        {
            _accessMonitor.Start();
        }
        _explorerWindowMonitor.Start();

        // 4. Ransomware protection: live alerts, automatic lockdown, and watchers kept in step with folder state
        _ransomwareService.ThreatDetected += OnThreatDetected;
        _ = RefreshRansomwareMonitoringAsync();

        _trayService.OpenRequested += RestoreWindow;
        _trayService.LockAllRequested += () => _ = RunTrayLockAsync(panic: false);
        _trayService.PanicLockRequested += () => _ = RunTrayLockAsync(panic: true);
        _trayService.ExitRequested += () =>
        {
            _isExplicitExit = true;
            Close();
        };

        Loaded += MainWindow_Loaded;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            // Initialize WebView2
            await webView.EnsureCoreWebView2Async();

            _bridge = new VueBridgeController(
                this,
                webView,
                _db,
                _lockService,
                _recoveryService,
                _ransomwareService,
                _updateService,
                _masterPinService,
                _passwordService,
                _pathValidator,
                _trayService,
                _explorerWindowMonitor,
                _accessMonitor,
                _explorerService);

            // Cloud vault: sign-in, vault keys and encrypted upload/download (Phase 3).
            string appVersion = typeof(MainWindow).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            _cloud = new CloudService(
                CloudSettings.Load(),
                new System.Net.Http.HttpClient { Timeout = TimeSpan.FromMinutes(5) },
                new DpapiSessionStore(),
                CloudService.DefaultDeviceName(),
                appVersion);
            // Sync runs while the vault is unlocked; a Panic Lock sent from another device runs here.
            _sync = new SyncHost(_cloud, _bridge.SendEvent,
                () => Dispatcher.InvokeAsync(() => RunTrayLockAsync(panic: true)).Task.Unwrap());
            _sync.Ransomware = _ransomwareService;
            _sync.RansomwareProtectionOn = async () =>
                (await _db.GetSettingAsync(RansomwareProtectionService.ProtectionEnabledSettingKey, "true") ?? "true") == "true";
            _bridge.Cloud = new CloudBridgeController(this, _cloud, _sync, _bridge.SendEvent);
            _ = _sync.InitializeAsync();

            // The page the app trusts: the built Vue app, or the Vite dev server in Debug builds only.
            string wwwrootDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wwwroot");
            bool bundled = Directory.Exists(wwwrootDir);
#if !DEBUG
            if (!bundled) throw new DirectoryNotFoundException("The app files (wwwroot) are missing. Reinstall SecApper.");
#endif
            var appOrigin = new Uri(bundled ? "https://app.secapper.local/" : "http://localhost:5173/");
            bool IsApp(string url) =>
                Uri.TryCreate(url, UriKind.Absolute, out var u) &&
                Uri.Compare(u, appOrigin, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

            // Bridge messages are accepted only from the app itself: a page from anywhere else
            // (if the WebView were ever sent there) must not reach vault or folder actions.
            webView.CoreWebView2.WebMessageReceived += async (s, args) =>
            {
                if (!IsApp(args.Source)) return;
                await _bridge.HandleMessageAsync(args.WebMessageAsJson);
            };
            // The WebView never leaves the app. Web links open in the user's browser instead.
            webView.CoreWebView2.NavigationStarting += (s, e) =>
            {
                if (IsApp(e.Uri)) return;
                e.Cancel = true;
                OpenExternally(e.Uri);
            };
            webView.CoreWebView2.NewWindowRequested += (s, e) =>
            {
                e.Handled = true;
                OpenExternally(e.Uri);
            };

            if (bundled)
            {
                webView.CoreWebView2.SetVirtualHostNameToFolderMapping(
                    "app.secapper.local",
                    wwwrootDir,
                    CoreWebView2HostResourceAccessKind.Allow);
                webView.Source = new Uri("https://app.secapper.local/index.html");
            }
            else
            {
                webView.Source = appOrigin; // Debug: Vite dev server
            }

            // Start background monitor services
            if (_accessMonitor.IsEnabled)
            {
                _accessMonitor.Start();
            }
            _explorerWindowMonitor.Start();

            // Handle CLI args (e.g. Explorer right click --unlock <path>)
            await HandleCommandLineArgsAsync();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                $"Error initializing SecApper interface:\n{ex.Message}",
                "SecApper Security",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    public async Task PromptUnlockPopupAsync(FolderRecord folder)
    {
        if (_activeUnlockDialog != null)
        {
            if (_activeUnlockFolderId == folder.Id)
            {
                var helper = new System.Windows.Interop.WindowInteropHelper(_activeUnlockDialog);
                if (helper.Handle != IntPtr.Zero)
                {
                    Views.UnlockDialog.ForceForeground(helper.Handle);
                }
                _activeUnlockDialog.Activate();
            }
            return;
        }

        _accessMonitor.IsPromptActive = true;

        var unlockVm = new UnlockDialogViewModel
        {
            FolderName = folder.FolderName,
            FolderPath = folder.FolderPath
        };

        var dialog = new UnlockDialog
        {
            DataContext = unlockVm,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            Topmost = true,
            ShowInTaskbar = true
        };

        _activeUnlockDialog = dialog;
        _activeUnlockFolderId = folder.Id;

        dialog.ValidatePasswordAsync = async pwd =>
        {
            var latest = await _db.GetFolderByIdAsync(folder.Id);
            if (latest == null) return "Folder record not found.";

            bool ok = _passwordService.VerifyPassword(pwd, latest.PasswordHash, latest.PasswordSalt, latest.PasswordAlgorithm, latest.PasswordIterations);
            if (!ok && _masterPinService != null)
            {
                ok = await _masterPinService.VerifyMasterPinAsync(pwd);
            }

            if (!ok)
            {
                return "Incorrect password or Master PIN.";
            }

            return null;
        };

        try
        {
            bool? result = dialog.ShowDialog();
            if (result == true)
            {
                var unlockResult = await _lockService.UnlockFolderAsync(folder.Id, unlockVm.Password);
                if (unlockResult.Success)
                {
                    _trayService.ShowNotification(
                        "Folder Unlocked",
                        $"'{folder.FolderName}' has been unlocked.");

                    _bridge?.SendEvent("folderChanged", new
                    {
                        id = folder.Id,
                        status = FolderStatus.Unlocked.ToString()
                    });

                    // Open folder in Windows Explorer
                    try
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = folder.FolderPath,
                            UseShellExecute = true
                        });
                    }
                    catch
                    {
                    }

                    // Track window to automatically re-lock when window closes!
                    _explorerWindowMonitor.TrackFolderWindow(folder.Id, folder.FolderPath);
                    _accessMonitor.UnsuppressFolder(folder.FolderPath);
                    _accessMonitor.RefreshLockedFolders();
                    await RefreshRansomwareMonitoringAsync();
                }
            }
            else
            {
                // User cancelled or closed the dialog without unlocking!
                // Brief 2-second debounce to prevent immediate mouse click bounce while dialog closes
                _accessMonitor.SuppressFolder(folder.FolderPath, TimeSpan.FromSeconds(2));
            }
        }
        finally
        {
            _activeUnlockDialog = null;
            _activeUnlockFolderId = null;
            _accessMonitor.IsPromptActive = false;
        }
    }

    public async Task HandleCommandLineArgsAsync(string[]? customArgs = null)
    {
        try
        {
            string[] rawArgs = customArgs ?? Environment.GetCommandLineArgs();
            // If customArgs came from e.Args, index 0 is first arg; if Environment, index 0 is exe path
            var argsList = new List<string>(rawArgs);
            if (customArgs == null && argsList.Count > 0)
            {
                argsList.RemoveAt(0);
            }

            if (argsList.Count > 0)
            {
                string targetPath = argsList[0];
                if (targetPath.Equals("--exit", StringComparison.OrdinalIgnoreCase) ||
                    targetPath.Equals("--shutdown", StringComparison.OrdinalIgnoreCase))
                {
                    ShutdownApp();
                    return;
                }

                if (targetPath.Equals("--unlock", StringComparison.OrdinalIgnoreCase) && argsList.Count > 1)
                {
                    targetPath = argsList[1];
                }

                targetPath = targetPath.Trim('\"');
                if (Directory.Exists(targetPath) || Path.IsPathRooted(targetPath))
                {
                    var folders = await _db.GetAllFoldersAsync();
                    var folder = folders.FirstOrDefault(f => f.FolderPath.Equals(targetPath, StringComparison.OrdinalIgnoreCase) ||
                                                            f.FolderPath.TrimEnd('\\').Equals(targetPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
                    if (folder != null && folder.Status == FolderStatus.Locked)
                    {
                        await PromptUnlockPopupAsync(folder);
                    }
                }
            }
        }
        catch
        {
        }
    }

    private async Task RefreshRansomwareMonitoringAsync()
    {
        try
        {
            await _ransomwareService.RefreshMonitoringAsync();
        }
        catch (Exception ex)
        {
            App.LogError("RefreshRansomwareMonitoring", ex);
        }
    }

    /// <summary>
    /// Raised on a background thread by the ransomware monitor. Every alert is shown in the tray and
    /// the UI. A Critical alert also locks every unlocked folder, so the attack cannot reach them.
    /// </summary>
    private void OnThreatDetected(object? sender, ThreatAlert alert)
    {
        if (AttackSimulator.IsSimulation(alert.FolderId)) return; // the test tool reports its own result

        _ = Dispatcher.InvokeAsync(async () =>
        {
            try
            {
                bool critical = alert.Assessment.Level == ThreatLevel.Critical;
                int lockedCount = 0;

                // First of all: damaged files must not replace good cloud copies (architecture.md 6.5).
                if (critical || alert.Assessment.Level == ThreatLevel.High)
                {
                    // Remembered so the files changed since can be restored (FR-RAN-04). The score covers
                    // the last 10 seconds, so the attack began at most that long before the alert.
                    await _db.SetSettingAsync(RansomwareIncidentSettingKey, alert.Timestamp.AddSeconds(-20).ToString("o"));
                    _sync?.PauseForThreat(
                        "Ransomware protection saw suspicious activity on this PC, so sync is paused and your cloud copies stay as they were. " +
                        "Resume sync once the PC is clean; damaged files can be restored from version history.");
                }

                if (critical)
                {
                    lockedCount = await _ransomwareService.LockAllFoldersAsync();
                    _accessMonitor.RefreshLockedFolders();
                    await RefreshRansomwareMonitoringAsync();

                    await _db.AddSecurityEventAsync(new SecurityEvent
                    {
                        FolderId = alert.FolderId,
                        EventType = "RansomwareAutoLock",
                        Severity = EventSeverity.Critical,
                        Description = $"Critical ransomware activity in '{Path.GetFileName(alert.FolderPath)}'. Locked {lockedCount} unlocked folder(s) automatically.",
                        ActionTaken = "Automatic lockdown"
                    });
                }

                string folderName = Path.GetFileName(alert.FolderPath.TrimEnd('\\'));
                _trayService.ShowNotification(
                    critical ? "Ransomware attack blocked" : "Suspicious file activity",
                    critical
                        ? $"Critical activity in '{folderName}'. {lockedCount} folder(s) locked."
                        : $"Unusual activity in '{folderName}': {string.Join("; ", alert.Assessment.Indicators)}",
                    System.Windows.Forms.ToolTipIcon.Warning);

                _bridge?.SendEvent("ransomwareAlert", new
                {
                    folderId = alert.FolderId,
                    folderPath = alert.FolderPath,
                    folderName,
                    score = alert.Assessment.Score,
                    threatLevel = alert.Assessment.Level.ToString().ToUpperInvariant(),
                    indicators = alert.Assessment.Indicators,
                    affectedFilesCount = alert.Assessment.AffectedFilesCount,
                    processName = alert.ProcessName,
                    autoLocked = critical,
                    lockedCount,
                    detectedAt = alert.Timestamp.ToString("o")
                });

                if (critical)
                {
                    _bridge?.SendEvent("folderChanged", new { id = alert.FolderId, status = FolderStatus.Locked.ToString() });
                }

                // Tell the user's other devices (FR-RAN-02). Folder names and paths stay on this PC.
                if (_sync is not null && alert.Assessment.Level >= ThreatLevel.High)
                {
                    var actions = new List<string> { "sync_paused" };
                    if (lockedCount > 0) actions.Add("local_folders_locked");
                    _ = _sync.RaiseRansomwareAlertAsync(
                        critical ? "critical" : "high",
                        alert.Assessment.ModelProbability ?? alert.Assessment.Score / 100.0,
                        alert.Timestamp,
                        alert.Assessment.Indicators.Where(i => !i.Contains('\\') && !i.Contains('/')).ToList(),
                        actions);
                }
            }
            catch (Exception ex)
            {
                App.LogError("OnThreatDetected", ex);
            }
        });
    }

    public const string RansomwareIncidentSettingKey = "RansomwareIncidentSince";

    private async Task RunTrayLockAsync(bool panic)
    {
        try
        {
            int count = panic
                ? await _ransomwareService.PanicLockAllAsync()
                : await _ransomwareService.LockAllFoldersAsync();

            _accessMonitor.RefreshLockedFolders();
            await RefreshRansomwareMonitoringAsync();
            if (panic) _cloud?.LockVault();

            _trayService.ShowNotification(
                panic ? "Panic Lock" : "Lock All",
                $"{count} folder(s) locked.");
            _bridge?.SendEvent("folderChanged", new { id = (string?)null, status = FolderStatus.Locked.ToString() });
        }
        catch (Exception ex)
        {
            App.LogError(panic ? "TrayPanicLock" : "TrayLockAll", ex);
        }
    }

    private void RestoreWindow()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    public void ShutdownApp()
    {
        _isExplicitExit = true;
        try { _accessMonitor.Stop(); } catch { }
        try { _accessMonitor.Dispose(); } catch { }
        try { _explorerWindowMonitor.Stop(); } catch { }
        try { _explorerWindowMonitor.Dispose(); } catch { }
        try { _trayService.Dispose(); } catch { }
        Close();
        Environment.Exit(0);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_isExplicitExit)
        {
            // Minimize to system tray instead of exiting so double-click interception and ransomware monitoring remain active
            e.Cancel = true;
            Hide();
            _trayService.ShowNotification(
                "SecApper Folder Locker",
                "Protection active in background. Double-click unlock popup and folder security are running.");
            return;
        }

        _accessMonitor.Stop();
        _accessMonitor.Dispose();
        _explorerWindowMonitor.Stop();
        _explorerWindowMonitor.Dispose();
        _trayService.Dispose();
        // Not awaited: every sync pass saves its state, so stopping part-way loses nothing.
        _ = _sync?.StopAsync();
        _cloud?.Dispose();
        base.OnClosing(e);
    }

    /// <summary>Opens an https link in the default browser. Anything else (file:, javascript:, other schemes) is ignored.</summary>
    private static void OpenExternally(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(u.AbsoluteUri) { UseShellExecute = true });
        }
        catch
        {
            // No browser: nothing to do.
        }
    }
}
