using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using ITS.Core;

namespace ITS;

public partial class MainWindow : Window
{
    private static readonly HashSet<string> ProtectedSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "Memory Compression", "smss", "csrss", "wininit",
        "services", "lsass", "lsm", "svchost", "winlogon", "dwm", "fontdrvhost", "sihost",
        "taskhostw", "explorer", "ctfmon", "SecurityHealthService", "MsMpEng", "ITS"
    };

    private readonly DiagnosticEngine _diagEngine = new();
    private readonly LiveMonitor _liveMonitor = new();
    private readonly DispatcherTimer _liveTimer = new();
    private readonly DispatcherTimer _fsDebounceTimer = new();
    private readonly DispatcherTimer _searchDebounceTimer = new();
    private readonly ObservableCollection<HogRowViewModel> _hogRows = [];
    private readonly List<FileSystemWatcher> _fsWatchers = [];
    private readonly CancellationTokenSource _liveCts = new();
    private SystemSnapshot? _lastSnapshot;
    private DesktopEnvironmentInfo? _lastDesktopEnv;
    private List<DiagnosticIssue> _lastIssues = [];
    private List<InstalledAppInfo> _installedAppsCache = [];
    private List<OutdatedAppInfo> _outdatedAppsCache = [];
    private List<ServiceStatusInfo> _servicesCache = [];
    private List<CctvDeviceInfo> _lastCctvDevices = [];
    private List<LanDeviceInfo> _lastLanDevices = [];
    private List<ProcessHogInfo> _lastHogs = [];
    private List<WifiCredentialInfo> _lastWifi = [];
    private CyberAuditReport? _lastCyberReport;
    private FileInspectionResult? _lastFileInspection;
    private Button? _lastHoveredGuideButton;
    private Action? _pendingDebouncedSearchAction;
    private string _repairCategoryFilter = "All";
    private string _repairSearchQuery = "";
    private string _lastSymptomKey = "";
    private string _lastSpeedServerName = "";
    private string _lastCyberSig = "";
    private string _lastHogsSig = "";
    private string _lastPortsSig = "";
    private string _lastServicesSig = "";
    private DateTime _lastFocusSyncUtc = DateTime.MinValue;
    private bool _hasScannedOutdatedApps;
    private bool _showExposedPortsOnly;
    private bool _sortHogsByCpu;
    private bool _hogsSampling;
    private bool _isLightTheme;
    private bool _isBusy;
    private bool _isDiagRunning;
    private bool _repairsCatalogDirty = true;
    private bool _startupRan;
    private bool _netProbeRunning;
    private bool _liveSyncRunning;
    private double _lastDownKbps;
    private double _lastUpKbps;
    private int _liveTickCount;

    private Brush AccentGoodText => _isLightTheme ? BrushHex("#047857") : BrushHex("#6EE7B7");
    private Brush AccentWarnText => _isLightTheme ? BrushHex("#B45309") : BrushHex("#FCD34D");
    private Brush AccentBadText => _isLightTheme ? BrushHex("#DC2626") : BrushHex("#FCA5A5");
    private Brush AccentInfoText => _isLightTheme ? BrushHex("#0284C7") : BrushHex("#22D3EE");

    public MainWindow()
    {
        InitializeComponent();
        HogsListControl.ItemsSource = _hogRows;

        _searchDebounceTimer.Interval = TimeSpan.FromMilliseconds(85);
        _searchDebounceTimer.Tick += (_, _) =>
        {
            _searchDebounceTimer.Stop();
            _pendingDebouncedSearchAction?.Invoke();
        };

        CmbSpeedMode.SelectionChanged += (_, _) =>
        {
            if (IsLoaded && string.IsNullOrEmpty(_lastSpeedServerName))
                UpdateSpeedServerDefaultBadge();
        };

        ApplyThemeBrushes(_isLightTheme);
        ApplyLanguageText();
        UpdateAdminBadge();
        _liveMonitor.SampleCpuMemoryUptime();

        string? subnet = NetworkAdminEngine.GetPrimarySubnetPrefix();
        if (!string.IsNullOrWhiteSpace(subnet))
        {
            TxtLanSubnet.Text = subnet;
            TxtCctvSubnet.Text = subnet;
            TxtCidrInput.Text = $"{subnet}.1/24";
            TxtCctvIp.Text = $"{subnet}.64";
        }
        UpdateSubnetCalculation();
        UpdateCctvStorageCalculation();
        UpdatePoeCalculation();
        UpdateLensDoriCalculation();
        UpdateDcPowerCalculation();
        RefreshCctvBrandPreview();

        ContentRendered += async (_, _) =>
        {
            if (_startupRan) return;
            _startupRan = true;
            await Dispatcher.Yield(DispatcherPriority.Background);
            SetupLiveTelemetryTimer();
            SetupLiveStateWatchers();

            // Warm CPU delta counters and run all 3 native Win32 background scans concurrently WITHOUT blocking ANY user clicks!
            _ = Task.Run(() => DesktopEngineerEngine.GetTopResourceHogs(10, _sortHogsByCpu));
            await Task.WhenAll(
                RunAutoDiagnoseAsync(isBackgroundStartup: true),
                LoadDesktopEnvironmentAsync(),
                RunCyberAuditUIAsync(silent: true));
            await RefreshResourceHogsAsync();
        };
        Closed += (_, _) =>
        {
            _liveTimer.Stop();
            _fsDebounceTimer.Stop();
            _searchDebounceTimer.Stop();
            DisposeLiveStateWatchers();
            _liveCts.Cancel();
        };
    }

    private static SolidColorBrush BrushHex(string hex) =>
        new((Color)ColorConverter.ConvertFromString(hex));

    private void BtnToggleTheme_Click(object sender, RoutedEventArgs e)
    {
        _isLightTheme = !_isLightTheme;
        ApplyThemeBrushes(_isLightTheme);
        ApplyLanguageText();
        TxtBottomStatus.Text = _isLightTheme
            ? L.T("Switched to Daylight White Mode.", "បានប្តូរទៅផ្ទៃពណ៌ស (Light Mode) រួចរាល់។")
            : L.T("Switched to Cyber Dark Mode.", "បានប្តូរទៅផ្ទៃពណ៌ខ្មៅ (Dark Mode) រួចរាល់។");
    }

    private void ApplyThemeBrushes(bool light)
    {
        var res = Application.Current.Resources;
        void Set(string key, string darkHex, string lightHex) =>
            res[key] = BrushHex(light ? lightHex : darkHex);

        Set("BgRootBrush", "#080D1A", "#F1F5F9");
        Set("BgSidebarBrush", "#0D1426", "#FFFFFF");
        Set("BgCardBrush", "#131C33", "#FFFFFF");
        Set("BgCardHoverBrush", "#192542", "#F8FAFC");
        Set("BgElevatedBrush", "#1B2847", "#F1F5F9");
        Set("BgCodeBrush", "#080D1A", "#F8FAFC");
        Set("BgInputBrush", "#080D1A", "#FFFFFF");
        Set("BorderSubtleBrush", "#26375E", "#CBD5E1");

        Set("AccentCyanBrush", "#22D3EE", "#0284C7");
        Set("AccentBlueBrush", "#3B82F6", "#2563EB");
        Set("AccentIndigoBrush", "#6366F1", "#4F46E5");
        Set("AccentMintBrush", "#6EE7B7", "#047857");
        Set("AccentPurpleTextBrush", "#C4B5FD", "#6D28D9");
        Set("CodeTextBrush", "#A5F3FC", "#0F172A");

        Set("TextPrimaryBrush", "#F1F5F9", "#0F172A");
        Set("TextSecondaryBrush", "#94A3B8", "#334155");
        Set("TextMutedBrush", "#64748B", "#64748B");

        Set("NavHoverBrush", "#19233E", "#F1F5F9");
        Set("NavActiveBrush", "#1D2B4D", "#E0F2FE");
        Set("NavActiveTextBrush", "#FFFFFF", "#0369A1");
        Set("BtnSecHoverBrush", "#25355B", "#E2E8F0");

        Set("SafeBtnBgBrush", "#12322D", "#ECFDF5");
        Set("SafeBtnHoverBrush", "#17443C", "#D1FAE5");
        Set("SafeBtnFgBrush", "#6EE7B7", "#065F46");

        Set("InspectBtnBgBrush", "#162A4A", "#E0F2FE");
        Set("InspectBtnHoverBrush", "#1F3B66", "#BAE6FD");
        Set("InspectBtnFgBrush", "#E0F2FE", "#0369A1");

        Set("AdminBtnBgBrush", "#3B230B", "#FEF3C7");
        Set("AdminBtnHoverBrush", "#52300E", "#FDE68A");
        Set("AdminBtnFgBrush", "#FEF3C7", "#92400E");

        Set("SolutionBoxBgBrush", "#0B1222", "#F0F9FF");
        Set("SolutionBoxBorderBrush", "#1E335C", "#BAE6FD");
        Set("SectionHeaderBgBrush", "#0F182D", "#EFF6FF");
        Set("SectionHeaderBorderBrush", "#22355C", "#BFDBFE");

        Set("TelegramCardBgBrush", "#0D223A", "#F0F9FF");
        Set("TelegramCardHoverBrush", "#143256", "#E0F2FE");
        Set("ShieldCardBgBrush", "#0F2925", "#ECFDF5");
        Set("ShieldCardTextBrush", "#A7F3D0", "#065F46");

        Set("PopupBgBrush", "#0F182E", "#FFFFFF");
        Set("PopupHoverBrush", "#213463", "#E0F2FE");
        Set("PopupSelectedBrush", "#183D5D", "#BAE6FD");

        IconThemeSun.Visibility = light ? Visibility.Collapsed : Visibility.Visible;
        IconThemeMoon.Visibility = light ? Visibility.Visible : Visibility.Collapsed;
        BtnToggleTheme.ToolTip = light
            ? L.T("Switch to Dark Mode", "ប្តូរទៅផ្ទៃពណ៌ខ្មៅ (Dark Mode)")
            : L.T("Switch to Light Mode", "ប្តូរទៅផ្ទៃពណ៌ស (Light Mode)");
    }

    /// <summary>
    /// Ensures smooth page scrolling over virtualized ListBoxes (with seamless top/bottom boundary handoff)
    /// and mouse-selectable read-only TextBoxes.
    /// </summary>
    private void Window_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled) return;
        DependencyObject? src = e.OriginalSource as DependencyObject;

        // 1. Seamless scrolling inside virtualized ListBoxes (Apps, Services, Browser Extensions)
        ListBox? lb = FindAncestor<ListBox>(src);
        if (lb != null)
        {
            ScrollViewer? lbSv = FindVisualChild<ScrollViewer>(lb);
            if (lbSv != null && lbSv.ScrollableHeight > 0.5)
            {
                bool canScrollUp = e.Delta > 0 && lbSv.VerticalOffset > 0.5;
                bool canScrollDown = e.Delta < 0 && lbSv.VerticalOffset < lbSv.ScrollableHeight - 0.5;
                if (canScrollUp || canScrollDown)
                {
                    lbSv.ScrollToVerticalOffset(lbSv.VerticalOffset - (e.Delta / 2.6));
                    e.Handled = true;
                    return;
                }
            }

            ScrollViewer? outerPageScroller = FindAncestor<ScrollViewer>(lb);
            if (outerPageScroller != null)
            {
                outerPageScroller.ScrollToVerticalOffset(outerPageScroller.VerticalOffset - (e.Delta / 2.5));
                e.Handled = true;
            }
            return;
        }

        // 2. Smooth page scrolling over read-only single/card TextBoxes
        TextBox? tb = FindAncestor<TextBox>(src);
        if (tb == null || !tb.IsReadOnly) return;

        if (ScrollViewer.GetVerticalScrollBarVisibility(tb) == ScrollBarVisibility.Auto)
            return;

        ScrollViewer? pageScroller = FindAncestor<ScrollViewer>(tb);
        if (pageScroller != null)
        {
            pageScroller.ScrollToVerticalOffset(pageScroller.VerticalOffset - (e.Delta / 2.5));
            e.Handled = true;
        }
    }

    private static T? FindVisualChild<T>(DependencyObject? parent) where T : DependencyObject
    {
        if (parent == null) return null;
        int count = VisualTreeHelper.GetChildrenCount(parent);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            if (child is T match) return match;
            T? sub = FindVisualChild<T>(child);
            if (sub != null) return sub;
        }
        return null;
    }

    private static T? FindAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current != null)
        {
            if (current is T match) return match;
            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }
        return null;
    }

    private void SetupLiveTelemetryTimer()
    {
        _liveTimer.Interval = TimeSpan.FromMilliseconds(1500);
        _liveTimer.Tick += async (_, _) => await OnLiveTelemetryTickAsync();
        _liveTimer.Start();
    }

    private async Task OnLiveTelemetryTickAsync()
    {
        LiveMetrics m = _liveMonitor.SampleCpuMemoryUptime();
        _lastDownKbps = m.DownKbps;
        _lastUpKbps = m.UpKbps;

        if (!IsUserSelectingText())
        {
            TxtKpiRam.Text = m.RamTotalGb > 0 ? $"{m.RamPercent:F1}%" : "--";
            TxtKpiCpu.Text = $"{m.CpuPercent}% CPU • {m.RamUsedGb:F1}/{m.RamTotalGb:F1} GB";
        }
        PbKpiRam.Value = m.RamPercent;
        PbKpiRam.Foreground = m.RamPercent >= 88
            ? BrushHex("#EF4444")
            : m.RamPercent >= 75
                ? BrushHex("#F59E0B")
                : BrushHex("#06B6D4");
        UpdateLiveNetworkTrafficBadge();

        if (_lastSnapshot != null)
        {
            _lastSnapshot.CpuLoadPercent = m.CpuPercent;
            _lastSnapshot.RamUsedGb = m.RamUsedGb;
            _lastSnapshot.RamTotalGb = m.RamTotalGb;
            _lastSnapshot.Uptime = m.Uptime;
            if (!IsUserSelectingText())
            {
                TxtOsSubline.Text = $"{_lastSnapshot.OsCaption} • {L.T("Uptime", "បើកម៉ាស៊ីន")}: {m.Uptime.Days}d {m.Uptime.Hours}h {m.Uptime.Minutes}m {m.Uptime.Seconds}s" +
                                    (_lastSnapshot.PendingReboot ? $" • ⚠ {L.T("Reboot Pending", "រង់ចាំ Restart")}" : "");
            }
        }

        // Real-time 1.5s live process CPU % + RAM + Win32 ExePath telemetry whenever Desktop Support or Triage is visible
        bool hogsVisible = ViewDesktop.Visibility == Visibility.Visible ||
                           (!string.IsNullOrEmpty(_lastSymptomKey) && BorderSymptomVerdict.Visibility == Visibility.Visible);
        if (hogsVisible && !_hogsSampling && !IsUserSelectingText())
        {
            _hogsSampling = true;
            try
            {
                bool sortCpu = _sortHogsByCpu;
                var liveHogs = await Task.Run(() => DesktopEngineerEngine.GetTopResourceHogs(10, sortCpu));
                if (!IsUserSelectingText())
                {
                    _lastHogs = liveHogs;
                    _lastHogsSig = ComputeHogsSignature(liveHogs, sortCpu);
                    RenderResourceHogs();
                    if (!string.IsNullOrEmpty(_lastSymptomKey) && BorderSymptomVerdict.Visibility == Visibility.Visible)
                        RenderSymptomTriage(_lastSymptomKey);
                }
            }
            catch { }
            finally
            {
                _hogsSampling = false;
            }
        }

        _liveTickCount++;

        if (_liveTickCount % 2 == 0 && !IsUserSelectingText())
        {
            RefreshLiveDriveSpace();
        }

        if (_liveTickCount % 3 == 0 && !_netProbeRunning)
        {
            _netProbeRunning = true;
            try
            {
                var (lat, ip) = await _liveMonitor.ProbeNetworkQuickAsync(_liveCts.Token);
                if (!IsUserSelectingText())
                {
                    TxtKpiNet.Text = lat == "Offline" ? L.T("Offline", "គ្មានអ៊ីនធឺណិត") : lat;
                    string dnsPart = TranslateDnsStatus(_lastSnapshot?.DnsStatus);
                    TxtKpiDns.Text = $"IP {ip} • DNS: {dnsPart}";
                }
                TxtKpiDns.ToolTip = $"IP {ip} • ⬇ {LiveMetrics.FormatTransferRate(_lastDownKbps)} • ⬆ {LiveMetrics.FormatTransferRate(_lastUpKbps)}";
                if (_lastSnapshot != null)
                {
                    _lastSnapshot.InternetLatencyMs = lat;
                    _lastSnapshot.PublicOrPrimaryIp = ip;
                }
            }
            catch { }
            finally
            {
                _netProbeRunning = false;
            }
        }

        if (_liveTickCount % 2 == 1 && !_isBusy && !_liveSyncRunning)
        {
            await RunSilentLiveSyncAsync("tick");
        }
    }

    private void UpdateLiveNetworkTrafficBadge()
    {
        if (TxtNetLiveTraffic == null) return;
        string rates = $"⬇ {LiveMetrics.FormatTransferRate(_lastDownKbps)}  •  ⬆ {LiveMetrics.FormatTransferRate(_lastUpKbps)}";
        TxtNetLiveTraffic.Text = L.T($"● LIVE TRAFFIC: {rates}", $"● ចរាចរណ៍ផ្ទាល់៖ {rates}");
    }

    private void RefreshLiveDriveSpace()
    {
        if (_lastSnapshot == null || _lastSnapshot.Drives.Count == 0) return;
        try
        {
            bool anyDriveChanged = false;
            var readyDrives = DriveInfo.GetDrives()
                .Where(d => d.IsReady && d.DriveType == DriveType.Fixed)
                .ToDictionary(d => d.Name.TrimEnd('\\'), StringComparer.OrdinalIgnoreCase);

            foreach (var snapDrive in _lastSnapshot.Drives)
            {
                string key = snapDrive.Name.TrimEnd('\\');
                if (!readyDrives.TryGetValue(key, out var di)) continue;
                double freeGb = Math.Round(di.AvailableFreeSpace / 1024.0 / 1024.0 / 1024.0, 1);
                double totalGb = Math.Round(di.TotalSize / 1024.0 / 1024.0 / 1024.0, 1);
                if (Math.Abs(freeGb - snapDrive.FreeGb) >= 0.1)
                {
                    snapDrive.FreeGb = freeGb;
                    snapDrive.TotalGb = totalGb;
                    anyDriveChanged = true;
                }
            }

            var cDrive = _lastSnapshot.Drives.FirstOrDefault(d => d.Name.StartsWith("C", StringComparison.OrdinalIgnoreCase))
                         ?? _lastSnapshot.Drives.FirstOrDefault();
            if (cDrive != null)
                TxtKpiDrive.Text = $"{cDrive.FreeGb:F1} GB {L.T("free", "ទំនេរ")}";

            if (anyDriveChanged && ViewDesktop.Visibility == Visibility.Visible)
                RenderDrivesList(_lastSnapshot.Drives);
        }
        catch { }
    }

    private static string ComputeHogsSignature(List<ProcessHogInfo> hogs, bool sortByCpu) =>
        $"{(sortByCpu ? "C" : "R")}#" + string.Join(";", hogs.Select(h => $"{h.Pid}:{h.CpuPercent:F1}:{Math.Round(h.MemoryMb)}"));

    // === PRO DEVELOPER LIVE REACTIVE STATE SYNCHRONIZER (FileSystemWatcher + Focus Sync + Zero-Jank Diffing) ===

    private void SetupLiveStateWatchers()
    {
        _fsDebounceTimer.Interval = TimeSpan.FromMilliseconds(450);
        _fsDebounceTimer.Tick += async (_, _) =>
        {
            _fsDebounceTimer.Stop();
            await RunSilentLiveSyncAsync("watcher");
        };

        foreach (string dir in CyberSecurityEngine.GetWatchableDirectories())
        {
            try
            {
                FileSystemWatcher fsw = new(dir)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite
                };
                fsw.Created += OnWatchedFileSystemEvent;
                fsw.Deleted += OnWatchedFileSystemEvent;
                fsw.Renamed += OnWatchedFileSystemRenamed;
                fsw.Changed += OnWatchedFileSystemEvent;
                fsw.EnableRaisingEvents = true;
                _fsWatchers.Add(fsw);
            }
            catch { }
        }
    }

    private void DisposeLiveStateWatchers()
    {
        foreach (var w in _fsWatchers)
        {
            try
            {
                w.EnableRaisingEvents = false;
                w.Dispose();
            }
            catch { }
        }
        _fsWatchers.Clear();
    }

    private void OnWatchedFileSystemRenamed(object sender, RenamedEventArgs e) =>
        TriggerWatcherSyncIfRelevant(e.FullPath, e.OldFullPath);

    private void OnWatchedFileSystemEvent(object sender, FileSystemEventArgs e) =>
        TriggerWatcherSyncIfRelevant(e.FullPath, null);

    private void TriggerWatcherSyncIfRelevant(string path1, string? path2)
    {
        if (!IsRelevantWatchedPath(path1) && (path2 == null || !IsRelevantWatchedPath(path2)))
            return;

        Dispatcher.BeginInvoke(() =>
        {
            _fsDebounceTimer.Stop();
            _fsDebounceTimer.Start();
        });
    }

    private static bool IsRelevantWatchedPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        return fullPath.Contains("\\Extensions", StringComparison.OrdinalIgnoreCase) ||
               fullPath.EndsWith("\\Secure Preferences", StringComparison.OrdinalIgnoreCase) ||
               fullPath.EndsWith("\\Preferences", StringComparison.OrdinalIgnoreCase) ||
               fullPath.Contains("\\Start Menu\\Programs\\Startup", StringComparison.OrdinalIgnoreCase);
    }

    private async void Window_Activated(object? sender, EventArgs e)
    {
        if (!IsLoaded) return;
        UpdateAdminBadge();
        if ((DateTime.UtcNow - _lastFocusSyncUtc).TotalMilliseconds < 1100)
            return;
        _lastFocusSyncUtc = DateTime.UtcNow;
        await RunSilentLiveSyncAsync("focus");
    }

    private async void BtnRefreshCyberFast_Click(object sender, RoutedEventArgs e)
    {
        await RunSilentLiveSyncAsync("manual");
        TxtBottomStatus.Text = L.T(
            "✔ Live Cyber & Browser Extensions state synchronized.",
            "✔ បានធ្វើបច្ចុប្បន្នភាពបញ្ជីការពារ និង Browser Extensions ភ្លាមៗរួចរាល់។");
    }

    private static bool IsUserSelectingText()
    {
        if (Mouse.LeftButton == MouseButtonState.Pressed)
            return true;
        if (Keyboard.FocusedElement is TextBox tb && tb.IsReadOnly && tb.SelectionLength > 0)
            return true;
        return false;
    }

    private static string ComputeCyberSignature(CyberAuditReport r)
    {
        string exts = string.Join(";", r.BrowserExtensions.Select(e => $"{e.Browser}:{e.ProfileName}:{e.ExtensionId}:{e.Version}:{e.IsEnabledInBrowser}"));
        string conns = string.Join(";", r.ExternalConnections.Select(c => $"{c.Pid}:{c.RemoteAddress}:{c.RemotePort}:{c.IsSuspicious}"));
        string checks = string.Join(";", r.Checks.Select(c => $"{c.Id}:{c.Severity}:{c.TitleEn}"));
        string rem = string.Join(",", r.ActiveRemoteTools);
        return $"{r.CyberScore}#{exts}#{conns}#{checks}#{rem}";
    }

    private async Task RunSilentLiveSyncAsync(string trigger)
    {
        bool forceImmediate = trigger is "self-heal" or "manual";
        if (!forceImmediate && (_isBusy || _liveSyncRunning))
            return;
        if (!forceImmediate && IsUserSelectingText())
            return;

        _liveSyncRunning = true;
        try
        {
            var prevCyber = _lastCyberReport;
            int prevExtCount = prevCyber?.BrowserExtensions.Count ?? -1;
            var snapRef = _lastSnapshot;
            var issuesSnapshot = _lastIssues.ToList();
            bool sortCpu = _sortHogsByCpu;
            bool needHogs = forceImmediate;
            bool needServices = ViewSoftware.Visibility == Visibility.Visible || (forceImmediate && _servicesCache.Count > 0);
            bool needApps = (ViewSoftware.Visibility == Visibility.Visible && trigger is "focus" or "self-heal" or "manual") && _installedAppsCache.Count > 0;
            bool measureTemp = trigger is "focus" or "self-heal" or "manual";

            var syncResult = await Task.Run(() =>
            {
                CyberAuditReport cyber = CyberSecurityEngine.RefreshLiveCyberStateFast(prevCyber);
                string cyberSig = ComputeCyberSignature(cyber);

                List<DiagnosticIssue>? nextIssues = null;
                bool issuesChanged = false;
                string portsSig = "";
                if (snapRef != null)
                {
                    (nextIssues, issuesChanged) = DiagnosticEngine.RefreshLiveDiagnosticDelta(snapRef, issuesSnapshot, measureTemp);
                    portsSig = string.Join(";", snapRef.ListeningPorts.Select(p => $"{p.BindAddress}:{p.Port}:{p.Pid}"));
                }

                List<ProcessHogInfo>? hogs = needHogs ? DesktopEngineerEngine.GetTopResourceHogs(10, sortCpu) : null;
                string hogsSig = hogs != null ? ComputeHogsSignature(hogs, sortCpu) : "";

                List<ServiceStatusInfo>? svcs = needServices ? DesktopEngineerEngine.GetWindowsServicesNative() : null;
                string svcsSig = svcs != null ? string.Join(";", svcs.Select(s => $"{s.Name}:{s.Status}:{s.StartType}")) : "";

                List<InstalledAppInfo>? apps = needApps ? DesktopEngineerEngine.GetInstalledSoftware() : null;

                return (cyber, cyberSig, nextIssues, issuesChanged, portsSig, hogs, hogsSig, svcs, svcsSig, apps);
            });

            if (!forceImmediate && IsUserSelectingText())
                return;

            if (syncResult.cyberSig != _lastCyberSig)
            {
                _lastCyberReport = syncResult.cyber;
                _lastCyberSig = syncResult.cyberSig;
                RenderCyberAudit(syncResult.cyber);

                if (prevExtCount >= 0 && syncResult.cyber.BrowserExtensions.Count < prevExtCount && trigger != "self-heal")
                {
                    int removed = prevExtCount - syncResult.cyber.BrowserExtensions.Count;
                    TxtBottomStatus.Text = L.T(
                        $"✔ Auto-Sync: {removed} removed browser extension(s) cleared from list automatically.",
                        $"✔ Auto-Sync: បានដក Browser Extension ចំនួន {removed} ដែលបានលុប ចេញពីបញ្ជីដោយស្វ័យប្រវត្តិ!");
                }
            }

            if (snapRef != null && syncResult.nextIssues != null)
            {
                if (syncResult.issuesChanged)
                {
                    _lastIssues = syncResult.nextIssues;
                    _lastPortsSig = syncResult.portsSig;
                    RenderSnapshot(snapRef, _lastIssues);
                }
                else if (syncResult.portsSig != _lastPortsSig)
                {
                    _lastPortsSig = syncResult.portsSig;
                    RenderListeningPorts();
                }
            }

            if (syncResult.hogs != null && syncResult.hogsSig != _lastHogsSig)
            {
                _lastHogs = syncResult.hogs;
                _lastHogsSig = syncResult.hogsSig;
                RenderResourceHogs();
                if (!string.IsNullOrEmpty(_lastSymptomKey) && BorderSymptomVerdict.Visibility == Visibility.Visible)
                    RenderSymptomTriage(_lastSymptomKey);
            }

            if (syncResult.svcs != null && syncResult.svcsSig != _lastServicesSig)
            {
                _servicesCache = syncResult.svcs;
                _lastServicesSig = syncResult.svcsSig;
                FilterServices();
            }

            if (syncResult.apps != null && syncResult.apps.Count != _installedAppsCache.Count)
            {
                _installedAppsCache = syncResult.apps;
                FilterInstalledApps();
            }
        }
        catch { }
        finally
        {
            _liveSyncRunning = false;
        }
    }

    private void UpdateAdminBadge()
    {
        bool isAdmin = CommandRunner.IsAdministrator();
        if (isAdmin)
        {
            BadgeAdmin.Background = _isLightTheme ? BrushHex("#DCFCE7") : BrushHex("#103028");
            BadgeAdmin.BorderBrush = BrushHex("#10B981");
            TxtAdminBadge.Foreground = AccentGoodText;
            TxtAdminBadge.Text = L.T("Administrator", "សិទ្ធិ Admin");
            BtnRunAsAdmin.Visibility = Visibility.Collapsed;
        }
        else
        {
            BadgeAdmin.Background = _isLightTheme ? BrushHex("#FEF3C7") : BrushHex("#2B2212");
            BadgeAdmin.BorderBrush = BrushHex("#F59E0B");
            TxtAdminBadge.Foreground = AccentWarnText;
            TxtAdminBadge.Text = L.T("Standard User", "អ្នកប្រើធម្មតា");
            BtnRunAsAdmin.Visibility = Visibility.Visible;
        }
    }

    private void ApplyLanguageText()
    {
        TxtBrandSub.Text = L.T("2026-2027 Smart IT & Cyber Suite", "ជំនួយការ IT ឆ្លាតវៃ & ការពារ Anti-Hack");
        TxtGlobalSearchHint.Text = L.T("Search 52 tools (Ctrl+K)...", "ស្វែងរកមុខងារ (Ctrl+K)...");
        TxtNavHeader.Text = L.T("TRIAGE & DIAGNOSTICS", "វិភាគ & ជួសជុលរហ័ស");
        LblNavDiagnose.Text = L.T("Auto-Diagnose", "ស្កេនរកបញ្ហាស្វ័យប្រវត្តិ");
        LblNavRepairs.Text = L.T($"IT Technician ({RepairEngine.Catalog.Count})", $"ជួសជុលរហ័ស ({RepairEngine.Catalog.Count})");

        TxtNavRoles.Text = L.T("ENGINEERING WORKSPACES", "ផ្នែកជំនាញប្រចាំថ្ងៃ");
        LblNavDesktop.Text = L.T("Desktop Support", "ជំនួយការកុំព្យូទ័រ (Desktop)");
        LblNavNetwork.Text = L.T("Network Admin", "គ្រប់គ្រងបណ្តាញ (Network)");
        LblNavSoftware.Text = L.T("Software & Tools", "កម្មវិធី & ឧបករណ៍ (Tools)");
        LblNavNetBasic.Text = L.T("Network Basic", "មូលដ្ឋានបណ្តាញ (Basic)");
        LblNavCctv.Text = L.T("CCTV & IP Camera", "កាមេរ៉ាសុវត្ថិភាព (CCTV)");

        TxtNavSec.Text = L.T("PROTECTION & AUDIT", "ការពារ & កំណត់ត្រា");
        LblNavSecurity.Text = L.T("Cyber & Anti-Hack", "ការពារ Anti-Hack (សម័យ AI)");
        LblNavAudit.Text = L.T("Safety & Activity", "ប្រវត្តិ & ការការពារ");

        TxtTelegramTitle.Text = L.T("Telegram Support", "ទាក់ទង Telegram");
        TxtShieldTitle.Text = L.T("🔒 Zero-Data-Loss Guard", "🔒 ការពារឯកសារសំខាន់ 100%");
        TxtShieldDesc.Text = L.T(
            "Desktop, Documents, Downloads, Pictures & OneDrive are strictly protected.",
            "Desktop, Documents, Downloads, Pictures និង OneDrive ត្រូវបានការពារមិនឱ្យប៉ះពាល់ឡើយ។");

        BtnRunAsAdmin.Content = L.T("⚡ Admin", "⚡ បើក Admin");
        TxtLangMiniBadge.Text = L.Current == AppLanguage.Kh ? "KH" : "EN";
        BtnToggleLang.ToolTip = L.Current == AppLanguage.Kh
            ? "ភាសាបច្ចុប្បន្ន៖ ខ្មែរ (ចុចប្តូរទៅ English)"
            : "Current Language: English (Click to switch to ភាសាខ្មែរ)";
        BtnToggleTheme.ToolTip = _isLightTheme
            ? L.T("Switch to Dark Mode", "ប្តូរទៅផ្ទៃពណ៌ខ្មៅ (Dark Mode)")
            : L.T("Switch to Light Mode", "ប្តូរទៅផ្ទៃពណ៌ស (Light Mode)");

        BtnCopySummary.Content = L.T("📋 Ticket", "📋 ចម្លង Ticket");
        BtnExportHtml.Content = L.T("📊 Report", "📊 របាយការណ៍");
        BtnScanNow.Content = L.T("⚡ Scan Now", "⚡ ស្កេនរកបញ្ហា");

        LblHealthScore.Text = L.T("HEALTH SCORE", "ពិន្ទុសុខភាពប្រព័ន្ធ");
        LblKpiCpuRam.Text = L.T("CPU / RAM", "CPU / RAM");
        LblKpiNetwork.Text = L.T("NETWORK & DNS", "បណ្តាញ & DNS");
        LblKpiStorage.Text = L.T("TEMP & STORAGE", "ថាសផ្ទុក & TEMP");
        LblKpiSecurity.Text = L.T("SHIELD & SERIAL", "ការពារ & លេខ Serial");
        TxtLiveCpuBadge.Text = L.T("● LIVE", "● ផ្ទាល់");
        TxtLiveNetBadge.Text = L.T("● LIVE", "● ផ្ទាល់");
        TxtLiveDiskBadge.Text = L.T("● LIVE", "● ផ្ទាល់");

        LblFindingsTitle.Text = L.T("Specialist Findings & One-Click Safe Fixes", "លទ្ធផលវិភាគរបស់អ្នកជំនាញ និងការជួសជុលដោយសុវត្ថិភាព");
        LblQuickHubTitle.Text = L.T("⚡ DAILY WORKPLACE & CYBER QUICK ACTIONS", "⚡ មុខងារប្រចាំថ្ងៃ និងការពារសុវត្ថិភាពរហ័ស (១-ចុច)");
        BtnHubCyber.Content = L.T("🛡️ AI Anti-Hack Scan", "🛡️ ស្កេនការពារ Hack");
        BtnHubPrinterRpc.Content = L.T("🖨️ Fix Printer 0x11b", "🖨️ កែ Printer 0x11b");
        BtnHubWifi.Content = L.T("📶 Wi-Fi Passwords", "📶 មើលលេខសម្ងាត់ Wi-Fi");
        BtnHubSlowPc.Content = L.T("🔥 Live CPU/RAM Hogs", "🔥 កម្មវិធីស៊ី CPU/RAM");
        BtnHubSpeed.Content = L.T("🚀 Speed Test (MPTC)", "🚀 វាស់ល្បឿន Net (MPTC)");
        BtnHubUpdater.Content = L.T("🔄 Check App Updates", "🔄 ឆែកកម្មវិធីត្រូវ Update");
        BtnHubOneDrive.Content = L.T("☁️ Reset OneDrive", "☁️ កែ OneDrive គាំង");
        BtnHubClipScrub.Content = L.T("⚡ Scrub Clipboard", "⚡ លុប Password ក្នុង Copy");

        LblSmartTriageTitle.Text = L.T("🎯 SMART SYMPTOM ROOT-CAUSE TRIAGE (1-CLICK DIAGNOSE)", "🎯 វិភាគរោគសញ្ញាឆ្លាតវៃ និងរកមូលហេតុពិត (១-ចុច)");
        BtnSymSlow.Content = L.T("🐢 PC Slow / Freeze", "🐢 ម៉ាស៊ីនយឺត / គាំង");
        BtnSymNet.Content = L.T("🌐 No Internet / Wi-Fi", "🌐 អ៊ីនធឺណិត / Wi-Fi");
        BtnSymPrint.Content = L.T("🖨️ Printer / LAN Share", "🖨️ ព្រីនធ័រ / Share");
        BtnSymHack.Content = L.T("🚨 Hack / Account Theft", "🚨 សង្ស័យគេ Hack / មេរោគ");
        BtnSymMedia.Content = L.T("🎥 Audio / Mic / Cam", "🎥 សំឡេង / Mic / Camera");
        BtnSymCrash.Content = L.T("💥 Blue Screen / Reboot", "💥 អេក្រង់ខៀវ / រលត់");
        if (!string.IsNullOrEmpty(_lastSymptomKey) && BorderSymptomVerdict.Visibility == Visibility.Visible)
            RenderSymptomTriage(_lastSymptomKey);

        BtnAutoFixSafe.Content = L.T("⚡ Auto-Fix Safe Items", "⚡ ជួសជុលសុវត្ថិភាពទាំងអស់");
        LblRepairsHeader.Text = L.T("IT Technician Repair Toolkit (52 Guarded Zero-Data-Loss Actions)", "ឧបករណ៍ជួសជុល IT ទាំង ៥២ មុខងារ (ការពារមិនឱ្យបាត់បង់ឯកសារ)");
        BtnCatAll.Content = L.T("All", "ទាំងអស់");
        BtnCatSystem.Content = L.T("System", "ប្រព័ន្ធ Windows");
        BtnCatNetwork.Content = L.T("Network", "បណ្តាញ Network");
        BtnCatStorage.Content = L.T("Storage", "ថាសផ្ទុក");
        BtnCatHardware.Content = L.T("Hardware", "គ្រឿងម៉ាស៊ីន");
        BtnCatSecurity.Content = L.T("Security", "សុវត្ថិភាព");

        // Desktop Support View
        LblDesktopHeader.Text = L.T("Desktop Support Engineer — Domain, Printers, Wi-Fi Keys, Slow PC Hogs & BSOD", "ជំនួយការកុំព្យូទ័រ (Desktop) — Domain, ព្រីនធ័រ, Wi-Fi Password, កម្មវិធីគាំងយឺត & BSOD");
        BtnRefreshDesktop.Content = L.T("🔄 Refresh Desktop Info", "🔄 ធ្វើបច្ចុប្បន្នភាព");
        LblDeskGrpPrint.Text = L.T("🖨️ PRINTERS & OFFICE NETWORK SHARES", "🖨️ ផ្នែកព្រីនធ័រ និងការចែករំលែកឯកសារក្នុងបណ្តាញ (PRINTER & LAN SHARE)");
        LblDeskGrpApps.Text = L.T("💼 WINDOWS UI, DLL RUNTIME & OFFICE APP FIXES", "💼 ផ្នែកជួសជុលផ្ទាំង WINDOWS, DLL និងកម្មវិធីការិយាល័យ (OFFICE & CACHE)");
        LblDeskGrpHw.Text = L.T("🔌 HARDWARE, USB & ENTERPRISE POLICY", "🔌 ផ្នែកឧបករណ៍ HARDWARE, USB និងគោលការណ៍ក្រុមហ៊ុន (DOMAIN GPO)");
        BtnDeskPrinterRpc.Content = L.T("🖨️ Fix Shared Printer 0x11b", "🖨️ កែ Printer Share 0x11b");
        BtnDeskSpooler.Content = L.T("🖨️ Clear Print Spooler", "🖨️ ជួសជុលព្រីនធ័រគាំង");
        BtnDeskVcRedist.Content = L.T("⚡ Fix VCRUNTIME140.dll", "⚡ កែបាត់ VCRUNTIME140.dll");
        BtnDeskCamMic.Content = L.T("🎥 Fix Camera & Mic", "🎥 កែ Camera & មីក្រូហ្វូន");
        BtnDeskTaskbar.Content = L.T("🖥️ Fix Start/Taskbar", "🖥️ កែគាំង Start / Taskbar");
        BtnDeskCredMgr.Content = L.T("🔑 Credential Mgr", "🔑 កែ Password Share/NAS");
        BtnDeskTeams.Content = L.T("💬 Clear Teams Cache", "💬 សម្អាត Teams Cache");
        BtnDeskOutlook.Content = L.T("📧 Clear Outlook RoamCache", "📧 សម្អាត Outlook Cache");
        BtnDeskOneDrive.Content = L.T("☁️ Reset OneDrive", "☁️ កែ OneDrive គាំង");
        BtnDeskBrowserCache.Content = L.T("🌐 Clean Web/ERP Cache", "🌐 សម្អាត Cache Web (រក្សា Login)");
        BtnDeskClipboard.Content = L.T("📋 Fix Copy/Paste & RDP", "📋 កែ Copy/Paste & RDP");
        BtnDeskUsbUnlock.Content = L.T("🔌 Unlock USB Write", "🔌 ដោះសោ USB Write-Protect");
        BtnDeskSmbClear.Content = L.T("📂 Clear SMB Login", "📂 ផ្តាច់ Share ចាស់ (net use)");
        BtnDeskGpo.Content = L.T("🏢 gpupdate /force", "🏢 ទាញគោលការណ៍ gpupdate");
        BtnDeskBattery.Content = L.T("🔋 Battery Report", "🔋 ពិនិត្យសុខភាពថ្ម");
        BtnDeskStore.Content = L.T("🏬 Reset MS Store", "🏬 ជួសជុល MS Store");
        LblHogsTitle.Text = L.T("🔥 Top Live CPU & RAM Hogs", "🔥 កម្មវិធីស៊ី CPU & RAM ខ្ពស់ផ្ទាល់");
        TxtHogsLiveBadge.Text = L.T("● LIVE 1.5s", "● ផ្ទាល់ 1.5s");
        UpdateHogsSortButtonLabel();
        BtnRefreshHogs.Content = "🔄";
        BtnRefreshHogs.ToolTip = L.T("Refresh live process list now", "ធ្វើបច្ចុប្បន្នភាពបញ្ជីភ្លាមៗ");
        ColHogProc.Text = L.T("PROCESS (PID)", "កម្មវិធី (PID)");
        ColHogCpu.Text = L.T("CPU %", "CPU %");
        ColHogRam.Text = L.T("RAM", "ទំហំ RAM");
        ColHogPath.Text = L.T("EXECUTABLE LOCATION", "ទីតាំងឯកសារ .EXE");
        ColHogAct.Text = L.T("ACTION", "បញ្ជា");
        LblWifiTitle.Text = L.T("📶 Saved Office Wi-Fi Passwords", "📶 មើលលេខសម្ងាត់ Wi-Fi ដែលធ្លាប់ភ្ជាប់");
        BtnLoadWifi.Content = L.T("🔑 Reveal Wi-Fi Keys", "🔑 បង្ហាញ Wi-Fi Password");
        if (_lastWifi.Count == 0)
            TxtWifiHint.Text = L.T("Click 'Reveal Wi-Fi Keys' to view saved Wi-Fi SSIDs and passwords on this PC.", "ចុចប៊ូតុង 'បង្ហាញ Wi-Fi Password' ដើម្បីមើលឈ្មោះ Wi-Fi និងលេខសម្ងាត់ដែលរក្សាទុកលើម៉ាស៊ីននេះ។");
        LblDesktopEnvTitle.Text = L.T("🏢 Enterprise Identity, Domain, Local Admins & Mapped Drives (Mouse-Selectable)", "🏢 ព័ត៌មាន Domain / Entra ID, Admin ម៉ាស៊ីន និងថាសបណ្តាញ (អូស Mouse Copy បាន)");
        LblDeskCardDomain.Text = L.T("DOMAIN / ENTRA ID", "ស្ថានភាព DOMAIN / ENTRA ID");
        LblDeskCardAdmins.Text = L.T("LOCAL ADMINISTRATORS", "អ្នកគ្រប់គ្រងម៉ាស៊ីន (ADMINS)");
        LblDeskCardMapped.Text = L.T("MAPPED DRIVES & LOGON", "ថាសបណ្តាញ & ម៉ាស៊ីនបញ្ចូល");
        LblAssetTitle.Text = L.T("🏷️ Hardware Asset, Serial Number & License (Mouse-Selectable)", "🏷️ ព័ត៌មានម៉ាស៊ីន លេខ Serial Number និងអាជ្ញាប័ណ្ណ (អូស Mouse Copy បាន)");
        BtnCopySerial.Content = L.T("📋 Copy Serial & Asset", "📋 ចម្លង Serial");
        LblAssetCardModel.Text = L.T("MODEL & VENDOR", "ម៉ូដែល & ក្រុមហ៊ុនផលិត");
        LblAssetCardSerial.Text = L.T("SERIAL NUMBER (S/N)", "លេខ SERIAL (S/N)");
        LblAssetCardGpu.Text = L.T("GPU & CPU", "ក្រាហ្វិក GPU & CPU");
        LblAssetCardLic.Text = L.T("LICENSE & BITLOCKER", "អាជ្ញាប័ណ្ណ & BITLOCKER");
        LblPrintersTitle.Text = L.T("🖨️ Installed Printers & Ports (Click Queue to Inspect Jobs)", "🖨️ បញ្ជីព្រីនធ័រដែលបានដំឡើង (ចុចបើកមើលឯកសារកំពុងព្រីន)");
        TxtEmptyPrinters.Text = L.T("No printers currently installed on this PC.", "ពុំទាន់មានព្រីនធ័រដំឡើងលើម៉ាស៊ីននេះនៅឡើយទេ។");
        ColPrnName.Text = L.T("PRINTER NAME", "ឈ្មោះព្រីនធ័រ");
        ColPrnPort.Text = L.T("PORT / IP", "ផត / IP");
        ColPrnDrv.Text = L.T("DRIVER", "ឈ្មោះ DRIVER");
        ColPrnStat.Text = L.T("STATUS", "ស្ថានភាព");
        ColPrnAct.Text = L.T("QUEUE", "ឯកសារព្រីន");
        LblDrivesTitle.Text = L.T("Fixed Drives, SMART & CHKDSK / Cleanmgr Tools", "ថាសផ្ទុក SMART & ឧបករណ៍ Temp+Prefetch / CHKDSK / Cleanmgr");
        TxtDrivesLiveBadge.Text = L.T("● LIVE", "● ផ្ទាល់");
        BtnDiskPrefetch.Content = L.T("⚡ Temp + Prefetch", "⚡ សម្អាត Temp + Prefetch");
        BtnDiskChkdsk.Content = L.T("🔍 CHKDSK C: /scan", "🔍 ស្កេនថាស CHKDSK");
        BtnDiskCleanmgr.Content = L.T("⚡ Open Cleanmgr", "⚡ សម្អាតថាស Cleanmgr");
        BtnDiskWinsxs.Content = L.T("📦 WinSxS Cleanup", "📦 សម្អាត WinSxS");
        LblBsodTitle.Text = L.T("💥 BSOD Crash Analyzer (30d)", "💥 វិភាគប្រវត្តិ Blue Screen (BSOD 30 ថ្ងៃ)");
        LblEventsTitle.Text = L.T("Windows Event Errors (24h)", "កំហុស Windows Events (24 ម៉ោង)");

        // Network Admin View
        LblNetHeader.Text = L.T("Network Administrator — Speed, LAN Scanner, Traceroute, DNS & Ports", "គ្រប់គ្រងបណ្តាញ (Network Admin) — វាស់ល្បឿន, ស្កេន LAN, Traceroute, DNS & Ports");
        UpdateLiveNetworkTrafficBadge();
        LblSpeedTitle.Text = L.T("🚀 Internet Speed & ISP Test (Ookla / MPTC Multi-Stream)", "🚀 វាស់ល្បឿនអ៊ីនធឺណិតស្តង់ដារ Speedtest / MPTC (8-Stream TCP)");
        TxtSpeedStatus.Text = L.T(
            "8-Stream HTTP/1.1 parallel TCP + Trimmed-Mean matching Speedtest.net & MPTC SpeedTest.",
            "ប្រើបច្ចេកវិទ្យា 8-Stream TCP ទាញផ្ទាល់ពី Server ក្នុងស្រុក ដូច Speedtest.net និង MPTC SpeedTest។");
        CbiSpeedLocal.Content = L.T("⚡ Local Server (Speedtest / MPTC)", "⚡ Server ក្នុងស្រុក (Speedtest / MPTC)");
        CbiSpeedGlobal.Content = L.T("🌍 International CDN (Global)", "🌍 Server អន្តរជាតិ (Global CDN)");
        if (string.IsNullOrEmpty(_lastSpeedServerName))
            UpdateSpeedServerDefaultBadge();
        else
            TxtSpeedServerBadge.Text = $"{L.T("Server", "ម៉ាស៊ីនតេស្ត")}: {_lastSpeedServerName}";
        BtnRunSpeedTest.Content = L.T("⚡ Check Internet Speed", "⚡ វាស់ល្បឿនអ៊ីនធឺណិត");
        LblSpeedDown.Text = L.T("DOWNLOAD", "ល្បឿន DOWNLOAD");
        LblSpeedUp.Text = L.T("UPLOAD", "ល្បឿន UPLOAD");
        LblSpeedPing.Text = L.T("PING / JITTER", "PING / JITTER");
        LblSpeedIsp.Text = L.T("PUBLIC IP & ISP", "PUBLIC IP & ISP");
        LblPingTarget.Text = L.T("Target Host / IP:", "គោលដៅ Host / IP:");
        BtnPingTest.Content = L.T("Ping", "តេស្ត Ping");
        BtnTraceRoute.Content = L.T("Traceroute", "តាមដានផ្លូវ (Trace)");
        BtnDnsLookup.Content = L.T("DNS Lookup", "ពិនិត្យ DNS");
        BtnPortScan.Content = L.T("Port Scan", "ស្កេន Port");
        BtnNetFlushDns.Content = L.T("Flush DNS", "សម្អាត DNS");
        BtnNetRenewDhcp.Content = L.T("Renew DHCP", "សុំ IP ថ្មី (DHCP)");
        BtnNetDisableProxy.Content = L.T("Disable Proxy", "បិទ Proxy");
        BtnNetWinHttp.Content = L.T("Reset WinHTTP", "កែ WinHTTP Proxy");
        BtnNetWlanFix.Content = L.T("Fix Wi-Fi Icon", "កែបាត់រូប Wi-Fi");
        BtnNetLanShare.Content = L.T("Enable LAN Sharing", "បើក LAN Share/Printer");
        BtnNetClearSmb.Content = L.T("Clear SMB Sessions", "ផ្តាច់ SMB ចាស់");
        BtnNetFlushArp.Content = L.T("Flush ARP", "សម្អាត ARP");
        BtnNetResetWinsock.Content = L.T("Reset Winsock", "ជួសជុល Winsock");
        BtnShowRoutes.Content = L.T("🗺️ Route Table", "🗺️ មើល Route Table");
        if (TxtNetAdminOutput.Text.StartsWith("Traceroute,") || TxtNetAdminOutput.Text.StartsWith("លទ្ធផល"))
            TxtNetAdminOutput.Text = L.T("Traceroute, DNS Lookup, Port Scan, and Route Table output appears here...", "លទ្ធផល Traceroute, ពិនិត្យ DNS, ស្កេន Port និង Route Table នឹងបង្ហាញនៅទីនេះ...");
        LblLanScannerTitle.Text = L.T("📡 LAN / ARP Network Device Discovery (Select/Copy or Scan Ports)", "📡 ស្កេនឧបករណ៍ក្នុង LAN (អូស Mouse Copy IP/MAC ឬចុចស្កេន Port)");
        TxtEmptyLan.Text = L.T("Click 'Scan LAN /24' to discover active PCs, Routers, Switches, Printers, and NAS devices on your network.", "ចុចប៊ូតុង 'ស្កេន LAN /24' ដើម្បីរកមើលបញ្ជី IP, ឈ្មោះម៉ាស៊ីន, MAC Address និងម៉ាកឧបករណ៍ទាំងអស់ក្នុងបណ្តាញ។");
        BtnScanLan.Content = L.T("🔍 Scan LAN /24", "🔍 ស្កេន LAN /24");
        ColLanIp.Text = L.T("IP ADDRESS", "អាសយដ្ឋាន IP");
        ColLanHost.Text = L.T("HOSTNAME", "ឈ្មោះម៉ាស៊ីន");
        ColLanMac.Text = L.T("MAC ADDRESS", "លេខ MAC");
        ColLanVendor.Text = L.T("VENDOR / BRAND", "ក្រុមហ៊ុន / ម៉ាក");
        ColLanPorts.Text = L.T("OPEN PORTS / PING", "PORT បើក / PING");
        ColLanAct.Text = L.T("ACTION", "សកម្មភាព");
        LblAdaptersTitle.Text = L.T("Network Adapters (Mouse-Selectable IP / Gateway / DNS)", "បញ្ជីកាតបណ្តាញ (អូស Mouse Copy IP / Gateway / DNS បាន)");
        LblPortsTitle.Text = L.T("Active Listening TCP Ports (Click Locate to Open Exe)", "តារាង Port TCP ដែលកំពុងបើក (ចុចបើកមើលទីតាំងកម្មវិធីផ្ទាល់)");
        TxtPortsLiveBadge.Text = L.T("● LIVE", "● ផ្ទាល់");
        ColPortNum.Text = L.T("PORT", "លេខ PORT");
        ColPortIp.Text = L.T("BIND IP", "អាសយដ្ឋាន IP");
        ColPortScope.Text = L.T("SCOPE", "កម្រិតការពារ");
        ColPortProc.Text = L.T("PROCESS (PID)", "កម្មវិធី (PID)");
        ColPortPurpose.Text = L.T("SERVICE / PURPOSE", "មុខងារសេវាកម្ម");
        ColPortLocate.Text = L.T("LOCATE", "ទីតាំង");
        BtnTogglePortsFilter.Content = _showExposedPortsOnly
            ? L.T("Show All Ports", "បង្ហាញ Port ទាំងអស់")
            : L.T("Exposed (LAN) Only", "បង្ហាញតែ Port បើកក្រៅ");

        // Software & Tools View
        LblSoftwareHeader.Text = L.T("Software & Tools — App Update Center, 1-Click Winget Deployer, Inventory & Services", "កម្មវិធី & ឧបករណ៍ — ឆែក/Update កម្មវិធីចាស់ៗ, ដំឡើងកម្មវិធីផ្លូវការ ១-ចុច & Services");
        LblAdminConsolesTitle.Text = L.T("⚙️ Essential Windows Engineering & Admin Tools", "⚙️ ផ្លូវកាត់បើកឧបករណ៍គ្រប់គ្រង Windows សំខាន់ៗ");
        BtnToolDevMgmt.Content = L.T("🔌 Device Manager", "🔌 គ្រប់គ្រង Driver (Device Mgr)");
        BtnToolDiskMgmt.Content = L.T("💽 Disk Management", "💽 គ្រប់គ្រងថាស (Disk Mgmt)");
        BtnToolServices.Content = L.T("⚙️ Services (services.msc)", "⚙️ សេវាកម្ម Windows (Services)");
        BtnToolEventVwr.Content = L.T("📜 Event Viewer", "📜 មើលកំណត់ត្រាកំហុស (Logs)");
        BtnToolTaskSchd.Content = L.T("⏱️ Task Scheduler", "⏱️ កម្មវិធីកំណត់ម៉ោង (Tasks)");
        BtnToolNcpa.Content = L.T("🌐 Network Connections", "🌐 ការកំណត់បណ្តាញ (Network)");
        BtnToolAppwiz.Content = L.T("🗑️ Programs (appwiz.cpl)", "🗑️ លុបកម្មវិធី (appwiz.cpl)");
        BtnToolCredMgr.Content = L.T("🔑 Credential Manager", "🔑 បញ្ជី Password ថត Share");
        BtnToolPrinters.Content = L.T("🖨️ Printers", "🖨️ គ្រប់គ្រងព្រីនធ័រ");
        BtnToolMstsc.Content = L.T("🖥️ Remote Desktop (mstsc)", "🖥️ បញ្ជាពីចម្ងាយ (Remote)");
        BtnToolResmon.Content = L.T("📊 Resource Monitor", "📊 តាមដានធនធានម៉ាស៊ីន");
        BtnToolMsinfo.Content = L.T("ℹ️ System Info (msinfo32)", "ℹ️ ព័ត៌មានម៉ាស៊ីនលម្អិត");
        BtnToolWinget.Content = L.T("🔍 Check App Updates", "🔍 ពិនិត្យកម្មវិធីត្រូវ Update");

        LblUpdaterTitle.Text = L.T(
            "🔄 Outdated Software Update Center (Update One-by-One or Update All)",
            "🔄 មជ្ឈមណ្ឌលឆែក និង Update កម្មវិធីចាស់ៗលើម៉ាស៊ីន (Update ម្តងមួយៗ ឬ Update ទាំងអស់)");
        TxtUpdaterDesc.Text = L.T(
            "Checks all installed apps (Chrome, Zoom, AnyDesk, WinRAR, Telegram, VC++...) against official Microsoft Winget to fix old bugs & security vulnerabilities.",
            "សម្រាប់ឆែកមើលកម្មវិធីលើម៉ាស៊ីន (Chrome, Zoom, AnyDesk, WinRAR, Telegram, VC++...) ដែលមិនទាន់ Update កំណែថ្មី ដើម្បីបំបាត់បញ្ហាគាំង និងបិទចន្លោះប្រហោងមេរោគ។");
        BtnScanOutdatedApps.Content = L.T("🔍 Check App Updates", "🔍 ពិនិត្យកម្មវិធីត្រូវ Update");
        ColUpdName.Text = L.T("APPLICATION", "ឈ្មោះកម្មវិធី");
        ColUpdId.Text = L.T("PACKAGE ID", "លេខកូដកញ្ចប់");
        ColUpdVer.Text = L.T("CURRENT ➜ NEW VERSION", "ជំនាន់ចាស់ ➜ ជំនាន់ថ្មី");
        ColUpdAct.Text = L.T("UPDATE", "ធ្វើបច្ចុប្បន្នភាព");
        RenderOutdatedApps();

        LblWingetDeployTitle.Text = L.T("🚀 1-Click Official IT & Office Software Quick-Installer (Microsoft Winget)", "🚀 ដំឡើងកម្មវិធីការងារសំខាន់ៗរហ័ស ១-ចុច (ប្រភពផ្លូវការ Microsoft Winget គ្មានមេរោគ)");
        TxtWingetDeploySub.Text = L.T(
            "Installs 100% genuine, digitally-signed packages directly from official vendor repositories via Microsoft Winget.",
            "ទាញយកនិងដំឡើងកម្មវិធីផ្លូវការសុទ្ធ 100% ដោយស្វ័យប្រវត្តិតាម Microsoft Winget ដោយមិនបាច់ចូលវេបសាយផ្តេសផ្តាស។");
        LblAppsListTitle.Text = L.T("📦 Installed Applications (Auto-Synced • 1-Click Uninstall)", "📦 បញ្ជីកម្មវិធីដែលបានដំឡើង (ធ្វើបច្ចុប្បន្នភាពស្វ័យប្រវត្តិ • ចុចលុបផ្ទាល់បាន)");
        BtnLoadApps.Content = L.T("🔄 Refresh", "🔄 ពិនិត្យថ្មី");
        BtnExportApps.Content = L.T("Export CSV", "រក្សាទុកជា CSV");
        ColAppName.Text = L.T("APPLICATION", "ឈ្មោះកម្មវិធី");
        ColAppVer.Text = L.T("VERSION", "ជំនាន់");
        ColAppPub.Text = L.T("PUBLISHER", "ក្រុមហ៊ុនផលិត");
        ColAppDate.Text = L.T("INSTALLED", "ថ្ងៃដំឡើង");
        ColAppAct.Text = L.T("ACTION", "សកម្មភាព");
        LblServicesTitle.Text = L.T("⚙️ Windows Services Inspector (Instant Win32 • Start / Stop)", "⚙️ គ្រប់គ្រងសេវាកម្ម Windows Services (លឿនភ្លាមៗ • បញ្ជាបើក/បិទផ្ទាល់)");
        TxtServicesLiveBadge.Text = L.T("● LIVE", "● ផ្ទាល់");
        TxtSearchApps.ToolTip = L.T("Filter installed applications by name or publisher...", "វាយស្វែងរកឈ្មោះកម្មវិធី ឬក្រុមហ៊ុនផលិត...");
        TxtSearchServices.ToolTip = L.T("Filter Windows services by ID, display name, or Running/Stopped...", "វាយស្វែងរកឈ្មោះ Service ឬ Running/Stopped...");
        BtnLoadServices.Content = L.T("🔄 Refresh", "🔄 ពិនិត្យថ្មី");
        ColSvcName.Text = L.T("SERVICE ID", "ឈ្មោះកូដ SERVICE");
        ColSvcDisp.Text = L.T("DISPLAY NAME", "ឈ្មោះសេវាកម្មពេញ");
        ColSvcStart.Text = L.T("STARTUP", "របៀបបើក");
        ColSvcStat.Text = L.T("STATUS", "ស្ថានភាព");
        ColSvcAct.Text = L.T("CONTROL", "បញ្ជា");

        // Network Basic View
        LblNetBasicHeader.Text = L.T("Network Basic — Subnet Calculator, RJ45 Pinout, Ports & CLI Cheat-Sheet", "មូលដ្ឋានបណ្តាញ (Network Basic) — គណនា IP/Subnet, ខ្សែ RJ45, Port & ពាក្យបញ្ជា");
        LblSubnetCalcTitle.Text = L.T("📊 IPv4 Subnet / CIDR Calculator", "📊 ម៉ាស៊ីនគណនា IPv4 Subnet / CIDR");
        BtnCalcSubnet.Content = L.T("Calculate", "គណនា");
        LblSubCardNet.Text = L.T("NETWORK / BROADCAST", "NETWORK / BROADCAST");
        LblSubCardMask.Text = L.T("SUBNET / WILDCARD", "SUBNET / WILDCARD");
        LblSubCardRange.Text = L.T("USABLE HOST RANGE", "ចន្លោះ IP ដែលប្រើបាន");
        LblSubCardScope.Text = L.T("SCOPE & BINARY", "ប្រភេទ IP & BINARY");
        LblRj45Title.Text = L.T("🔌 RJ45 Ethernet Visual Wiring Diagram (T568B vs T568A)", "🔌 គំនូសតាងពណ៌ខ្សែ Network RJ45 ជាក់ស្ដែង (T568B និង T568A)");
        TxtRj45HoldGuide.Text = L.T(
            "👁️ Hold RJ45 Plug: Gold Pins facing YOU (clip on back) • Count 1 → 8 Left to Right",
            "👁️ កាន់ក្បាល RJ45 បែរជើងទង់ដែងពណ៌មាសមកមុខ (គន្លឹះកិបនៅខាងក្រោយ) • រាប់ 1 → 8 ពីឆ្វេងទៅស្តាំ");
        LblT568BHeader.Text = L.T("T568B — Standard (PC / Switch / Router / PoE Camera)", "ស្តង់ដារ T568B (PC / Switch / Router / កាមេរ៉ា CCTV)");
        TxtT568BBadge.Text = L.T("★ STANDARD 99%", "★ ប្រើទូទៅ 99%");
        LblT568AHeader.Text = L.T("T568A — Crossover Opposite End (Swap 1-2 & 3-6)", "ស្តង់ដារ T568A (ប្តូរជើង 1-2 និង 3-6 ជាមួយ B)");
        TxtT568ABadge.Text = L.T("CROSSOVER", "គូខ្សែខ្វែង");
        TxtRj45Body.Text = L.T(
            "Straight-Through Cable (PC / IP Camera / AP ↔ Switch / Router / NVR): Crimp T568B ↔ T568B on both ends  |  Crossover: T568B ↔ T568A\nData 100Mbps uses Pins 1, 2 (TX) & 3, 6 (RX) • Gigabit 1000Mbps & PoE use all 8 wires (Pins 4,5 +PoE / 7,8 -PoE) • Max Cat5e/Cat6 length = 100 meters.",
            "ខ្សែត្រង់ Straight-Through (PC / កាមេរ៉ា / Wi-Fi AP ↔ Switch / Router / NVR)៖ កិប T568B ↔ T568B ទាំងសងខាង  |  ខ្សែខ្វែង Crossover៖ T568B ↔ T568A\nទិន្នន័យ 100Mbps ប្រើជើង 1,2 (TX) និង 3,6 (RX) • Gigabit 1000Mbps & ភ្លើងកាមេរ៉ា PoE ប្រើទាំង 8 សរសៃ (4,5 ភ្លើង+ / 7,8 ភ្លើង-) • ប្រវែងអតិបរមា = 100 ម៉ែត្រ។");
        LblOsiTitle.Text = L.T("📚 OSI 7-Layer Troubleshooting & Key Ports", "📚 មូលដ្ឋាន OSI 7-Layer និងលេខ Port សំខាន់ៗ");
        TxtOsiBody.Text = L.T(
            "7. Application: HTTP(80), HTTPS(443), DNS(53), DHCP(67/68), RDP(3389), RTSP(554)\n6. Presentation: TLS/SSL Certificates, Encoding\n5. Session: SMB(445), RPC(135), NetBIOS(139)\n4. Transport: TCP (Reliable) vs UDP (Streaming/DNS/VoIP)\n3. Network: IPv4/IPv6, Router, Subnet, ICMP Ping\n2. Data Link: MAC Address, Switch, VLAN, ARP\n1. Physical: RJ45 Cable, Fiber, Wi-Fi Signal, PoE Power",
            "៧. Application (កម្មវិធី)៖ HTTP(80), HTTPS(443), DNS(53), DHCP(67/68), RDP(3389), RTSP(554)\n៦. Presentation (ទម្រង់/កូដ)៖ វិញ្ញាបនបត្រ SSL/TLS, ការបំប្លែងទិន្នន័យ\n៥. Session (សម័យប្រើ)៖ ចែករំលែកឯកសារ SMB(445), RPC(135)\n៤. Transport (ដឹកជញ្ជូន)៖ TCP (ស្ថិរភាព) និង UDP (វីដេអូ/DNS/សំឡេង)\n៣. Network (បណ្តាញ)៖ IP Address, Router, Subnet, Ping\n២. Data Link (MAC/Switch)៖ MAC Address, Switch, VLAN, ARP\n១. Physical (រូបវន្ត)៖ ខ្សែ RJ45, Fiber, សញ្ញា Wi-Fi, ភ្លើង PoE");
        LblCliCheatTitle.Text = L.T("⌨️ Essential IT Networking & Support CLI Commands (Click Copy)", "⌨️ ពាក្យបញ្ជា CMD/PowerShell សំខាន់ៗសម្រាប់ IT (ចុចចម្លង ឬអូស Mouse Copy)");

        // CCTV View (6-Tool Engineering Suite)
        LblCctvHeader.Text = L.T("CCTV & IP Camera Engineering — Discovery, RTSP, RAID/TiB, PoE/Hi-PoE, Lens/DORI & 12V Voltage Drop", "ជំនាញកាមេរ៉ា CCTV កម្រិតខ្ពស់ — ស្កេនកាមេរ៉ា, RTSP, គណនា HDD/RAID TiB, PoE 60W, មុំ Lens/DORI & ភ្លើង 12V/UPS");
        LblCctvScanTitle.Text = L.T("📡 Discover IP Cameras & NVRs on Local Network", "📡 ស្កេនរក IP Camera និង NVR ក្នុងបណ្តាញ LAN");
        TxtCctvScanSub.Text = L.T(
            "Probes RTSP (554), Hikvision (8000), Dahua (37777), Reolink (9000), ONVIF (3702), HTTP (80/8080) + MAC OUI",
            "ស្កេនរក Port 554 (RTSP), 8000 (Hikvision), 37777 (Dahua), 9000 (Reolink), 3702 (ONVIF), 80/8080 និងម៉ាកកាមេរ៉ា");
        BtnScanCctv.Content = L.T("📹 Scan Cameras /24", "📹 ស្កេនរកកាមេរ៉ា /24");
        TxtEmptyCctv.Text = L.T("Click 'Scan Cameras /24' to discover IP Cameras & NVRs (Hikvision, Dahua, Uniview, Reolink, ONVIF) on your LAN.", "ចុចប៊ូតុង 'ស្កេនរកកាមេរ៉ា /24' ដើម្បីរក IP Camera និងម៉ាស៊ីន NVR ទាំងអស់ក្នុងបណ្តាញដោយស្វ័យប្រវត្តិ។");
        ColCctvIp.Text = L.T("CAMERA / NVR IP", "លេខ IP កាមេរ៉ា/NVR");
        ColCctvMac.Text = L.T("MAC ADDRESS", "លេខ MAC");
        ColCctvVendor.Text = L.T("BRAND / VENDOR", "ម៉ាកកាមេរ៉ា");
        ColCctvPorts.Text = L.T("OPEN CCTV PORTS", "PORT CCTV ដែលបើក");
        ColCctvAct.Text = L.T("ACTION", "សកម្មភាព");
        LblRtspTitle.Text = L.T("🎥 RTSP Stream Probe, Brand URL Generator & Default IP / Reset Tool Reference", "🎥 តេស្ត RTSP, បង្កើត Link កាមេរ៉ា & មើល Default IP / កម្មវិធីដោះសោតាម Brand");
        BtnProbeCctv.Content = L.T("🔍 Probe RTSP & Ports", "🔍 តេស្ត RTSP & Ports");
        BtnCopyRtsp.Content = L.T("📋 Copy RTSP URLs", "📋 ចម្លង RTSP URLs");

        LblCctvCalcTitle.Text = L.T("💾 1. Storage, Real NVR TiB & RAID Calculator", "💾 ១. គណនាទំហំ Hard Disk, ទំហំពិតក្នុង NVR (TiB) & RAID");
        BtnCopyCctvStorage.Content = L.T("📋 Copy", "📋 ចម្លង");
        LblCamCount.Text = L.T("Cameras", "ចំនួនកាមេរ៉ា");
        LblCamRes.Text = L.T("Resolution", "កម្រិតច្បាស់");
        LblCamCodec.Text = L.T("Codec", "ប្រភេទវីដេអូ");
        LblCamFps.Text = L.T("FPS", "រូប/វិនាទី");
        LblCamDays.Text = L.T("Days", "ចំនួនថ្ងៃថត");
        LblCamDuty.Text = L.T("Record %", "ភាគរយថត");
        LblCamRaid.Text = L.T("RAID Mode", "ប្រភេទ RAID");
        BtnCalcCctvStorage.Content = L.T("Calculate", "គណនា");

        LblPoeTitle.Text = L.T("⚡ 2. PoE / Hi-PoE Switch Budget & Gigabit Uplink", "⚡ ២. គណនាថាមពល PoE / Hi-PoE PTZ & Port Uplink");
        BtnCopyPoe.Content = L.T("📋 Copy", "📋 ចម្លង");
        LblPoeAf.Text = L.T("802.3af (15W)", "កាមេរ៉ា 15W (af)");
        LblPoeAt.Text = L.T("802.3at (30W)", "កាមេរ៉ា 30W (at)");
        LblPoeBt.Text = L.T("Hi-PoE PTZ (60W)", "កាមេរ៉ា PTZ 60W");
        LblPoeSwitchW.Text = L.T("Switch Watts", "កម្លាំង Switch (W)");
        BtnCalcPoe.Content = L.T("Check PoE", "ពិនិត្យ PoE");

        LblLensTitle.Text = L.T("🔭 3. Lens Focal Length (mm), Angle (°) & DORI Face/Plate Distance", "🔭 ៣. គណនាលេខ Lens (mm), មុំមើល (°) និងចម្ងាយចាប់មុខ/ស្លាកលេខ (DORI)");
        BtnCopyLens.Content = L.T("📋 Copy", "📋 ចម្លង");
        LblLensSensor.Text = L.T("Sensor", "ទំហំ Sensor");
        LblLensRes.Text = L.T("Camera MP", "កម្រិត MP");
        LblLensMm.Text = L.T("Lens (mm)", "លេខ Lens (mm)");
        LblLensDist.Text = L.T("Target (m)", "ចម្ងាយគោលដៅ (m)");
        BtnCalcLens.Content = L.T("Check Lens", "គណនា Lens");

        LblDcPowerTitle.Text = L.T("🔋 4. 12V PSU Box (Amps), Night-IR Voltage Drop & UPS Runtime", "🔋 ៤. គណនាដុំភ្លើងរួម 12V (Amps), ការធ្លាក់ភ្លើងខ្សែពេលយប់ & ម៉ោង UPS");
        BtnCopyDcPower.Content = L.T("📋 Copy", "📋 ចម្លង");
        LblDcCams.Text = L.T("Cameras", "ចំនួនកាមេរ៉ា");
        LblDcAmps.Text = L.T("IR Amps/Cam", "ភ្លើង/១គ្រឿង (A)");
        LblDcCableM.Text = L.T("Cable (m)", "ប្រវែងខ្សែ (m)");
        LblDcWire.Text = L.T("Power Wire", "ទំហំខ្សែភ្លើង");
        LblDcUpsVa.Text = L.T("UPS (VA)", "កម្លាំង UPS (VA)");
        BtnCalcDcPower.Content = L.T("Check 12V & UPS", "គណនាភ្លើង & UPS");

        // Security / Cyber Anti-Hack View
        LblSecHeader.Text = L.T("🛡️ Cyber & Anti-Hack Shield — AI-Era Infostealer, Phishing & Outbound Radar", "🛡️ ប្រព័ន្ធការពារ Anti-Hack សម័យ AI — ស្កេនមេរោគលួចទិន្នន័យ, ឯកសារបន្លំ & ការភ្ជាប់ក្រៅ");
        BtnRunCyberScan.Content = L.T("🔍 Deep Cyber Audit", "🔍 ស្កេនសុវត្ថិភាពស៊ីជម្រៅ");
        LblCyberScoreTitle.Text = L.T("CYBER SHIELD SCORE", "ពិន្ទុសុវត្ថិភាព CYBER");
        LblCyberConnKpi.Text = L.T("OUTBOUND RADAR", "ការភ្ជាប់ចេញក្រៅ");
        LblCyberExtKpi.Text = L.T("BROWSER EXTENSIONS", "កម្មវិធីបន្ថែម BROWSER");
        LblCyberRemoteKpi.Text = L.T("REMOTE CONTROL WATCH", "តាមដានកម្មវិធីបញ្ជាពីចម្ងាយ");
        BtnSecAiHarden.Content = L.T("🛡️ Activate AI Anti-Hack Shield", "🛡️ បើករបាំងការពារ Anti-Hack");
        BtnSecShowExt.Content = L.T("👁️ Show File Extensions (.exe)", "👁️ បង្ហាញកន្ទុយ File (.exe)");
        BtnSecScrubClip.Content = L.T("⚡ Scrub Clipboard Passwords", "⚡ លុប Password ក្នុង Copy");
        BtnSecPanicCut.Content = L.T("🚨 Panic: Cut Network", "🚨 បន្ទាន់៖ ផ្តាច់ Network ភ្លាម");
        BtnSecNetRestore.Content = L.T("🌐 Restore Network", "🌐 ភ្ជាប់ Network វិញ");
        BtnSecDefender.Content = L.T("🔍 Defender Quick Scan", "🔍 ស្កេនមេរោគរហ័ស");
        BtnSecDefenderUi.Content = L.T("🛡️ Fix Blank Defender", "🛡️ កែ Defender ផ្ទាំងទទេ");
        BtnSecFirewall.Content = L.T("🔥 Enable Firewall", "🔥 បើក Firewall ទាំងអស់");
        BtnSecHosts.Content = L.T("📄 Backup & Restore Hosts", "📄 ស្តារ Hosts ដើម");
        BtnSecRestorePt.Content = L.T("🛡️ Create Restore Point", "🛡️ បង្កើត Restore Point");
        BtnOpenVault.Content = L.T("📂 Open ITS Backup Vault", "📂 បើកថត Backup Vault");
        BtnSecSyncLive.Content = L.T("🔄 Sync Live Radar", "🔄 ធ្វើបច្ចុប្បន្នភាពផ្ទាល់");
        LblFileVerifierTitle.Text = L.T("🔬 Suspect File / Fake AI App Verifier (Digital Signature, SHA-256 & Download URL)", "🔬 ពិនិត្យឯកសារ ឬកម្មវិធី AI សង្ស័យ (ហត្ថលេខាឌីជីថល, SHA-256 & ប្រភពវេបសាយទាញយក)");
        BtnBrowseSuspectFile.Content = L.T("📂 Browse...", "📂 ជ្រើសរើស File...");
        BtnVerifySuspectFile.Content = L.T("🔍 Check File Safety", "🔍 ពិនិត្យសុវត្ថិភាព File");
        BtnCopySuspectHash.Content = L.T("📋 Copy SHA-256", "📋 ចម្លង SHA-256");
        LblCyberChecksTitle.Text = L.T("🛡️ 8-Vector Anti-Hack & Data-Theft Posture Audit", "🛡️ លទ្ធផលត្រួតពិនិត្យសុវត្ថិភាពប្រឆាំងការ Hack និងការលួចទិន្នន័យ");
        LblOutboundRadarTitle.Text = L.T("🌐 Live Outbound External Connections Radar", "🌐 រ៉ាដាកម្មវិធីកំពុងភ្ជាប់ទៅក្រៅផ្ទាល់");
        LblBrowserExtTitle.Text = L.T("🔐 Browser Extensions Cookie / Session Audit", "🔐 ត្រួតពិនិត្យ Browser Extensions ដែលមានលើម៉ាស៊ីន");
        LblStartupTitle.Text = L.T("Startup Registry Inspector (Locate File or Quarantine To Vault)", "កម្មវិធីបើកពេលចូល Windows (ចុចបើកទីតាំង File ឬ Quarantine ទុកក្នុង Vault)");
        TxtConnSyncBadge.Text = L.T("● AUTO-SYNC", "● ផ្ទាល់ស្វ័យប្រវត្តិ");
        TxtExtSyncBadge.Text = L.T("● AUTO-SYNC", "● ផ្ទាល់ស្វ័យប្រវត្តិ");
        TxtStartupSyncBadge.Text = L.T("● AUTO-SYNC", "● ផ្ទាល់ស្វ័យប្រវត្តិ");
        TxtAutoSyncStatusPill.Text = L.T("● AUTO-SYNC LIVE", "● ធ្វើបច្ចុប្បន្នភាពស្វ័យប្រវត្តិ");
        TxtEmptyConnections.Text = L.T("✔ No active external TCP connections at this moment.", "✔ គ្មានការភ្ជាប់អ៊ីនធឺណិតចេញក្រៅសកម្មនៅពេលនេះទេ។");
        TxtEmptyExtensions.Text = L.T("✔ Clean! Zero browser extensions found across Chrome, Brave, Edge, Vivaldi & Opera.", "✔ ស្អាតល្អ! ពុំមាន Browser Extension ណាមួយនៅសល់ក្នុង Chrome, Brave, Edge, Vivaldi ឬ Opera ឡើយ។");
        TxtEmptyStartup.Text = L.T("✔ Startup Registry is clean — zero auto-run entries registered.", "✔ បញ្ជី Startup Registry ស្អាតល្អ — គ្មានកម្មវិធីបើកស្វ័យប្រវត្តិឡើយ។");
        ResetSmartGuideDefault();

        // Audit View
        LblAuditHeader.Text = L.T("Safety Guardrails & Live Activity Console", "គោលការណ៍ការពារឯកសារ និងកំណត់ត្រាសកម្មភាព");
        LblSafetyPolicyTitle.Text = L.T("How ITS Protects Important Files & System Stability", "របៀបដែល ITS ការពារឯកសារសំខាន់ៗរបស់អ្នក");
        TxtSafetyPolicyBody.Text = L.T(
            "1. Read-Only Auto-Diagnosis: Scanning inspects health metrics without modifying files or registry.\n2. Hard Path Allowlist: Temp/Prefetch cleanup strictly validates paths against %TEMP%, Windows\\Temp, and Windows\\Prefetch (preserving Layout.ini); Desktop, Documents, Downloads, Pictures, Music, Videos, and OneDrive are blocked by code.\n3. Automatic Vault Backups: Quarantine and hosts edits export a reversible copy to %LocalAppData%\\ITS\\Vault first.\n4. Transparent Execution: Every repair action logs exact command output below.",
            "១. ការស្កេនរកបញ្ហា (Read-Only)៖ មិនកែប្រែ ឬលុបឯកសារណាមួយឡើយនៅពេលស្កេន។\n២. ប្រព័ន្ធការពារផ្លូវឯកសារ (SafetyGuard)៖ មុខងារសម្អាតអាចលុបបានតែក្នុង %TEMP%, Windows\\Temp និង Windows\\Prefetch (រក្សា Layout.ini) ប៉ុណ្ណោះ; Desktop, Documents, Downloads, Pictures និង OneDrive ត្រូវបានការពារជាដាច់ខាត។\n៣. រក្សាទុក Backup ស្វ័យប្រវត្តិ៖ រាល់ការ Quarantine ឬកែ Hosts ត្រូវបានចម្លងទុកក្នុង Vault (%LocalAppData%\\ITS\\Vault) ជាមុន។\n៤. តម្លាភាព៖ រាល់សកម្មភាពជួសជុលមានកំណត់ត្រាច្បាស់លាស់ខាងក្រោម។");
        LblConsoleTitle.Text = L.T("Live Action Output & Audit History", "លទ្ធផលប្រតិបត្តិការផ្ទាល់");
        BtnCopyConsoleLog.Content = L.T("📋 Copy Log", "📋 ចម្លងកំណត់ត្រា");
        BtnOpenReportsFolder.Content = L.T("Open Reports Folder", "បើកថតរបាយការណ៍");
        if (TxtBottomStatus.Text.StartsWith("Ready.") || TxtBottomStatus.Text.StartsWith("រួចរាល់"))
            TxtBottomStatus.Text = L.T("Ready. Zero-data-loss protection active.", "រួចរាល់។ ប្រព័ន្ធការពារឯកសារសំខាន់កំពុងដំណើរការ។");

        UpdateAdminBadge();
        PopulateRepairCatalog();
        PopulateStaticReferences();
        UpdateSubnetCalculation();
        UpdateCctvStorageCalculation();
        UpdatePoeCalculation();
        UpdateLensDoriCalculation();
        UpdateDcPowerCalculation();
        RefreshCctvBrandPreview();
        RenderLanDevices();
        RenderCctvDevices();
        RenderResourceHogs();
        RenderWifiCredentials();
        FilterInstalledApps();
        FilterServices();
        if (_lastCyberReport != null) RenderCyberAudit(_lastCyberReport);
        if (_lastFileInspection != null) RenderFileInspection(_lastFileInspection);
        if (_lastDesktopEnv != null) RenderDesktopEnvironment(_lastDesktopEnv);
        if (_lastSnapshot != null) RenderSnapshot(_lastSnapshot, _lastIssues);
    }

    private void PopulateStaticReferences()
    {
        PopulateRj45VisualDiagrams();
        string copyLbl = L.T("Copy", "ចម្លង");
        CliCheatListControl.ItemsSource = new List<CliCheatItem>
        {
            new("ipconfig /all", L.T("Show full IPv4/IPv6, MAC address, DHCP & DNS servers", "បង្ហាញ IP, MAC, DHCP និង DNS ទាំងអស់លើម៉ាស៊ីន"), copyLbl),
            new("ping -t 8.8.8.8", L.T("Continuous ping test to check packet loss or Wi-Fi drops", "តេស្ត Ping ជាប់រហូតដើម្បីមើល Wi-Fi ឬខ្សែដាច់ៗ"), copyLbl),
            new("tracert -d 8.8.8.8", L.T("Trace network hops without slow DNS reverse lookup", "តាមដានផ្លូវភ្ជាប់អ៊ីនធឺណិតរកកន្លែងយឺតឬដាច់"), copyLbl),
            new("nslookup domain.com 8.8.8.8", L.T("Query DNS records directly against Google DNS 8.8.8.8", "តេស្តសួរ Domain DNS ដោយផ្ទាល់ទៅ Google 8.8.8.8"), copyLbl),
            new("arp -a", L.T("Inspect IP-to-MAC neighbor table on local LAN", "មើលបញ្ជី IP និង MAC Address ឧបករណ៍ក្នុង LAN"), copyLbl),
            new("netstat -ano | findstr :443", L.T("Find which PID owns connections or port 443", "រកមើលថាកម្មវិធីណាកំពុងប្រើ Port 443"), copyLbl),
            new("gpupdate /force", L.T("Force refresh Active Directory Group Policy", "ទាញយកគោលការណ៍ Group Policy ថ្មីពី Server"), copyLbl),
            new("dsregcmd /status", L.T("Check Domain / Hybrid / Entra ID (Azure AD) join status", "ពិនិត្យការភ្ជាប់ Domain និង Azure AD / Entra ID"), copyLbl),
            new("chkdsk C: /scan", L.T("Online NTFS disk scan without rebooting", "ស្កេនពិនិត្យកំហុសថាស Drive C ដោយមិនបាច់ Restart"), copyLbl),
            new("sfc /scannow", L.T("Verify and repair protected Windows OS files", "ស្កេននិងជួសជុលឯកសារប្រព័ន្ធ Windows ដែលខូច"), copyLbl),
            new("DISM /Online /Cleanup-Image /RestoreHealth", L.T("Repair Windows component store image", "ជួសជុល Windows Image ពេល SFC ជួសជុលមិនដាច់"), copyLbl),
            new("wmic bios get serialnumber", L.T("Quickly read PC/Laptop BIOS Serial Number", "មើលលេខ Serial Number ម៉ាស៊ីនភ្លាមៗ"), copyLbl)
        };
    }

    private async void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || sender is not RadioButton rb) return;
        string tag = rb.Tag?.ToString() ?? "Diagnose";

        ViewDiagnose.Visibility = tag == "Diagnose" ? Visibility.Visible : Visibility.Collapsed;
        ViewRepairs.Visibility = tag == "Repairs" ? Visibility.Visible : Visibility.Collapsed;
        ViewDesktop.Visibility = tag == "Desktop" ? Visibility.Visible : Visibility.Collapsed;
        ViewNetwork.Visibility = tag == "Network" ? Visibility.Visible : Visibility.Collapsed;
        ViewSoftware.Visibility = tag == "Software" ? Visibility.Visible : Visibility.Collapsed;
        ViewNetBasic.Visibility = tag == "NetBasic" ? Visibility.Visible : Visibility.Collapsed;
        ViewCctv.Visibility = tag == "Cctv" ? Visibility.Visible : Visibility.Collapsed;
        ViewSecurity.Visibility = tag == "Security" ? Visibility.Visible : Visibility.Collapsed;
        ViewAudit.Visibility = tag == "Audit" ? Visibility.Visible : Visibility.Collapsed;

        if (tag == "Repairs" && _repairsCatalogDirty)
        {
            PopulateRepairCatalog(force: true);
        }
        if (tag == "Software")
        {
            if (_installedAppsCache.Count == 0)
                await LoadInstalledAppsAsync();
            if (_servicesCache.Count == 0)
            {
                _servicesCache = await Task.Run(() => DesktopEngineerEngine.GetWindowsServicesNative());
                _lastServicesSig = string.Join(";", _servicesCache.Select(s => $"{s.Name}:{s.Status}:{s.StartType}"));
                FilterServices();
            }
        }
        if (tag == "Desktop")
        {
            RefreshResourceHogs();
            if (_lastDesktopEnv == null) await LoadDesktopEnvironmentAsync();
        }
        if (tag == "Security")
        {
            if (_lastCyberReport == null)
                await RunCyberAuditUIAsync(silent: true);
            else
                await RunSilentLiveSyncAsync("focus");
        }
    }

    private void SetBusy(bool busy, string statusText)
    {
        _isBusy = busy;
        BtnScanNow.IsEnabled = !busy;
        BtnRunSpeedTest.IsEnabled = !busy;
        BtnAutoFixSafe.IsEnabled = !busy;
        IssuesListControl.IsEnabled = !busy;
        BtnScanLan.IsEnabled = !busy;
        BtnScanCctv.IsEnabled = !busy;
        ProgressBanner.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        TxtProgressStatus.Text = statusText;
        TxtBottomStatus.Text = statusText;
    }

    // === 2026-2027 SMART SYMPTOM ROOT-CAUSE TRIAGE CO-PILOT ===

    private void BtnSymptomTriage_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string key) return;
        _lastSymptomKey = key;
        RenderSymptomTriage(key);
    }

    private void BtnSymptomClose_Click(object sender, RoutedEventArgs e)
    {
        BorderSymptomVerdict.Visibility = Visibility.Collapsed;
        _lastSymptomKey = "";
    }

    private void RenderSymptomTriage(string key)
    {
        if (_lastHogs.Count == 0) _lastHogs = DesktopEngineerEngine.GetTopResourceHogs(6);
        var snap = _lastSnapshot;
        BorderSymptomVerdict.Visibility = Visibility.Visible;

        string title;
        string body;
        string recActionId;
        string recBtnLabel;

        switch (key)
        {
            case "slow":
            {
                double ramPct = snap?.RamPercent ?? 0;
                double tempGb = (snap?.TempFolderSizeBytes ?? 0) / 1024.0 / 1024.0 / 1024.0;
                var topHogs = string.Join(", ", _lastHogs.Take(3).Select(h => $"{h.Name} ({h.MemoryMb:N0} MB)"));
                int days = snap?.Uptime.Days ?? 0;

                title = L.T("🎯 Smart Root-Cause Triage: Slow / Freezing PC", "🎯 លទ្ធផលវិភាគមូលហេតុ៖ ម៉ាស៊ីនយឺត ឬគាំង");
                body = L.T(
                    $"• Live Memory: {ramPct:F1}%  |  Top Consumers: {(string.IsNullOrEmpty(topHogs) ? "-" : topHogs)}\n" +
                    $"• Stale Temp Junk: {tempGb:F2} GB  |  Uptime without full restart: {days} day(s)\n" +
                    $"• Action Plan: {(tempGb >= 1.0 ? "1) Clean Temp + Prefetch cache first" : "1) Inspect & close heavy RAM/CPU hogs")} -> 2) Check Startup bloat.",
                    $"• ការប្រើប្រាស់ RAM ផ្ទាល់៖ {ramPct:F1}%  |  កម្មវិធីស៊ីធ្ងន់បំផុត៖ {(string.IsNullOrEmpty(topHogs) ? "-" : topHogs)}\n" +
                    $"• សំណល់ឯកសារ Temp៖ {tempGb:F2} GB  |  រយៈពេលបើកម៉ាស៊ីនមិនបាន Restart៖ {days} ថ្ងៃ\n" +
                    $"• ជំហានដោះស្រាយ៖ {(tempGb >= 1.0 ? "១) សម្អាត Temp ដោយសុវត្ថិភាពជាមុន" : "១) បើកមើលនិងបិទកម្មវិធីស៊ី RAM ខ្ពស់")} -> ២) ពិនិត្យកម្មវិធី Startup។");
                recActionId = tempGb >= 1.0 ? "clean-temp" : "nav:hogs";
                recBtnLabel = tempGb >= 1.0
                    ? L.T("⚡ Clean Temp Now", "⚡ សម្អាត Temp ភ្លាម")
                    : L.T("🔍 Open RAM/CPU Hogs", "🔍 មើលកម្មវិធីស៊ី RAM");
                break;
            }
            case "net":
            {
                string netLat = snap?.InternetLatencyMs ?? "-";
                string dns = TranslateDnsStatus(snap?.DnsStatus);
                string gw = snap?.GatewayLatencyMs ?? "-";
                title = L.T("🎯 Smart Root-Cause Triage: Internet / Wi-Fi / Website Failure", "🎯 លទ្ធផលវិភាគមូលហេតុ៖ អ៊ីនធឺណិត / Wi-Fi / បើកវេបសាយមិនចេញ");
                body = L.T(
                    $"• Gateway Ping: {gw}  |  Internet Reachability: {netLat}  |  DNS Status: {dns}\n" +
                    "• Action Plan: Flush DNS & clear stuck proxy first; if Wi-Fi icon disappeared or IP is 169.254.x.x, reset WlanSvc / Renew DHCP.",
                    $"• ការភ្ជាប់ទៅ Router (Gateway)៖ {gw}  |  អ៊ីនធឺណិតក្រៅ៖ {netLat}  |  ប្រព័ន្ធ DNS៖ {dns}\n" +
                    "• ជំហានដោះស្រាយ៖ សម្អាត DNS Cache ជាមុន; បើជាប់ Proxy ចុចបិទ Proxy ឬ Reset Winsock/WlanSvc ក្នុងផ្ទាំង Network។");
                recActionId = (snap?.DnsStatus == "DNS Error" || netLat != "Offline") ? "flush-dns" : "reset-winsock";
                recBtnLabel = recActionId == "flush-dns"
                    ? L.T("⚡ Flush DNS Now", "⚡ សម្អាត DNS ភ្លាម")
                    : L.T("🛡️ Reset Network Stack", "🛡️ ជួសជុល Network");
                break;
            }
            case "print":
            {
                int pCount = _lastDesktopEnv?.Printers.Count ?? 0;
                string defPrinter = _lastDesktopEnv?.Printers.FirstOrDefault(p => p.IsDefault)?.Name ?? "-";
                title = L.T("🎯 Smart Root-Cause Triage: Printer / Shared LAN Printer Error", "🎯 លទ្ធផលវិភាគមូលហេតុ៖ ព្រីនអត់ចេញ / Share Printer Error");
                body = L.T(
                    $"• Installed Printers: {pCount} (Default: {defPrinter})\n" +
                    "• If shared LAN printer shows 0x0000011b / 0x00000709 -> Run RPC Auth Fix; if print jobs are stuck -> Clear Print Spooler; if wrong NAS/SMB password -> Open Credential Manager.",
                    $"• ព្រីនធ័រលើម៉ាស៊ីន៖ {pCount} គ្រឿង (ព្រីនធ័រគោល៖ {defPrinter})\n" +
                    "• បើភ្ជាប់ Printer Share លោត Error 0x0000011b/709 -> ចុចកែ Printer RPC; បើគាំងក្រដាសព្រីន -> សម្អាត Print Spooler។");
                recActionId = "fix-network-printer-rpc";
                recBtnLabel = L.T("🖨️ Fix Printer 0x11b & Spooler", "🖨️ កែ Printer 0x11b & Spooler");
                break;
            }
            case "hack":
            {
                int suspConn = _lastCyberReport?.SuspiciousConnectionsCount ?? 0;
                int riskExt = _lastCyberReport?.HighRiskExtensionsCount ?? 0;
                string rem = _lastCyberReport is { ActiveRemoteTools.Count: > 0 }
                    ? string.Join(", ", _lastCyberReport.ActiveRemoteTools)
                    : L.T("None", "គ្មាន");
                title = L.T("🎯 Smart Root-Cause Triage: Suspected Malware / Account Hijack", "🎯 លទ្ធផលវិភាគមូលហេតុ៖ សង្ស័យឆ្លងមេរោគ ឬគេលួចគណនី Telegram/FB");
                body = L.T(
                    $"• Suspicious Outbound C2 Connections: {suspConn}  |  Cookie-Access Extensions: {riskExt}  |  Active Remote Tools: {rem}\n" +
                    "• Action Plan: Open Cyber & Anti-Hack Shield to inspect Browser Extensions, verify Downloads files, scrub Clipboard tokens, or hit Panic Cut Network!",
                    $"• ការភ្ជាប់ក្រៅគួរឱ្យសង្ស័យ៖ {suspConn}  |  Browser Extensions អាន Cookies៖ {riskExt}  |  កម្មវិធី Remote៖ {rem}\n" +
                    "• ជំហានដោះស្រាយ៖ បើកផ្ទាំង Anti-Hack ដើម្បីពិនិត្យទីតាំង Browser Extensions, ស្កេនឯកសារសង្ស័យ ឬផ្តាច់ Network បន្ទាន់!");
                recActionId = "nav:security";
                recBtnLabel = L.T("🛡️ Open Anti-Hack Shield", "🛡️ បើកផ្ទាំង Anti-Hack");
                break;
            }
            case "media":
            {
                int drvErr = snap?.ProblemDevices.Count ?? 0;
                title = L.T("🎯 Smart Root-Cause Triage: Audio / Microphone / Webcam Not Working", "🎯 លទ្ធផលវិភាគមូលហេតុ៖ អត់ឮសំឡេង / Mic ឬ Camera ប្រើមិនកើត");
                body = L.T(
                    $"• Hardware Driver Errors Detected: {drvErr}\n" +
                    "• Action Plan: 1-Click Camera & Mic Fix enables Windows privacy permissions and restarts FrameServer + Windows Audio services cleanly.",
                    $"• បញ្ហា Driver Hardware ដែលរកឃើញ៖ {drvErr}\n" +
                    "• ជំហានដោះស្រាយ៖ ចុចជួសជុល Camera & Mic ដើម្បីបើកសិទ្ធិ Windows Privacy និង Restart សេវាកម្មសំឡេង/កាមេរ៉ាភ្លាមៗ។");
                recActionId = "fix-camera-mic";
                recBtnLabel = L.T("🎥 Fix Audio, Mic & Camera", "🎥 ជួសជុលសំឡេង & Camera");
                break;
            }
            default:
            {
                int bsod = snap?.BsodCrashes.Count ?? 0;
                int dumps = snap?.MinidumpCount ?? 0;
                title = L.T("🎯 Smart Root-Cause Triage: Blue Screen (BSOD) / Unexpected Shutdown", "🎯 លទ្ធផលវិភាគមូលហេតុ៖ គាំងអេក្រង់ខៀវ (BSOD) ឬរលត់ម៉ាស៊ីន");
                body = L.T(
                    $"• Last 30d Crash Events: {bsod}  |  Minidump Files: {dumps}\n" +
                    "• Action Plan: Inspect Stop Codes in Desktop Support -> BSOD Crash Analyzer, check Disk SMART health, and run SFC /scannow OS integrity repair.",
                    $"• កំណត់ត្រាគាំង/រលត់ក្នុង 30 ថ្ងៃ៖ {bsod} ដង  |  ឯកសារ Minidump៖ {dumps}\n" +
                    "• ជំហានដោះស្រាយ៖ ពិនិត្យកូដគាំងក្នុងផ្ទាំង Desktop Support និងស្កេនជួសជុលឯកសារប្រព័ន្ធ SFC /scannow។");
                recActionId = "run-sfc";
                recBtnLabel = L.T("🛡️ Run SFC System Repair", "🛡️ ស្កេនជួសជុល SFC");
                break;
            }
        }

        TxtSymptomTitle.Text = title;
        TxtSymptomBody.Text = body;
        BtnSymptomPrimaryFix.Tag = recActionId;
        BtnSymptomPrimaryFix.Content = recBtnLabel;
    }

    private async Task RunAutoDiagnoseAsync(bool isBackgroundStartup = false)
    {
        if (_isDiagRunning || (!isBackgroundStartup && _isBusy)) return;
        _isDiagRunning = true;

        string startMsg = L.T("Running 5 native Win32 specialist engines safely (read-only)...", "កំពុងឱ្យម៉ាស៊ីនជំនាញទាំង ៥ ស្កេនរកបញ្ហាដោយសុវត្ថិភាព...");
        if (!isBackgroundStartup)
        {
            SetBusy(true, startMsg);
        }
        else
        {
            TxtBottomStatus.Text = startMsg;
        }

        try
        {
            Progress<string> prog = new(msg =>
            {
                if (!isBackgroundStartup)
                    TxtProgressStatus.Text = msg;
                TxtBottomStatus.Text = msg;
            });
            var (snap, issues) = await _diagEngine.RunFullDiagnosisAsync(prog);
            _lastSnapshot = snap;
            _lastIssues = issues;
            RenderSnapshot(snap, issues);
            AppendConsole($"[SCAN] Safe scan done. Score: {snap.HealthScore}/100 | Model: {snap.DeviceModel} | S/N: {snap.SerialNumber} | Findings: {issues.Count}");
            TxtBottomStatus.Text = L.T("Scan complete. Zero user files modified.", "ស្កេនរួចរាល់! ឯកសារសំខាន់ៗពុំមានការប៉ះពាល់ឡើយ។");
            TxtLastScanTime.Text = $"{L.T("Last scan", "ស្កេនចុងក្រោយ")}: {snap.CapturedAt:HH:mm:ss}";
        }
        catch (Exception ex)
        {
            AppendConsole($"[ERROR] Diagnostic scan failed: {ex.Message}");
            TxtBottomStatus.Text = ex.Message;
        }
        finally
        {
            _isDiagRunning = false;
            if (!isBackgroundStartup)
            {
                SetBusy(false, TxtBottomStatus.Text);
                ProgressBanner.Visibility = Visibility.Collapsed;
            }
        }
    }

    private async Task LoadDesktopEnvironmentAsync()
    {
        try
        {
            var env = await DesktopEngineerEngine.GetDesktopEnvironmentAsync();
            _lastDesktopEnv = env;
            RenderDesktopEnvironment(env);
        }
        catch { }
    }

    private void RenderDesktopEnvironment(DesktopEnvironmentInfo env)
    {
        string joinDisp = env.JoinType == "Workgroup"
            ? L.T("Workgroup", "Workgroup (ក្រៅ Domain)")
            : L.T("Active Directory Domain", "ភ្ជាប់ Active Directory Domain");
        TxtDeskJoin.Text = $"{joinDisp} ({env.DomainOrWorkgroup})";

        string aadDisp = env.AzureAdStatus == "Not Joined"
            ? L.T("Not Joined", "មិនទាន់ភ្ជាប់")
            : env.AzureAdStatus;
        TxtDeskAzure.Text = $"Entra / AAD: {aadDisp}";
        TxtDeskAdmins.Text = env.LocalAdmins;
        TxtDeskMapped.Text = env.MappedDrives == "None" ? L.T("None", "គ្មាន") : env.MappedDrives;
        TxtDeskLogon.Text = $"{L.T("Logon Server", "ម៉ាស៊ីនបញ្ចូល")}: {env.LogonServer}";
        string qLbl = L.T("🖨️ Queue", "🖨️ បញ្ជីព្រីន");
        BdEmptyPrinters.Visibility = env.Printers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        BdPrintersTableHeader.Visibility = env.Printers.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        PrintersListControl.ItemsSource = env.Printers.Select(p => new
        {
            RawName = p.Name,
            DisplayTitle = p.IsDefault ? $"★ {p.Name}" : p.Name,
            p.PortName,
            p.DriverName,
            Status = p.Status == "Ready" ? L.T("Ready", "រួចរាល់") : L.T("Offline", "បិទ/ដាច់"),
            QueueLabel = qLbl
        }).ToList();
    }

    private static string TranslateDnsStatus(string? raw) => raw switch
    {
        "OK (Resolving)" => L.T("OK (Resolving)", "ដំណើរការល្អ"),
        "DNS Error" => L.T("DNS Error", "DNS មានបញ្ហា"),
        "Offline" => L.T("Offline", "គ្មានអ៊ីនធឺណិត"),
        _ => raw ?? "OK"
    };

    private static string TranslateDefender(string raw) => raw switch
    {
        "Real-Time Active" => L.T("Real-Time Active", "កំពុងការពារ Real-Time"),
        "Real-Time OFF" => L.T("Real-Time OFF", "បានបិទ Real-Time"),
        "Managed / Third-Party" => L.T("Managed / Third-Party", "ការពារដោយកម្មវិធីផ្សេង"),
        _ => raw
    };

    private static string TranslateBitLocker(string raw) => raw switch
    {
        "Encrypted (ON)" => L.T("Encrypted (ON)", "បានចាក់សោ Encrypt (ON)"),
        "Off (Unencrypted)" => L.T("Off (Unencrypted)", "បានបិទ (មិនទាន់ Encrypt)"),
        _ => raw
    };

    private void RenderSnapshot(SystemSnapshot snap, List<DiagnosticIssue> issues)
    {
        TxtMachineInfo.Text = $"{snap.MachineName} \\ {snap.UserName}  •  {snap.DeviceModel}  •  S/N: {snap.SerialNumber}";
        TxtOsSubline.Text = $"{snap.OsCaption} • {L.T("Uptime", "បើកម៉ាស៊ីន")}: {snap.Uptime.Days}d {snap.Uptime.Hours}h {snap.Uptime.Minutes}m" +
                            (snap.PendingReboot ? $" • ⚠ {L.T("Reboot Pending", "រង់ចាំ Restart")}" : "");

        TxtHealthScore.Text = snap.HealthScore.ToString();
        TxtHealthScore.Foreground = snap.HealthScore >= 85
            ? BrushHex("#10B981")
            : snap.HealthScore >= 60
                ? BrushHex("#D97706")
                : BrushHex("#DC2626");

        TxtHealthCaption.Text = snap.HealthScore >= 85
            ? L.T("Good condition", "ស្ថានភាពល្អ")
            : snap.HealthScore >= 60
                ? L.T("Needs attention", "គួរពិនិត្យជួសជុល")
                : L.T("Critical issues found", "មានបញ្ហាធ្ងន់ធ្ងរ");

        TxtKpiRam.Text = snap.RamTotalGb > 0 ? $"{snap.RamPercent:F1}%" : "--";
        PbKpiRam.Value = snap.RamPercent;
        TxtKpiCpu.Text = $"{snap.CpuLoadPercent}% CPU • {snap.RamUsedGb:F1}/{snap.RamTotalGb:F1} GB";

        TxtKpiNet.Text = snap.InternetLatencyMs == "No Internet" ? L.T("No Internet", "គ្មានអ៊ីនធឺណិត") : snap.InternetLatencyMs;
        TxtKpiDns.Text = $"IP {snap.PublicOrPrimaryIp} • DNS: {TranslateDnsStatus(snap.DnsStatus)}";

        var cDrive = snap.Drives.FirstOrDefault(d => d.Name.StartsWith("C", StringComparison.OrdinalIgnoreCase)) ?? snap.Drives.FirstOrDefault();
        TxtKpiDrive.Text = cDrive != null ? $"{cDrive.FreeGb:F1} GB {L.T("free", "ទំនេរ")}" : "--";
        double tempMb = Math.Round(snap.TempFolderSizeBytes / 1024.0 / 1024.0, 0);
        TxtKpiTemp.Text = $"Temp: {tempMb:N0} MB";

        TxtKpiDefender.Text = TranslateDefender(snap.DefenderNote);
        TxtKpiSerial.Text = $"S/N: {snap.SerialNumber}";

        int critCount = issues.Count(i => i.Severity == IssueSeverity.Critical);
        int warnCount = issues.Count(i => i.Severity == IssueSeverity.Warning);
        int infoCount = issues.Count(i => i.Severity == IssueSeverity.Info);
        int okCount = issues.Count(i => i.Severity == IssueSeverity.Ok);

        BdSumCrit.Visibility = critCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        TxtSumCrit.Text = L.T($"● {critCount} Critical", $"● ធ្ងន់ធ្ងរ {critCount}");

        BdSumWarn.Visibility = warnCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        TxtSumWarn.Text = L.T($"● {warnCount} Attention", $"● គួរពិនិត្យ {warnCount}");

        BdSumInfo.Visibility = infoCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        TxtSumInfo.Text = L.T($"● {infoCount} Notice", $"● ព័ត៌មាន {infoCount}");

        BdSumOk.Visibility = (critCount == 0 && warnCount == 0 && infoCount == 0 && okCount > 0)
            ? Visibility.Visible
            : Visibility.Collapsed;
        TxtSumOk.Text = L.T("✔ All Systems Healthy", "✔ ប្រព័ន្ធល្អប្រសើរ");

        var pendingSafeIds = GetPendingSafeIssueFixIds();
        BtnAutoFixSafe.Visibility = pendingSafeIds.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (pendingSafeIds.Count > 0)
        {
            BtnAutoFixSafe.Content = L.T(
                $"⚡ Auto-Fix Safe Items ({pendingSafeIds.Count})",
                $"⚡ ជួសជុលសុវត្ថិភាពទាំងអស់ ({pendingSafeIds.Count})");
        }

        Style emeraldBtnStyle = (Style)FindResource("EmeraldActionButtonStyle");
        Style adminBtnStyle = (Style)FindResource("AdminActionButtonStyle");
        Style inspectBtnStyle = (Style)FindResource("InspectActionButtonStyle");

        IssuesListControl.ItemsSource = issues.Select(i =>
        {
            string actionId = i.FixActionId ?? "";
            FixAction? catalogFix = string.IsNullOrWhiteSpace(actionId) || actionId.StartsWith("nav:", StringComparison.OrdinalIgnoreCase)
                ? null
                : RepairEngine.FindById(actionId);
            bool isInspectMode = actionId.StartsWith("nav:", StringComparison.OrdinalIgnoreCase) || catalogFix?.RiskLevel == FixRiskLevel.ReadOnly;
            bool needsAdminPrompt = !isInspectMode && i.RequiresAdmin && !snap.IsAdmin;
            string recPrefix = L.T("Recommended: ", "ដំណោះស្រាយ៖ ");
            string recText = L.Current == AppLanguage.Kh ? i.RecommendationKh : i.RecommendationEn;

            return new IssueDisplayItem
            {
                SeverityText = L.SeverityLabel(i.Severity),
                SeverityBrush = i.Severity switch
                {
                    IssueSeverity.Critical => BrushHex("#DC2626"),
                    IssueSeverity.Warning => BrushHex("#D97706"),
                    IssueSeverity.Ok => BrushHex("#059669"),
                    _ => BrushHex("#2563EB")
                },
                CardBorderBrush = _isLightTheme
                    ? i.Severity switch
                    {
                        IssueSeverity.Critical => BrushHex("#FCA5A5"),
                        IssueSeverity.Warning => BrushHex("#FCD34D"),
                        IssueSeverity.Ok => BrushHex("#6EE7B7"),
                        _ => BrushHex("#93C5FD")
                    }
                    : i.Severity switch
                    {
                        IssueSeverity.Critical => BrushHex("#661F2E"),
                        IssueSeverity.Warning => BrushHex("#5E3E16"),
                        IssueSeverity.Ok => BrushHex("#174E3F"),
                        _ => BrushHex("#263A66")
                    },
                Title = L.Current == AppLanguage.Kh ? i.TitleKh : i.TitleEn,
                SpecialistTag = $"● {L.SpecialistName(i.Specialist)}",
                SafetyTagText = isInspectMode
                    ? L.T("🔍 Read-Only Check", "🔍 ពិនិត្យដោយសុវត្ថិភាព")
                    : needsAdminPrompt
                        ? L.T("🛡️ Admin Guarded Fix", "🛡️ ជួសជុលដោយសិទ្ធិ Admin")
                        : L.T("🔒 100% Data-Safe Fix", "🔒 ការពារឯកសារ 100%"),
                SafetyTagBg = _isLightTheme
                    ? (isInspectMode ? BrushHex("#EFF6FF") : needsAdminPrompt ? BrushHex("#FEF3C7") : BrushHex("#ECFDF5"))
                    : (isInspectMode ? BrushHex("#132442") : needsAdminPrompt ? BrushHex("#34200C") : BrushHex("#0E2E27")),
                SafetyTagBorder = isInspectMode ? BrushHex("#3B82F6") : needsAdminPrompt ? BrushHex("#D97706") : BrushHex("#10B981"),
                SafetyTagFg = isInspectMode ? AccentInfoText : needsAdminPrompt ? AccentWarnText : AccentGoodText,
                Detail = L.Current == AppLanguage.Kh ? i.DetailKh : i.DetailEn,
                RecommendationFull = $"{recPrefix}{recText}",
                FixActionId = actionId,
                FixButtonVisibility = string.IsNullOrWhiteSpace(actionId) ? Visibility.Collapsed : Visibility.Visible,
                ActionButtonStyle = isInspectMode
                    ? inspectBtnStyle
                    : needsAdminPrompt
                        ? adminBtnStyle
                        : emeraldBtnStyle,
                FixButtonLabel = GetSmartIssueButtonLabel(actionId, isInspectMode, needsAdminPrompt)
            };
        }).ToList();

        AdaptersListControl.ItemsSource = snap.Adapters.Select(a => new
        {
            a.Name,
            a.Status,
            a.Description,
            a.Speed,
            IpSummaryLine = $"IP: {a.IpAddress}  |  GW: {a.Gateway}  |  DNS: {a.DnsServers}"
        }).ToList();

        RenderListeningPorts();

        BdEmptyStartup.Visibility = snap.StartupItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        StartupListControl.ItemsSource = snap.StartupItems.Select(s => new StartupDisplayItem(s, _isLightTheme)).ToList();

        TxtAssetModel.Text = $"{snap.Manufacturer} {snap.DeviceModel}".Trim();
        TxtAssetBios.Text = $"BIOS: {snap.BiosVersion}";
        TxtAssetSerial.Text = snap.SerialNumber;
        TxtAssetBattery.Text = $"{L.T("Battery", "ថ្ម")}: {snap.BatterySummary}";
        TxtAssetGpu.Text = snap.GpuSummary;
        TxtAssetCpu.Text = snap.CpuName;
        TxtAssetLicense.Text = snap.WindowsLicenseStatus;
        TxtAssetBitLocker.Text = $"BitLocker: {TranslateBitLocker(snap.BitLockerStatus)}";

        RenderDrivesList(snap.Drives);

        TxtMinidumpSummary.Text = L.T(
            $"Minidumps: {snap.MinidumpCount}" + (snap.MinidumpCount > 0 ? $" (Latest: {snap.LatestMinidumpTime})" : ""),
            $"ឯកសារគាំង Minidump: {snap.MinidumpCount}" + (snap.MinidumpCount > 0 ? $" (ចុងក្រោយ៖ {snap.LatestMinidumpTime})" : ""));
        if (snap.BsodCrashes.Count > 0)
        {
            TxtBsodBox.Foreground = AccentBadText;
            TxtBsodBox.Text = string.Join(Environment.NewLine + Environment.NewLine,
                snap.BsodCrashes.Select(b => $"[{b.Time}] Event {b.EventId} | Code: {b.StopCode} => {b.Meaning}\n   {b.Detail}"));
        }
        else
        {
            TxtBsodBox.Foreground = AccentGoodText;
            TxtBsodBox.Text = L.T("No Blue Screen (BugCheck 1001) or Kernel-Power 41 crash events found in the last 30 days.", "គ្មានកំណត់ត្រាគាំងអេក្រង់ខៀវ (BSOD) ឬ Kernel-Power 41 ក្នុងរយៈពេល 30 ថ្ងៃចុងក្រោយឡើយ។");
        }

        TxtEventsBox.Text = snap.RecentErrors.Count > 0
            ? string.Join(Environment.NewLine + Environment.NewLine, snap.RecentErrors)
            : L.T("No Critical or Error events recorded in System/Application logs in the last 24 hours.", "គ្មានកំហុសធ្ងន់ធ្ងរក្នុងរយៈពេល 24 ម៉ោងចុងក្រោយឡើយ។");
    }

    private void RenderDrivesList(List<DriveHealthInfo> drives)
    {
        DrivesListControl.ItemsSource = drives.Select(d => new DriveDisplayItem
        {
            Title = $"{d.Name} ({d.Label})",
            Meta = $"{d.FileSystem} • {d.MediaType}",
            UsedPercent = d.UsedPercent,
            SpaceSummary = $"{d.FreeGb:F1} GB {L.T("free", "ទំនេរ")} / {d.TotalGb:F0} GB",
            SmartText = $"SMART: {d.SmartStatus} • Vol: {d.VolumeHealth}",
            BarBrush = d.UsedPercent >= 90
                ? BrushHex("#EF4444")
                : d.UsedPercent >= 78
                    ? BrushHex("#F59E0B")
                    : BrushHex("#06B6D4")
        }).ToList();
    }

    private void RenderListeningPorts()
    {
        if (_lastSnapshot == null) return;
        var all = _lastSnapshot.ListeningPorts;
        int exposedCount = all.Count(p => p.IsExposed);
        TxtPortsSummaryBadge.Text = L.T(
            $"{all.Count} port(s) • {exposedCount} LAN/Exposed",
            $"សរុប {all.Count} Port • បើកលើ LAN {exposedCount}");

        string locLbl = L.T("📂 Locate", "📂 ទីតាំង");
        var filtered = _showExposedPortsOnly ? all.Where(p => p.IsExposed) : all;
        PortsListControl.ItemsSource = filtered.Select(p => new PortDisplayItem
        {
            PortText = $":{p.Port}",
            BindAddress = p.BindAddress,
            ScopeLabel = p.IsSensitive
                ? L.T("⚠ LAN/SENSITIVE", "⚠ LAN (សំខាន់)")
                : p.IsExposed
                    ? L.T("🌐 LAN / ALL", "🌐 LAN / ទូទៅ")
                    : L.T("🔒 LOCALHOST", "🔒 ក្នុងម៉ាស៊ីន"),
            ScopeBg = p.IsSensitive
                ? BrushHex("#B45309")
                : p.IsExposed
                    ? BrushHex("#2563EB")
                    : BrushHex("#475569"),
            ProcessText = p.Pid > 0 ? $"{p.ProcessName} ({p.Pid})" : p.ProcessName,
            ExePath = p.ExePath,
            ServiceNote = TranslatePortService(p.Port, p.ServiceNote),
            LocateLabel = locLbl
        }).ToList();
    }

    private static string TranslatePortService(int port, string en) => L.Current != AppLanguage.Kh ? en : port switch
    {
        21 => "ផ្ទេរឯកសារ FTP",
        22 => "បញ្ជាពីចម្ងាយ SSH",
        23 => "Telnet (គ្មានសុវត្ថិភាព!)",
        53 => "សេវាកម្ម DNS",
        80 => "វេបសាយ HTTP",
        135 => "សេវាកម្ម Windows RPC",
        139 => "NetBIOS / ចែករំលែកឯកសារ",
        443 => "វេបសាយ HTTPS",
        445 => "ចែករំលែកឯកសារ & ព្រីនធ័រ SMB",
        1433 => "ទិន្នន័យ Microsoft SQL",
        1434 => "SQL Server Browser",
        3306 => "ទិន្នន័យ MySQL / MariaDB",
        3389 => "បញ្ជាអេក្រង់ពីចម្ងាយ (RDP)",
        5040 => "សេវាកម្ម Windows CDP",
        5357 => "ស្វែងរកឧបករណ៍ Windows (WSD)",
        5432 => "ទិន្នន័យ PostgreSQL",
        5900 => "បញ្ជាអេក្រង់ VNC",
        7070 => "កម្មវិធី Remote / AnyDesk",
        8080 or 8443 => "Web App / Local Proxy",
        >= 49152 => "Port បណ្តោះអាសន្ន Windows RPC",
        _ => "កម្មវិធីលើម៉ាស៊ីន"
    };

    private void BtnTogglePortsFilter_Click(object sender, RoutedEventArgs e)
    {
        _showExposedPortsOnly = !_showExposedPortsOnly;
        BtnTogglePortsFilter.Content = _showExposedPortsOnly
            ? L.T("Show All Ports", "បង្ហាញ Port ទាំងអស់")
            : L.T("Exposed (LAN) Only", "បង្ហាញតែ Port បើកក្រៅ");
        RenderListeningPorts();
    }

    private List<string> GetPendingSafeIssueFixIds()
    {
        return _lastIssues
            .Where(i => !string.IsNullOrWhiteSpace(i.FixActionId))
            .Select(i => RepairEngine.FindById(i.FixActionId!))
            .Where(a => a != null && a.RiskLevel == FixRiskLevel.SafeFix && !a.RequiresAdmin)
            .Select(a => a!.Id)
            .Distinct()
            .ToList();
    }

    private void PopulateRepairCatalog(bool force = false)
    {
        if (!force && ViewRepairs.Visibility != Visibility.Visible)
        {
            _repairsCatalogDirty = true;
            return;
        }
        _repairsCatalogDirty = false;

        IEnumerable<FixAction> items = RepairEngine.Catalog;
        if (!_repairCategoryFilter.Equals("All", StringComparison.OrdinalIgnoreCase) &&
            Enum.TryParse<SpecialistArea>(_repairCategoryFilter, out var area))
        {
            items = items.Where(a => a.Specialist == area);
        }

        if (!string.IsNullOrWhiteSpace(_repairSearchQuery))
        {
            string q = _repairSearchQuery.Trim();
            items = items.Where(a =>
                a.TitleEn.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.TitleKh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.SymptomEn.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.SymptomKh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.DescriptionEn.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.DescriptionKh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.Id.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        string symPrefix = L.T("🎯 When you see: ", "🎯 ប្រើពេលមានបញ្ហា៖ ");
        string purpPrefix = L.T("⚡ What it does: ", "⚡ ធ្វើដើម្បីអ្វី៖ ");

        var list = items.Select(a =>
        {
            string sym = L.Current == AppLanguage.Kh ? a.SymptomKh : a.SymptomEn;
            string desc = L.Current == AppLanguage.Kh ? a.DescriptionKh : a.DescriptionEn;
            return new RepairDisplayItem
            {
                Id = a.Id,
                Title = L.Current == AppLanguage.Kh ? a.TitleKh : a.TitleEn,
                SymptomDisplay = $"{symPrefix}{sym}",
                PurposeDisplay = $"{purpPrefix}{desc}",
                SafetyGuarantee = $"🛡 {(L.Current == AppLanguage.Kh ? a.SafetyGuaranteeKh : a.SafetyGuaranteeEn)}",
                BadgeText = a.RequiresAdmin ? "ADMIN" : (a.RiskLevel == FixRiskLevel.ReadOnly ? "VIEW" : L.T("SAFE", "សុវត្ថិភាព")),
                BadgeBg = a.RequiresAdmin
                    ? BrushHex("#B45309")
                    : a.RiskLevel == FixRiskLevel.ReadOnly
                        ? BrushHex("#2563EB")
                        : BrushHex("#059669"),
                RunLabel = L.T("Run Safely", "ដំណើរការ")
            };
        }).ToList();

        TxtRepairsMatchCount.Text = L.T($"({list.Count}/{RepairEngine.Catalog.Count})", $"({list.Count}/{RepairEngine.Catalog.Count} មុខងារ)");
        RepairsListControl.ItemsSource = list;
    }

    private async void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key is Key.K or Key.F && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            TxtGlobalSearch.Focus();
            TxtGlobalSearch.SelectAll();
            e.Handled = true;
        }
        else if (e.Key == Key.F5)
        {
            e.Handled = true;
            await RunAutoDiagnoseAsync();
        }
        else if (e.Key == Key.Escape && TxtGlobalSearch.IsKeyboardFocused && !string.IsNullOrEmpty(TxtGlobalSearch.Text))
        {
            TxtGlobalSearch.Clear();
            e.Handled = true;
        }
    }

    private void ScheduleDebouncedSearch(Action action)
    {
        _pendingDebouncedSearchAction = action;
        _searchDebounceTimer.Stop();
        _searchDebounceTimer.Start();
    }

    private void TxtGlobalSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        string q = TxtGlobalSearch.Text;
        bool hasText = !string.IsNullOrEmpty(q);
        TxtGlobalSearchHint.Visibility = hasText ? Visibility.Collapsed : Visibility.Visible;
        BtnClearGlobalSearch.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;

        ScheduleDebouncedSearch(() =>
        {
            _repairSearchQuery = TxtGlobalSearch.Text.Trim();
            if (!string.IsNullOrWhiteSpace(_repairSearchQuery))
            {
                _repairCategoryFilter = "All";
                if (NavRepairs.IsChecked != true)
                    NavRepairs.IsChecked = true;
            }
            PopulateRepairCatalog(force: ViewRepairs.Visibility == Visibility.Visible);
        });
    }

    private void BtnClearGlobalSearch_Click(object sender, RoutedEventArgs e)
    {
        TxtGlobalSearch.Clear();
        TxtGlobalSearch.Focus();
    }

    private async void BtnJumpCyber_Click(object sender, RoutedEventArgs e)
    {
        NavSecurity.IsChecked = true;
        await RunCyberAuditUIAsync(silent: false);
    }

    private async void BtnJumpWifi_Click(object sender, RoutedEventArgs e)
    {
        NavDesktop.IsChecked = true;
        await LoadWifiKeysUIAsync();
    }

    private void BtnJumpHogs_Click(object sender, RoutedEventArgs e)
    {
        NavDesktop.IsChecked = true;
        RefreshResourceHogs();
    }

    private void BtnJumpSpeed_Click(object sender, RoutedEventArgs e)
    {
        NavNetwork.IsChecked = true;
    }

    private void BtnRefreshHogs_Click(object sender, RoutedEventArgs e) => RefreshResourceHogs();

    private void BtnToggleHogsSort_Click(object sender, RoutedEventArgs e)
    {
        _sortHogsByCpu = !_sortHogsByCpu;
        UpdateHogsSortButtonLabel();
        RefreshResourceHogs();
        TxtBottomStatus.Text = _sortHogsByCpu
            ? L.T("Sorting live processes by real-time CPU % usage.", "កំពុងតម្រៀបកម្មវិធីផ្ទាល់តាមភាគរយប្រើ CPU % ខ្ពស់បំផុត។")
            : L.T("Sorting live processes by real-time RAM MB usage.", "កំពុងតម្រៀបកម្មវិធីផ្ទាល់តាមទំហំប្រើ RAM ខ្ពស់បំផុត។");
    }

    private void UpdateHogsSortButtonLabel()
    {
        if (BtnToggleHogsSort == null) return;
        BtnToggleHogsSort.Content = _sortHogsByCpu
            ? L.T("Sort: CPU %", "តម្រៀប៖ CPU %")
            : L.T("Sort: RAM", "តម្រៀប៖ RAM");
    }

    private void RefreshResourceHogs() => _ = RefreshResourceHogsAsync();

    private async Task RefreshResourceHogsAsync()
    {
        if (_hogsSampling) return;
        _hogsSampling = true;
        try
        {
            bool sortCpu = _sortHogsByCpu;
            var hogs = await Task.Run(() => DesktopEngineerEngine.GetTopResourceHogs(10, sortCpu));
            _lastHogs = hogs;
            _lastHogsSig = ComputeHogsSignature(hogs, sortCpu);
            RenderResourceHogs();
        }
        catch { }
        finally
        {
            _hogsSampling = false;
        }
    }

    private void RenderResourceHogs()
    {
        string locTip = L.T("Open file location in Explorer", "បើកទីតាំងឯកសារកម្មវិធីនេះ");
        string endTip = L.T("Safely end process (system processes protected)", "បិទកម្មវិធីនេះ (ការពារមិនប៉ះ System Windows)");
        Brush normalBorder = _isLightTheme ? BrushHex("#CBD5E1") : BrushHex("#26375E");

        while (_hogRows.Count > _lastHogs.Count)
            _hogRows.RemoveAt(_hogRows.Count - 1);

        for (int i = 0; i < _lastHogs.Count; i++)
        {
            ProcessHogInfo h = _lastHogs[i];
            Brush cpuBrush = h.CpuPercent >= 25.0
                ? AccentBadText
                : h.CpuPercent >= 6.0
                    ? AccentWarnText
                    : AccentGoodText;
            Brush memBrush = h.IsSuspiciousPath || h.MemoryMb >= 1200
                ? AccentBadText
                : h.MemoryMb >= 500
                    ? AccentWarnText
                    : AccentInfoText;
            Brush rowBorder = h.IsSuspiciousPath ? BrushHex("#EF4444") : normalBorder;
            string pathNote = h.IsSuspiciousPath
                ? $"⚠ {L.T("Suspicious", "ផ្លូវសង្ស័យ")}: {h.ExePath}"
                : (h.ExePath == "-"
                    ? L.T("Protected Windows System Process", "ដំណើរការប្រព័ន្ធការពារ Windows")
                    : h.ExePath);

            if (i < _hogRows.Count)
            {
                _hogRows[i].Update(h, cpuBrush, memBrush, rowBorder, pathNote, locTip, endTip);
            }
            else
            {
                HogRowViewModel vm = new();
                vm.Update(h, cpuBrush, memBrush, rowBorder, pathNote, locTip, endTip);
                _hogRows.Add(vm);
            }
        }
    }

    // === DIRECT LOCATE / OPEN / END PROCESS / BROWSER EXTENSION SELF-HEALING HANDLERS ===

    private bool TryOpenExplorerSelectFile(string? rawPath, out string resolvedPath)
    {
        resolvedPath = "";
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath == "-" || rawPath.StartsWith("NT Kernel", StringComparison.OrdinalIgnoreCase))
        {
            TxtBottomStatus.Text = L.T(
                "Kernel / System service — inspect in Software & Tools -> Windows Services.",
                "ជាដំណើរការកម្រិត Kernel/System — អាចពិនិត្យបន្ថែមក្នុងផ្ទាំង Windows Services។");
            return true;
        }

        resolvedPath = Environment.ExpandEnvironmentVariables(rawPath.Trim().Trim('"'));
        if (File.Exists(resolvedPath))
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"/select,\"{resolvedPath}\"",
                UseShellExecute = true
            });
            TxtBottomStatus.Text = L.T($"Opened location: {resolvedPath}", $"បានបើកទីតាំងឯកសារ៖ {resolvedPath}");
            return true;
        }

        if (Directory.Exists(resolvedPath))
        {
            Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = $"\"{resolvedPath}\"", UseShellExecute = true });
            TxtBottomStatus.Text = L.T($"Opened folder: {resolvedPath}", $"បានបើកថតឯកសារ៖ {resolvedPath}");
            return true;
        }

        return false;
    }

    private async void BtnOpenFileLocationTag_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string path) return;
        if (TryOpenExplorerSelectFile(path, out string clean)) return;

        await RunSilentLiveSyncAsync("self-heal");
        TxtBottomStatus.Text = L.T(
            $"✔ File or process already removed ({Path.GetFileName(clean)}) — list auto-updated!",
            $"✔ ឯកសារ ឬកម្មវិធីនេះត្រូវបានលុប/បិទរួចហើយ ({Path.GetFileName(clean)}) — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ!");
    }

    private async void BtnLocateCommandFile_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string cmd) return;
        string extracted = ExtractExecutablePathFromCommand(cmd);
        if (TryOpenExplorerSelectFile(extracted, out string clean)) return;

        await RunSilentLiveSyncAsync("self-heal");
        TxtBottomStatus.Text = L.T(
            $"✔ Target file no longer exists on disk ({Path.GetFileName(clean)}) — Startup list refreshed!",
            $"✔ ឯកសារគោលដៅលែងមានលើម៉ាស៊ីនហើយ ({Path.GetFileName(clean)}) — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ!");
    }

    private static string ExtractExecutablePathFromCommand(string rawCmd)
    {
        string s = Environment.ExpandEnvironmentVariables(rawCmd.Trim());
        if (s.StartsWith('"'))
        {
            int endQuote = s.IndexOf('"', 1);
            if (endQuote > 1) return s[1..endQuote];
        }

        int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0) return s[..(exeIdx + 4)];

        string firstToken = s.Split(' ', 2)[0];
        return firstToken;
    }

    private async void BtnEndProcessHog_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not ProcessHogInfo hog) return;

        bool stillRunning = false;
        try
        {
            using Process checkProc = Process.GetProcessById(hog.Pid);
            stillRunning = !checkProc.HasExited;
        }
        catch { }

        if (!stillRunning)
        {
            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ '{hog.Name}' (PID {hog.Pid}) already closed — list auto-updated!",
                $"✔ កម្មវិធី '{hog.Name}' (PID {hog.Pid}) បានបិទរួចហើយ — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ!");
            return;
        }

        if (ProtectedSystemProcesses.Contains(hog.Name) || hog.Pid <= 4 || hog.Pid == Environment.ProcessId)
        {
            ItsDialog.Info(
                this,
                L.T("Protected Windows Process", "ដំណើរការប្រព័ន្ធត្រូវបានការពារ"),
                L.T(
                    $"'{hog.Name}' is a critical Windows system or ITS process and is protected from termination to prevent OS instability.",
                    $"'{hog.Name}' ជាដំណើរការសំខាន់របស់ Windows (ឬកម្មវិធី ITS) ដែលត្រូវបានការពារមិនឱ្យបិទ ដើម្បីកុំឱ្យគាំងម៉ាស៊ីន។"),
                isSuccess: false);
            return;
        }

        bool ok = ItsDialog.Confirm(
            this,
            L.T($"End Process: {hog.Name} ({hog.Pid})", $"បិទកម្មវិធី៖ {hog.Name} ({hog.Pid})"),
            L.T("Task Termination Confirmation", "ការបញ្ជាក់បិទកម្មវិធីដែលកំពុងស៊ីធនធានម៉ាស៊ីន"),
            L.T(
                $"Close running process '{hog.Name}' (PID {hog.Pid}, {hog.MemoryMb:N0} MB RAM)?\nSave any unsaved work inside that app first.",
                $"តើអ្នកចង់បិទកម្មវិធី '{hog.Name}' (PID {hog.Pid}, កំពុងប្រើ RAM {hog.MemoryMb:N0} MB) មែនទេ?\nសូមប្រាកដថាបាន Save ការងារក្នុងកម្មវិធីនោះជាមុន។"),
            L.T("Only ends the live memory process; zero files on disk are deleted.", "បិទតែដំណើរការលើ RAM ប៉ុណ្ណោះ មិនលុបឯកសារណាមួយឡើយ។"),
            "⏹");

        if (!ok) return;

        try
        {
            using Process p = Process.GetProcessById(hog.Pid);
            p.Kill();
            AppendConsole($"[TASK-END] Terminated {hog.Name} (PID {hog.Pid}, {hog.MemoryMb:N0} MB)");
            TxtBottomStatus.Text = L.T($"Ended process {hog.Name} ({hog.Pid}).", $"បានបិទកម្មវិធី {hog.Name} ({hog.Pid}) រួចរាល់។");
            await RunSilentLiveSyncAsync("self-heal");
        }
        catch
        {
            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ '{hog.Name}' closed — list auto-updated.",
                $"✔ កម្មវិធី '{hog.Name}' បានបិទរួចរាល់ — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ។");
        }
    }

    private void BtnOpenPrinterQueue_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string printerName || string.IsNullOrWhiteSpace(printerName))
            return;
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "rundll32.exe",
                Arguments = $"printui.dll,PrintUIEntry /o /n \"{printerName}\"",
                UseShellExecute = true
            });
            TxtBottomStatus.Text = L.T($"Opened print queue for '{printerName}'.", $"បានបើកបញ្ជីឯកសារព្រីនសម្រាប់ '{printerName}'។");
        }
        catch (Exception ex)
        {
            ItsDialog.Info(this, "ITS", ex.Message, isSuccess: false);
        }
    }

    private void BtnLanScanHostPorts_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string ip || string.IsNullOrWhiteSpace(ip))
            return;
        TxtPingHost.Text = ip;
        BtnPortScan_Click(sender, e);
    }

    private async void BtnLocatePortOwner_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not PortDisplayItem item) return;
        if (!string.IsNullOrWhiteSpace(item.ExePath) && item.ExePath != "-")
        {
            if (TryOpenExplorerSelectFile(item.ExePath, out _))
                return;

            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ Port {item.PortText} process already closed — port table auto-updated!",
                $"✔ Port {item.PortText} បានបិទរួចហើយ — បានធ្វើបច្ចុប្បន្នភាពតារាង Port ស្វ័យប្រវត្តិ!");
            return;
        }
        NavSoftware.IsChecked = true;
        TxtBottomStatus.Text = L.T(
            $"Port {item.PortText} belongs to {item.ProcessText} — opened Windows Services Inspector.",
            $"Port {item.PortText} ជារបស់សេវាកម្មប្រព័ន្ធ ({item.ProcessText}) — បានបើកផ្ទាំង Windows Services។");
    }

    private async void BtnSendToVerifierTag_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string path || string.IsNullOrWhiteSpace(path) || path == "-")
        {
            TxtBottomStatus.Text = L.T("Executable path unavailable (run as Admin to inspect system processes).", "មើលមិនឃើញផ្លូវ Exe ទេ (អាចបើកជា Admin សម្រាប់ដំណើរការ System)។");
            return;
        }
        if (!File.Exists(path))
        {
            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ '{Path.GetFileName(path)}' is no longer present — outbound radar auto-updated!",
                $"✔ '{Path.GetFileName(path)}' ត្រូវបានលុប/បិទរួចហើយ — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ!");
            return;
        }
        TxtSuspectFilePath.Text = path;
        await InspectFileAndRenderAsync(path);
    }

    private async void BtnManageBrowserExt_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not BrowserExtensionRiskInfo ext) return;
        if (!CyberSecurityEngine.IsExtensionStillInstalled(ext))
        {
            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ '{ext.Name}' was already removed — list & security score auto-updated!",
                $"✔ '{ext.Name}' ត្រូវបានលុបរួចហើយ — បានដកចេញពីបញ្ជី និងកែពិន្ទុសុវត្ថិភាពស្វ័យប្រវត្តិ!");
            return;
        }
        SetClipboardTextSafe(ext.ManageUrl);
        CyberSecurityEngine.TryLaunchBrowserExtensionManager(ext, out string statusMsg);
        TxtBottomStatus.Text = statusMsg;
    }

    private async void BtnOpenExtensionFolder_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el) return;

        if (el.Tag is BrowserExtensionRiskInfo ext)
        {
            if (!CyberSecurityEngine.IsExtensionStillInstalled(ext))
            {
                await RunSilentLiveSyncAsync("self-heal");
                TxtBottomStatus.Text = L.T(
                    $"✔ '{ext.Name}' was already removed — list & security score auto-updated!",
                    $"✔ '{ext.Name}' ត្រូវបានលុបរួចហើយ — បានដកចេញពីបញ្ជី និងកែពិន្ទុសុវត្ថិភាពស្វ័យប្រវត្តិ!");
                return;
            }

            string manifest = Path.Combine(ext.FolderPath, "manifest.json");
            if (TryOpenExplorerSelectFile(File.Exists(manifest) ? manifest : ext.FolderPath, out _))
                return;

            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ '{ext.Name}' was already removed — list & security score auto-updated!",
                $"✔ '{ext.Name}' ត្រូវបានលុបរួចហើយ — បានដកចេញពីបញ្ជី និងកែពិន្ទុសុវត្ថិភាពស្វ័យប្រវត្តិ!");
            return;
        }

        if (el.Tag is string folder && !string.IsNullOrWhiteSpace(folder) && folder != "-")
        {
            string manifest = Path.Combine(folder, "manifest.json");
            if (!TryOpenExplorerSelectFile(File.Exists(manifest) ? manifest : folder, out _))
            {
                await RunSilentLiveSyncAsync("self-heal");
                TxtBottomStatus.Text = L.T(
                    "✔ Extension was already removed — list auto-updated!",
                    "✔ Extension នេះត្រូវបានលុបរួចហើយ — បានដកចេញពីបញ្ជីស្វ័យប្រវត្តិ!");
            }
        }
    }

    private async void BtnLoadWifi_Click(object sender, RoutedEventArgs e) => await LoadWifiKeysUIAsync();

    private async Task LoadWifiKeysUIAsync()
    {
        TxtWifiHint.Text = L.T("Reading saved Wi-Fi profiles...", "កំពុងទាញយកបញ្ជី Wi-Fi ដែលធ្លាប់ភ្ជាប់...");
        _lastWifi = await DesktopEngineerEngine.GetSavedWifiCredentialsAsync();
        RenderWifiCredentials();
    }

    private void RenderWifiCredentials()
    {
        if (_lastWifi.Count == 0)
        {
            WifiListControl.ItemsSource = null;
            return;
        }

        TxtWifiHint.Text = L.T($"Found {_lastWifi.Count} saved Wi-Fi network(s):", $"រកឃើញប្រវត្តិ Wi-Fi ចំនួន {_lastWifi.Count}៖");
        string copyLbl = L.T("Copy", "ចម្លង");
        WifiListControl.ItemsSource = _lastWifi.Select(w => new
        {
            w.Ssid,
            Password = w.Password == "-" ? L.T("(Open / Enterprise)", "(គ្មានលេខកូដ / Enterprise)") : w.Password,
            CopyLabel = copyLbl,
            CopyPayload = w.Password == "-" ? w.Ssid : w.Password
        }).ToList();
    }

    private async void BtnRunCyberScan_Click(object sender, RoutedEventArgs e) => await RunCyberAuditUIAsync(silent: false);

    private async Task RunCyberAuditUIAsync(bool silent)
    {
        if (!silent && _isBusy) return;
        if (!silent)
            SetBusy(true, L.T("Running 8-vector AI-Era Cyber & Anti-Hack Audit...", "កំពុងស្កេនប្រព័ន្ធការពារ Anti-Hack សម័យ AI..."));

        try
        {
            _lastCyberReport = await CyberSecurityEngine.RunCyberAuditAsync();
            _lastCyberSig = ComputeCyberSignature(_lastCyberReport);
            RenderCyberAudit(_lastCyberReport);
            if (!silent)
            {
                AppendConsole($"[CYBER-AUDIT] Score={_lastCyberReport.CyberScore}/100 | Outbound={_lastCyberReport.ExternalConnections.Count} (Suspicious={_lastCyberReport.SuspiciousConnectionsCount}) | Extensions={_lastCyberReport.BrowserExtensions.Count}");
                TxtBottomStatus.Text = L.T("Cyber & Anti-Hack audit complete.", "ស្កេនសុវត្ថិភាព Anti-Hack រួចរាល់!");
            }
        }
        catch (Exception ex)
        {
            AppendConsole($"[CYBER-ERROR] {ex.Message}");
        }
        finally
        {
            if (!silent)
            {
                SetBusy(false, TxtBottomStatus.Text);
                ProgressBanner.Visibility = Visibility.Collapsed;
            }
        }
    }

    private void RenderCyberAudit(CyberAuditReport rep)
    {
        TxtCyberScore.Text = rep.CyberScore.ToString();
        TxtCyberScore.Foreground = rep.CyberScore >= 85
            ? BrushHex("#10B981")
            : rep.CyberScore >= 60
                ? BrushHex("#D97706")
                : BrushHex("#DC2626");

        TxtCyberVerdict.Text = rep.CyberScore >= 85
            ? L.T("Strong cyber posture", "សុវត្ថិភាពរឹងមាំល្អ")
            : rep.CyberScore >= 60
                ? L.T("Hardening recommended", "គួរបើករបាំងការពារបន្ថែម")
                : L.T("High risk — take action!", "ហានិភ័យខ្ពស់ ត្រូវការពារភ្លាម!");

        TxtCyberConnCount.Text = rep.ExternalConnections.Count.ToString();
        TxtCyberConnCount.Foreground = rep.SuspiciousConnectionsCount > 0 ? AccentBadText : AccentInfoText;
        TxtCyberConnSub.Text = rep.SuspiciousConnectionsCount > 0
            ? L.T($"⚠ {rep.SuspiciousConnectionsCount} suspicious!", $"⚠ សង្ស័យ {rep.SuspiciousConnectionsCount}!")
            : L.T("No suspicious C2/script links", "គ្មានការភ្ជាប់លួចទិន្នន័យសង្ស័យ");

        TxtCyberExtCount.Text = rep.BrowserExtensions.Count.ToString();
        TxtCyberExtSub.Text = rep.HighRiskExtensionsCount > 0
            ? L.T($"⚠ {rep.HighRiskExtensionsCount} broad cookie access", $"⚠ អាន Cookies បាន {rep.HighRiskExtensionsCount}")
            : L.T("No high-risk extensions", "គ្មាន Extension ហានិភ័យខ្ពស់");

        if (rep.ActiveRemoteTools.Count > 0)
        {
            TxtCyberRemoteStatus.Text = string.Join(", ", rep.ActiveRemoteTools);
            TxtCyberRemoteStatus.Foreground = AccentWarnText;
            TxtCyberRemoteSub.Text = L.T("Verify authorized IT session", "សូមផ្ទៀងផ្ទាត់ថាជាការអនុញ្ញាតរបស់អ្នក");
        }
        else
        {
            TxtCyberRemoteStatus.Text = L.T("None Active", "គ្មានបើក");
            TxtCyberRemoteStatus.Foreground = AccentGoodText;
            TxtCyberRemoteSub.Text = L.T("No AnyDesk / TeamViewer / RustDesk running", "គ្មានកម្មវិធីបញ្ជាពីចម្ងាយកំពុងលួចបើកទេ");
        }

        bool isAdmin = CommandRunner.IsAdministrator();
        CyberChecksListControl.ItemsSource = rep.Checks.Select(c =>
        {
            string actId = c.FixActionId ?? "";
            bool isNav = actId.StartsWith("nav:", StringComparison.OrdinalIgnoreCase);
            return new
            {
                BadgeText = L.SeverityLabel(c.Severity),
                BadgeBrush = c.Severity switch
                {
                    IssueSeverity.Critical => BrushHex("#DC2626"),
                    IssueSeverity.Warning => BrushHex("#D97706"),
                    IssueSeverity.Ok => BrushHex("#059669"),
                    _ => BrushHex("#2563EB")
                },
                Title = L.Current == AppLanguage.Kh ? c.TitleKh : c.TitleEn,
                Detail = L.Current == AppLanguage.Kh ? c.DetailKh : c.DetailEn,
                FixActionId = actId,
                FixVis = string.IsNullOrWhiteSpace(actId) ? Visibility.Collapsed : Visibility.Visible,
                FixLabel = isNav
                    ? L.T("🔍 Open Location", "🔍 បើកទីតាំងពិនិត្យ")
                    : (c.RequiresAdmin && !isAdmin
                        ? L.T("🛡️ Harden (Admin)", "🛡️ ការពារ (Admin)")
                        : L.T("⚡ Apply Shield", "⚡ អនុវត្តការពារ"))
            };
        }).ToList();

        string locBtn = L.T("📂 Locate", "📂 ទីតាំង");
        string verBtn = L.T("🔬 Verify", "🔬 ពិនិត្យ");
        BdEmptyConnections.Visibility = rep.ExternalConnections.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CyberConnectionsListControl.ItemsSource = rep.ExternalConnections.Select(c => new
        {
            ProcText = $"{c.ProcessName} ({c.Pid})",
            RemoteEndpoint = $"➜ {c.RemoteAddress}:{c.RemotePort}",
            c.ExePath,
            ExePathDisplay = c.ExePath == "-" ? L.T("(System / Protected Path)", "(ដំណើរការ System)") : c.ExePath,
            LocateLabel = locBtn,
            VerifyLabel = verBtn,
            StatusNote = c.IsSuspicious
                ? $"⚠ {(L.Current == AppLanguage.Kh ? c.RiskReasonKh : c.RiskReasonEn)}"
                : L.T("Standard outbound connection", "ការភ្ជាប់អ៊ីនធឺណិតធម្មតា"),
            NoteBrush = c.IsSuspicious ? AccentBadText : AccentGoodText,
            RowBorder = c.IsSuspicious
                ? BrushHex("#EF4444")
                : (_isLightTheme ? BrushHex("#CBD5E1") : BrushHex("#26375E"))
        }).ToList();

        string openBrLbl = L.T("🌐 Browser", "🌐 Browser");
        string openFlLbl = L.T("📂 Folder", "📂 ថត File");
        string delExtLbl = L.T("🗑️ Delete", "🗑️ លុប");

        bool hasAnyExt = rep.BrowserExtensions.Count > 0;
        PnlExtBulkActions.Visibility = hasAnyExt ? Visibility.Visible : Visibility.Collapsed;
        BtnDeleteRiskyExt.Visibility = rep.HighRiskExtensionsCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        BtnDeleteRiskyExt.Content = L.T(
            $"⚠ Delete Risky Only ({rep.HighRiskExtensionsCount})",
            $"⚠ លុបតែ Extension សង្ស័យ ({rep.HighRiskExtensionsCount})");
        BtnDeleteAllExt.Content = L.T(
            $"🗑️ Delete All Extensions ({rep.BrowserExtensions.Count})",
            $"🗑️ លុបទាំងអស់ ({rep.BrowserExtensions.Count})");

        BdEmptyExtensions.Visibility = !hasAnyExt ? Visibility.Visible : Visibility.Collapsed;
        BrowserExtListControl.ItemsSource = rep.BrowserExtensions.Select(e =>
        {
            bool disabled = !e.IsEnabledInBrowser;
            string riskTag = disabled
                ? L.T("⏸ DISABLED", "⏸ បានបិទ")
                : e.IsHighRisk
                    ? L.T("⚠ REVIEW", "⚠ គួរពិនិត្យ")
                    : L.T("✔ SAFE", "✔ ធម្មតា");

            Brush riskBrush = disabled
                ? BrushHex("#94A3B8")
                : e.IsHighRisk
                    ? AccentWarnText
                    : AccentGoodText;

            Brush riskBg = _isLightTheme
                ? (disabled ? BrushHex("#F1F5F9") : e.IsHighRisk ? BrushHex("#FEF3C7") : BrushHex("#ECFDF5"))
                : (disabled ? BrushHex("#1E293B") : e.IsHighRisk ? BrushHex("#3B230B") : BrushHex("#0F2925"));

            Brush riskBorder = disabled
                ? BrushHex("#64748B")
                : e.IsHighRisk
                    ? BrushHex("#D97706")
                    : BrushHex("#10B981");

            return new
            {
                SourceExt = e,
                e.FolderPath,
                e.ManageUrl,
                BrowserProfileBadge = $"{e.Browser} • {e.ProfileName}",
                NameVersion = $"{e.Name} v{e.Version}",
                RiskTag = riskTag,
                RiskBrush = riskBrush,
                RiskBg = riskBg,
                RiskBorder = riskBorder,
                RowBorder = (e.IsHighRisk && !disabled)
                    ? BrushHex("#D97706")
                    : (_isLightTheme ? BrushHex("#CBD5E1") : BrushHex("#26375E")),
                PermsText = $"{(L.Current == AppLanguage.Kh ? e.RiskNoteKh : e.RiskNoteEn)} • {e.PermissionsSummary}",
                OpenBrowserLabel = openBrLbl,
                OpenFolderLabel = openFlLbl,
                DeleteExtLabel = delExtLbl
            };
        }).ToList();
    }

    // === 1-CLICK SINGLE, RISKY & DELETE ALL BROWSER EXTENSIONS (WITH REVERSIBLE VAULT BACKUP) ===

    private async void BtnDeleteSingleExt_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || sender is not FrameworkElement el || el.Tag is not BrowserExtensionRiskInfo ext)
            return;

        if (!CyberSecurityEngine.IsExtensionStillInstalled(ext))
        {
            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ '{ext.Name}' was already removed — list auto-updated!",
                $"✔ '{ext.Name}' ត្រូវបានលុបរួចហើយ — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ!");
            return;
        }

        await ExecuteDeleteExtensionsUIAsync([ext], modeLabelEn: $"'{ext.Name}' ({ext.Browser})", modeLabelKh: $"'{ext.Name}' ({ext.Browser})");
    }

    private async void BtnDeleteRiskyExt_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _lastCyberReport == null) return;
        var risky = _lastCyberReport.BrowserExtensions.Where(x => x.IsHighRisk).ToList();
        if (risky.Count == 0) return;

        await ExecuteDeleteExtensionsUIAsync(
            risky,
            modeLabelEn: $"All {risky.Count} High-Risk Cookie/Site Extensions",
            modeLabelKh: $"Extension សង្ស័យទាំង {risky.Count} (ដែលមានសិទ្ធិអាន Cookies/វេបសាយ)");
    }

    private async void BtnDeleteAllExt_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _lastCyberReport == null) return;
        var all = _lastCyberReport.BrowserExtensions.ToList();
        if (all.Count == 0) return;

        await ExecuteDeleteExtensionsUIAsync(
            all,
            modeLabelEn: $"ALL {all.Count} Browser Extensions",
            modeLabelKh: $"Browser Extensions ទាំងអស់ចំនួន {all.Count}");
    }

    private async Task ExecuteDeleteExtensionsUIAsync(List<BrowserExtensionRiskInfo> targets, string modeLabelEn, string modeLabelKh)
    {
        var runningBrowsers = CyberSecurityEngine.GetRunningTargetBrowsers(targets);
        string sampleList = string.Join("\n• ", targets.Take(8).Select(x => $"[{x.Browser} • {x.ProfileName}] {x.Name} v{x.Version}"));
        if (targets.Count > 8)
            sampleList += $"\n• ... (+{targets.Count - 8} more)";

        string browserCloseNoteEn = runningBrowsers.Count > 0
            ? $"\n\nNote: {string.Join(", ", runningBrowsers)} is currently open and will close briefly so Windows releases extension file locks."
            : "";
        string browserCloseNoteKh = runningBrowsers.Count > 0
            ? $"\n\nចំណាំ៖ កម្មវិធី {string.Join(", ", runningBrowsers)} កំពុងបើក — ប្រព័ន្ធនឹងបិទ Browser នោះបណ្តោះអាសន្នសិន ដើម្បីលុប Extensions ចេញដាច់ ១០០% ដោយមិនជាប់សោ។"
            : "";

        bool ok = ItsDialog.Confirm(
            this,
            L.T($"Remove {modeLabelEn}", $"លុប {modeLabelKh}"),
            L.T("Browser Extension Cleanup & Vault Backup", "ការសម្អាត Browser Extensions និងរក្សាទុក Backup"),
            L.T(
                $"Permanently remove {targets.Count} extension(s) from browser profile folders?\n\n• {sampleList}{browserCloseNoteEn}",
                $"តើអ្នកចង់លុប Browser Extension ចំនួន {targets.Count} ចេញពីម៉ាស៊ីនមែនទេ?\n\n• {sampleList}{browserCloseNoteKh}"),
            L.T(
                "Reversible backup saved in ITS Vault first. Bookmarks, passwords, history & personal files are NEVER touched.",
                "រាល់ Extension ដែលលុបត្រូវបាន Backup ទុកក្នុង ITS Vault ជាមុនជានិច្ច។ មិនប៉ះពាល់ Password, Bookmark ឬឯកសារផ្ទាល់ខ្លួនឡើយ។"),
            "🗑️");

        if (!ok) return;

        SetBusy(true, L.T($"Backing up to Vault & removing {targets.Count} browser extension(s)...", $"កំពុង Backup ទុកក្នុង Vault និងលុប Extension ចំនួន {targets.Count}..."));
        try
        {
            var res = await CyberSecurityEngine.DeleteBrowserExtensionsAsync(targets, closeRunningBrowsers: true);
            string summary = L.Current == AppLanguage.Kh ? res.SummaryKh : res.SummaryEn;
            AppendConsole($"[EXT-DELETE] Removed={res.RemovedCount}, Skipped={res.FailedCount} | Vault={res.BackupVaultDir}");

            SetBusy(false, summary);
            await RunSilentLiveSyncAsync("self-heal");

            ItsDialog.Info(
                this,
                L.T("Browser Extensions Removed", "លទ្ធផលលុប Browser Extensions"),
                summary,
                res.FailedCount == 0,
                $"Vault Backup Folder:\n{res.BackupVaultDir}");
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private async void BtnBrowseSuspectFile_Click(object sender, RoutedEventArgs e)
    {
        string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        OpenFileDialog dlg = new()
        {
            Title = L.T("Select Suspect File / Installer to Inspect (Read-Only)", "ជ្រើសរើសឯកសារសង្ស័យដើម្បីពិនិត្យសុវត្ថិភាព (មិនបើកដំណើរការទេ)"),
            InitialDirectory = Directory.Exists(downloads) ? downloads : Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Filter = "All Files (*.*)|*.*|Executables & Scripts (*.exe;*.msi;*.bat;*.ps1;*.scr;*.lnk)|*.exe;*.msi;*.bat;*.ps1;*.scr;*.lnk"
        };
        if (dlg.ShowDialog(this) == true)
        {
            TxtSuspectFilePath.Text = dlg.FileName;
            await InspectFileAndRenderAsync(dlg.FileName);
        }
    }

    private async void BtnVerifySuspectFile_Click(object sender, RoutedEventArgs e)
    {
        string path = TxtSuspectFilePath.Text.Trim();
        if (string.IsNullOrWhiteSpace(path)) return;
        await InspectFileAndRenderAsync(path);
    }

    private async Task InspectFileAndRenderAsync(string path)
    {
        TxtBottomStatus.Text = L.T("Inspecting file signature, SHA-256 & origin...", "កំពុងពិនិត្យហត្ថលេខាឌីជីថល និង SHA-256...");
        _lastFileInspection = await CyberSecurityEngine.InspectSuspectFileAsync(path);
        RenderFileInspection(_lastFileInspection);
        if (_lastFileInspection.Exists)
            AppendConsole($"[FILE-VERIFY] {_lastFileInspection.FileName} | Sig={_lastFileInspection.SignatureStatus} | SHA256={_lastFileInspection.Sha256}");
    }

    private void RenderFileInspection(FileInspectionResult res)
    {
        BorderFileVerdict.Visibility = Visibility.Visible;
        if (!res.Exists)
        {
            TxtFileVerdictHeader.Foreground = AccentBadText;
            TxtFileVerdictHeader.Text = L.Current == AppLanguage.Kh ? res.VerdictKh : res.VerdictEn;
            TxtFileVerdictMeta.Text = res.FilePath;
            return;
        }

        TxtFileVerdictHeader.Foreground = res.HasDoubleExtensionTrap
            ? AccentBadText
            : res.IsTrustedSignature
                ? AccentGoodText
                : AccentWarnText;

        TxtFileVerdictHeader.Text = L.Current == AppLanguage.Kh ? res.VerdictKh : res.VerdictEn;
        TxtFileVerdictMeta.Text =
            $"File      : {res.FileName} ({res.SizeMb} MB)  [{res.FilePath}]\n" +
            $"SHA-256   : {res.Sha256}\n" +
            $"Signature : {res.SignatureStatus}  |  Signer: {res.SignerSubject}\n" +
            $"Origin URL: {res.OriginUrl}";
    }

    private void BtnCopySuspectHash_Click(object sender, RoutedEventArgs e)
    {
        if (_lastFileInspection is { Exists: true })
        {
            SetClipboardTextSafe(_lastFileInspection.Sha256);
            TxtBottomStatus.Text = L.T($"Copied SHA-256: {_lastFileInspection.Sha256}", $"បានចម្លង SHA-256៖ {_lastFileInspection.Sha256}");
        }
    }

    private void BtnFilterRepairs_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string cat)
        {
            _repairCategoryFilter = cat;
            PopulateRepairCatalog();
        }
    }

    private async void BtnScanNow_Click(object sender, RoutedEventArgs e) => await RunAutoDiagnoseAsync();
    private async void BtnRefreshDesktop_Click(object sender, RoutedEventArgs e) => await LoadDesktopEnvironmentAsync();

    private void BtnToggleLang_Click(object sender, RoutedEventArgs e)
    {
        L.Current = L.Current == AppLanguage.Kh ? AppLanguage.En : AppLanguage.Kh;
        ApplyLanguageText();
    }

    private void BtnRunAsAdmin_Click(object sender, RoutedEventArgs e)
    {
        bool ok = ItsDialog.Confirm(
            this,
            L.T("Switch Session to Administrator Mode", "ប្តូរទៅសិទ្ធិ Administrator"),
            L.T("Optional Full-Session Elevation", "ការបើកសិទ្ធិពេញម៉ោង (ជាជម្រើស)"),
            L.T(
                "ITS already runs Admin repairs without closing!\n\nOnly click Proceed if you want to restart ITS once in full Administrator mode so Windows stops asking UAC on each repair.",
                "ITS អាចដំណើរការជួសជុល Admin ដោយមិនបាច់បិទកម្មវិធីបានរួចហើយ!\n\nចុចយល់ព្រម ប្រសិនបើអ្នកចង់បិទហើយបើក ITS ឡើងវិញជា Administrator ដើម្បីកុំឱ្យសួរ UAC ច្រើនដង។"),
            L.T("Current window will reopen with Administrator badge.", "កម្មវិធីនឹងបិទហើយបើកឡើងវិញជា Administrator។"),
            "⚡");

        if (!ok) return;

        if (CommandRunner.RelaunchAsAdministrator())
            Application.Current.Shutdown();
        else
            ItsDialog.Info(this, "ITS", L.T("UAC elevation was cancelled.", "ការស្នើសិទ្ធិ Admin ត្រូវបានបោះបង់។"), isSuccess: false);
    }

    private async void BtnAutoFixSafe_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        var safeIds = GetPendingSafeIssueFixIds();
        if (safeIds.Count == 0) return;

        var names = safeIds.Select(id => RepairEngine.FindById(id)!).Select(a => L.Current == AppLanguage.Kh ? a.TitleKh : a.TitleEn);
        bool confirm = ItsDialog.Confirm(
            this,
            L.T("Auto-Fix Safe Issues", "ជួសជុលបញ្ហាសុវត្ថិភាពទាំងអស់"),
            L.T($"{safeIds.Count} non-destructive action(s)", $"ចំនួន {safeIds.Count} មុខងារ"),
            L.T($"Run {safeIds.Count} safe fix(es)?\n\n• {string.Join("\n• ", names)}", $"ដំណើរការជួសជុលដោយសុវត្ថិភាពចំនួន {safeIds.Count} មុខងារ?\n\n• {string.Join("\n• ", names)}"),
            L.T("Zero user files will be touched.", "ធានាមិនប៉ះពាល់ឯកសារផ្ទាល់ខ្លួនឡើយ។"),
            "⚡");

        if (!confirm) return;

        SetBusy(true, L.T("Running safe auto-fixes...", "កំពុងជួសជុលបញ្ហាសុវត្ថិភាព..."));
        try
        {
            List<string> summaries = [];
            foreach (string id in safeIds)
            {
                var res = await RepairEngine.ExecuteAsync(id);
                summaries.Add(L.Current == AppLanguage.Kh ? res.SummaryKh : res.SummaryEn);
                AppendConsole($"[AUTO-FIX: {id}] {res.SummaryEn}");
            }
            ItsDialog.Info(this, "ITS", string.Join("\n\n", summaries), isSuccess: true);
            SetBusy(false, "Re-scanning...");
            await RunAutoDiagnoseAsync();
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private static string GetSmartIssueButtonLabel(string actionId, bool isInspectMode, bool needsAdminPrompt)
    {
        if (actionId.StartsWith("nav:inspect-app:", StringComparison.OrdinalIgnoreCase))
            return L.T("🔍 Inspect App / Service", "🔍 ពិនិត្យកម្មវិធី / Service");
        if (actionId.Equals("nav:hogs", StringComparison.OrdinalIgnoreCase))
            return L.T("🔍 View RAM/CPU Hogs", "🔍 មើលកម្មវិធីស៊ី RAM/CPU");
        if (actionId.Equals("nav:security", StringComparison.OrdinalIgnoreCase))
            return L.T("🛡️ Open Quarantine", "🛡️ បើកផ្ទាំង Quarantine");
        if (actionId.Equals("nav:drives", StringComparison.OrdinalIgnoreCase))
            return L.T("🔍 Inspect Disk Health", "🔍 ពិនិត្យសុខភាពថាស");
        if (isInspectMode)
            return L.T("🔍 Open & Inspect", "🔍 បើកពិនិត្យភ្លាម");
        if (actionId.Equals("clean-temp", StringComparison.OrdinalIgnoreCase))
            return L.T("⚡ Clean Temp Safely", "⚡ សម្អាតដោយសុវត្ថិភាព");
        if (needsAdminPrompt)
            return L.T("🛡️ Fix (Admin)", "🛡️ ជួសជុល (Admin)");
        return L.T("⚡ Fix Safely", "⚡ ជួសជុលសុវត្ថិភាព");
    }

    private async Task HandleDiagnosticNavigationAsync(string actionId)
    {
        if (actionId.StartsWith("nav:inspect-app:", StringComparison.OrdinalIgnoreCase))
        {
            string rawProvider = actionId["nav:inspect-app:".Length..].Trim();
            string query = Path.GetFileNameWithoutExtension(rawProvider).Trim();
            if (string.IsNullOrWhiteSpace(query)) query = rawProvider;

            NavSoftware.IsChecked = true;
            TxtBottomStatus.Text = L.T(
                $"Searching Installed Apps & Windows Services for '{query}'...",
                $"កំពុងស្វែងរក '{query}' ក្នុងបញ្ជីកម្មវិធី និងសេវាកម្ម Windows...");

            Task loadAppsTask = _installedAppsCache.Count == 0
                ? Task.Run(() => DesktopEngineerEngine.GetInstalledSoftware()).ContinueWith(t => _installedAppsCache = t.Result, TaskScheduler.FromCurrentSynchronizationContext())
                : Task.CompletedTask;
            var loadSvcsTask = DesktopEngineerEngine.GetWindowsServicesAsync();

            await Task.WhenAll(loadAppsTask, loadSvcsTask);
            _servicesCache = await loadSvcsTask;

            TxtSearchApps.Text = query;
            TxtSearchServices.Text = query;
            FilterInstalledApps();
            FilterServices();

            int appHits = _installedAppsCache.Count(a =>
                a.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                a.Publisher.Contains(query, StringComparison.OrdinalIgnoreCase));
            int svcHits = _servicesCache.Count(s =>
                s.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                s.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase));

            TxtBottomStatus.Text = L.T(
                $"Filtered for '{query}': {appHits} app(s) and {svcHits} Windows service(s) matched.",
                $"លទ្ធផលស្វែងរក '{query}'៖ ឃើញកម្មវិធីចំនួន {appHits} និងសេវាកម្ម Service ចំនួន {svcHits}។");
            return;
        }

        switch (actionId.ToLowerInvariant())
        {
            case "nav:hogs":
                NavDesktop.IsChecked = true;
                RefreshResourceHogs();
                TxtBottomStatus.Text = L.T("Showing Top Memory & CPU Resource Hogs.", "កំពុងបង្ហាញកម្មវិធីដែលប្រើ RAM និង CPU ខ្ពស់បំផុត។");
                break;
            case "nav:security":
                NavSecurity.IsChecked = true;
                TxtBottomStatus.Text = L.T("Opened Security Shield & Startup Quarantine.", "បានបើកផ្នែកការពារសុវត្ថិភាព និង Startup Quarantine។");
                break;
            case "nav:drives":
                NavDesktop.IsChecked = true;
                TxtBottomStatus.Text = L.T("Showing Fixed Drives, SMART Health & CHKDSK Tools.", "កំពុងបង្ហាញស្ថានភាពថាសផ្ទុក SMART និងឧបករណ៍ CHKDSK។");
                break;
            case "nav:ext-top":
                NavSecurity.IsChecked = true;
                var topExt = _lastCyberReport?.BrowserExtensions.FirstOrDefault(e => e.IsHighRisk)
                             ?? _lastCyberReport?.BrowserExtensions.FirstOrDefault();
                if (topExt != null)
                {
                    SetClipboardTextSafe(topExt.ManageUrl);
                    CyberSecurityEngine.TryLaunchBrowserExtensionManager(topExt, out string msg);
                    TxtBottomStatus.Text = msg;
                }
                break;
            case "nav:persistence":
                try
                {
                    string startupDir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                    if (Directory.Exists(startupDir))
                        Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = $"\"{startupDir}\"", UseShellExecute = true });
                    Process.Start(new ProcessStartInfo { FileName = "taskschd.msc", UseShellExecute = true });
                    TxtBottomStatus.Text = L.T("Opened User Startup Folder & Windows Task Scheduler.", "បានបើកថត Startup Folder និង Task Scheduler ដើម្បីពិនិត្យផ្ទាល់។");
                }
                catch { }
                break;
            case "nav:activation":
                try { Process.Start(new ProcessStartInfo { FileName = "ms-settings:activation", UseShellExecute = true }); } catch { }
                break;
            case "nav:windowsupdate":
                try { Process.Start(new ProcessStartInfo { FileName = "ms-settings:windowsupdate", UseShellExecute = true }); } catch { }
                break;
        }
    }

    private async void BtnExecuteFixTag_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || sender is not FrameworkElement el || el.Tag is not string actionId || string.IsNullOrWhiteSpace(actionId))
            return;

        if (actionId.StartsWith("nav:", StringComparison.OrdinalIgnoreCase))
        {
            await HandleDiagnosticNavigationAsync(actionId);
            return;
        }

        if (actionId.Equals("winget-check", StringComparison.OrdinalIgnoreCase))
        {
            NavSoftware.IsChecked = true;
            await ScanOutdatedAppsUIAsync();
            return;
        }

        FixAction? action = RepairEngine.FindById(actionId);
        if (action == null) return;

        if (action.RiskLevel != FixRiskLevel.ReadOnly)
        {
            string title = L.Current == AppLanguage.Kh ? action.TitleKh : action.TitleEn;
            string sym = L.Current == AppLanguage.Kh ? action.SymptomKh : action.SymptomEn;
            string desc = L.Current == AppLanguage.Kh ? action.DescriptionKh : action.DescriptionEn;
            string fullExplanation = !string.IsNullOrWhiteSpace(sym)
                ? $"{L.T("🎯 Target Problem / Symptom:", "🎯 បញ្ហាដែលត្រូវដោះស្រាយ៖")}\n{sym}\n\n{L.T("⚡ What This Fix Does:", "⚡ មុខងារនេះធ្វើដើម្បីអ្វី៖")}\n{desc}"
                : desc;

            string safety = L.Current == AppLanguage.Kh ? action.SafetyGuaranteeKh : action.SafetyGuaranteeEn;
            if (action.RequiresAdmin && !CommandRunner.IsAdministrator())
            {
                safety += "\n" + L.T("Windows will ask UAC once and ITS will stay open.", "Windows នឹងសួរ UAC ម្តង ហើយកម្មវិធី ITS នៅបើកដដែល (មិនបិទទេ)។");
            }

            bool confirm = ItsDialog.Confirm(
                this,
                title,
                L.T("ITS — Match Problem & Confirm Safe Fix", "ITS — ផ្ទៀងផ្ទាត់បញ្ហា & បញ្ជាក់ការជួសជុលដោយសុវត្ថិភាព"),
                fullExplanation,
                safety,
                action.RequiresAdmin ? "🛡️" : "⚡");

            if (!confirm) return;
        }

        SetBusy(true, L.T($"Executing: {action.TitleEn}...", $"កំពុងដំណើរការ៖ {action.TitleKh}..."));
        try
        {
            ActionExecutionResult res = await RepairEngine.ExecuteAsync(actionId);
            string summary = L.Current == AppLanguage.Kh ? res.SummaryKh : res.SummaryEn;
            AppendConsole($"[FIX: {action.Id}] {(res.Success ? "OK" : "NOTICE")} - {res.SummaryEn}");
            if (!string.IsNullOrWhiteSpace(res.OutputLog))
                AppendConsole(res.OutputLog);

            ItsDialog.Info(
                this,
                L.Current == AppLanguage.Kh ? action.TitleKh : action.TitleEn,
                summary,
                res.Success,
                res.OutputLog);

            if (action.RiskLevel != FixRiskLevel.ReadOnly && res.Success)
            {
                SetBusy(false, summary);
                await RunAutoDiagnoseAsync();
                await RunCyberAuditUIAsync(silent: true);
            }
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    // === NETWORK ADMIN HANDLERS ===

    private void UpdateSpeedServerDefaultBadge()
    {
        if (TxtSpeedServerBadge == null) return;
        bool isGlobal = CmbSpeedMode?.SelectedIndex == 1;
        TxtSpeedServerBadge.Text = isGlobal
            ? L.T("Server: Global CDN (8x TCP)", "ម៉ាស៊ីនតេស្ត៖ អន្តរជាតិ CDN (8x TCP)")
            : L.T("Server: Auto Local MPTC/Ookla", "ម៉ាស៊ីនតេស្ត៖ ក្នុងស្រុកស្វ័យប្រវត្តិ (8x TCP)");
    }

    private async void BtnRunSpeedTest_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        SpeedTestMode mode = CmbSpeedMode.SelectedIndex == 1
            ? SpeedTestMode.InternationalCloudflare
            : SpeedTestMode.AutoLocalOokla;

        SetBusy(true, L.T("Selecting fastest Multi-Stream server & testing speed...", "កំពុងរក Server លឿនបំផុត និងវាស់ល្បឿនអ៊ីនធឺណិត..."));
        TxtSpeedDown.Text = "0.0 Mbps";
        TxtSpeedUp.Text = "...";
        TxtSpeedPing.Text = "...";
        TxtSpeedServerBadge.Text = L.T("Probing fastest server...", "កំពុងជ្រើសរើស Server...");

        try
        {
            Progress<string> prog = new(msg =>
            {
                TxtSpeedStatus.Text = msg;
                TxtProgressStatus.Text = msg;
            });

            SpeedTestResult res = await SpeedTestService.RunAsync(
                prog,
                mode: mode,
                onLiveSpeed: (phase, mbps) =>
                {
                    Dispatcher.BeginInvoke(() =>
                    {
                        if (phase == "down")
                            TxtSpeedDown.Text = $"{mbps:F1} Mbps";
                        else if (phase == "up")
                            TxtSpeedUp.Text = $"{mbps:F1} Mbps";
                    });
                });

            if (res.Success)
            {
                _lastSpeedServerName = res.ServerName;
                TxtSpeedServerBadge.Text = $"{L.T("Server", "ម៉ាស៊ីនតេស្ត")}: {res.ServerName}";
                TxtSpeedDown.Text = $"{res.DownloadMbps:F2} Mbps";
                TxtSpeedUp.Text = $"{res.UploadMbps:F2} Mbps";
                TxtSpeedPing.Text = $"{res.PingMs} ms / {res.JitterMs} ms";
                TxtSpeedIp.Text = res.PublicIp;
                TxtSpeedIsp.Text = string.IsNullOrWhiteSpace(res.Location) || res.Location == "-"
                    ? res.Isp
                    : $"{res.Isp} ({res.Location})";
                TxtSpeedStatus.Text = L.T(
                    $"✔ Completed via {res.ServerName} ({res.StreamsUsed}-Stream TCP Trimmed Mean).",
                    $"✔ វាស់ល្បឿនរួចរាល់តាមរយៈ {res.ServerName} ({res.StreamsUsed}-Stream TCP ស្តង់ដារ Speedtest/MPTC)!");
                AppendConsole($"[SPEEDTEST] Server={res.ServerName} | Down={res.DownloadMbps:F2} Mbps | Up={res.UploadMbps:F2} Mbps | Ping={res.PingMs} ms (Jitter={res.JitterMs} ms) | IP={res.PublicIp} ({res.Isp})");
            }
            else
            {
                UpdateSpeedServerDefaultBadge();
                TxtSpeedDown.Text = "Offline";
                TxtSpeedUp.Text = "--";
                TxtSpeedPing.Text = "Failed";
                TxtSpeedStatus.Text = res.Error;
                AppendConsole($"[SPEEDTEST] Failed: {res.Error}");
            }
        }
        finally
        {
            SetBusy(false, TxtSpeedStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private async void BtnPingTest_Click(object sender, RoutedEventArgs e)
    {
        string host = TxtPingHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(host)) return;
        TxtPingResult.Text = L.T("Testing...", "កំពុងតេស្ត...");
        try
        {
            using Ping p = new();
            var reply = await p.SendPingAsync(host, 2000);
            if (reply.Status == IPStatus.Success)
            {
                TxtPingResult.Text = $"OK ({reply.RoundtripTime} ms, IP: {reply.Address})";
                return;
            }

            try
            {
                using System.Net.Sockets.TcpClient tcp = new();
                var sw = Stopwatch.StartNew();
                var connectTask = tcp.ConnectAsync(host, 443);
                if (await Task.WhenAny(connectTask, Task.Delay(2000)) == connectTask && tcp.Connected)
                {
                    sw.Stop();
                    TxtPingResult.Text = $"ICMP {reply.Status}, TCP:443 OK ({sw.ElapsedMilliseconds} ms)";
                    return;
                }
            }
            catch { }

            TxtPingResult.Text = $"Failed: {reply.Status}";
        }
        catch (Exception ex)
        {
            TxtPingResult.Text = $"Error: {ex.Message}";
        }
    }

    private async void BtnTraceRoute_Click(object sender, RoutedEventArgs e)
    {
        string host = TxtPingHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(host) || _isBusy) return;
        SetBusy(true, L.T($"Tracing route to {host}...", $"កំពុងតាមដានផ្លូវទៅ {host}..."));
        try
        {
            TxtNetAdminOutput.Text = await NetworkAdminEngine.RunTraceRouteAsync(host);
        }
        finally
        {
            SetBusy(false, L.T("Traceroute complete.", "Traceroute រួចរាល់។"));
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private async void BtnDnsLookup_Click(object sender, RoutedEventArgs e)
    {
        string host = TxtPingHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(host)) return;
        string recType = (CmbDnsType.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "A";
        TxtNetAdminOutput.Text = L.T($"Resolving {host} ({recType})...", $"កំពុងពិនិត្យ DNS សម្រាប់ {host} ({recType})...");
        TxtNetAdminOutput.Text = await NetworkAdminEngine.RunDnsLookupAsync(host, recType);
    }

    private async void BtnPortScan_Click(object sender, RoutedEventArgs e)
    {
        string host = TxtPingHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(host) || _isBusy) return;
        int[] common = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 1433, 3306, 3389, 5432, 5900, 7070, 8000, 8080, 8443, 9000, 37777];
        SetBusy(true, L.T($"Scanning {common.Length} common TCP ports on {host}...", $"កំពុងស្កេន {common.Length} Port សំខាន់ៗលើ {host}..."));
        try
        {
            TxtNetAdminOutput.Text = await NetworkAdminEngine.ScanTargetPortsAsync(host, common);
        }
        finally
        {
            SetBusy(false, L.T("Port scan complete.", "ស្កេន Port រួចរាល់។"));
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private async void BtnShowRoutes_Click(object sender, RoutedEventArgs e)
    {
        TxtNetAdminOutput.Text = L.T("Loading IPv4 Route Table...", "កំពុងទាញតារាងផ្លូវបណ្តាញ IPv4 Route Table...");
        var (_, output) = await CommandRunner.RunProcessAsync("route.exe", "print -4", 10000);
        TxtNetAdminOutput.Text = output;
    }

    private async void BtnScanLan_Click(object sender, RoutedEventArgs e)
    {
        string prefix = TxtLanSubnet.Text.Trim();
        if (string.IsNullOrWhiteSpace(prefix) || _isBusy) return;
        SetBusy(true, L.T($"Scanning LAN {prefix}.1-254...", $"កំពុងស្កេន LAN {prefix}.1-254..."));
        try
        {
            Progress<string> prog = new(msg => TxtProgressStatus.Text = msg);
            _lastLanDevices = await NetworkAdminEngine.ScanLanDevicesAsync(prefix, prog);
            RenderLanDevices();
            TxtBottomStatus.Text = L.T($"Found {_lastLanDevices.Count} active LAN device(s).", $"រកឃើញឧបករណ៍ក្នុង LAN ចំនួន {_lastLanDevices.Count}។");
            AppendConsole($"[LAN-SCAN] {prefix}.0/24 -> {_lastLanDevices.Count} devices found.");
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private void RenderLanDevices()
    {
        BdEmptyLan.Visibility = _lastLanDevices.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        BdLanTableHeader.Visibility = _lastLanDevices.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        string scanBtn = L.T("🔍 Ports", "🔍 ស្កេន Port");
        LanDevicesListControl.ItemsSource = _lastLanDevices.Select(d =>
        {
            string pingTag = d.IsLocalPc
                ? "<1ms"
                : d.LatencyMs > 0
                    ? $"{d.LatencyMs}ms"
                    : "ARP L2";
            return new
            {
                d.IpAddress,
                d.Hostname,
                d.MacAddress,
                d.Vendor,
                PortsText = $"{L.T("Ports", "Port បើក")}: {d.OpenPorts} ({pingTag})",
                ScanBtnLabel = scanBtn
            };
        }).ToList();
    }

    // === SOFTWARE & TOOLS HANDLERS (INTERACTIVE OUTDATED APP UPDATER + 1-CLICK WINGET DEPLOYER) ===

    private async void BtnScanOutdatedApps_Click(object sender, RoutedEventArgs e)
    {
        if (NavSoftware.IsChecked != true)
            NavSoftware.IsChecked = true;
        await ScanOutdatedAppsUIAsync();
    }

    private async Task ScanOutdatedAppsUIAsync()
    {
        if (_isBusy) return;
        SetBusy(true, L.T(
            "Scanning installed software for available updates via Microsoft Winget...",
            "កំពុងស្កេនរកកម្មវិធីលើម៉ាស៊ីនដែលមិនទាន់បាន Update កំណែថ្មី..."));
        try
        {
            _outdatedAppsCache = await RepairEngine.ScanOutdatedWingetAppsAsync();
            _hasScannedOutdatedApps = true;
            RenderOutdatedApps();
            AppendConsole($"[APP-UPDATE-SCAN] Found {_outdatedAppsCache.Count} outdated application(s).");
            TxtBottomStatus.Text = _outdatedAppsCache.Count > 0
                ? L.T(
                    $"Found {_outdatedAppsCache.Count} outdated app(s) — click Update one-by-one or Update All!",
                    $"រកឃើញកម្មវិធីត្រូវ Update ចំនួន {_outdatedAppsCache.Count} — អាចចុច Update ម្តងមួយៗ ឬចុច Update ទាំងអស់!")
                : L.T(
                    "✔ All installed applications are up to date!",
                    "✔ កម្មវិធីទាំងអស់លើម៉ាស៊ីនគឺជាកំណែថ្មីចុងក្រោយរួចរាល់!");
        }
        catch (Exception ex)
        {
            AppendConsole($"[APP-UPDATE-ERROR] {ex.Message}");
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private void RenderOutdatedApps()
    {
        if (OutdatedAppsListControl == null) return;

        int count = _outdatedAppsCache.Count;
        TxtUpdaterCount.Text = _hasScannedOutdatedApps
            ? L.T($"({count} update(s) available)", $"({count} កម្មវិធីត្រូវ Update)")
            : "";

        BtnUpdateAllApps.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
        BtnUpdateAllApps.Content = L.T($"⚡ Update All ({count})", $"⚡ Update ទាំងអស់ ({count})");

        BdOutdatedTableHeader.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;

        if (count == 0)
        {
            BdEmptyOutdated.Visibility = Visibility.Visible;
            if (_hasScannedOutdatedApps)
            {
                BdEmptyOutdated.BorderBrush = BrushHex("#10B981");
                TxtEmptyOutdated.Foreground = AccentGoodText;
                TxtEmptyOutdated.Text = L.T(
                    "✔ All installed applications checked via Winget are completely up to date!",
                    "✔ ល្អប្រសើរ! កម្មវិធីទាំងអស់លើម៉ាស៊ីនគឺជាជំនាន់ថ្មីចុងក្រោយរួចរាល់!");
            }
            else
            {
                BdEmptyOutdated.BorderBrush = (Brush)FindResource("BorderSubtleBrush");
                TxtEmptyOutdated.Foreground = (Brush)FindResource("TextSecondaryBrush");
                TxtEmptyOutdated.Text = L.T(
                    "Click '🔍 Check App Updates' to scan for outdated applications on this PC, then update them one-by-one or click '⚡ Update All'.",
                    "ចុចប៊ូតុង '🔍 ពិនិត្យកម្មវិធីត្រូវ Update' ដើម្បីឆែកមើលកម្មវិធីដែលនៅប្រើជំនាន់ចាស់ រួចអាចចុច '⬆ Update' ម្តងមួយៗ ឬចុច '⚡ Update ទាំងអស់' តែម្តង។");
            }
            OutdatedAppsListControl.ItemsSource = null;
            return;
        }

        BdEmptyOutdated.Visibility = Visibility.Collapsed;
        string updBtnLbl = L.T("⬆ Update", "⬆ Update");
        OutdatedAppsListControl.ItemsSource = _outdatedAppsCache.Select(a => new
        {
            SourceApp = a,
            a.Name,
            a.PackageId,
            VersionTransition = $"{a.CurrentVersion}  ➜  {a.AvailableVersion}",
            UpdateBtnLabel = updBtnLbl
        }).ToList();
    }

    private async void BtnUpdateSingleApp_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || sender is not FrameworkElement el || el.Tag is not OutdatedAppInfo app)
            return;

        bool confirm = ItsDialog.Confirm(
            this,
            L.T($"Update: {app.Name}", $"Update កម្មវិធី៖ {app.Name}"),
            $"{app.CurrentVersion}  ➜  {app.AvailableVersion}",
            L.T(
                $"🎯 Problem: '{app.Name}' is running an older version ({app.CurrentVersion}).\n\n⚡ Action: Download and install official update {app.AvailableVersion} ({app.PackageId}) via Microsoft Winget?",
                $"🎯 បញ្ហា៖ កម្មវិធី '{app.Name}' កំពុងប្រើកំណែចាស់ ({app.CurrentVersion})។\n\n⚡ ធ្វើដើម្បីអ្វី៖ ទាញយក និង Update ទៅជំនាន់ថ្មីផ្លូវការ {app.AvailableVersion} ({app.PackageId}) ដោយស្វ័យប្រវត្តិ?"),
            L.T("100% official vendor update — user data, settings & documents stay intact.", "ជាកញ្ចប់ Update ផ្លូវការ 100% — ទិន្នន័យការងារ និងការកំណត់ក្នុងកម្មវិធីនៅរក្សាដដែល។"),
            "⬆");

        if (!confirm) return;

        SetBusy(true, L.T(
            $"Updating {app.Name} ({app.CurrentVersion} -> {app.AvailableVersion})...",
            $"កំពុង Update កម្មវិធី {app.Name} ({app.CurrentVersion} -> {app.AvailableVersion})..."));
        try
        {
            var res = await RepairEngine.UpgradeWingetPackageAsync(app.PackageId, app.Name);
            string msg = L.Current == AppLanguage.Kh ? res.SummaryKh : res.SummaryEn;
            AppendConsole($"[APP-UPDATE: {app.PackageId}] {(res.Success ? "OK" : "NOTICE")} - {res.SummaryEn}");
            if (!string.IsNullOrWhiteSpace(res.OutputLog))
                AppendConsole(res.OutputLog);

            if (res.Success)
            {
                _outdatedAppsCache.RemoveAll(x => x.PackageId.Equals(app.PackageId, StringComparison.OrdinalIgnoreCase));
                RenderOutdatedApps();
                if (_installedAppsCache.Count > 0)
                    await LoadInstalledAppsAsync();
            }

            ItsDialog.Info(this, app.Name, msg, res.Success, res.OutputLog);
            TxtBottomStatus.Text = msg;
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private async void BtnUpdateAllApps_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _outdatedAppsCache.Count == 0) return;

        var queue = _outdatedAppsCache
            .Where(a => !a.PackageId.Equals("ITS.PRO", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (queue.Count == 0) return;

        string sample = string.Join("\n• ", queue.Take(8).Select(a => $"{a.Name} ({a.CurrentVersion} ➜ {a.AvailableVersion})"));
        if (queue.Count > 8)
            sample += $"\n• ... (+{queue.Count - 8} more)";

        bool confirm = ItsDialog.Confirm(
            this,
            L.T($"Update All {queue.Count} Outdated Apps", $"Update កម្មវិធីទាំងអស់ ({queue.Count} កម្មវិធី)"),
            L.T("Batch Official Microsoft Winget Updater", "ប្រព័ន្ធ Update កម្មវិធីផ្លូវការស្វ័យប្រវត្តិទាំងអស់"),
            L.T(
                $"Update all {queue.Count} outdated application(s) sequentially?\n\n• {sample}",
                $"តើអ្នកចង់ Update កម្មវិធីចាស់ៗទាំង {queue.Count} ទៅកាន់ជំនាន់ថ្មីចុងក្រោយដោយស្វ័យប្រវត្តិមែនទេ?\n\n• {sample}"),
            L.T(
                "Each updated app disappears from the list live as it finishes; user files & app settings remain intact.",
                "កម្មវិធីនីមួយៗនឹងដកចេញពីបញ្ជីផ្ទាល់ភ្លាមៗពេល Update ចប់ ហើយទិន្នន័យការងារទាំងអស់នៅរក្សាដដែល។"),
            "⚡");

        if (!confirm) return;

        int okCount = 0;
        int skipCount = 0;
        List<string> skippedNames = [];

        SetBusy(true, L.T($"Updating {queue.Count} applications...", $"កំពុងចាប់ផ្តើម Update កម្មវិធីទាំង {queue.Count}..."));
        try
        {
            for (int i = 0; i < queue.Count; i++)
            {
                var app = queue[i];
                string stepMsg = L.T(
                    $"[{i + 1}/{queue.Count}] Updating {app.Name} ({app.CurrentVersion} ➜ {app.AvailableVersion})...",
                    $"[{i + 1}/{queue.Count}] កំពុង Update {app.Name} ({app.CurrentVersion} ➜ {app.AvailableVersion})...");
                TxtProgressStatus.Text = stepMsg;
                TxtBottomStatus.Text = stepMsg;

                var res = await RepairEngine.UpgradeWingetPackageAsync(app.PackageId, app.Name);
                AppendConsole($"[UPDATE-ALL {i + 1}/{queue.Count}: {app.PackageId}] {(res.Success ? "OK" : "SKIP")} - {res.SummaryEn}");

                if (res.Success)
                {
                    okCount++;
                    _outdatedAppsCache.RemoveAll(x => x.PackageId.Equals(app.PackageId, StringComparison.OrdinalIgnoreCase));
                    RenderOutdatedApps();
                }
                else
                {
                    skipCount++;
                    skippedNames.Add(app.Name);
                }
            }

            if (_installedAppsCache.Count > 0)
                await LoadInstalledAppsAsync();

            string finalSummary = skipCount == 0
                ? L.T(
                    $"✔ Successfully updated all {okCount} application(s) to their latest versions!",
                    $"✔ បាន Update កម្មវិធីទាំង {okCount} ទៅជំនាន់ថ្មីចុងក្រោយដោយជោគជ័យ ១០០%!")
                : L.T(
                    $"Updated {okCount} app(s) cleanly. {skipCount} currently-open app(s) were skipped ({string.Join(", ", skippedNames.Take(5))}) — close them and click Update.",
                    $"បាន Update ជោគជ័យ {okCount} កម្មវិធី! (នៅសល់ {skipCount} កម្មវិធីដែលកំពុងបើកដំណើរការ៖ {string.Join(", ", skippedNames.Take(5))} — សូមបិទវាសិនរួចចុច Update)។");

            TxtBottomStatus.Text = finalSummary;
            ItsDialog.Info(
                this,
                L.T("Software Update Summary", "លទ្ធផល Update កម្មវិធី"),
                finalSummary,
                isSuccess: okCount > 0 || skipCount == 0);
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private void BtnLaunchTool_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not string cmd) return;
        try
        {
            var parts = cmd.Split(' ', 2);
            Process.Start(new ProcessStartInfo
            {
                FileName = parts[0],
                Arguments = parts.Length > 1 ? parts[1] : "",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ItsDialog.Info(this, "ITS", ex.Message, isSuccess: false);
        }
    }

    private async void BtnInstallWingetApp_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || sender is not FrameworkElement el || el.Tag is not string spec) return;
        string[] parts = spec.Split('|', 2);
        string pkgId = parts[0].Trim();
        string appName = parts.Length > 1 ? parts[1].Trim() : pkgId;

        bool confirm = ItsDialog.Confirm(
            this,
            L.T($"Install {appName}", $"ដំឡើងកម្មវិធី {appName}"),
            L.T("Official Microsoft Winget Repository", "ប្រភពផ្លូវការ Microsoft Winget"),
            L.T(
                $"Download and install genuine '{appName}' ({pkgId}) silently via Microsoft Winget?",
                $"តើអ្នកចង់ទាញយក និងដំឡើងកម្មវិធីផ្លូវការ '{appName}' ({pkgId}) ដោយស្វ័យប្រវត្តិមែនទេ?"),
            L.T("100% official vendor package — zero adware or bundled junk.", "កញ្ចប់កម្មវិធីផ្លូវការសុទ្ធ 100% គ្មានមេរោគ ឬកម្មវិធីផ្សាយពាណិជ្ជកម្មបង្កប់ឡើយ។"),
            "🚀");

        if (!confirm) return;

        SetBusy(true, L.T($"Installing {appName} via Winget...", $"កំពុងទាញយក និងដំឡើង {appName}..."));
        try
        {
            var res = await RepairEngine.InstallWingetPackageAsync(pkgId, appName);
            string msg = L.Current == AppLanguage.Kh ? res.SummaryKh : res.SummaryEn;
            AppendConsole($"[WINGET: {pkgId}] {(res.Success ? "OK" : "NOTICE")} - {res.SummaryEn}");
            if (!string.IsNullOrWhiteSpace(res.OutputLog))
                AppendConsole(res.OutputLog);

            ItsDialog.Info(this, appName, msg, res.Success, res.OutputLog);
            if (_installedAppsCache.Count > 0)
                await LoadInstalledAppsAsync();
        }
        finally
        {
            SetBusy(false, L.T($"Finished {appName} Winget task.", $"បានបញ្ចប់ប្រតិបត្តិការសម្រាប់ {appName}។"));
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private async void BtnLoadApps_Click(object sender, RoutedEventArgs e) => await LoadInstalledAppsAsync();

    private async Task LoadInstalledAppsAsync()
    {
        _installedAppsCache = await Task.Run(() => DesktopEngineerEngine.GetInstalledSoftware());
        FilterInstalledApps();
    }

    private void TxtSearchApps_TextChanged(object sender, TextChangedEventArgs e) =>
        ScheduleDebouncedSearch(FilterInstalledApps);

    private void FilterInstalledApps()
    {
        if (InstalledAppsListControl == null) return;
        string q = TxtSearchApps?.Text.Trim() ?? "";
        var filtered = string.IsNullOrEmpty(q)
            ? _installedAppsCache
            : _installedAppsCache.Where(a =>
                a.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

        string uninstLbl = L.T("🗑️ Uninstall", "🗑️ លុបចេញ");
        TxtAppsCount.Text = L.T($"({filtered.Count} apps)", $"({filtered.Count} កម្មវិធី)");
        InstalledAppsListControl.ItemsSource = filtered.Select(a => new
        {
            SourceApp = a,
            a.Name,
            a.Version,
            a.Publisher,
            a.InstallDate,
            UninstallLabel = uninstLbl,
            UninstallVis = string.IsNullOrWhiteSpace(a.UninstallString) ? Visibility.Collapsed : Visibility.Visible
        }).ToList();
    }

    private async void BtnUninstallApp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not InstalledAppInfo app || string.IsNullOrWhiteSpace(app.UninstallString))
            return;

        bool confirm = ItsDialog.Confirm(
            this,
            L.T($"Uninstall: {app.Name}", $"លុបកម្មវិធី៖ {app.Name}"),
            L.T("Official Vendor Uninstaller", "កម្មវិធីលុបផ្លូវការរបស់កម្មវិធី"),
            L.T(
                $"Launch the official uninstaller for '{app.Name}' (v{app.Version}, {app.Publisher})?",
                $"តើអ្នកចង់បើកដំណើរការលុបកម្មវិធី '{app.Name}' (ជំនាន់ {app.Version}) មែនទេ?"),
            L.T("ITS will automatically refresh the installed apps list as soon as uninstallation finishes.", "ITS នឹងធ្វើបច្ចុប្បន្នភាពបញ្ជីកម្មវិធីដោយស្វ័យប្រវត្តិភ្លាមៗបន្ទាប់ពីលុបរួច។"),
            "🗑️");

        if (!confirm) return;

        try
        {
            string rawCmd = app.UninstallString.Trim();
            Process? proc = Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c {rawCmd}",
                UseShellExecute = false,
                CreateNoWindow = true
            });

            AppendConsole($"[UNINSTALL] Launched uninstaller for '{app.Name}': {rawCmd}");
            TxtBottomStatus.Text = L.T(
                $"Launched uninstaller for '{app.Name}' — follow its prompt; list will auto-update!",
                $"បានបើកផ្ទាំងលុប '{app.Name}' — ក្រោយពេលលុបចប់ បញ្ជីនឹងធ្វើបច្ចុប្បន្នភាពដោយស្វ័យប្រវត្តិ!");

            if (proc != null)
            {
                await Task.Run(() =>
                {
                    try { proc.WaitForExit(180000); } catch { }
                    finally { proc.Dispose(); }
                });
                await Task.Delay(700);
                await LoadInstalledAppsAsync();
                TxtBottomStatus.Text = L.T(
                    $"✔ Synced installed applications list after '{app.Name}' uninstaller exited.",
                    $"✔ បានធ្វើបច្ចុប្បន្នភាពបញ្ជីកម្មវិធីដោយស្វ័យប្រវត្តិរួចរាល់!");
            }
        }
        catch (Exception ex)
        {
            ItsDialog.Info(this, "ITS", ex.Message, isSuccess: false);
        }
    }

    private void BtnExportApps_Click(object sender, RoutedEventArgs e)
    {
        if (_installedAppsCache.Count == 0) return;
        Directory.CreateDirectory(SafetyGuard.ReportsRoot);
        string csvPath = Path.Combine(SafetyGuard.ReportsRoot, $"Installed_Apps_{Environment.MachineName}_{DateTime.Now:yyyyMMdd_HHmmss}.csv");
        StringBuilder sb = new();
        sb.AppendLine("Name,Version,Publisher,InstallDate,Scope");
        foreach (var a in _installedAppsCache)
            sb.AppendLine($"\"{a.Name.Replace("\"", "\"\"")}\",\"{a.Version}\",\"{a.Publisher.Replace("\"", "\"\"")}\",\"{a.InstallDate}\",\"{a.Source}\"");
        File.WriteAllText(csvPath, sb.ToString(), Encoding.UTF8);
        Process.Start(new ProcessStartInfo { FileName = csvPath, UseShellExecute = true });
    }

    private async void BtnLoadServices_Click(object sender, RoutedEventArgs e)
    {
        _servicesCache = await DesktopEngineerEngine.GetWindowsServicesAsync();
        _lastServicesSig = string.Join(";", _servicesCache.Select(s => $"{s.Name}:{s.Status}:{s.StartType}"));
        FilterServices();
    }

    private void TxtSearchServices_TextChanged(object sender, TextChangedEventArgs e) =>
        ScheduleDebouncedSearch(FilterServices);

    private void FilterServices()
    {
        if (ServicesListControl == null) return;
        string q = TxtSearchServices?.Text.Trim() ?? "";
        var filtered = string.IsNullOrEmpty(q)
            ? _servicesCache
            : _servicesCache.Where(s =>
                s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.Status.Equals(q, StringComparison.OrdinalIgnoreCase)).ToList();

        if (TxtServicesCount != null)
        {
            int runningCount = filtered.Count(s => s.Status.Equals("Running", StringComparison.OrdinalIgnoreCase));
            TxtServicesCount.Text = L.T(
                $"({filtered.Count} services • {runningCount} running)",
                $"({filtered.Count} សេវាកម្ម • កំពុងដំណើរការ {runningCount})");
        }

        string startLbl = L.T("▶ Start", "▶ បើក");
        string stopLbl = L.T("⏹ Stop", "⏹ បិទ");

        ServicesListControl.ItemsSource = filtered.Select(s =>
        {
            bool isRunning = s.Status.Equals("Running", StringComparison.OrdinalIgnoreCase);
            bool isProtected = DesktopEngineerEngine.IsProtectedCoreService(s.Name);
            return new
            {
                SourceService = s,
                s.Name,
                s.DisplayName,
                s.StartType,
                StatusLabel = isRunning ? L.T("Running", "ដំណើរការ") : L.T(s.Status, s.Status == "Stopped" ? "បានបិទ" : s.Status),
                StatusBrush = isRunning ? AccentGoodText : BrushHex("#64748B"),
                ControlLabel = isRunning ? stopLbl : startLbl,
                ControlVis = (isRunning && isProtected) ? Visibility.Collapsed : Visibility.Visible
            };
        }).ToList();
    }

    private async void BtnToggleService_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy || sender is not FrameworkElement el || el.Tag is not ServiceStatusInfo svc)
            return;

        bool isRunning = svc.Status.Equals("Running", StringComparison.OrdinalIgnoreCase);
        bool wantStart = !isRunning;

        if (!wantStart)
        {
            bool ok = ItsDialog.Confirm(
                this,
                L.T($"Stop Service: {svc.Name}", $"បិទសេវាកម្ម៖ {svc.Name}"),
                svc.DisplayName,
                L.T(
                    $"Stop running Windows service '{svc.DisplayName}' ({svc.Name})?",
                    $"តើអ្នកចង់បញ្ឈប់សេវាកម្ម '{svc.DisplayName}' ({svc.Name}) មែនទេ?"),
                L.T("Core OS security & RPC services are protected automatically.", "សេវាកម្មស្នូលរបស់ Windows ត្រូវបានការពារមិនឱ្យប៉ះពាល់ឡើយ។"),
                "⏹");
            if (!ok) return;
        }

        SetBusy(true, wantStart
            ? L.T($"Starting service '{svc.Name}'...", $"កំពុងបើកដំណើរការសេវាកម្ម '{svc.Name}'...")
            : L.T($"Stopping service '{svc.Name}'...", $"កំពុងបិទសេវាកម្ម '{svc.Name}'..."));
        try
        {
            var (success, msg) = await DesktopEngineerEngine.ControlWindowsServiceAsync(svc.Name, wantStart);
            AppendConsole($"[SERVICE] {(wantStart ? "START" : "STOP")} {svc.Name} -> {(success ? "OK" : "FAIL")} | {msg}");
            _servicesCache = await Task.Run(() => DesktopEngineerEngine.GetWindowsServicesNative());
            _lastServicesSig = string.Join(";", _servicesCache.Select(s => $"{s.Name}:{s.Status}:{s.StartType}"));
            FilterServices();
            TxtBottomStatus.Text = msg;
            if (!success)
                ItsDialog.Info(this, "Windows Services", msg, isSuccess: false);
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }

        await RunSilentLiveSyncAsync("self-heal");
    }

    // === NETWORK BASIC HANDLERS ===

    private void BtnCalcSubnet_Click(object sender, RoutedEventArgs e) => UpdateSubnetCalculation();

    private void OnLiveSubnetInput_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) UpdateSubnetCalculation();
    }

    private void UpdateSubnetCalculation()
    {
        var r = NetworkAdminEngine.CalculateSubnet(TxtCidrInput.Text);
        if (!r.IsValid)
        {
            TxtSubNetAddr.Text = L.T("Invalid", "មិនត្រឹមត្រូវ");
            TxtSubBcast.Text = r.Error;
            return;
        }
        TxtSubNetAddr.Text = r.NetworkAddress;
        TxtSubBcast.Text = $"Broadcast: {r.BroadcastAddress}";
        TxtSubMask.Text = r.SubnetMask;
        TxtSubWildcard.Text = $"Wildcard: {r.WildcardMask}";
        TxtSubRange.Text = $"{r.FirstUsable} - {r.LastUsable}";
        TxtSubHosts.Text = L.T($"{r.UsableHosts:N0} usable hosts ({r.TotalAddresses:N0} total)", $"ម៉ាស៊ីនប្រើបាន {r.UsableHosts:N0} (សរុប {r.TotalAddresses:N0})");
        TxtSubScope.Text = r.IpScope.StartsWith("Private")
            ? L.T(r.IpScope, "IP ផ្ទៃក្នុង (Private)")
            : r.IpScope.StartsWith("Public")
                ? L.T(r.IpScope, "IP សាធារណៈ (Public)")
                : r.IpScope;
        TxtSubBinary.Text = r.BinaryMask;
    }

    private void BtnCopyCliCommand_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement el && el.Tag is string cmd)
        {
            SetClipboardTextSafe(cmd);
            TxtBottomStatus.Text = L.T($"Copied to clipboard: {cmd}", $"បានចម្លងរួចរាល់៖ {cmd}");
        }
    }

    // === CCTV & IP CAMERA 6-TOOL ENGINEERING HANDLERS ===

    private async void BtnScanCctv_Click(object sender, RoutedEventArgs e)
    {
        string prefix = TxtCctvSubnet.Text.Trim();
        if (string.IsNullOrWhiteSpace(prefix) || _isBusy) return;
        SetBusy(true, L.T($"Scanning {prefix}.1-254 for CCTV Cameras & NVRs...", $"កំពុងស្កេនរក IP Camera & NVR ក្នុង {prefix}.1-254..."));
        try
        {
            Progress<string> prog = new(msg => TxtProgressStatus.Text = msg);
            _lastCctvDevices = await CctvEngine.DiscoverCamerasOnSubnetAsync(prefix, prog);
            RenderCctvDevices();
            TxtBottomStatus.Text = L.T($"CCTV Scan found {_lastCctvDevices.Count} camera/NVR device(s).", $"រកឃើញឧបករណ៍ CCTV / NVR ចំនួន {_lastCctvDevices.Count}។");
            AppendConsole($"[CCTV-SCAN] {prefix}.0/24 -> {_lastCctvDevices.Count} camera/NVR device(s).");
        }
        finally
        {
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
        }
    }

    private void RenderCctvDevices()
    {
        BdEmptyCctv.Visibility = _lastCctvDevices.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        BdCctvTableHeader.Visibility = _lastCctvDevices.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        CctvDevicesListControl.ItemsSource = _lastCctvDevices.Select(c => new
        {
            c.IpAddress,
            c.MacAddress,
            c.VendorHint,
            c.OpenCctvPorts,
            c.WebUrl,
            ProbeLabel = L.T("Probe", "តេស្ត"),
            WebLabel = L.T("Open Web", "បើក Web")
        }).ToList();
    }

    private void BtnSelectCctvIp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement el && el.Tag is string ip)
        {
            TxtCctvIp.Text = ip;
            BtnProbeCctv_Click(sender, e);
        }
    }

    private void BtnOpenCctvWeb_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement el && el.Tag is string url && url.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
    }

    private void CmbCctvBrand_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        RefreshCctvBrandPreview();
    }

    private void OnLiveRtspInput_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) RefreshCctvBrandPreview();
    }

    private void OnLiveCctvStorage_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) UpdateCctvStorageCalculation();
    }

    private void OnLiveCctvStorageSelection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) UpdateCctvStorageCalculation();
    }

    private void OnLivePoe_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) UpdatePoeCalculation();
    }

    private void OnLiveLens_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) UpdateLensDoriCalculation();
    }

    private void OnLiveLensSelection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) UpdateLensDoriCalculation();
    }

    private void OnLiveDcPower_Changed(object sender, TextChangedEventArgs e)
    {
        if (IsLoaded) UpdateDcPowerCalculation();
    }

    private void OnLiveDcPowerSelection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) UpdateDcPowerCalculation();
    }

    private void RefreshCctvBrandPreview()
    {
        if (TxtCctvOutput == null || CmbCctvBrand == null) return;
        string ip = TxtCctvIp?.Text.Trim() ?? "192.168.1.64";
        if (!int.TryParse(TxtCctvPort?.Text.Trim(), out int port) || port <= 0) port = 554;
        string brand = (CmbCctvBrand.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Hikvision";
        string user = TxtCctvUser?.Text.Trim() ?? "admin";
        string refInfo = CctvEngine.GetBrandFieldReference(brand);
        string urls = CctvEngine.GenerateRtspUrls(brand, ip, port, user);
        string hdr1 = L.T($"=== {brand} Field Defaults & Discovery Tools ===", $"=== ព័ត៌មាន Default IP & ឧបករណ៍ស្វែងរកសម្រាប់ {brand} ===");
        string hdr2 = L.T($"=== {brand} RTSP & HTTP Snapshot URL Templates ===", $"=== គំរូ Link RTSP & HTTP Snapshot សម្រាប់ {brand} ===");
        TxtCctvOutput.Text = $"{hdr1}\n{refInfo}\n\n{hdr2}\n{urls}";
    }

    private async void BtnProbeCctv_Click(object sender, RoutedEventArgs e)
    {
        string ip = TxtCctvIp.Text.Trim();
        if (string.IsNullOrWhiteSpace(ip)) return;
        if (!int.TryParse(TxtCctvPort.Text.Trim(), out int port) || port <= 0) port = 554;
        string brand = (CmbCctvBrand.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Hikvision";
        string user = TxtCctvUser.Text.Trim();

        TxtCctvOutput.Text = L.T($"Probing {ip} (RTSP:{port})...", $"កំពុងតេស្តកាមេរ៉ា {ip} (RTSP:{port})...");
        string probe = await CctvEngine.ProbeCameraPortsAndRtspAsync(ip, port);
        string refInfo = CctvEngine.GetBrandFieldReference(brand);
        string urls = CctvEngine.GenerateRtspUrls(brand, ip, port, user);
        TxtCctvOutput.Text = $"{probe}\n=== {brand} Field Reference ===\n{refInfo}\n\n=== {brand} RTSP & Snapshot URLs ===\n{urls}";
    }

    private void BtnCopyRtsp_Click(object sender, RoutedEventArgs e)
    {
        string ip = TxtCctvIp.Text.Trim();
        if (!int.TryParse(TxtCctvPort.Text.Trim(), out int port) || port <= 0) port = 554;
        string brand = (CmbCctvBrand.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Hikvision";
        string urls = CctvEngine.GenerateRtspUrls(brand, ip, port, TxtCctvUser.Text.Trim());
        SetClipboardTextSafe(urls);
        TxtBottomStatus.Text = L.T($"Copied {brand} RTSP URL templates!", $"បានចម្លង RTSP URL សម្រាប់ {brand} រួចរាល់!");
    }

    private void BtnCopyCctvStorage_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtCctvCalcOut.Text))
        {
            SetClipboardTextSafe(TxtCctvCalcOut.Text);
            TxtBottomStatus.Text = L.T("Copied CCTV storage & RAID calculation!", "បានចម្លងលទ្ធផលគណនា Hard Disk CCTV រួចរាល់!");
        }
    }

    private void BtnCopyPoe_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtPoeOut.Text))
        {
            SetClipboardTextSafe(TxtPoeOut.Text);
            TxtBottomStatus.Text = L.T("Copied PoE / Hi-PoE switch budget calculation!", "បានចម្លងលទ្ធផលគណនាថាមពល PoE Switch រួចរាល់!");
        }
    }

    private void BtnCopyLens_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtLensOut.Text))
        {
            SetClipboardTextSafe(TxtLensOut.Text);
            TxtBottomStatus.Text = L.T("Copied Lens FoV & DORI calculation!", "បានចម្លងលទ្ធផលគណនា Lens & ចម្ងាយ DORI រួចរាល់!");
        }
    }

    private void BtnCopyDcPower_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtDcPowerOut.Text))
        {
            SetClipboardTextSafe(TxtDcPowerOut.Text);
            TxtBottomStatus.Text = L.T("Copied 12V PSU, voltage drop & UPS runtime calculation!", "បានចម្លងលទ្ធផលគណនាភ្លើង 12V & ម៉ោង UPS រួចរាល់!");
        }
    }

    private void BtnCopyBsod_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtBsodBox.Text))
        {
            SetClipboardTextSafe(TxtBsodBox.Text);
            TxtBottomStatus.Text = L.T("Copied BSOD Crash Analyzer log!", "បានចម្លងកំណត់ត្រាវិភាគអេក្រង់ខៀវ (BSOD) រួចរាល់!");
        }
    }

    private void BtnCopyEvents_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtEventsBox.Text))
        {
            SetClipboardTextSafe(TxtEventsBox.Text);
            TxtBottomStatus.Text = L.T("Copied Windows Event Errors (24h) log!", "បានចម្លងកំណត់ត្រាកំហុស Windows Events រួចរាល់!");
        }
    }

    private void BtnCopyNetOutput_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtNetAdminOutput.Text))
        {
            SetClipboardTextSafe(TxtNetAdminOutput.Text);
            TxtBottomStatus.Text = L.T("Copied Network Admin diagnostic output!", "បានចម្លងលទ្ធផលពិនិត្យបណ្តាញ Network រួចរាល់!");
        }
    }

    private void BtnCopyConsoleLog_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(TxtConsoleLog.Text))
        {
            SetClipboardTextSafe(TxtConsoleLog.Text);
            TxtBottomStatus.Text = L.T("Copied live activity & audit log!", "បានចម្លងកំណត់ត្រាសកម្មភាពទាំងអស់រួចរាល់!");
        }
    }

    private void TxtPingHost_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            BtnPingTest_Click(sender, e);
        }
    }

    private void TxtLanSubnet_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            BtnScanLan_Click(sender, e);
        }
    }

    private void TxtCctvSubnet_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            BtnScanCctv_Click(sender, e);
        }
    }

    private void TxtCctvIp_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            BtnProbeCctv_Click(sender, e);
        }
    }

    private void TxtSuspectFilePath_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            BtnVerifySuspectFile_Click(sender, e);
        }
    }

    private void BtnCalcCctvStorage_Click(object sender, RoutedEventArgs e) => UpdateCctvStorageCalculation();

    private void UpdateCctvStorageCalculation()
    {
        if (TxtCctvCalcOut == null) return;
        int cams = int.TryParse(TxtCamCount.Text, out int c) ? Math.Max(1, c) : 8;
        string res = (CmbCamRes.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "1080p (2MP)";
        string codec = (CmbCamCodec.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "H.265";
        int fps = int.TryParse(TxtCamFps.Text, out int f) ? f : 25;
        int days = int.TryParse(TxtCamDays.Text, out int d) ? d : 30;
        int duty = int.TryParse(TxtCamDuty.Text, out int du) ? du : 100;
        string raid = (CmbCamRaid?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Single / JBOD";

        var r = CctvEngine.CalculateStorage(cams, res, codec, fps, days, duty, raid);
        TxtCctvCalcOut.Foreground = AccentGoodText;
        TxtCctvCalcOut.Text = L.T(
            $"• Bitrate: {r.PerCameraMbps} Mbps/cam  |  Total Stream: {r.TotalBandwidthMbps} Mbps (Use NVR >= {r.RecommendedNvrMbps} Mbps Incoming)\n" +
            $"• Daily: {r.DailyGb} GB/day  |  {days}-Day Recording: {r.TotalStorageTb} TB (Real NVR Binary: {r.FormattedTiB} TiB)\n" +
            $"• {r.RaidNoteEn} -> Raw Array Needed: {r.RaidRawRequiredTb} TB\n" +
            $"• Recommended Drive: {r.RecommendedHdd}",
            $"• កាមេរ៉ា ១ គ្រឿង៖ {r.PerCameraMbps} Mbps  |  សរុប៖ {r.TotalBandwidthMbps} Mbps (គួរប្រើ NVR Incoming >= {r.RecommendedNvrMbps} Mbps)\n" +
            $"• ក្នុង ១ ថ្ងៃ៖ {r.DailyGb} GB/day  |  សរុប {days} ថ្ងៃ៖ {r.TotalStorageTb} TB (ទំហំពិតលោតក្នុង NVR៖ {r.FormattedTiB} TiB)\n" +
            $"• {r.RaidNoteKh} -> ត្រូវការទំហំ HDD សរុប៖ {r.RaidRawRequiredTb} TB\n" +
            $"• ណែនាំ Hard Disk៖ {r.RecommendedHdd}");
    }

    private void BtnCalcPoe_Click(object sender, RoutedEventArgs e) => UpdatePoeCalculation();

    private void UpdatePoeCalculation()
    {
        if (TxtPoeOut == null) return;
        int af = int.TryParse(TxtPoeAf.Text, out int a) ? Math.Max(0, a) : 0;
        int at = int.TryParse(TxtPoeAt.Text, out int t) ? Math.Max(0, t) : 0;
        int bt = int.TryParse(TxtPoeBt?.Text, out int b) ? Math.Max(0, b) : 0;
        int swW = int.TryParse(TxtPoeSwitchW.Text, out int w) ? Math.Max(1, w) : 150;

        int totalCams = af + at + bt;
        int usedTypical = (af * 7) + (at * 15) + (bt * 32);
        int usedMax = (af * 15) + (at * 30) + (bt * 60);
        int safe80Limit = (int)Math.Floor(swW * 0.85);
        int headroom = swW - usedMax;
        bool ok = headroom >= 0;
        bool safeContinuous = usedMax <= safe80Limit;

        string uplinkNoteEn = totalCams >= 8 ? "Gigabit (1000Mbps) Uplink Port REQUIRED to NVR/Router" : "100Mbps OK (Gigabit Uplink preferred)";
        string uplinkNoteKh = totalCams >= 8 ? "ដាច់ខាតត្រូវប្រើ Port Uplink Gigabit (1000Mbps) ទៅកាន់ NVR!" : "ប្រើ Port 100Mbps បាន (តែ Gigabit 1000Mbps រឹតតែល្អ)";

        TxtPoeOut.Foreground = !ok ? AccentBadText : (safeContinuous ? AccentGoodText : AccentWarnText);
        TxtPoeOut.Text = L.T(
            $"• Day Typical: ~{usedTypical} W  |  Night IR / PTZ Max Rated: {usedMax} W / {swW} W\n" +
            $"• Verdict: {(ok ? $"PASS ({headroom} W spare){(safeContinuous ? "" : " — tight at night, >= " + Math.Ceiling(usedMax * 1.2) + "W recommended")}" : $"OVERLOAD by {-headroom} W! Cameras will reboot at night — upgrade PoE Switch")}\n" +
            $"• Uplink ({totalCams} cams): {uplinkNoteEn}\n" +
            "• Cable Max: 100m Cat6 @ 1Gbps (up to 250m in PoE Extend 10Mbps mode; avoid CCA aluminum wire!).",
            $"• ប្រើពេលថ្ងៃ៖ ~{usedTypical} W  |  បើកភ្លើងយប់ IR / PTZ អតិបរមា៖ {usedMax} W / {swW} W\n" +
            $"• ស្ថានភាព៖ {(ok ? $"គ្រប់គ្រាន់ (សល់ {headroom} W){(safeContinuous ? "" : " — កៀកពេញពេលយប់ គួរប្រើ Switch >= " + Math.Ceiling(usedMax * 1.2) + "W")}" : $"លើសកម្លាំង {-headroom} W! កាមេរ៉ានឹងរលត់ពេលយប់ — ត្រូវប្តូរ PoE Switch ធំជាងនេះ")}\n" +
            $"• ខ្សែមេ ({totalCams} កាមេរ៉ា)៖ {uplinkNoteKh}\n" +
            "• ចម្ងាយខ្សែ៖ 100m ស្តង់ដារ (ឬ 250m នៅ Mode Extend 10Mbps • ហាមប្រើខ្សែលាយអាលុយមីញ៉ូម CCA!)។");
    }

    private void BtnCalcLens_Click(object sender, RoutedEventArgs e) => UpdateLensDoriCalculation();

    private void UpdateLensDoriCalculation()
    {
        if (TxtLensOut == null) return;
        string sensor = (CmbLensSensor?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "1/2.8\"";
        string res = (CmbLensRes?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "2K (4MP)";
        string mmStr = (CmbLensMm?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "4.0";
        double mm = double.TryParse(mmStr, NumberStyles.Float, CultureInfo.InvariantCulture, out double f) ? f : 4.0;
        double dist = double.TryParse(TxtLensDistM?.Text.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double d) ? d : 10.0;

        var r = CctvEngine.CalculateLensAndDori(sensor, res, mm, dist);
        TxtLensOut.Foreground = r.PassesRecognition ? AccentGoodText : AccentWarnText;
        TxtLensOut.Text = L.T(
            $"• Viewing Angle (HFoV): {r.HorizontalFovDeg}°  |  Scene Coverage @ {dist}m: {r.SceneWidthMeters}m wide × {r.SceneHeightMeters}m high\n" +
            $"• {r.VerdictEn}\n" +
            $"• Max DORI Distances: Detect={r.DetectDistanceM}m | Observe={r.ObserveDistanceM}m | Recognize Face={r.RecognizeDistanceM}m | Identify Plate={r.IdentifyDistanceM}m",
            $"• មុំមើលទទឹង (HFoV)៖ {r.HorizontalFovDeg}°  |  ទំហំរូបភាពនៅចម្ងាយ {dist}m៖ ទទឹង {r.SceneWidthMeters}m × កម្ពស់ {r.SceneHeightMeters}m\n" +
            $"• {r.VerdictKh}\n" +
            $"• ចម្ងាយស្តង់ដារ DORI៖ ឃើញមនុស្ស={r.DetectDistanceM}m | មើលសកម្មភាព={r.ObserveDistanceM}m | ស្គាល់មុខ={r.RecognizeDistanceM}m | ច្បាស់ស្លាកលេខ={r.IdentifyDistanceM}m");
    }

    private void BtnCalcDcPower_Click(object sender, RoutedEventArgs e) => UpdateDcPowerCalculation();

    private void UpdateDcPowerCalculation()
    {
        if (TxtDcPowerOut == null) return;
        int cams = int.TryParse(TxtDcCams?.Text.Trim(), out int c) ? Math.Max(1, c) : 8;
        double amps = double.TryParse(TxtDcAmps?.Text.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double a) ? a : 0.6;
        double meters = double.TryParse(TxtDcCableM?.Text.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double m) ? m : 35.0;
        string wire = (CmbDcWire?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Power 2x0.75mm² (18AWG)";
        int upsVa = int.TryParse(TxtDcUpsVa?.Text.Trim(), out int va) ? va : 1000;

        var r = CctvEngine.CalculateDcPowerAndUps(cams, amps, meters, wire, upsVa);
        TxtDcPowerOut.Foreground = r.VoltageOk ? AccentGoodText : AccentBadText;
        TxtDcPowerOut.Text = L.T(
            $"• Night-IR Voltage @ {meters}m: {r.VoltageAtCamera:F2} V (Drop: -{r.VoltageDropVolts:F2} V / {r.DropPercent}%) -> " +
            $"{(r.VoltageOk ? "PASS (>=10.8V safe for Night IR)" : "FAIL (<10.8V! Camera will reboot/flicker at night — use thicker wire or local 12V adapter!)")}\n" +
            $"• Total Draw: {r.TotalCurrentAmps} A ({cams} cams)  |  Recommended Central 12V PSU Box: 12V {r.RecommendedPsuAmps}A (+30% safety headroom)\n" +
            $"• UPS Backup ({upsVa} VA @ ~{r.TotalSystemWatts}W NVR+Cams): ~{r.EstimatedUpsMinutes} minutes runtime during power outage.",
            $"• ភ្លើងទៅដល់កាមេរ៉ាពេលយប់ ({meters}m)៖ {r.VoltageAtCamera:F2} V (ធ្លាក់អស់ -{r.VoltageDropVolts:F2} V / {r.DropPercent}%) -> " +
            $"{(r.VoltageOk ? "ជាប់ស្តង់ដារ (>=10.8V បើកភ្លើងយប់ IR មិនរលត់ទេ)" : "ខ្សោយភ្លើង (<10.8V)! កាមេរ៉ានឹងរលត់ ឬបាត់រូបពេលយប់ — ត្រូវប្រើខ្សែធំជាងនេះ ឬដាក់ដុំភ្លើងជិតកាមេរ៉ា!")}\n" +
            $"• ភ្លើងសរុប៖ {r.TotalCurrentAmps} A ({cams} កាមេរ៉ា)  |  ណែនាំដុំភ្លើងរួម៖ ប្រអប់ភ្លើង 12V {r.RecommendedPsuAmps}A (សល់កម្លាំងការពារ 30%)\n" +
            $"• រយៈពេលកាន់ភ្លើង UPS ({upsVa} VA សម្រាប់ NVR+កាមេរ៉ា ~{r.TotalSystemWatts}W)៖ កាន់បានប្រហែល ~{r.EstimatedUpsMinutes} នាទី ពេលដាច់ភ្លើង។");
    }

    // === SECURITY / CLIPBOARD / REPORTS ===

    private async void BtnQuarantineStartup_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not StartupDisplayItem item) return;

        if (!DiagnosticEngine.IsStartupRegistryItemPresent(item.Source))
        {
            await RunSilentLiveSyncAsync("self-heal");
            TxtBottomStatus.Text = L.T(
                $"✔ Startup entry '{item.Name}' was already removed — list auto-updated!",
                $"✔ កម្មវិធី Startup '{item.Name}' ត្រូវបានលុបរួចហើយ — បានធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ!");
            return;
        }

        bool confirm = ItsDialog.Confirm(
            this,
            L.T($"Quarantine '{item.Name}'", $"Quarantine '{item.Name}'"),
            L.T("Safe Startup Quarantine", "ការដាក់កម្មវិធី Startup នៅដាច់ដោយឡែក"),
            L.T(
                $"Safely quarantine '{item.Name}' from Startup?\n\n{item.Command}",
                $"តើអ្នកចង់ Quarantine '{item.Name}' ដោយសុវត្ថិភាពទេ?\n\n{item.Command}"),
            L.T("A reversible JSON backup will be saved in ITS Vault before removing.", "ITS នឹងរក្សាទុក Backup JSON ក្នុង Vault ជាមុនជានិច្ច។"),
            "🛡️");

        if (!confirm) return;

        try
        {
            var (ok, backupFile, msg) = await SafetyGuard.QuarantineStartupRegistryItemAsync(item.Source);
            if (!ok)
            {
                ItsDialog.Info(this, "ITS", msg, isSuccess: false);
                return;
            }

            SafetyGuard.AppendAuditLog(new AuditEntry
            {
                Action = $"Quarantine Startup: {item.Name}",
                Status = "SUCCESS",
                Details = item.Command,
                BackupPath = backupFile
            });
            AppendConsole($"[QUARANTINE] '{item.Name}' backed up to: {backupFile}");
            ItsDialog.Info(
                this,
                "ITS — Quarantine",
                L.T("Quarantined safely! Backup saved in Vault.", "បាន Quarantine ដោយសុវត្ថិភាព! មាន Backup ទុកក្នុង Vault។"),
                true,
                backupFile);
            await RunAutoDiagnoseAsync();
        }
        catch (Exception ex)
        {
            ItsDialog.Info(this, "ITS Error", ex.Message, isSuccess: false);
        }
    }

    private void BtnCopySummary_Click(object sender, RoutedEventArgs e)
    {
        if (_lastSnapshot == null)
        {
            TxtBottomStatus.Text = L.T("Initial system scan finishing — try again in a moment.", "កំពុងបញ្ចប់ការស្កេនដំបូង — សូមចុចម្តងទៀតបន្តិចទៀតនេះ។");
            return;
        }
        string text = ReportExporter.BuildPlainTextTicketSummary(_lastSnapshot, _lastIssues);
        SetClipboardTextSafe(text);
        TxtBottomStatus.Text = L.T("Ticket summary copied to clipboard!", "បានចម្លង Ticket Summary ទុកក្នុង Clipboard!");
    }

    private void BtnCopySerial_Click(object sender, RoutedEventArgs e)
    {
        if (_lastSnapshot == null) return;
        string asset = $"PC: {_lastSnapshot.MachineName}\nVendor/Model: {_lastSnapshot.Manufacturer} {_lastSnapshot.DeviceModel}\nSerial Number: {_lastSnapshot.SerialNumber}\nBIOS: {_lastSnapshot.BiosVersion}\nOS: {_lastSnapshot.OsCaption} [{_lastSnapshot.OsBuild}]\nLicense: {_lastSnapshot.WindowsLicenseStatus}\nBitLocker: {_lastSnapshot.BitLockerStatus}";
        SetClipboardTextSafe(asset);
        TxtBottomStatus.Text = L.T($"Copied Serial ({_lastSnapshot.SerialNumber}) & Asset info!", $"បានចម្លង Serial ({_lastSnapshot.SerialNumber}) រួចរាល់!");
    }

    private static void SetClipboardTextSafe(string text)
    {
        for (int i = 0; i < 3; i++)
        {
            try
            {
                Clipboard.SetDataObject(text, true);
                return;
            }
            catch
            {
                Thread.Sleep(50);
            }
        }
    }

    private void BtnExportHtml_Click(object sender, RoutedEventArgs e)
    {
        if (_lastSnapshot == null)
        {
            TxtBottomStatus.Text = L.T("Initial system scan finishing — try again in a moment.", "កំពុងបញ្ចប់ការស្កេនដំបូង — សូមចុចម្តងទៀតបន្តិចទៀតនេះ។");
            return;
        }
        string path = ReportExporter.ExportHtmlReport(_lastSnapshot, _lastIssues);
        AppendConsole($"[REPORT] Exported HTML report: {path}");
        Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true });
    }

    private void BtnOpenVault_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(SafetyGuard.VaultRoot);
        Process.Start(new ProcessStartInfo { FileName = SafetyGuard.VaultRoot, UseShellExecute = true });
    }

    private void BtnOpenTelegram_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "https://t.me/KHIVISAL",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ItsDialog.Info(this, "Telegram", ex.Message, isSuccess: false);
        }
    }

    private void BtnOpenReportsFolder_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(SafetyGuard.ReportsRoot);
        Process.Start(new ProcessStartInfo { FileName = SafetyGuard.ReportsRoot, UseShellExecute = true });
    }

    private void AppendConsole(string message)
    {
        string line = $"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}";
        TxtConsoleLog.AppendText(line);
        TxtConsoleLog.ScrollToEnd();
    }

    // === SMART INTERACTIVE HOVER ACTION GUIDE (EXPLAINS SYMPTOM/PROBLEM & PURPOSE FOR EVERY BUTTON!) ===

    private void ResetSmartGuideDefault()
    {
        if (TxtGuideBadge == null) return;
        _lastHoveredGuideButton = null;
        TxtGuideBadge.Text = L.T("💡 SMART GUIDE", "💡 ពន្យល់មុខងារ");
        TxtGuideSymptom.Text = L.T(
            "🎯 Hover your mouse over any button to see the exact PC symptom/problem it solves...",
            "🎯 ដាក់ Mouse លើប៊ូតុងណាមួយ ដើម្បីមើលថាវាប្រើសម្រាប់ដោះស្រាយបញ្ហាអ្វីឱ្យចំគោលដៅពិត...");
        TxtGuidePurpose.Text = L.T(
            "⚡ And see clearly what action it performs and why — zero guesswork for IT Support!",
            "⚡ និងដឹងច្បាស់ថានៅពេលចុចដំណើរការ វានឹងជួយជួសជុល ឬការពារអ្វីខ្លះលើកុំព្យូទ័រ។");
    }

    private void Window_PreviewMouseMove(object sender, MouseEventArgs e)
    {
        if (TxtGuideBadge == null) return;
        Button? btn = FindAncestor<Button>(e.OriginalSource as DependencyObject);
        if (btn == _lastHoveredGuideButton) return;
        _lastHoveredGuideButton = btn;

        if (btn == null)
        {
            ResetSmartGuideDefault();
            return;
        }

        if (TryResolveButtonGuide(btn, out string badge, out string symptom, out string purpose))
        {
            string symPrefix = L.T("🎯 Problem: ", "🎯 ប្រើពេលមានបញ្ហា៖ ");
            string purpPrefix = L.T("⚡ Purpose: ", "⚡ ធ្វើដើម្បីអ្វី៖ ");
            TxtGuideBadge.Text = $"💡 {badge}";
            TxtGuideSymptom.Text = $"{symPrefix}{symptom}";
            TxtGuidePurpose.Text = $"{purpPrefix}{purpose}";

            if (btn.ToolTip is not string existingTip || !existingTip.StartsWith("🎯"))
            {
                btn.ToolTip = $"{symPrefix}{symptom}\n{purpPrefix}{purpose}";
            }
        }
    }

    private static bool TryResolveButtonGuide(Button btn, out string badge, out string symptom, out string purpose)
    {
        badge = "";
        symptom = "";
        purpose = "";

        if (btn.Tag is string tag && !string.IsNullOrWhiteSpace(tag))
        {
            FixAction? fa = RepairEngine.FindById(tag);
            if (fa != null)
            {
                badge = L.Current == AppLanguage.Kh ? fa.TitleKh : fa.TitleEn;
                symptom = L.Current == AppLanguage.Kh ? fa.SymptomKh : fa.SymptomEn;
                purpose = L.Current == AppLanguage.Kh ? fa.DescriptionKh : fa.DescriptionEn;
                return true;
            }

            if (tag.Contains('|'))
            {
                string[] parts = tag.Split('|', 2);
                string appTitle = parts.Length > 1 ? parts[1] : parts[0];
                badge = appTitle;
                symptom = L.T(
                    $"Fresh Windows PC or user needs genuine '{appTitle}' without risking fake/adware download sites.",
                    $"ម៉ាស៊ីនទើបឈូស Windows ថ្មី ឬត្រូវការកម្មវិធី '{appTitle}' ដោយមិនបាច់ចូលវេបសាយទាញប៉ះមេរោគ។");
                purpose = L.T(
                    $"Downloads & installs 100% official digitally-signed '{appTitle}' silently via Microsoft Winget.",
                    $"ទាញយកនិងដំឡើងកម្មវិធី '{appTitle}' ផ្លូវការសុទ្ធ 100% ដោយស្វ័យប្រវត្តិតាម Microsoft Winget។");
                return true;
            }

            switch (tag.ToLowerInvariant())
            {
                case "devmgmt.msc":
                    badge = L.T("Device Manager", "គ្រប់គ្រង Driver");
                    symptom = L.T("Wi-Fi, Audio, USB, Camera, or GPU hardware has missing driver or yellow warning (!).", "ឧបករណ៍ Wi-Fi, សំឡេង, USB ឬ Camera មិនស្គាល់ Driver ឬលោតសញ្ញាឧទានលឿង (!)។");
                    purpose = L.T("Opens Windows Device Manager to inspect, enable, update, or roll back drivers.", "បើកផ្ទាំង Device Manager ដើម្បីពិនិត្យ និងដំឡើង/ជួសជុល Driver ឱ្យចំឧបករណ៍។");
                    return true;
                case "diskmgmt.msc":
                    badge = L.T("Disk Management", "គ្រប់គ្រងថាសផ្ទុក");
                    symptom = L.T("New SSD/HDD doesn't show up in This PC, needs drive letter, or partition resize.", "ដាក់ SSD/HDD ថ្មីអត់ឃើញលោត Drive ឬចង់ចែក Partition / ប្តូរអក្សរ Drive (D:, E:)។");
                    purpose = L.T("Opens Windows Disk Management to initialize, format, shrink, or assign drive letters.", "បើកឧបករណ៍គ្រប់គ្រង Partition និងកំណត់អក្សរ Drive ផ្លូវការរបស់ Windows។");
                    return true;
                case "services.msc":
                    badge = "services.msc";
                    symptom = L.T("Background Windows service (SQL, Spooler, AnyDesk, VPN) stopped or needs Startup type change.", "សេវាកម្មប្រព័ន្ធ (ដូចជា SQL, Printer Spooler, VPN) ឈប់ដើរ ឬចង់កំណត់ឱ្យបើកស្វ័យប្រវត្តិ។");
                    purpose = L.T("Opens full Windows Services MMC console for advanced service configuration.", "បើកផ្ទាំងគ្រប់គ្រងសេវាកម្ម Windows Services ពេញលេញ។");
                    return true;
                case "eventvwr.msc":
                    badge = L.T("Event Viewer", "កំណត់ត្រាកំហុស Logs");
                    symptom = L.T("App or Windows crashes mysteriously and you need exact error timestamps & codes.", "កម្មវិធី ឬ Windows រលត់/គាំងដោយមិនដឹងមូលហេតុ ហើយត្រូវការឆែកមើលប្រវត្តិកូដកំហុស។");
                    purpose = L.T("Opens Windows Event Viewer to inspect System, Application, and Security logs.", "បើកផ្ទាំង Event Viewer ដើម្បីវិភាគកំណត់ត្រា Error លម្អិតរបស់ Windows។");
                    return true;
                case "taskschd.msc":
                    badge = L.T("Task Scheduler", "កម្មវិធីកំណត់ម៉ោង");
                    symptom = L.T("Suspicious pop-up opens on a timer or scheduled backup/script isn't running.", "មានផ្ទាំងមេរោគ/ផ្សាយពាណិជ្ជកម្មលោតតាមម៉ោង ឬចង់ពិនិត្យការងារកំណត់ម៉ោងស្វ័យប្រវត្តិ។");
                    purpose = L.T("Opens Windows Task Scheduler to inspect or disable scheduled background tasks.", "បើកពិនិត្យ និងបិទភារកិច្ចកំណត់ម៉ោងដែលលួចដំណើរការនៅផ្ទៃខាងក្រោយ។");
                    return true;
                case "ncpa.cpl":
                    badge = L.T("Network Adapters", "កាតបណ្តាញ ncpa.cpl");
                    symptom = L.T("Need to set Static IPv4 address, custom DNS (8.8.8.8 / 1.1.1.1), or VLAN/Adapter properties.", "ត្រូវការដាក់ Static IP, ប្តូរលេខ DNS (8.8.8.8) ឬបិទ/បើកកាត Wi-Fi និង Ethernet។");
                    purpose = L.T("Opens classic Network Connections (ncpa.cpl) directly — 5x faster than Windows 11 Settings!", "បើកផ្ទាំងកាត Network (ncpa.cpl) ផ្ទាល់ភ្លាមៗ លឿនជាងការចូលតាម Settings ច្រើនដង។");
                    return true;
                case "appwiz.cpl":
                    badge = L.T("Programs & Features", "លុបកម្មវិធី appwiz.cpl");
                    symptom = L.T("Need classic Control Panel uninstaller or 'Turn Windows features on or off' (SMB1, Hyper-V, .NET 3.5).", "ចង់លុបកម្មវិធី ឬបើកមុខងារបន្ថែម Windows Features (ដូចជា .NET 3.5, SMB1, Hyper-V)។");
                    purpose = L.T("Opens classic Programs and Features (appwiz.cpl) control panel directly.", "បើកផ្ទាំងគ្រប់គ្រងកម្មវិធី Classic Control Panel (appwiz.cpl) ភ្លាមៗ។");
                    return true;
                case "control printers":
                    badge = L.T("Devices & Printers", "គ្រប់គ្រងព្រីនធ័រ");
                    symptom = L.T("Need to add a TCP/IP network printer, change printer port, or set printing preferences.", "ចង់ភ្ជាប់ព្រីនធ័រតាម IP, កែ Port ព្រីនធ័រ ឬកំណត់ខ្នាតក្រដាសព្រីនគោល។");
                    purpose = L.T("Opens Windows Printers & Scanners management panel.", "បើកផ្ទាំងគ្រប់គ្រង និងកំណត់ព្រីនធ័រទាំងអស់លើម៉ាស៊ីន។");
                    return true;
                case "mstsc.exe":
                    badge = "Remote Desktop (RDP)";
                    symptom = L.T("Need to remote into a Windows Server or workstation on the LAN/VPN.", "ត្រូវការភ្ជាប់ចូលគ្រប់គ្រងម៉ាស៊ីន Windows Server ឬម៉ាស៊ីនផ្សេងពីចម្ងាយ។");
                    purpose = L.T("Launches Microsoft Remote Desktop Connection client (mstsc.exe).", "បើកកម្មវិធី Remote Desktop (mstsc.exe) ភ្លាមៗ។");
                    return true;
                case "resmon.exe":
                    badge = "Resource Monitor";
                    symptom = L.T("Disk is at 100% active time or unknown app is saturating LAN bandwidth.", "ថាស Disk ឡើង 100% ឬចង់ដឹងថាកម្មវិធីណាកំពុងទាញអ៊ីនធឺណិត និងអាន/សរសេរ File ច្រើនបំផុត។");
                    purpose = L.T("Opens live Windows Resource Monitor (CPU, Disk I/O, Network TCP, Memory).", "បើកផ្ទាំងតាមដានសកម្មភាព CPU, Disk I/O និង Network លម្អិតផ្ទាល់។");
                    return true;
                case "msinfo32.exe":
                    badge = "System Information";
                    symptom = L.T("Need motherboard exact baseboard model, UEFI/Secure Boot mode, or DMA/IRQ hardware details.", "ចង់ឆែកមើលម៉ូដែល Mainboard, ស្ថានភាព BIOS UEFI / Secure Boot និងព័ត៌មានគ្រឿងម៉ាស៊ីនស៊ីជម្រៅ។");
                    purpose = L.T("Opens official Windows System Information (msinfo32).", "បើកផ្ទាំងព័ត៌មានបច្ចេកទេសម៉ាស៊ីនពេញលេញ (msinfo32)។");
                    return true;
                case "slow":
                case "net":
                case "print":
                case "hack":
                case "media":
                case "crash":
                    badge = L.T("Smart Symptom Co-Pilot", "វិភាគរោគសញ្ញាឆ្លាតវៃ");
                    symptom = L.T("User reports this symptom and you want instant live root-cause diagnosis & exact 1-click fix.", "អតិថិជន ឬបុគ្គលិកប្រាប់ថាជួបបញ្ហានេះ ហើយអ្នកចង់ឱ្យប្រព័ន្ធឆែករកមូលហេតុពិតភ្លាមៗ។");
                    purpose = L.T("Analyzes live telemetry for this symptom and gives a step-by-step action plan + 1-click fix.", "វិភាគទិន្នន័យម៉ាស៊ីនផ្ទាល់សម្រាប់រោគសញ្ញានេះ រួចបង្ហាញជំហានដោះស្រាយចំគោលដៅភ្លាម។");
                    return true;
            }
        }

        if (btn.Tag is OutdatedAppInfo upd)
        {
            badge = upd.Name;
            symptom = L.T(
                $"'{upd.Name}' is outdated ({upd.CurrentVersion}) and may suffer bugs or unpatched security flaws.",
                $"កម្មវិធី '{upd.Name}' នៅប្រើជំនាន់ចាស់ ({upd.CurrentVersion}) អាចមានបញ្ហាគាំង ឬចន្លោះប្រហោងមេរោគ។");
            purpose = L.T(
                $"Updates ONLY '{upd.Name}' to official version {upd.AvailableVersion} via Microsoft Winget.",
                $"ចុចដើម្បី Update កម្មវិធី '{upd.Name}' តែមួយនេះឡើងទៅជំនាន់ថ្មី ({upd.AvailableVersion}) ដោយស្វ័យប្រវត្តិ។");
            return true;
        }

        if (btn.Tag is BrowserExtensionRiskInfo ext)
        {
            string label = btn.Content?.ToString() ?? "";
            badge = $"{ext.Browser} • {ext.Name}";
            if (label.Contains("🗑️"))
            {
                symptom = L.T(
                    $"Unwanted or risky extension '{ext.Name}' is installed in {ext.Browser} ({ext.ProfileName}).",
                    $"មាន Extension '{ext.Name}' ដែលមិនចាំបាច់ ឬសង្ស័យលួច Cookies ក្នុង {ext.Browser} ({ext.ProfileName})។");
                purpose = L.T(
                    "Backs up to ITS Vault and permanently deletes this extension from disk immediately.",
                    "រក្សាទុក Backup ក្នុង Vault សិន រួចលុប Extension នេះចេញពីម៉ាស៊ីនភ្លាមៗតែម្តង។");
            }
            else if (label.Contains("🌐"))
            {
                symptom = L.T($"Want to inspect '{ext.Name}' settings directly inside {ext.Browser}.", $"ចង់បើកមើល ឬបិទដំណើរការ '{ext.Name}' នៅក្នុងកម្មវិធី {ext.Browser} ផ្ទាល់។");
                purpose = L.T($"Opens {ext.ManageUrl} directly in {ext.Browser} ({ext.ProfileName}).", $"បើកទំព័រគ្រប់គ្រង {ext.ManageUrl} ក្នុង {ext.Browser} និង Copy Link ទុកឱ្យស្រេច។");
            }
            else
            {
                symptom = L.T($"Want to inspect source code / manifest.json of '{ext.Name}' on disk.", $"ចង់បើកមើលថតឯកសារពិត និងកូដរបស់ '{ext.Name}' នៅលើម៉ាស៊ីន។");
                purpose = L.T("Opens File Explorer directly highlighting this extension's manifest.json.", "បើកថតទីតាំង File Explorer ចំឯកសារ manifest.json របស់ Extension នេះភ្លាម។");
            }
            return true;
        }

        if (btn.Tag is InstalledAppInfo instApp)
        {
            badge = instApp.Name;
            symptom = L.T($"'{instApp.Name}' is unwanted, broken, or causing conflicts on this PC.", $"លែងត្រូវការប្រើកម្មវិធី '{instApp.Name}' ឬកម្មវិធីនេះខូច/បង្កបញ្ហាលើម៉ាស៊ីន។");
            purpose = L.T("Launches the official vendor uninstaller and auto-refreshes the software list when done.", "បើកកម្មវិធី Uninstall ផ្លូវការដើម្បីលុបវាចេញ ហើយធ្វើបច្ចុប្បន្នភាពបញ្ជីស្វ័យប្រវត្តិ។");
            return true;
        }

        if (btn.Tag is ServiceStatusInfo svc)
        {
            badge = svc.DisplayName;
            bool running = svc.Status.Equals("Running", StringComparison.OrdinalIgnoreCase);
            symptom = running
                ? L.T($"Service '{svc.Name}' is currently running and needs to be stopped.", $"សេវាកម្ម '{svc.Name}' កំពុងដំណើរការ ហើយអ្នកចង់បញ្ឈប់វាបណ្តោះអាសន្ន។")
                : L.T($"Service '{svc.Name}' is stopped, preventing its app/hardware feature from working.", $"សេវាកម្ម '{svc.Name}' កំពុងបិទ (Stopped) ធ្វើឱ្យមុខងារពាក់ព័ន្ធមិនដំណើរការ។");
            purpose = running
                ? L.T($"Stops Windows service '{svc.Name}' safely (core OS services are protected).", $"បញ្ជាបិទសេវាកម្ម '{svc.Name}' ដោយសុវត្ថិភាព (សេវាកម្មស្នូល Windows ត្រូវបានការពារ)។")
                : L.T($"Starts/restarts Windows service '{svc.Name}' and updates status live.", $"បញ្ជាបើកដំណើរការសេវាកម្ម '{svc.Name}' ឡើងវិញភ្លាមៗ។");
            return true;
        }

        if (btn.Tag is ProcessHogInfo hog)
        {
            badge = $"{hog.Name} ({hog.Pid})";
            symptom = L.T(
                $"'{hog.Name}' is consuming {hog.CpuPercent:F1}% CPU and {hog.MemoryMb:N0} MB RAM, slowing down or freezing the PC.",
                $"កម្មវិធី '{hog.Name}' កំពុងស៊ី CPU {hog.CpuPercent:F1}% និង RAM {hog.MemoryMb:N0} MB ធ្វើឱ្យម៉ាស៊ីនយឺត ឬគាំង។");
            purpose = L.T(
                "Safely ends this running process in memory (critical Windows OS processes are protected; zero disk files deleted).",
                "បញ្ជាបិទកម្មវិធីនេះភ្លាមៗដោយសុវត្ថិភាព (ការពារមិនប៉ះ System Windows និងមិនលុបឯកសារឡើយ)។");
            return true;
        }

        if (btn.Tag is PortDisplayItem portItem)
        {
            badge = $"TCP {portItem.PortText}";
            symptom = L.T(
                $"Need to verify which executable owns open TCP port {portItem.PortText} ({portItem.ProcessText}).",
                $"ចង់ដឹងច្បាស់ថាឯកសារ .exe មួយណាជាអ្នកបើកប្រើ Port {portItem.PortText} ({portItem.ProcessText})។");
            purpose = L.T(
                "Opens File Explorer highlighting the exact executable file (or opens Windows Services for kernel services).",
                "បើកថតទីតាំងឯកសារ .exe របស់កម្មវិធីដែលកំពុងបើក Port នេះដោយផ្ទាល់។");
            return true;
        }

        if (btn.Tag is StartupDisplayItem startItem)
        {
            badge = $"Startup: {startItem.Name}";
            symptom = L.T(
                $"'{startItem.Name}' launches automatically at Windows sign-in, slowing boot or risking persistence.",
                $"កម្មវិធី '{startItem.Name}' បើកស្វ័យប្រវត្តិរាល់ពេលចូល Windows ធ្វើឱ្យបើកម៉ាស៊ីនយឺត ឬសង្ស័យមេរោគ។");
            purpose = L.T(
                "Saves a reversible JSON backup in ITS Vault and removes this entry from Startup Registry safely.",
                "រក្សាទុក Backup JSON ក្នុង Vault ជាមុន រួចដកវាចេញពីបញ្ជី Startup ដោយសុវត្ថិភាព។");
            return true;
        }

        switch (btn.Name)
        {
            case "BtnToggleHogsSort":
                badge = L.T("Sort Live CPU % / RAM", "ប្តូរតម្រៀប CPU % / RAM");
                symptom = L.T("Want to switch between finding apps eating the most RAM vs apps spiking CPU % right now.", "ចង់ប្តូរមើលរវាងកម្មវិធីដែលស៊ីទំហំ RAM ធំបំផុត និងកម្មវិធីដែលកំពុងទាញ CPU % ខ្ពស់បំផុតផ្ទាល់។");
                purpose = L.T("Toggles real-time 1.5s live process sorting between RAM (MB) and CPU (%).", "ប្តូរការតម្រៀបតារាងផ្ទាល់រៀងរាល់ 1.5 វិនាទី រវាងទំហំ RAM និងភាគរយ CPU %។");
                return true;
            case "BtnToggleTheme":
                badge = L.T("Light / Dark Theme", "ប្តូរផ្ទៃ ស / ខ្មៅ");
                symptom = L.T("Bright office sunlight or dark server-room lighting makes one theme easier on your eyes.", "ពន្លឺថ្ងៃនៅការិយាល័យ ឬបន្ទប់ Server ងងឹត ត្រូវការផ្ទៃពណ៌ដែលស្រួលមើលភ្នែក។");
                purpose = L.T("Instantly switches the entire app between Daylight White Mode and Cyber Dark Mode.", "ប្តូរពណ៌ផ្ទៃកម្មវិធីទាំងមូលភ្លាមៗរវាងពណ៌ស (Light) និងពណ៌ខ្មៅ (Dark)។");
                return true;
            case "BtnToggleLang":
                badge = L.T("Khmer ⇄ English", "ប្តូរភាសា ខ្មែរ ⇄ English");
                symptom = L.T("Need full native Khmer explanations or standard English IT terminology.", "ចង់ប្រើភាសាខ្មែរពេញលេញងាយយល់ ឬប្តូរទៅភាសាអង់គ្លេសបច្ចេកទេស។");
                purpose = L.T("Translates every menu, diagnostic finding, guide, and button across the entire suite instantly.", "បកប្រែគ្រប់ផ្ទាំង ការពន្យល់បញ្ហា និងប៊ូតុងទាំងអស់ក្នុងកម្មវិធីភ្លាមៗ។");
                return true;
            case "BtnCopySummary":
                badge = L.T("Copy IT Ticket Summary", "ចម្លងរបាយការណ៍ Ticket");
                symptom = L.T("Need to paste PC specs, Serial Number, IP, and detected issues into Telegram, Jira, or Helpdesk.", "ត្រូវការផ្ញើព័ត៌មានម៉ាស៊ីន លេខ Serial និងបញ្ហាដែលរកឃើញទៅក្នុង Telegram ឬប្រព័ន្ធការងារ។");
                purpose = L.T("Copies a clean plain-text IT Support ticket summary to your clipboard in 1 click.", "ចម្លងអត្ថបទសង្ខេបព័ត៌មានម៉ាស៊ីន និងលទ្ធផលស្កេនទុកក្នុង Clipboard ភ្លាមៗ។");
                return true;
            case "BtnExportHtml":
                badge = L.T("Export Visual HTML Report", "បង្កើតរបាយការណ៍ HTML");
                symptom = L.T("Need an official diagnostic health report file to hand over to management or a client.", "ត្រូវការឯកសាររបាយការណ៍សុខភាពកុំព្យូទ័រផ្លូវការសម្រាប់ប្រគល់ជូនប្រធាន ឬអតិថិជន។");
                purpose = L.T("Generates and opens a formatted HTML diagnostic report in your browser.", "បង្កើតនិងបើកឯកសាររបាយការណ៍ HTML ដ៏ស្អាតច្បាស់លាស់ភ្លាមៗ។");
                return true;
            case "BtnOpenTelegram":
                badge = "Telegram @KHIVISAL";
                symptom = L.T("Need direct contact with @KHIVISAL on Telegram for IT Support assistance.", "ត្រូវការទំនាក់ទំនងផ្ទាល់ទៅកាន់ Telegram @KHIVISAL។");
                purpose = L.T("Opens https://t.me/KHIVISAL directly.", "បើកចូលទៅកាន់ Telegram @KHIVISAL ភ្លាមៗ។");
                return true;
            case "BtnScanOutdatedApps":
            case "BtnHubUpdater":
                badge = L.T("Check App Updates", "ឆែកកម្មវិធីត្រូវ Update");
                symptom = L.T("Apps on this PC (Chrome, Zoom, AnyDesk, WinRAR, VC++...) may be outdated, buggy, or vulnerable.", "កម្មវិធីលើម៉ាស៊ីនអាចនៅប្រើជំនាន់ចាស់ៗ ធ្វើឱ្យគាំង មិនស្គាល់មុខងារថ្មី ឬងាយរងមេរោគ។");
                purpose = L.T("Scans all installed software against Microsoft Winget so you can Update 1-by-1 or Update All!", "ឆែករកកម្មវិធីទាំងអស់ដែលមិនទាន់ Update រួចបង្ហាញបញ្ជីឱ្យអ្នកចុច Update ម្តងមួយ ឬ Update ទាំងអស់!");
                return true;
            case "BtnSecSyncLive":
                badge = L.T("Sync Live Cyber Radar", "ធ្វើបច្ចុប្បន្នភាពរ៉ាដាផ្ទាល់");
                symptom = L.T("Just closed a suspicious app or deleted an extension and want immediate confirmation.", "ទើបបិទកម្មវិធី ឬលុប Extension ហើយចង់ផ្ទៀងផ្ទាត់តារាងរ៉ាដាសុវត្ថិភាពភ្លាមៗ។");
                purpose = L.T("Synchronizes live Outbound TCP Radar, Browser Extensions, and Startup items in < 20ms.", "ធ្វើបច្ចុប្បន្នភាពតារាងភ្ជាប់ចេញក្រៅ, Browser Extensions និង Startup ភ្លាមៗ។");
                return true;
            case "BtnUpdateAllApps":
                badge = L.T("Update All Apps", "Update កម្មវិធីទាំងអស់");
                symptom = L.T("Multiple installed apps are outdated and clicking them one by one takes too long.", "មានកម្មវិធីចាស់ៗច្រើននៅលើម៉ាស៊ីន ដែលការអង្គុយ Update ម្តងមួយៗចំណាយពេលយូរ។");
                purpose = L.T("Automatically updates every outdated app in the list to its latest official version!", "ទាញយកនិង Update កម្មវិធីចាស់ៗទាំងអស់ក្នុងបញ្ជីទៅកំណែថ្មីចុងក្រោយដោយស្វ័យប្រវត្តិតែម្តង!");
                return true;
            case "BtnDeleteRiskyExt":
                badge = L.T("Delete All Risky Extensions", "លុប Extension សង្ស័យទាំងអស់");
                symptom = L.T("Multiple extensions hold broad Cookie / All-Website access that can hijack Facebook, Gmail, or Telegram.", "មាន Extension ច្រើនដែលមានសិទ្ធិអាន Cookies/ទិន្នន័យគ្រប់វេបសាយ អាចលួចគណនីការងារ។");
                purpose = L.T("Backs up to Vault and deletes ALL high-risk extensions in 1 click while keeping normal ones!", "រក្សា Backup ក្នុង Vault រួចលុប Extension ហានិភ័យទាំងអស់ចេញក្នុង ១-ចុច ដោយរក្សាទុកអាធម្មតា!");
                return true;
            case "BtnDeleteAllExt":
                badge = L.T("Delete ALL Browser Extensions", "លុប Browser Extensions ទាំងអស់");
                symptom = L.T("Employees or adware installed too many unwanted browser extensions and removing 1-by-1 is slow.", "បុគ្គលិក ឬមេរោគបានដំឡើង Extension ច្រើនពេញ Browser ធ្វើឱ្យយឺត/មិនសុវត្ថិភាព ហើយលុបម្តងមួយៗយូរ។");
                purpose = L.T("Backs up all extensions to ITS Vault and wipes ALL browser extensions clean in 1 click!", "រក្សាទុក Backup ក្នុង Vault សិន រួចសម្អាត Browser Extensions ទាំងអស់ចេញពីគ្រប់ Browser ភ្លាមៗក្នុង ១-ចុច!");
                return true;
            case "BtnScanNow":
                badge = L.T("Full Auto-Diagnose", "ស្កេនរកបញ្ហាទាំងមូល");
                symptom = L.T("Need a complete 360° health check of Disk, RAM, Network, Event Errors, BSODs & Security.", "ចង់ពិនិត្យសុខភាពកុំព្យូទ័រទាំងមូលឱ្យដឹងថាមានបញ្ហាអ្វីខ្លះដោយមិនប៉ះពាល់ឯកសារ។");
                purpose = L.T("Runs all 5 read-only specialist engines and recommends exact 1-click safe fixes.", "ឱ្យម៉ាស៊ីនជំនាញទាំង ៥ ស្កេនរកបញ្ហា និងណែនាំដំណោះស្រាយចំគោលដៅភ្លាមៗ។");
                return true;
            case "BtnRunCyberScan":
            case "BtnHubCyber":
                badge = L.T("Deep Cyber Anti-Hack Audit", "ស្កេនការពារ Anti-Hack");
                symptom = L.T("Suspect hidden infostealer, C2 connection, risky extensions, Hosts hijack, or remote tool.", "សង្ស័យមានគេលួច Hack គណនី, មេរោគភ្ជាប់ទៅក្រៅ, Extension លួច Cookies ឬកម្មវិធីបញ្ជាពីចម្ងាយ។");
                purpose = L.T("Audits 8 cyber vectors: Outbound TCP, Browser Extensions, Hosts, Defender PUA, Startup & Tasks.", "ស្កេនស៊ីជម្រៅ ៨ ផ្នែក ដើម្បីចាប់មេរោគ ការភ្ជាប់ចេញក្រៅ និងបិទចន្លោះប្រហោងសុវត្ថិភាព។");
                return true;
            case "BtnRunSpeedTest":
            case "BtnHubSpeed":
                badge = L.T("Ookla / MPTC Speed Test", "វាស់ល្បឿនស្តង់ដារ Speedtest / MPTC");
                symptom = L.T("User complains internet/Zoom/cloud is slow or wants accurate ISP speed verification.", "អតិថិជនត្អូញថាអ៊ីនធឺណិតយឺត ឬចង់តេស្តល្បឿនពិតប្រាកដដូច Speedtest.net និង MPTC SpeedTest។");
                purpose = L.T("Runs 8-stream parallel HTTP/1.1 TCP + Trimmed Mean against nearest local Cambodian / Ookla server.", "វាស់ល្បឿន Download/Upload ពិតប្រាកដ 8-Stream TCP ទៅកាន់ Server ក្នុងស្រុក (Speedtest / MPTC)។");
                return true;
            case "BtnScanLan":
                badge = L.T("LAN /24 Device Scanner", "ស្កេនឧបករណ៍ក្នុង LAN");
                symptom = L.T("Need to find IP/MAC address of a printer, router, NAS, or unknown PC on the office network.", "ចង់រកលេខ IP និង MAC Address របស់ព្រីនធ័រ ម៉ាស៊ីនបុគ្គលិក Router ឬ NAS ក្នុងបណ្តាញ។");
                purpose = L.T("Pings & resolves all active devices (.1–.254) with Hostname, MAC, Vendor & open ports.", "ស្កេនរកឧបករណ៍ទាំងអស់ក្នុង LAN ព្រមទាំងបង្ហាញឈ្មោះម៉ាស៊ីន MAC និងម៉ាកផលិត។");
                return true;
            case "BtnScanCctv":
                badge = L.T("IP Camera & NVR Discovery", "ស្កេនរកកាមេរ៉ា CCTV & NVR");
                symptom = L.T("Setting up or troubleshooting Hikvision/Dahua/ONVIF IP cameras & NVRs whose IPs are unknown.", "ដំឡើង ឬជួសជុលកាមេរ៉ា IP និងម៉ាស៊ីន NVR ដែលមិនចាំលេខ IP ក្នុងបណ្តាញ។");
                purpose = L.T("Scans subnet for CCTV ports (554, 8000, 37777, 9000, 80) + MAC OUI camera brands.", "ស្កេនរកគ្រប់ IP Camera និង NVR ក្នុង LAN ឱ្យចេញម៉ាក និងបើកផ្ទាំង Web/RTSP បានភ្លាម។");
                return true;
            case "BtnLoadWifi":
            case "BtnHubWifi":
                badge = L.T("Saved Wi-Fi Passwords", "មើលលេខសម្ងាត់ Wi-Fi");
                symptom = L.T("Staff forgot the office Wi-Fi password needed to connect another laptop, phone, or printer.", "បុគ្គលិកភ្លេចលេខសម្ងាត់ Wi-Fi ក្រុមហ៊ុន សម្រាប់ភ្ជាប់ទូរស័ព្ទ ឬកុំព្យូទ័រថ្មី។");
                purpose = L.T("Reads all saved Wi-Fi SSIDs and clear-text passwords stored on this Windows PC.", "បង្ហាញឈ្មោះ Wi-Fi និងលេខសម្ងាត់ទាំងអស់ដែលម៉ាស៊ីននេះធ្លាប់ភ្ជាប់ និងអាចចុច Copy ភ្លាម។");
                return true;
            case "BtnHubSlowPc":
            case "BtnRefreshHogs":
                badge = L.T("RAM & CPU Hog Hunter", "រកកម្មវិធីស៊ី RAM/CPU");
                symptom = L.T("PC fan spins loud, system freezes, or RAM usage exceeds 80–90%.", "កុំព្យូទ័រក្តៅ វិលកង្ហារខ្លាំង ដើរយឺតគាំងៗ ឬស៊ី RAM ខ្ពស់ជ្រុល។");
                purpose = L.T("Lists top memory/CPU processes so you can open their file location or safely end them.", "បង្ហាញកម្មវិធីដែលស៊ី RAM ធ្ងន់បំផុត ដើម្បីចុចបើកមើលទីតាំង ឬបិទកម្មវិធីនោះភ្លាម។");
                return true;
            case "BtnVerifySuspectFile":
            case "BtnBrowseSuspectFile":
                badge = L.T("Suspect File Verifier", "ពិនិត្យឯកសារសង្ស័យ");
                symptom = L.T("User downloaded an installer, AI tool, or attachment and isn't sure if it's a disguised virus.", "បុគ្គលិកទាញយក File ដំឡើង ឬឯកសារពី Telegram/Email ហើយមិនច្បាស់ថាជាមេរោគបន្លំឬអត់។");
                purpose = L.T("Checks Authenticode digital signature, SHA-256 hash, double-extension trap (.pdf.exe) & download URL without running it!", "ស្កេនហត្ថលេខាឌីជីថល ប្រភពវេបសាយទាញយក និងពិនិត្យកន្ទុយ File បន្លំ ដោយមិនបើកដំណើរការមេរោគឡើយ!");
                return true;
        }

        return false;
    }

    private sealed class IssueDisplayItem
    {
        public required string SeverityText { get; init; }
        public required Brush SeverityBrush { get; init; }
        public required Brush CardBorderBrush { get; init; }
        public required string Title { get; init; }
        public required string SpecialistTag { get; init; }
        public required string SafetyTagText { get; init; }
        public required Brush SafetyTagBg { get; init; }
        public required Brush SafetyTagBorder { get; init; }
        public required Brush SafetyTagFg { get; init; }
        public required string Detail { get; init; }
        public required string RecommendationFull { get; init; }
        public required string FixActionId { get; init; }
        public Visibility FixButtonVisibility { get; init; }
        public required Style ActionButtonStyle { get; init; }
        public required string FixButtonLabel { get; init; }
    }

    private sealed class RepairDisplayItem
    {
        public required string Id { get; init; }
        public required string Title { get; init; }
        public required string SymptomDisplay { get; init; }
        public required string PurposeDisplay { get; init; }
        public required string SafetyGuarantee { get; init; }
        public required string BadgeText { get; init; }
        public required Brush BadgeBg { get; init; }
        public required string RunLabel { get; init; }
    }

    private sealed class DriveDisplayItem
    {
        public required string Title { get; init; }
        public required string Meta { get; init; }
        public double UsedPercent { get; init; }
        public required string SpaceSummary { get; init; }
        public required string SmartText { get; init; }
        public required Brush BarBrush { get; init; }
    }

    private sealed class PortDisplayItem
    {
        public required string PortText { get; init; }
        public required string BindAddress { get; init; }
        public required string ScopeLabel { get; init; }
        public required Brush ScopeBg { get; init; }
        public required string ProcessText { get; init; }
        public required string ExePath { get; init; }
        public required string ServiceNote { get; init; }
        public required string LocateLabel { get; init; }
    }

    private sealed class CliCheatItem(string command, string purpose, string copyLabel)
    {
        public string Command { get; } = command;
        public string Purpose { get; } = purpose;
        public string CopyLabel { get; } = copyLabel;
    }

    private void PopulateRj45VisualDiagrams()
    {
        SolidColorBrush whiteBase = BrushHex("#F8FAFC");
        SolidColorBrush orange = BrushHex("#F97316");
        SolidColorBrush green = BrushHex("#16A34A");
        SolidColorBrush blue = BrushHex("#2563EB");
        SolidColorBrush brownStripe = BrushHex("#92400E");
        SolidColorBrush brownSolid = BrushHex("#78350F");

        List<Rj45PinVisualItem> t568B =
        [
            Rj45PinVisualItem.Striped(1, L.T("W-Org", "ស-ទឹកក្រូច"), "TX+", whiteBase, orange),
            Rj45PinVisualItem.Solid(2, L.T("Orange", "ទឹកក្រូច"), "TX-", orange),
            Rj45PinVisualItem.Striped(3, L.T("W-Grn", "ស-បៃតង"), "RX+", whiteBase, green),
            Rj45PinVisualItem.Solid(4, L.T("Blue", "ខៀវ"), "PoE+", blue),
            Rj45PinVisualItem.Striped(5, L.T("W-Blu", "ស-ខៀវ"), "PoE+", whiteBase, blue),
            Rj45PinVisualItem.Solid(6, L.T("Green", "បៃតង"), "RX-", green),
            Rj45PinVisualItem.Striped(7, L.T("W-Brn", "ស-ត្នោត"), "PoE-", whiteBase, brownStripe),
            Rj45PinVisualItem.Solid(8, L.T("Brown", "ត្នោត"), "PoE-", brownSolid)
        ];

        List<Rj45PinVisualItem> t568A =
        [
            Rj45PinVisualItem.Striped(1, L.T("W-Grn", "ស-បៃតង"), "TX+", whiteBase, green),
            Rj45PinVisualItem.Solid(2, L.T("Green", "បៃតង"), "TX-", green),
            Rj45PinVisualItem.Striped(3, L.T("W-Org", "ស-ទឹកក្រូច"), "RX+", whiteBase, orange),
            Rj45PinVisualItem.Solid(4, L.T("Blue", "ខៀវ"), "PoE+", blue),
            Rj45PinVisualItem.Striped(5, L.T("W-Blu", "ស-ខៀវ"), "PoE+", whiteBase, blue),
            Rj45PinVisualItem.Solid(6, L.T("Orange", "ទឹកក្រូច"), "RX-", orange),
            Rj45PinVisualItem.Striped(7, L.T("W-Brn", "ស-ត្នោត"), "PoE-", whiteBase, brownStripe),
            Rj45PinVisualItem.Solid(8, L.T("Brown", "ត្នោត"), "PoE-", brownSolid)
        ];

        Rj45T568BListControl.ItemsSource = t568B;
        Rj45T568BLabelsControl.ItemsSource = t568B;
        Rj45T568AListControl.ItemsSource = t568A;
        Rj45T568ALabelsControl.ItemsSource = t568A;
    }

    private sealed class Rj45PinVisualItem
    {
        public required string PinNumber { get; init; }
        public required string ColorLabel { get; init; }
        public required string SignalRole { get; init; }
        public required Brush BaseWireBrush { get; init; }
        public required Brush StripeBrush { get; init; }
        public required Brush ChipBorder { get; init; }
        public Visibility StripeVisibility { get; init; }

        public static Rj45PinVisualItem Striped(int pin, string label, string role, Brush white, Brush stripe) => new()
        {
            PinNumber = pin.ToString(),
            ColorLabel = label,
            SignalRole = role,
            BaseWireBrush = white,
            StripeBrush = stripe,
            ChipBorder = stripe,
            StripeVisibility = Visibility.Visible
        };

        public static Rj45PinVisualItem Solid(int pin, string label, string role, Brush color) => new()
        {
            PinNumber = pin.ToString(),
            ColorLabel = label,
            SignalRole = role,
            BaseWireBrush = color,
            StripeBrush = Brushes.Transparent,
            ChipBorder = color,
            StripeVisibility = Visibility.Collapsed
        };
    }

    private sealed class HogRowViewModel : INotifyPropertyChanged
    {
        public ProcessHogInfo? SourceHog { get; private set; }
        public string NamePid { get; private set; } = "";
        public string CpuText { get; private set; } = "";
        public Brush CpuBrush { get; private set; } = Brushes.White;
        public string MemText { get; private set; } = "";
        public Brush MemBrush { get; private set; } = Brushes.White;
        public string ExePath { get; private set; } = "-";
        public string PathNote { get; private set; } = "";
        public Brush RowBorder { get; private set; } = Brushes.Transparent;
        public string LocateTip { get; private set; } = "";
        public string EndTip { get; private set; } = "";

        public event PropertyChangedEventHandler? PropertyChanged;

        public void Update(
            ProcessHogInfo h,
            Brush cpuBrush,
            Brush memBrush,
            Brush rowBorder,
            string pathNote,
            string locateTip,
            string endTip)
        {
            SourceHog = h;
            NamePid = $"{h.Name} ({h.Pid})";
            CpuText = $"{h.CpuPercent:F1}%";
            CpuBrush = cpuBrush;
            MemText = $"{h.MemoryMb:N0} MB";
            MemBrush = memBrush;
            ExePath = h.ExePath;
            PathNote = pathNote;
            RowBorder = rowBorder;
            LocateTip = locateTip;
            EndTip = endTip;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        }
    }

    private sealed class StartupDisplayItem(StartupItemInfo source, bool isLightTheme)
    {
        public StartupItemInfo Source { get; } = source;
        public string Name => Source.Name;
        public string Command => Source.Command;
        public string Location => Source.Location;
        public string LocateLabel => L.T("📂 Locate", "📂 ទីតាំង");
        public string QuarantineLabel => L.T("Quarantine", "ដាក់ដាច់ដោយឡែក");
        public string RiskBadge => Source.IsSuspicious ? $"⚠ {Source.RiskReason}" : "";
        public Brush RowBorderBrush { get; } = source.IsSuspicious
            ? BrushHex("#EF4444")
            : BrushHex(isLightTheme ? "#CBD5E1" : "#334155");
    }
}
