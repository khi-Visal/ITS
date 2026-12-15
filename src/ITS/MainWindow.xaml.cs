using System.Diagnostics;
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
    private readonly DiagnosticEngine _diagEngine = new();
    private readonly LiveMonitor _liveMonitor = new();
    private readonly DispatcherTimer _liveTimer = new();
    private readonly CancellationTokenSource _liveCts = new();
    private SystemSnapshot? _lastSnapshot;
    private DesktopEnvironmentInfo? _lastDesktopEnv;
    private List<DiagnosticIssue> _lastIssues = [];
    private List<InstalledAppInfo> _installedAppsCache = [];
    private List<ServiceStatusInfo> _servicesCache = [];
    private List<CctvDeviceInfo> _lastCctvDevices = [];
    private List<LanDeviceInfo> _lastLanDevices = [];
    private List<ProcessHogInfo> _lastHogs = [];
    private List<WifiCredentialInfo> _lastWifi = [];
    private CyberAuditReport? _lastCyberReport;
    private FileInspectionResult? _lastFileInspection;
    private string _repairCategoryFilter = "All";
    private string _repairSearchQuery = "";
    private bool _showExposedPortsOnly;
    private bool _isBusy;
    private bool _netProbeRunning;
    private int _liveTickCount;

    public MainWindow()
    {
        InitializeComponent();
        ApplyLanguageText();
        UpdateAdminBadge();
        PopulateStaticReferences();
        _liveMonitor.SampleCpuMemoryUptime();
        SetupLiveTelemetryTimer();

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

        Loaded += async (_, _) =>
        {
            RefreshResourceHogs();
            await RunAutoDiagnoseAsync();
            await LoadDesktopEnvironmentAsync();
            await RunCyberAuditUIAsync(silent: true);
        };
        Closed += (_, _) =>
        {
            _liveTimer.Stop();
            _liveCts.Cancel();
        };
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
        TxtKpiRam.Text = m.RamTotalGb > 0 ? $"{m.RamPercent:F1}%" : "--";
        PbKpiRam.Value = m.RamPercent;
        PbKpiRam.Foreground = m.RamPercent >= 88
            ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
            : m.RamPercent >= 75
                ? new SolidColorBrush(Color.FromRgb(245, 158, 11))
                : new SolidColorBrush(Color.FromRgb(34, 211, 238));
        TxtKpiCpu.Text = $"{m.CpuPercent}% CPU • {m.RamUsedGb:F1}/{m.RamTotalGb:F1} GB";

        if (_lastSnapshot != null)
        {
            _lastSnapshot.CpuLoadPercent = m.CpuPercent;
            _lastSnapshot.RamUsedGb = m.RamUsedGb;
            _lastSnapshot.RamTotalGb = m.RamTotalGb;
            _lastSnapshot.Uptime = m.Uptime;
            TxtOsSubline.Text = $"{_lastSnapshot.OsCaption} • {L.T("Uptime", "បើកម៉ាស៊ីន")}: {m.Uptime.Days}d {m.Uptime.Hours}h {m.Uptime.Minutes}m {m.Uptime.Seconds}s" +
                                (_lastSnapshot.PendingReboot ? $" • ⚠ {L.T("Reboot Pending", "រង់ចាំ Restart")}" : "");
        }

        _liveTickCount++;
        if (_liveTickCount % 3 == 0 && !_netProbeRunning)
        {
            _netProbeRunning = true;
            try
            {
                var (lat, ip) = await _liveMonitor.ProbeNetworkQuickAsync(_liveCts.Token);
                TxtKpiNet.Text = lat == "Offline" ? L.T("Offline", "គ្មានអ៊ីនធឺណិត") : lat;
                string dnsPart = TranslateDnsStatus(_lastSnapshot?.DnsStatus);
                TxtKpiDns.Text = $"IP {ip} • DNS: {dnsPart}";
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
    }

    private void UpdateAdminBadge()
    {
        bool isAdmin = CommandRunner.IsAdministrator();
        if (isAdmin)
        {
            BadgeAdmin.Background = new SolidColorBrush(Color.FromRgb(16, 48, 40));
            BadgeAdmin.BorderBrush = new SolidColorBrush(Color.FromRgb(16, 185, 129));
            TxtAdminBadge.Foreground = new SolidColorBrush(Color.FromRgb(110, 231, 183));
            TxtAdminBadge.Text = L.T("Administrator Mode", "សិទ្ធិ Administrator");
            BtnRunAsAdmin.Visibility = Visibility.Collapsed;
        }
        else
        {
            BadgeAdmin.Background = new SolidColorBrush(Color.FromRgb(43, 34, 18));
            BadgeAdmin.BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
            TxtAdminBadge.Foreground = new SolidColorBrush(Color.FromRgb(252, 211, 77));
            TxtAdminBadge.Text = L.T("Standard User (Safe Scan)", "អ្នកប្រើប្រាស់ធម្មតា");
            BtnRunAsAdmin.Visibility = Visibility.Visible;
        }
    }

    private void ApplyLanguageText()
    {
        TxtBrandSub.Text = L.T("Cyber Defense & IT Engineering", "ការពារ Anti-Hack & ជំនួយការ IT");
        TxtGlobalSearchHint.Text = L.T("Quick find fix/tool (Ctrl+K)...", "ស្វែងរកមុខងារជួសជុលរហ័ស (Ctrl+K)...");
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

        BtnRunAsAdmin.Content = L.T("Run as Admin", "បើកជា Admin");
        BtnToggleLang.Content = L.Current == AppLanguage.Kh ? "🌐 ភាសា: ខ្មែរ (ប្តូរ EN)" : "🌐 Lang: EN (ប្តូរខ្មែរ)";
        BtnCopySummary.Content = L.T("Copy Ticket", "ចម្លង Ticket");
        BtnExportHtml.Content = L.T("Export Report", "នាំចេញរបាយការណ៍");
        BtnScanNow.Content = L.T("⚡ Scan Now", "⚡ ស្កេនរកបញ្ហា");

        LblHealthScore.Text = L.T("HEALTH SCORE", "ពិន្ទុសុខភាពប្រព័ន្ធ");
        LblKpiCpuRam.Text = L.T("CPU / RAM", "CPU / RAM");
        LblKpiNetwork.Text = L.T("NETWORK & DNS", "បណ្តាញ & DNS");
        LblKpiStorage.Text = L.T("TEMP & STORAGE", "ថាសផ្ទុក & TEMP");
        LblKpiSecurity.Text = L.T("SHIELD & SERIAL", "ការពារ & លេខ Serial");
        TxtLiveCpuBadge.Text = L.T("● LIVE", "● ផ្ទាល់");
        TxtLiveNetBadge.Text = L.T("● LIVE", "● ផ្ទាល់");

        LblFindingsTitle.Text = L.T("Specialist Findings & One-Click Safe Fixes", "លទ្ធផលវិភាគរបស់អ្នកជំនាញ និងការជួសជុលដោយសុវត្ថិភាព");
        LblQuickHubTitle.Text = L.T("⚡ WORKPLACE & CYBER:", "⚡ មុខងារប្រចាំថ្ងៃ & ការពារ:");
        BtnHubCyber.Content = L.T("🛡️ AI Anti-Hack Scan", "🛡️ ស្កេនការពារ Hack");
        BtnHubPrinterRpc.Content = L.T("🖨️ Fix Printer 0x11b", "🖨️ កែ Printer 0x11b");
        BtnHubWifi.Content = L.T("📶 Wi-Fi Passwords", "📶 មើលលេខសម្ងាត់ Wi-Fi");
        BtnHubSlowPc.Content = L.T("🔥 Slow PC Hogs", "🔥 រកកម្មវិធីស៊ី RAM/CPU");
        BtnHubOneDrive.Content = L.T("☁️ Reset OneDrive", "☁️ កែ OneDrive គាំង");
        BtnHubClipScrub.Content = L.T("✨ Scrub Clipboard", "✨ លុប Password ក្នុង Copy");
        BtnHubSpeed.Content = L.T("🚀 Speed Test", "🚀 វាស់ល្បឿន Net");
        BtnAutoFixSafe.Content = L.T("⚡ Auto-Fix Safe Items", "⚡ ជួសជុលសុវត្ថិភាពទាំងអស់");
        LblRepairsHeader.Text = L.T("IT Technician Repair Toolkit (Guarded Against Data Loss)", "ឧបករណ៍ជួសជុល IT (ការពារមិនឱ្យបាត់បង់ឯកសារ)");
        BtnCatAll.Content = L.T("All", "ទាំងអស់");
        BtnCatSystem.Content = L.T("System", "ប្រព័ន្ធ Windows");
        BtnCatNetwork.Content = L.T("Network", "បណ្តាញ Network");
        BtnCatStorage.Content = L.T("Storage", "ថាសផ្ទុក");
        BtnCatHardware.Content = L.T("Hardware", "គ្រឿងម៉ាស៊ីន");
        BtnCatSecurity.Content = L.T("Security", "សុវត្ថិភាព");

        // Desktop Support View
        LblDesktopHeader.Text = L.T("Desktop Support Engineer — Domain, Printers, Wi-Fi Keys, Slow PC Hogs & BSOD", "ជំនួយការកុំព្យូទ័រ (Desktop) — Domain, ព្រីនធ័រ, Wi-Fi Password, កម្មវិធីគាំងយឺត & BSOD");
        BtnRefreshDesktop.Content = L.T("🔄 Refresh Desktop Info", "🔄 ធ្វើបច្ចុប្បន្នភាព");
        BtnDeskPrinterRpc.Content = L.T("🖨️ Fix Shared Printer 0x11b", "🖨️ កែ Printer Share 0x11b");
        BtnDeskTeams.Content = L.T("💬 Clear Teams Cache", "💬 សម្អាត Teams Cache");
        BtnDeskOutlook.Content = L.T("📧 Clear Outlook RoamCache", "📧 សម្អាត Outlook Cache");
        BtnDeskOneDrive.Content = L.T("☁️ Reset OneDrive", "☁️ កែ OneDrive គាំង");
        BtnDeskBrowserCache.Content = L.T("🌐 Clean Web/ERP Cache", "🌐 សម្អាត Cache Web (រក្សា Login)");
        BtnDeskClipboard.Content = L.T("📋 Fix Copy/Paste & RDP", "📋 កែ Copy/Paste & RDP");
        BtnDeskUsbUnlock.Content = L.T("🔌 Unlock USB Write", "🔌 ដោះសោ USB Write-Protect");
        BtnDeskSmbClear.Content = L.T("📂 Clear SMB Login", "📂 ផ្តាច់ Share ចាស់ (net use)");
        BtnDeskGpo.Content = L.T("🏢 gpupdate /force", "🏢 ទាញគោលការណ៍ gpupdate");
        BtnDeskSpooler.Content = L.T("🖨️ Clear Print Spooler", "🖨️ ជួសជុលព្រីនធ័រគាំង");
        BtnDeskBattery.Content = L.T("🔋 Battery Report", "🔋 ពិនិត្យសុខភាពថ្ម");
        BtnDeskStore.Content = L.T("🏬 Reset MS Store", "🏬 ជួសជុល MS Store");
        LblHogsTitle.Text = L.T("🔥 Top Memory & CPU Hogs (Why Is PC Slow?)", "🔥 កម្មវិធីប្រើ RAM & CPU ខ្ពស់បំផុត (រកមូលហេតុម៉ាស៊ីនយឺត)");
        BtnRefreshHogs.Content = L.T("🔄 Refresh", "🔄 ពិនិត្យថ្មី");
        LblWifiTitle.Text = L.T("📶 Saved Office Wi-Fi Passwords", "📶 មើលលេខសម្ងាត់ Wi-Fi ដែលធ្លាប់ភ្ជាប់");
        BtnLoadWifi.Content = L.T("🔑 Reveal Wi-Fi Keys", "🔑 បង្ហាញ Wi-Fi Password");
        if (_lastWifi.Count == 0)
            TxtWifiHint.Text = L.T("Click 'Reveal Wi-Fi Keys' to view saved Wi-Fi SSIDs and passwords on this PC.", "ចុចប៊ូតុង 'បង្ហាញ Wi-Fi Password' ដើម្បីមើលឈ្មោះ Wi-Fi និងលេខសម្ងាត់ដែលរក្សាទុកលើម៉ាស៊ីននេះ។");
        LblDesktopEnvTitle.Text = L.T("🏢 Enterprise Identity, Domain, Local Admins & Mapped Drives", "🏢 ព័ត៌មាន Domain / Entra ID, Admin ម៉ាស៊ីន និងថាសបណ្តាញ");
        LblDeskCardDomain.Text = L.T("DOMAIN / ENTRA ID", "ស្ថានភាព DOMAIN / ENTRA ID");
        LblDeskCardAdmins.Text = L.T("LOCAL ADMINISTRATORS", "អ្នកគ្រប់គ្រងម៉ាស៊ីន (ADMINS)");
        LblDeskCardMapped.Text = L.T("MAPPED DRIVES & LOGON", "ថាសបណ្តាញ & ម៉ាស៊ីនបញ្ជូល");
        LblAssetTitle.Text = L.T("🏷️ Hardware Asset, Serial Number & License", "🏷️ ព័ត៌មានម៉ាស៊ីន លេខ Serial Number និងអាជ្ញាប័ណ្ណ");
        BtnCopySerial.Content = L.T("📋 Copy Serial & Asset", "📋 ចម្លង Serial");
        LblAssetCardModel.Text = L.T("MODEL & VENDOR", "ម៉ូដែល & ក្រុមហ៊ុនផលិត");
        LblAssetCardSerial.Text = L.T("SERIAL NUMBER (S/N)", "លេខ SERIAL (S/N)");
        LblAssetCardGpu.Text = L.T("GPU & CPU", "ក្រាហ្វិក GPU & CPU");
        LblAssetCardLic.Text = L.T("LICENSE & BITLOCKER", "អាជ្ញាប័ណ្ណ & BITLOCKER");
        LblPrintersTitle.Text = L.T("🖨️ Installed Printers & Ports", "🖨️ បញ្ជីព្រីនធ័រដែលបានដំឡើង");
        LblDrivesTitle.Text = L.T("Fixed Drives, SMART & CHKDSK / Cleanmgr Tools", "ថាសផ្ទុក SMART & ឧបករណ៍ Temp+Prefetch / CHKDSK / Cleanmgr");
        BtnDiskPrefetch.Content = L.T("✨ Temp + Prefetch", "✨ សម្អាត Temp + Prefetch");
        BtnDiskChkdsk.Content = L.T("🔍 CHKDSK C: /scan", "🔍 ស្កេនថាស CHKDSK");
        BtnDiskCleanmgr.Content = L.T("✨ Open Cleanmgr", "✨ សម្អាតថាស Cleanmgr");
        BtnDiskWinsxs.Content = L.T("📦 WinSxS Cleanup", "📦 សម្អាត WinSxS");
        LblBsodTitle.Text = L.T("💥 BSOD Crash Analyzer (30d)", "💥 វិភាគប្រវត្តិ Blue Screen (BSOD 30 ថ្ងៃ)");
        LblEventsTitle.Text = L.T("Windows Event Errors (24h)", "កំហុស Windows Events (24 ម៉ោង)");

        // Network Admin View
        LblNetHeader.Text = L.T("Network Administrator — Speed, LAN Scanner, Traceroute, DNS & Ports", "គ្រប់គ្រងបណ្តាញ (Network Admin) — វាស់ល្បឿន, ស្កេន LAN, Traceroute, DNS & Ports");
        LblSpeedTitle.Text = L.T("🚀 Internet Speed & ISP Test", "🚀 វាស់ល្បឿនអ៊ីនធឺណិត និងពិនិត្យក្រុមហ៊ុន ISP");
        TxtSpeedStatus.Text = L.T("Steady-state Download/Upload Mbps, Ping latency, Jitter, Public IP & ISP.", "វាស់ល្បឿន Download/Upload Mbps ថេរពិត, Ping, Jitter, Public IP និង ISP។");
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
        BtnNetLanShare.Content = L.T("Enable LAN Sharing", "បើក LAN Share/Printer");
        BtnNetClearSmb.Content = L.T("Clear SMB Sessions", "ផ្តាច់ SMB ចាស់");
        BtnNetFlushArp.Content = L.T("Flush ARP", "សម្អាត ARP");
        BtnNetResetWinsock.Content = L.T("Reset Winsock", "ជួសជុល Winsock");
        BtnShowRoutes.Content = L.T("🗺️ Route Table", "🗺️ មើល Route Table");
        if (TxtNetAdminOutput.Text.StartsWith("Traceroute,") || TxtNetAdminOutput.Text.StartsWith("លទ្ធផល"))
            TxtNetAdminOutput.Text = L.T("Traceroute, DNS Lookup, Port Scan, and Route Table output appears here...", "លទ្ធផល Traceroute, ពិនិត្យ DNS, ស្កេន Port និង Route Table នឹងបង្ហាញនៅទីនេះ...");
        LblLanScannerTitle.Text = L.T("📡 LAN / ARP Network Device Discovery (IP, Hostname, MAC, Vendor)", "📡 ស្កេនឧបករណ៍ក្នុង LAN (IP, ឈ្មោះម៉ាស៊ីន, MAC, ក្រុមហ៊ុនផលិត)");
        BtnScanLan.Content = L.T("🔍 Scan LAN /24", "🔍 ស្កេន LAN /24");
        LblAdaptersTitle.Text = L.T("Network Adapters", "បញ្ជីកាតបណ្តាញ (Network Adapters)");
        LblPortsTitle.Text = L.T("Active Listening TCP Ports", "តារាង Port TCP ដែលកំពុងបើក");
        ColPortNum.Text = L.T("PORT", "លេខ PORT");
        ColPortIp.Text = L.T("BIND IP", "អាសយដ្ឋាន IP");
        ColPortScope.Text = L.T("SCOPE", "កម្រិតការពារ");
        ColPortProc.Text = L.T("PROCESS (PID)", "កម្មវិធី (PID)");
        ColPortPurpose.Text = L.T("SERVICE / PURPOSE", "មុខងារសេវាកម្ម");
        BtnTogglePortsFilter.Content = _showExposedPortsOnly
            ? L.T("Show All Ports", "បង្ហាញ Port ទាំងអស់")
            : L.T("Exposed (LAN) Only", "បង្ហាញតែ Port បើកក្រៅ");

        // Software & Tools View
        LblSoftwareHeader.Text = L.T("Software & Tools — Inventory, Winget Updates, Services & Admin Consoles", "កម្មវិធី & ឧបករណ៍ — បញ្ជីកម្មវិធី, Winget Updates, Services & ឧបករណ៍ Windows");
        LblAdminConsolesTitle.Text = L.T("⚙️ Essential Windows Engineering & Admin Tools", "⚙️ ផ្លូវកាត់បើកឧបករណ៍គ្រប់គ្រង Windows សំខាន់ៗ");
        BtnToolDevMgmt.Content = L.T("🔌 Device Manager", "🔌 គ្រប់គ្រង Driver (Device Mgr)");
        BtnToolDiskMgmt.Content = L.T("💽 Disk Management", "💽 គ្រប់គ្រងថាស (Disk Mgmt)");
        BtnToolServices.Content = L.T("⚙️ Services (services.msc)", "⚙️ សេវាកម្ម Windows (Services)");
        BtnToolEventVwr.Content = L.T("📜 Event Viewer", "📜 មើលកំណត់ត្រាកំហុស (Logs)");
        BtnToolTaskSchd.Content = L.T("⏱️ Task Scheduler", "⏱️ កម្មវិធីកំណត់ម៉ោង (Tasks)");
        BtnToolNcpa.Content = L.T("🌐 Network Connections", "🌐 ការកំណត់បណ្តាញ (Network)");
        BtnToolPrinters.Content = L.T("🖨️ Printers", "🖨️ គ្រប់គ្រងព្រីនធ័រ");
        BtnToolMstsc.Content = L.T("🖥️ Remote Desktop (mstsc)", "🖥️ បញ្ជាពីចម្ងាយ (Remote)");
        BtnToolResmon.Content = L.T("📊 Resource Monitor", "📊 តាមដានធនធានម៉ាស៊ីន");
        BtnToolMsinfo.Content = L.T("ℹ️ System Info (msinfo32)", "ℹ️ ព័ត៌មានម៉ាស៊ីនលម្អិត");
        BtnToolWinget.Content = L.T("🔍 Winget Outdated Apps", "🔍 ពិនិត្យកម្មវិធីត្រូវ Update");
        LblAppsListTitle.Text = L.T("📦 Installed Applications", "📦 បញ្ជីកម្មវិធីដែលបានដំឡើងលើម៉ាស៊ីន");
        BtnLoadApps.Content = L.T("Load / Refresh", "ទាញយកបញ្ជី");
        BtnExportApps.Content = L.T("Export CSV", "រក្សាទុកជា CSV");
        LblServicesTitle.Text = L.T("⚙️ Windows Services Inspector", "⚙️ ពិនិត្យសេវាកម្ម Windows Services");
        BtnLoadServices.Content = L.T("Load Services", "ទាញយក Services");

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
            "💡 Straight-Through Cable (PC / IP Camera / AP ↔ Switch / Router / NVR): Crimp T568B ↔ T568B on both ends  |  Crossover (Old PC ↔ PC): T568B ↔ T568A\n⚡ Data 100Mbps uses Pins 1, 2 (TX) & 3, 6 (RX) • Gigabit 1000Mbps & PoE use all 8 wires (Pins 4,5 +PoE / 7,8 -PoE) • Max Cat5e/Cat6 length = 100 meters.",
            "💡 ខ្សែត្រង់ Straight-Through (PC / កាមេរ៉ា / Wi-Fi AP ↔ Switch / Router / NVR)៖ កិប T568B ↔ T568B ទាំងសងខាង  |  ខ្សែខ្វែង Crossover៖ T568B ↔ T568A\n⚡ ទិន្នន័យ 100Mbps ប្រើជើង 1,2 (TX) និង 3,6 (RX) • Gigabit 1000Mbps & ភ្លើងកាមេរ៉ា PoE ប្រើទាំង 8 សរសៃ (4,5 ភ្លើង+ / 7,8 ភ្លើង-) • ប្រវែងអតិបរមា = 100 ម៉ែត្រ។");
        LblOsiTitle.Text = L.T("📚 OSI 7-Layer Troubleshooting & Key Ports", "📚 មូលដ្ឋាន OSI 7-Layer និងលេខ Port សំខាន់ៗ");
        TxtOsiBody.Text = L.T(
            "7. Application: HTTP(80), HTTPS(443), DNS(53), DHCP(67/68), RDP(3389), RTSP(554)\n6. Presentation: TLS/SSL Certificates, Encoding\n5. Session: SMB(445), RPC(135), NetBIOS(139)\n4. Transport: TCP (Reliable) vs UDP (Streaming/DNS/VoIP)\n3. Network: IPv4/IPv6, Router, Subnet, ICMP Ping\n2. Data Link: MAC Address, Switch, VLAN, ARP\n1. Physical: RJ45 Cable, Fiber, Wi-Fi Signal, PoE Power",
            "៧. Application (កម្មវិធី)៖ HTTP(80), HTTPS(443), DNS(53), DHCP(67/68), RDP(3389), RTSP(554)\n៦. Presentation (ទម្រង់/កូដ)៖ វិញ្ញាបនបត្រ SSL/TLS, ការបំប្លែងទិន្នន័យ\n៥. Session (សម័យប្រើ)៖ ចែករំលែកឯកសារ SMB(445), RPC(135)\n៤. Transport (ដឹកជញ្ជូន)៖ TCP (ស្ថិរភាព) និង UDP (វីដេអូ/DNS/សំឡេង)\n៣. Network (បណ្តាញ)៖ IP Address, Router, Subnet, Ping\n២. Data Link (MAC/Switch)៖ MAC Address, Switch, VLAN, ARP\n១. Physical (រូបវន្ត)៖ ខ្សែ RJ45, Fiber, សញ្ញា Wi-Fi, ភ្លើង PoE");
        LblCliCheatTitle.Text = L.T("⌨️ Essential IT Networking & Support CLI Commands (Click Copy)", "⌨️ ពាក្យបញ្ជា CMD/PowerShell សំខាន់ៗសម្រាប់ IT (ចុចចម្លងប្រើ)");

        // CCTV View
        LblCctvHeader.Text = L.T("CCTV & IP Camera Specialist — Discovery, RTSP Probe, Storage & PoE Calculator", "កាមេរ៉ាសុវត្ថិភាព (CCTV) — ស្កេនរកកាមេរ៉ា, តេស្ត RTSP, គណនា Hard Disk & PoE");
        LblCctvScanTitle.Text = L.T("📡 Discover IP Cameras & NVRs on Local Network", "📡 ស្កេនរក IP Camera និង NVR ក្នុងបណ្តាញ LAN");
        TxtCctvScanSub.Text = L.T(
            "Probes RTSP (554), Hikvision (8000), Dahua (37777), ONVIF (3702), HTTP (80/8080) + MAC OUI",
            "ស្កេនរក Port 554 (RTSP), 8000 (Hikvision), 37777 (Dahua), 3702 (ONVIF), 80/8080 និងម៉ាកកាមេរ៉ា");
        BtnScanCctv.Content = L.T("📹 Scan Cameras /24", "📹 ស្កេនរកកាមេរ៉ា /24");
        LblRtspTitle.Text = L.T("🎥 RTSP Stream Probe & Brand URL Generator", "🎥 តេស្ត RTSP Stream & បង្កើត Link កាមេរ៉ាតាម Brand");
        BtnProbeCctv.Content = L.T("🔍 Probe RTSP & Ports", "🔍 តេស្ត RTSP & Ports");
        BtnCopyRtsp.Content = L.T("📋 Copy RTSP URLs", "📋 ចម្លង RTSP URLs");
        LblCctvCalcTitle.Text = L.T("💾 CCTV Storage & NVR Bandwidth Calculator", "💾 គណនាទំហំ Hard Disk និង Bandwidth សម្រាប់ CCTV");
        LblCamCount.Text = L.T("Cameras", "ចំនួនកាមេរ៉ា");
        LblCamRes.Text = L.T("Resolution", "កម្រិតច្បាស់");
        LblCamCodec.Text = L.T("Codec", "ប្រភេទវីដេអូ");
        LblCamFps.Text = L.T("FPS", "រូប/វិនាទី (FPS)");
        LblCamDays.Text = L.T("Days", "ចំនួនថ្ងៃថត");
        LblCamDuty.Text = L.T("Record %", "ភាគរយថត (%)");
        BtnCalcCctvStorage.Content = L.T("Calculate", "គណនា");
        LblPoeTitle.Text = L.T("⚡ PoE Switch Budget & Cable Distance", "⚡ គណនាថាមពល PoE Switch & ចម្ងាយខ្សែ");
        LblPoeAf.Text = L.T("802.3af (15W)", "កាមេរ៉ា 15W (af)");
        LblPoeAt.Text = L.T("802.3at (30W)", "កាមេរ៉ា 30W (at)");
        LblPoeSwitchW.Text = L.T("Switch Watts", "កម្លាំង Switch (W)");
        BtnCalcPoe.Content = L.T("Check PoE", "ពិនិត្យ PoE");

        // Security / Cyber Anti-Hack View
        LblSecHeader.Text = L.T("🛡️ Cyber & Anti-Hack Shield — AI-Era Infostealer, Phishing & Outbound Radar", "🛡️ ប្រព័ន្ធការពារ Anti-Hack សម័យ AI — ស្កេនមេរោគលួចទិន្នន័យ, ឯកសារបន្លំ & ការភ្ជាប់ក្រៅ");
        BtnRunCyberScan.Content = L.T("🔍 Deep Cyber Audit", "🔍 ស្កេនសុវត្ថិភាពស៊ីជម្រៅ");
        LblCyberScoreTitle.Text = L.T("CYBER SHIELD SCORE", "ពិន្ទុសុវត្ថិភាព CYBER");
        LblCyberConnKpi.Text = L.T("OUTBOUND RADAR", "ការភ្ជាប់ចេញក្រៅ");
        LblCyberExtKpi.Text = L.T("BROWSER EXTENSIONS", "កម្មវិធីបន្ថែម BROWSER");
        LblCyberRemoteKpi.Text = L.T("REMOTE CONTROL WATCH", "តាមដានកម្មវិធីបញ្ជាពីចម្ងាយ");
        BtnSecAiHarden.Content = L.T("🛡️ Activate AI Anti-Hack Shield", "🛡️ បើករបាំងការពារ Anti-Hack សម័យ AI");
        BtnSecShowExt.Content = L.T("👁️ Show File Extensions (.exe)", "👁️ បង្ហាញកន្ទុយ File (.exe)");
        BtnSecScrubClip.Content = L.T("✨ Scrub Clipboard Passwords", "✨ លុប Password ក្នុង Clipboard");
        BtnSecRestorePt.Content = L.T("🛡️ Create Restore Point", "🛡️ បង្កើត Restore Point");
        BtnSecDefender.Content = L.T("🔍 Defender Quick Scan", "🔍 ស្កេនមេរោគរហ័ស");
        BtnSecFirewall.Content = L.T("🔥 Enable Firewall", "🔥 បើក Firewall ទាំងអស់");
        BtnSecHosts.Content = L.T("📄 Backup & Restore Hosts", "📄 Backup & ស្តារ Hosts ដើម");
        BtnOpenVault.Content = L.T("📂 Open ITS Backup Vault", "📂 បើកថត Backup Vault");
        LblFileVerifierTitle.Text = L.T("🔬 Suspect File / Fake AI App Verifier (Digital Signature, SHA-256 & Download URL)", "🔬 ពិនិត្យឯកសារ ឬកម្មវិធី AI សង្ស័យ (ហត្ថលេខាឌីជីថល, SHA-256 & ប្រភពវេបសាយទាញយក)");
        BtnBrowseSuspectFile.Content = L.T("📂 Browse...", "📂 ជ្រើសរើស File...");
        BtnVerifySuspectFile.Content = L.T("🔍 Check File Safety", "🔍 ពិនិត្យសុវត្ថិភាព File");
        BtnCopySuspectHash.Content = L.T("📋 Copy SHA-256", "📋 ចម្លង SHA-256");
        LblCyberChecksTitle.Text = L.T("🛡️ 8-Vector Anti-Hack & Data-Theft Posture Audit", "🛡️ លទ្ធផលត្រួតពិនិត្យសុវត្ថិភាពប្រឆាំងការ Hack និងការលួចទិន្នន័យ");
        LblOutboundRadarTitle.Text = L.T("🌐 Live Outbound External Connections Radar", "🌐 រ៉ាដាតាមដានកម្មវិធីកំពុងភ្ជាប់ទៅអ៊ីនធឺណិតខាងក្រៅ");
        LblBrowserExtTitle.Text = L.T("🔐 Browser Extensions Cookie / Session Audit", "🔐 ត្រួតពិនិត្យ Browser Extensions ដែលអាចអាន Cookies/គណនី");
        LblStartupTitle.Text = L.T("Startup Registry Inspector (Quarantine Backs Up To Vault)", "កម្មវិធីបើកពេលចូល Windows (Quarantine មាន Backup ទុកក្នុង Vault)");

        // Audit View
        LblAuditHeader.Text = L.T("Safety Guardrails & Live Activity Console", "គោលការណ៍ការពារឯកសារ និងកំណត់ត្រាសកម្មភាព");
        LblSafetyPolicyTitle.Text = L.T("How ITS Protects Important Files & System Stability", "របៀបដែល ITS ការពារឯកសារសំខាន់ៗរបស់អ្នក");
        TxtSafetyPolicyBody.Text = L.T(
            "1. Read-Only Auto-Diagnosis: Scanning inspects health metrics without modifying files or registry.\n2. Hard Path Allowlist: Temp/Prefetch cleanup strictly validates paths against %TEMP%, Windows\\Temp, and Windows\\Prefetch (preserving Layout.ini); Desktop, Documents, Downloads, Pictures, Music, Videos, and OneDrive are blocked by code.\n3. Automatic Vault Backups: Quarantine and hosts edits export a reversible copy to %LocalAppData%\\ITS\\Vault first.\n4. Transparent Execution: Every repair action logs exact command output below.",
            "១. ការស្កេនរកបញ្ហា (Read-Only)៖ មិនកែប្រែ ឬលុបឯកសារណាមួយឡើយនៅពេលស្កេន។\n២. ប្រព័ន្ធការពារផ្លូវឯកសារ (SafetyGuard)៖ មុខងារសម្អាតអាចលុបបានតែក្នុង %TEMP%, Windows\\Temp និង Windows\\Prefetch (រក្សា Layout.ini) ប៉ុណ្ណោះ; Desktop, Documents, Downloads, Pictures និង OneDrive ត្រូវបានការពារជាដាច់ខាត។\n៣. រក្សាទុក Backup ស្វ័យប្រវត្តិ៖ រាល់ការ Quarantine ឬកែ Hosts ត្រូវបានចម្លងទុកក្នុង Vault (%LocalAppData%\\ITS\\Vault) ជាមុន។\n៤. តម្លាភាព៖ រាល់សកម្មភាពជួសជុលមានកំណត់ត្រាច្បាស់លាស់ខាងក្រោម។");
        LblConsoleTitle.Text = L.T("Live Action Output & Audit History", "លទ្ធផលប្រតិបត្តិការផ្ទាល់");
        BtnOpenReportsFolder.Content = L.T("Open Reports Folder", "បើកថតរបាយការណ៍");
        if (TxtBottomStatus.Text.StartsWith("Ready.") || TxtBottomStatus.Text.StartsWith("រួចរាល់"))
            TxtBottomStatus.Text = L.T("Ready. Zero-data-loss protection active.", "រួចរាល់។ ប្រព័ន្ធការពារឯកសារសំខាន់កំពុងដំណើរការ។");

        UpdateAdminBadge();
        PopulateRepairCatalog();
        PopulateStaticReferences();
        UpdateSubnetCalculation();
        UpdateCctvStorageCalculation();
        UpdatePoeCalculation();
        RenderLanDevices();
        RenderCctvDevices();
        RenderResourceHogs();
        RenderWifiCredentials();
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

        if (tag == "Software" && _installedAppsCache.Count == 0)
            await LoadInstalledAppsAsync();
        if (tag == "Desktop")
        {
            RefreshResourceHogs();
            if (_lastDesktopEnv == null) await LoadDesktopEnvironmentAsync();
        }
        if (tag == "Security" && _lastCyberReport == null)
            await RunCyberAuditUIAsync(silent: true);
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

    private async Task RunAutoDiagnoseAsync()
    {
        if (_isBusy) return;
        SetBusy(true, L.T("Running 5 specialist engines safely (read-only)...", "កំពុងឱ្យអ្នកជំនាញទាំង ៥ ស្កេនរកបញ្ហាដោយសុវត្ថិភាព..."));

        try
        {
            Progress<string> prog = new(msg => TxtProgressStatus.Text = msg);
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
            SetBusy(false, TxtBottomStatus.Text);
            ProgressBanner.Visibility = Visibility.Collapsed;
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
        PrintersListControl.ItemsSource = env.Printers.Select(p => new
        {
            DisplayTitle = p.IsDefault ? $"★ {p.Name}" : p.Name,
            p.PortName,
            p.DriverName,
            Status = p.Status == "Ready" ? L.T("Ready", "រួចរាល់") : L.T("Offline", "បិទ/ដាច់")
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
            ? new SolidColorBrush(Color.FromRgb(16, 185, 129))
            : snap.HealthScore >= 60
                ? new SolidColorBrush(Color.FromRgb(245, 158, 11))
                : new SolidColorBrush(Color.FromRgb(239, 68, 68));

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

            return new IssueDisplayItem
            {
                SeverityText = L.SeverityLabel(i.Severity),
                SeverityBrush = i.Severity switch
                {
                    IssueSeverity.Critical => new SolidColorBrush(Color.FromRgb(220, 38, 38)),
                    IssueSeverity.Warning => new SolidColorBrush(Color.FromRgb(217, 119, 6)),
                    IssueSeverity.Ok => new SolidColorBrush(Color.FromRgb(5, 150, 105)),
                    _ => new SolidColorBrush(Color.FromRgb(37, 99, 235))
                },
                CardBorderBrush = i.Severity switch
                {
                    IssueSeverity.Critical => new SolidColorBrush(Color.FromRgb(102, 31, 46)),
                    IssueSeverity.Warning => new SolidColorBrush(Color.FromRgb(94, 62, 22)),
                    IssueSeverity.Ok => new SolidColorBrush(Color.FromRgb(23, 78, 63)),
                    _ => new SolidColorBrush(Color.FromRgb(38, 58, 102))
                },
                Title = L.Current == AppLanguage.Kh ? i.TitleKh : i.TitleEn,
                SpecialistTag = $"● {L.SpecialistName(i.Specialist)}",
                SafetyTagText = isInspectMode
                    ? L.T("🔍 Read-Only Check", "🔍 ពិនិត្យដោយសុវត្ថិភាព")
                    : needsAdminPrompt
                        ? L.T("🛡️ Admin Guarded Fix", "🛡️ ជួសជុលដោយសិទ្ធិ Admin")
                        : L.T("🔒 100% Data-Safe Fix", "🔒 ការពារឯកសារ 100%"),
                SafetyTagBg = isInspectMode
                    ? new SolidColorBrush(Color.FromRgb(19, 36, 66))
                    : needsAdminPrompt
                        ? new SolidColorBrush(Color.FromRgb(52, 32, 12))
                        : new SolidColorBrush(Color.FromRgb(14, 46, 39)),
                SafetyTagBorder = isInspectMode
                    ? new SolidColorBrush(Color.FromRgb(45, 79, 133))
                    : needsAdminPrompt
                        ? new SolidColorBrush(Color.FromRgb(146, 86, 20))
                        : new SolidColorBrush(Color.FromRgb(16, 122, 93)),
                SafetyTagFg = isInspectMode
                    ? new SolidColorBrush(Color.FromRgb(147, 197, 253))
                    : needsAdminPrompt
                        ? new SolidColorBrush(Color.FromRgb(253, 224, 71))
                        : new SolidColorBrush(Color.FromRgb(110, 231, 183)),
                Detail = L.Current == AppLanguage.Kh ? i.DetailKh : i.DetailEn,
                RecommendationLabel = L.T("Recommended: ", "ដំណោះស្រាយ៖ "),
                RecommendationBody = L.Current == AppLanguage.Kh ? i.RecommendationKh : i.RecommendationEn,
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

        AdaptersListControl.ItemsSource = snap.Adapters;
        RenderListeningPorts();

        StartupListControl.ItemsSource = snap.StartupItems.Select(s => new StartupDisplayItem(s)).ToList();

        TxtAssetModel.Text = $"{snap.Manufacturer} {snap.DeviceModel}".Trim();
        TxtAssetBios.Text = $"BIOS: {snap.BiosVersion}";
        TxtAssetSerial.Text = snap.SerialNumber;
        TxtAssetBattery.Text = $"{L.T("Battery", "ថ្ម")}: {snap.BatterySummary}";
        TxtAssetGpu.Text = snap.GpuSummary;
        TxtAssetCpu.Text = snap.CpuName;
        TxtAssetLicense.Text = snap.WindowsLicenseStatus;
        TxtAssetBitLocker.Text = $"BitLocker: {TranslateBitLocker(snap.BitLockerStatus)}";

        DrivesListControl.ItemsSource = snap.Drives.Select(d => new DriveDisplayItem
        {
            Title = $"{d.Name} ({d.Label})",
            Meta = $"{d.FileSystem} • {d.MediaType}",
            UsedPercent = d.UsedPercent,
            SpaceSummary = $"{d.FreeGb:F1} GB {L.T("free", "ទំនេរ")} / {d.TotalGb:F0} GB",
            SmartText = $"SMART: {d.SmartStatus} • Vol: {d.VolumeHealth}",
            BarBrush = d.UsedPercent >= 90
                ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
                : d.UsedPercent >= 78
                    ? new SolidColorBrush(Color.FromRgb(245, 158, 11))
                    : new SolidColorBrush(Color.FromRgb(34, 211, 238))
        }).ToList();

        TxtMinidumpSummary.Text = L.T(
            $"Minidumps: {snap.MinidumpCount}" + (snap.MinidumpCount > 0 ? $" (Latest: {snap.LatestMinidumpTime})" : ""),
            $"ឯកសារគាំង Minidump: {snap.MinidumpCount}" + (snap.MinidumpCount > 0 ? $" (ចុងក្រោយ៖ {snap.LatestMinidumpTime})" : ""));
        if (snap.BsodCrashes.Count > 0)
        {
            TxtBsodBox.Foreground = new SolidColorBrush(Color.FromRgb(252, 165, 165));
            TxtBsodBox.Text = string.Join(Environment.NewLine + Environment.NewLine,
                snap.BsodCrashes.Select(b => $"[{b.Time}] Event {b.EventId} | Code: {b.StopCode} => {b.Meaning}\n   {b.Detail}"));
        }
        else
        {
            TxtBsodBox.Foreground = new SolidColorBrush(Color.FromRgb(110, 231, 183));
            TxtBsodBox.Text = L.T("No Blue Screen (BugCheck 1001) or Kernel-Power 41 crash events found in the last 30 days.", "គ្មានកំណត់ត្រាគាំងអេក្រង់ខៀវ (BSOD) ឬ Kernel-Power 41 ក្នុងរយៈពេល 30 ថ្ងៃចុងក្រោយឡើយ។");
        }

        TxtEventsBox.Text = snap.RecentErrors.Count > 0
            ? string.Join(Environment.NewLine + Environment.NewLine, snap.RecentErrors)
            : L.T("No Critical or Error events recorded in System/Application logs in the last 24 hours.", "គ្មានកំហុសធ្ងន់ធ្ងរក្នុងរយៈពេល 24 ម៉ោងចុងក្រោយឡើយ។");
    }

    private void RenderListeningPorts()
    {
        if (_lastSnapshot == null) return;
        var all = _lastSnapshot.ListeningPorts;
        int exposedCount = all.Count(p => p.IsExposed);
        TxtPortsSummaryBadge.Text = L.T(
            $"{all.Count} port(s) • {exposedCount} LAN/Exposed",
            $"សរុប {all.Count} Port • បើកលើ LAN {exposedCount}");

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
                ? new SolidColorBrush(Color.FromRgb(180, 83, 9))
                : p.IsExposed
                    ? new SolidColorBrush(Color.FromRgb(37, 99, 235))
                    : new SolidColorBrush(Color.FromRgb(51, 65, 85)),
            ProcessText = p.Pid > 0 ? $"{p.ProcessName} ({p.Pid})" : p.ProcessName,
            ServiceNote = TranslatePortService(p.Port, p.ServiceNote)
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

    private void PopulateRepairCatalog()
    {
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
                a.DescriptionEn.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.DescriptionKh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.Id.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        var list = items.Select(a => new RepairDisplayItem
        {
            Id = a.Id,
            Title = L.Current == AppLanguage.Kh ? a.TitleKh : a.TitleEn,
            Description = L.Current == AppLanguage.Kh ? a.DescriptionKh : a.DescriptionEn,
            SafetyGuarantee = $"🛡 {(L.Current == AppLanguage.Kh ? a.SafetyGuaranteeKh : a.SafetyGuaranteeEn)}",
            BadgeText = a.RequiresAdmin ? "ADMIN" : (a.RiskLevel == FixRiskLevel.ReadOnly ? "VIEW" : L.T("SAFE", "សុវត្ថិភាព")),
            BadgeBg = a.RequiresAdmin
                ? new SolidColorBrush(Color.FromRgb(180, 83, 9))
                : a.RiskLevel == FixRiskLevel.ReadOnly
                    ? new SolidColorBrush(Color.FromRgb(37, 99, 235))
                    : new SolidColorBrush(Color.FromRgb(5, 150, 105)),
            RunLabel = L.T("Run Safely", "ដំណើរការ")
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

    private void TxtGlobalSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        string q = TxtGlobalSearch.Text;
        bool hasText = !string.IsNullOrEmpty(q);
        TxtGlobalSearchHint.Visibility = hasText ? Visibility.Collapsed : Visibility.Visible;
        BtnClearGlobalSearch.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;

        _repairSearchQuery = q.Trim();
        if (!string.IsNullOrWhiteSpace(_repairSearchQuery))
        {
            _repairCategoryFilter = "All";
            if (NavRepairs.IsChecked != true)
                NavRepairs.IsChecked = true;
        }
        PopulateRepairCatalog();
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

    private void RefreshResourceHogs()
    {
        _lastHogs = DesktopEngineerEngine.GetTopResourceHogs(10);
        RenderResourceHogs();
    }

    private void RenderResourceHogs()
    {
        HogsListControl.ItemsSource = _lastHogs.Select(h => new
        {
            NamePid = $"{h.Name} ({h.Pid})",
            MemText = $"{h.MemoryMb:N0} MB",
            MemBrush = h.IsSuspiciousPath || h.MemoryMb >= 1200
                ? new SolidColorBrush(Color.FromRgb(252, 165, 165))
                : h.MemoryMb >= 500
                    ? new SolidColorBrush(Color.FromRgb(252, 211, 77))
                    : new SolidColorBrush(Color.FromRgb(34, 211, 238)),
            RowBorder = h.IsSuspiciousPath
                ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
                : new SolidColorBrush(Colors.Transparent),
            PathNote = h.IsSuspiciousPath
                ? $"⚠ {L.T("Suspicious path", "ផ្លូវសង្ស័យ")}: {h.ExePath}"
                : (h.ExePath == "-" ? $"CPU: {h.CpuSeconds}s" : h.ExePath)
        }).ToList();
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
            ? new SolidColorBrush(Color.FromRgb(16, 185, 129))
            : rep.CyberScore >= 60
                ? new SolidColorBrush(Color.FromRgb(245, 158, 11))
                : new SolidColorBrush(Color.FromRgb(239, 68, 68));

        TxtCyberVerdict.Text = rep.CyberScore >= 85
            ? L.T("Strong cyber posture", "សុវត្ថិភាពរឹងមាំល្អ")
            : rep.CyberScore >= 60
                ? L.T("Hardening recommended", "គួរបើករបាំងការពារបន្ថែម")
                : L.T("High risk — take action!", "ហានិភ័យខ្ពស់ ត្រូវការពារភ្លាម!");

        TxtCyberConnCount.Text = rep.ExternalConnections.Count.ToString();
        TxtCyberConnCount.Foreground = rep.SuspiciousConnectionsCount > 0
            ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
            : new SolidColorBrush(Color.FromRgb(34, 211, 238));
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
            TxtCyberRemoteStatus.Foreground = new SolidColorBrush(Color.FromRgb(252, 211, 77));
            TxtCyberRemoteSub.Text = L.T("Verify authorized IT session", "សូមផ្ទៀងផ្ទាត់ថាជាការអនុញ្ញាតរបស់អ្នក");
        }
        else
        {
            TxtCyberRemoteStatus.Text = L.T("None Active", "គ្មានបើក");
            TxtCyberRemoteStatus.Foreground = new SolidColorBrush(Color.FromRgb(110, 231, 183));
            TxtCyberRemoteSub.Text = L.T("No AnyDesk / TeamViewer / RustDesk running", "គ្មានកម្មវិធីបញ្ជាពីចម្ងាយកំពុងលួចបើកទេ");
        }

        bool isAdmin = CommandRunner.IsAdministrator();
        CyberChecksListControl.ItemsSource = rep.Checks.Select(c => new
        {
            BadgeText = L.SeverityLabel(c.Severity),
            BadgeBrush = c.Severity switch
            {
                IssueSeverity.Critical => new SolidColorBrush(Color.FromRgb(220, 38, 38)),
                IssueSeverity.Warning => new SolidColorBrush(Color.FromRgb(217, 119, 6)),
                IssueSeverity.Ok => new SolidColorBrush(Color.FromRgb(5, 150, 105)),
                _ => new SolidColorBrush(Color.FromRgb(37, 99, 235))
            },
            Title = L.Current == AppLanguage.Kh ? c.TitleKh : c.TitleEn,
            Detail = L.Current == AppLanguage.Kh ? c.DetailKh : c.DetailEn,
            FixActionId = c.FixActionId ?? "",
            FixVis = string.IsNullOrWhiteSpace(c.FixActionId) ? Visibility.Collapsed : Visibility.Visible,
            FixLabel = c.RequiresAdmin && !isAdmin
                ? L.T("Harden (Admin)", "ការពារ (Admin)")
                : L.T("Apply Shield", "អនុវត្តការពារ")
        }).ToList();

        CyberConnectionsListControl.ItemsSource = rep.ExternalConnections.Select(c => new
        {
            ProcText = $"{c.ProcessName} ({c.Pid})",
            RemoteEndpoint = $"{c.RemoteAddress}:{c.RemotePort}",
            c.ExePath,
            StatusNote = c.IsSuspicious
                ? $"⚠ {(L.Current == AppLanguage.Kh ? c.RiskReasonKh : c.RiskReasonEn)}"
                : (c.ExePath == "-" ? L.T("Verified process", "ដំណើរការធម្មតា") : Path.GetFileName(c.ExePath)),
            NoteBrush = c.IsSuspicious
                ? new SolidColorBrush(Color.FromRgb(252, 165, 165))
                : new SolidColorBrush(Color.FromRgb(148, 163, 184)),
            RowBorder = c.IsSuspicious
                ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
                : new SolidColorBrush(Colors.Transparent)
        }).ToList();

        BrowserExtListControl.ItemsSource = rep.BrowserExtensions.Select(e => new
        {
            HeaderText = $"[{e.Browser}] {e.Name} v{e.Version}",
            RiskTag = e.IsHighRisk ? L.T("⚠ REVIEW", "⚠ គួរពិនិត្យ") : L.T("OK", "ធម្មតា"),
            RiskBrush = e.IsHighRisk
                ? new SolidColorBrush(Color.FromRgb(252, 211, 77))
                : new SolidColorBrush(Color.FromRgb(110, 231, 183)),
            RowBorder = e.IsHighRisk
                ? new SolidColorBrush(Color.FromRgb(217, 119, 6))
                : new SolidColorBrush(Colors.Transparent),
            PermsText = $"{(L.Current == AppLanguage.Kh ? e.RiskNoteKh : e.RiskNoteEn)} • {e.PermissionsSummary}"
        }).ToList();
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
            TxtFileVerdictHeader.Foreground = new SolidColorBrush(Color.FromRgb(252, 165, 165));
            TxtFileVerdictHeader.Text = L.Current == AppLanguage.Kh ? res.VerdictKh : res.VerdictEn;
            TxtFileVerdictMeta.Text = res.FilePath;
            return;
        }

        TxtFileVerdictHeader.Foreground = res.HasDoubleExtensionTrap
            ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
            : res.IsTrustedSignature
                ? new SolidColorBrush(Color.FromRgb(110, 231, 183))
                : new SolidColorBrush(Color.FromRgb(252, 211, 77));

        TxtFileVerdictHeader.Text = L.Current == AppLanguage.Kh ? res.VerdictKh : res.VerdictEn;
        TxtFileVerdictMeta.Text =
            $"File      : {res.FileName} ({res.SizeMb} MB)\n" +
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

        FixAction? action = RepairEngine.FindById(actionId);
        if (action == null) return;

        if (action.RiskLevel != FixRiskLevel.ReadOnly)
        {
            string title = L.Current == AppLanguage.Kh ? action.TitleKh : action.TitleEn;
            string desc = L.Current == AppLanguage.Kh ? action.DescriptionKh : action.DescriptionEn;
            string safety = L.Current == AppLanguage.Kh ? action.SafetyGuaranteeKh : action.SafetyGuaranteeEn;
            if (action.RequiresAdmin && !CommandRunner.IsAdministrator())
            {
                safety += "\n" + L.T("Windows will ask UAC once and ITS will stay open.", "Windows នឹងសួរ UAC ម្តង ហើយកម្មវិធី ITS នៅបើកដដែល (មិនបិទទេ)។");
            }

            bool confirm = ItsDialog.Confirm(
                this,
                title,
                L.T("ITS — Safe Confirmation", "ITS — ការបញ្ជាក់សុវត្ថិភាព"),
                desc,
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

    private async void BtnRunSpeedTest_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        SetBusy(true, L.T("Running Internet Speed Test...", "កំពុងវាស់ល្បឿនអ៊ីនធឺណិត..."));
        TxtSpeedDown.Text = "...";
        TxtSpeedUp.Text = "...";
        TxtSpeedPing.Text = "...";

        try
        {
            Progress<string> prog = new(msg =>
            {
                TxtSpeedStatus.Text = msg;
                TxtProgressStatus.Text = msg;
            });
            SpeedTestResult res = await SpeedTestService.RunAsync(prog);
            if (res.Success)
            {
                TxtSpeedDown.Text = $"{res.DownloadMbps:F2} Mbps";
                TxtSpeedUp.Text = $"{res.UploadMbps:F2} Mbps";
                TxtSpeedPing.Text = $"{res.PingMs} ms / {res.JitterMs} ms";
                TxtSpeedIp.Text = res.PublicIp;
                TxtSpeedIsp.Text = $"{res.Isp} ({res.Location})";
                TxtSpeedStatus.Text = L.T("Speed test completed.", "វាស់ល្បឿនអ៊ីនធឺណិតរួចរាល់!");
                AppendConsole($"[SPEEDTEST] Down={res.DownloadMbps:F2} Mbps | Up={res.UploadMbps:F2} Mbps | Ping={res.PingMs} ms | IP={res.PublicIp} ({res.Isp})");
            }
            else
            {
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
        int[] common = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 1433, 3306, 3389, 5432, 5900, 7070, 8000, 8080, 8443, 37777];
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
        LanDevicesListControl.ItemsSource = _lastLanDevices.Select(d => new
        {
            d.IpAddress,
            d.Hostname,
            d.MacAddress,
            d.Vendor,
            PortsText = $"{L.T("Ports", "Port បើក")}: {d.OpenPorts} ({d.LatencyMs}ms)"
        }).ToList();
    }

    // === SOFTWARE & TOOLS HANDLERS ===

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

    private async void BtnLoadApps_Click(object sender, RoutedEventArgs e) => await LoadInstalledAppsAsync();

    private async Task LoadInstalledAppsAsync()
    {
        _installedAppsCache = await Task.Run(() => DesktopEngineerEngine.GetInstalledSoftware());
        FilterInstalledApps();
    }

    private void TxtSearchApps_TextChanged(object sender, TextChangedEventArgs e) => FilterInstalledApps();

    private void FilterInstalledApps()
    {
        string q = TxtSearchApps.Text.Trim();
        var filtered = string.IsNullOrEmpty(q)
            ? _installedAppsCache
            : _installedAppsCache.Where(a =>
                a.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

        TxtAppsCount.Text = L.T($"({filtered.Count} apps)", $"({filtered.Count} កម្មវិធី)");
        InstalledAppsListControl.ItemsSource = filtered.Take(250).ToList();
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
        FilterServices();
    }

    private void TxtSearchServices_TextChanged(object sender, TextChangedEventArgs e) => FilterServices();

    private void FilterServices()
    {
        string q = TxtSearchServices.Text.Trim();
        var filtered = string.IsNullOrEmpty(q)
            ? _servicesCache
            : _servicesCache.Where(s =>
                s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.Status.Equals(q, StringComparison.OrdinalIgnoreCase)).ToList();

        ServicesListControl.ItemsSource = filtered.Take(150).Select(s => new
        {
            s.Name,
            s.DisplayName,
            s.StartType,
            s.Status,
            StatusBrush = s.Status.Equals("Running", StringComparison.OrdinalIgnoreCase)
                ? new SolidColorBrush(Color.FromRgb(110, 231, 183))
                : new SolidColorBrush(Color.FromRgb(148, 163, 184))
        }).ToList();
    }

    // === NETWORK BASIC HANDLERS ===

    private void BtnCalcSubnet_Click(object sender, RoutedEventArgs e) => UpdateSubnetCalculation();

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
            TxtBottomStatus.Text = L.T($"Copied CLI command: {cmd}", $"បានចម្លងពាក្យបញ្ជា៖ {cmd}");
        }
    }

    // === CCTV SPECIALIST HANDLERS ===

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

    private async void BtnProbeCctv_Click(object sender, RoutedEventArgs e)
    {
        string ip = TxtCctvIp.Text.Trim();
        if (string.IsNullOrWhiteSpace(ip)) return;
        if (!int.TryParse(TxtCctvPort.Text.Trim(), out int port) || port <= 0) port = 554;
        string brand = (CmbCctvBrand.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Hikvision";
        string user = TxtCctvUser.Text.Trim();

        TxtCctvOutput.Text = L.T($"Probing {ip} (RTSP:{port})...", $"កំពុងតេស្តកាមេរ៉ា {ip} (RTSP:{port})...");
        string probe = await CctvEngine.ProbeCameraPortsAndRtspAsync(ip, port);
        string urls = CctvEngine.GenerateRtspUrls(brand, ip, port, user);
        TxtCctvOutput.Text = $"{probe}\n\n=== {brand} RTSP Stream URL Templates ===\n{urls}";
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

    private void BtnCalcCctvStorage_Click(object sender, RoutedEventArgs e) => UpdateCctvStorageCalculation();

    private void UpdateCctvStorageCalculation()
    {
        int cams = int.TryParse(TxtCamCount.Text, out int c) ? Math.Max(1, c) : 8;
        string res = (CmbCamRes.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "1080p (2MP)";
        string codec = (CmbCamCodec.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "H.265";
        int fps = int.TryParse(TxtCamFps.Text, out int f) ? f : 25;
        int days = int.TryParse(TxtCamDays.Text, out int d) ? d : 30;
        int duty = int.TryParse(TxtCamDuty.Text, out int du) ? du : 100;

        var r = CctvEngine.CalculateStorage(cams, res, codec, fps, days, duty);
        TxtCctvCalcOut.Text = L.T(
            $"• Per Camera: {r.PerCameraMbps} Mbps  |  Total NVR Bandwidth: {r.TotalBandwidthMbps} Mbps\n• Daily Storage: {r.DailyGb} GB/day  |  {days}-Day Total: {r.TotalStorageTb} TB\n• Recommended: {r.RecommendedHdd}",
            $"• កាមេរ៉ា ១ គ្រឿង៖ {r.PerCameraMbps} Mbps  |  Bandwidth សរុប៖ {r.TotalBandwidthMbps} Mbps\n• ទំហំក្នុង ១ ថ្ងៃ៖ {r.DailyGb} GB/day  |  សរុប {days} ថ្ងៃ៖ {r.TotalStorageTb} TB\n• ណែនាំ Hard Disk៖ {r.RecommendedHdd}");
    }

    private void BtnCalcPoe_Click(object sender, RoutedEventArgs e) => UpdatePoeCalculation();

    private void UpdatePoeCalculation()
    {
        int af = int.TryParse(TxtPoeAf.Text, out int a) ? Math.Max(0, a) : 0;
        int at = int.TryParse(TxtPoeAt.Text, out int t) ? Math.Max(0, t) : 0;
        int swW = int.TryParse(TxtPoeSwitchW.Text, out int w) ? Math.Max(1, w) : 120;

        int usedMax = (af * 15) + (at * 30);
        int usedTypical = (af * 7) + (at * 15);
        int headroom = swW - usedMax;
        bool ok = headroom >= 0;

        TxtPoeOut.Foreground = ok
            ? new SolidColorBrush(Color.FromRgb(110, 231, 183))
            : new SolidColorBrush(Color.FromRgb(252, 165, 165));

        TxtPoeOut.Text = L.T(
            $"Typical Draw: ~{usedTypical} W  |  Max Rated Budget: {usedMax} W / {swW} W\nStatus: {(ok ? $"PASS ({headroom} W spare)" : $"OVERLOAD by {-headroom} W! Upgrade PoE Switch")}\nMax Cat5e/Cat6 Cable: 100m standard (250m CCTV Extend mode 10Mbps).",
            $"ប្រើជាក់ស្ដែង៖ ~{usedTypical} W  |  អតិបរមា៖ {usedMax} W / {swW} W\nស្ថានភាព៖ {(ok ? $"គ្រប់គ្រាន់ (សល់ {headroom} W)" : $"លើសកម្លាំង {-headroom} W! គួរប្តូរ PoE Switch ធំជាងនេះ")}\nចម្ងាយខ្សែ Cat5e/Cat6៖ 100m ស្តង់ដារ (ឬ 250m នៅ Extend 10Mbps)។");
    }

    // === SECURITY / CLIPBOARD / REPORTS ===

    private async void BtnQuarantineStartup_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not StartupDisplayItem item) return;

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
        if (_lastSnapshot == null) return;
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
        if (_lastSnapshot == null) return;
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
        public required string RecommendationLabel { get; init; }
        public required string RecommendationBody { get; init; }
        public required string FixActionId { get; init; }
        public Visibility FixButtonVisibility { get; init; }
        public required Style ActionButtonStyle { get; init; }
        public required string FixButtonLabel { get; init; }
    }

    private sealed class RepairDisplayItem
    {
        public required string Id { get; init; }
        public required string Title { get; init; }
        public required string Description { get; init; }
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
        public required string ServiceNote { get; init; }
    }

    private sealed class CliCheatItem(string command, string purpose, string copyLabel)
    {
        public string Command { get; } = command;
        public string Purpose { get; } = purpose;
        public string CopyLabel { get; } = copyLabel;
    }

    private void PopulateRj45VisualDiagrams()
    {
        SolidColorBrush whiteBase = new(Color.FromRgb(248, 250, 252));
        SolidColorBrush orange = new(Color.FromRgb(249, 115, 22));
        SolidColorBrush green = new(Color.FromRgb(22, 163, 74));
        SolidColorBrush blue = new(Color.FromRgb(37, 99, 235));
        SolidColorBrush brownStripe = new(Color.FromRgb(146, 64, 14));
        SolidColorBrush brownSolid = new(Color.FromRgb(120, 53, 15));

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

    private sealed class StartupDisplayItem(StartupItemInfo source)
    {
        public StartupItemInfo Source { get; } = source;
        public string Name => Source.Name;
        public string Command => Source.Command;
        public string Location => Source.Location;
        public string QuarantineLabel => L.T("Quarantine", "ដាក់ដាច់ដោយឡែក");
        public string RiskBadge => Source.IsSuspicious ? $"⚠ {Source.RiskReason}" : "";
        public Brush RowBorderBrush => Source.IsSuspicious
            ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
            : new SolidColorBrush(Color.FromRgb(38, 52, 88));
    }
}
