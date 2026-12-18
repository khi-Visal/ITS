using System.IO;
using ITS.Core;

bool isCi = args.Contains("--ci", StringComparer.OrdinalIgnoreCase);
int failed = 0;
void Assert(bool condition, string name)
{
    if (condition)
    {
        Console.WriteLine($"[PASS] {name}");
    }
    else
    {
        Console.WriteLine($"[FAIL] {name}");
        failed++;
    }
}

// 1. SafetyGuard DLP tests
string desktopFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "important.docx");
string docsFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "report.xlsx");
string downloadsFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "setup.exe");
string sys32File = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
string tempFile = Path.Combine(Path.GetTempPath(), "its_test_temp_file.tmp");
string prefetchFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch", "NOTEPAD.EXE-1234.pf");
string prefetchLayout = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch", "Layout.ini");

Assert(!SafetyGuard.IsPathSafeForTempCleanup(desktopFile), "SafetyGuard blocks Desktop files");
Assert(!SafetyGuard.IsPathSafeForTempCleanup(docsFile), "SafetyGuard blocks Documents files");
Assert(!SafetyGuard.IsPathSafeForTempCleanup(downloadsFile), "SafetyGuard blocks Downloads files");
Assert(!SafetyGuard.IsPathSafeForTempCleanup(sys32File), "SafetyGuard blocks System32 executables");
Assert(SafetyGuard.IsPathSafeForTempCleanup(tempFile), "SafetyGuard allows %TEMP% files");
Assert(SafetyGuard.IsPathSafeForTempCleanup(prefetchFile), "SafetyGuard allows Prefetch .pf files");
Assert(!SafetyGuard.IsPathSafeForTempCleanup(prefetchLayout), "SafetyGuard protects Prefetch Layout.ini");

// 2. RepairEngine catalog checks (52 guarded actions including 2026-2027 Workplace & AI-Era Cyber tools)
Assert(RepairEngine.Catalog.Count == 52, $"RepairEngine catalog count: {RepairEngine.Catalog.Count}");
Assert(RepairEngine.FindById("clean-prefetch") != null, "clean-prefetch present");
Assert(RepairEngine.FindById("chkdsk-scan") != null, "chkdsk-scan present");
Assert(RepairEngine.FindById("run-cleanmgr") != null, "cleanmgr present");
Assert(RepairEngine.FindById("clear-teams-cache") != null, "clear-teams-cache present");
Assert(RepairEngine.FindById("clear-outlook-cache") != null, "clear-outlook-cache present");
Assert(RepairEngine.FindById("gpupdate-force") != null, "gpupdate-force present");
Assert(RepairEngine.FindById("net-flush-arp") != null, "net-flush-arp present");
Assert(RepairEngine.FindById("sync-time") != null, "sync-time present");
Assert(RepairEngine.FindById("restart-audio") != null, "restart-audio present");
Assert(RepairEngine.FindById("battery-report") != null, "battery-report present");
Assert(RepairEngine.FindById("winget-check") != null, "winget-check present");
Assert(RepairEngine.FindById("fix-network-printer-rpc") != null, "fix-network-printer-rpc present");
Assert(RepairEngine.FindById("enable-lan-sharing") != null, "enable-lan-sharing present");
Assert(RepairEngine.FindById("clear-smb-sessions") != null, "clear-smb-sessions present");
Assert(RepairEngine.FindById("reset-onedrive") != null, "reset-onedrive present");
Assert(RepairEngine.FindById("fix-clipboard-rdp") != null, "fix-clipboard-rdp present");
Assert(RepairEngine.FindById("unblock-usb-write") != null, "unblock-usb-write present");
Assert(RepairEngine.FindById("clear-browser-cache-safe") != null, "clear-browser-cache-safe present");
Assert(RepairEngine.FindById("disable-fast-startup") != null, "disable-fast-startup present");
Assert(RepairEngine.FindById("show-file-extensions") != null, "show-file-extensions present");
Assert(RepairEngine.FindById("harden-ai-anti-hack") != null, "harden-ai-anti-hack present");
Assert(RepairEngine.FindById("scrub-clipboard-secrets") != null, "scrub-clipboard-secrets present");
Assert(RepairEngine.FindById("fix-vcruntime-dll") != null, "fix-vcruntime-dll present");
Assert(RepairEngine.FindById("fix-camera-mic") != null, "fix-camera-mic present");
Assert(RepairEngine.FindById("reset-winhttp-proxy") != null, "reset-winhttp-proxy present");
Assert(RepairEngine.FindById("open-credential-mgr") != null, "open-credential-mgr present");
Assert(RepairEngine.FindById("fix-defender-ui") != null, "fix-defender-ui present");
Assert(RepairEngine.FindById("fix-taskbar-start") != null, "fix-taskbar-start present");
Assert(RepairEngine.FindById("reset-wlan-autoconfig") != null, "reset-wlan-autoconfig present");
Assert(RepairEngine.FindById("emergency-net-isolate") != null, "emergency-net-isolate present");
Assert(RepairEngine.FindById("emergency-net-restore") != null, "emergency-net-restore present");
Assert(RepairEngine.Catalog.All(a => !string.IsNullOrWhiteSpace(a.TitleKh) && !string.IsNullOrWhiteSpace(a.SafetyGuaranteeKh)),
    "All repair actions have Khmer localization & safety guarantees");

// 3. DiagnosticEngine end-to-end read-only scan (Native Win32 SMBIOS/SLC/BitLocker/CfgMgr32/EventLogReader)
var swFullDiag = System.Diagnostics.Stopwatch.StartNew();
var engine = new DiagnosticEngine();
var (snap, issues) = await engine.RunFullDiagnosisAsync();
swFullDiag.Stop();
Assert(swFullDiag.ElapsedMilliseconds < 4000, $"Native Win32 Full Auto-Diagnose completed ultra-fast in {swFullDiag.ElapsedMilliseconds}ms");
Assert(!string.IsNullOrWhiteSpace(snap.MachineName), $"Machine: {snap.MachineName}");
Assert(!string.IsNullOrWhiteSpace(snap.SerialNumber) && (isCi || snap.SerialNumber != "-"), $"Serial Number detected: {snap.SerialNumber}");
Assert(!string.IsNullOrWhiteSpace(snap.DeviceModel) && (isCi || snap.DeviceModel != "-"), $"Model detected: {snap.Manufacturer} {snap.DeviceModel}");
Assert(!string.IsNullOrWhiteSpace(snap.WindowsLicenseStatus) && snap.WindowsLicenseStatus != "Checking...", $"License status: {snap.WindowsLicenseStatus}");
Assert(!string.IsNullOrWhiteSpace(snap.BitLockerStatus) && snap.BitLockerStatus != "Checking...", $"BitLocker status: {snap.BitLockerStatus}");
Assert(snap.Drives.Count > 0, $"Fixed drives detected: {snap.Drives.Count}");
Assert(snap.ListeningPorts.Count > 0 && snap.ListeningPorts.Any(p => !string.IsNullOrWhiteSpace(p.ProcessName) && p.ProcessName != "-"),
    $"Listening TCP ports resolved with processes: {snap.ListeningPorts.Count} port(s)");
Assert(!snap.Adapters.Any(a => a.Description.Contains("WAN Miniport", StringComparison.OrdinalIgnoreCase) && a.IpAddress == "-"),
    $"Network Adapters filtered cleanly ({snap.Adapters.Count} adapter(s))");
Assert(snap.HealthScore is >= 10 and <= 100, $"Health score: {snap.HealthScore}/100");
Assert(issues.Count >= 1, $"Diagnostic findings: {issues.Count}");
Assert(issues.All(i => !string.IsNullOrWhiteSpace(i.FixActionId)), "All diagnostic findings provide a 1-click fix or inspect action");
Assert(issues.All(i => !i.DetailEn.Contains(".cpp:", StringComparison.OrdinalIgnoreCase) && !i.DetailKh.Contains(".cpp:", StringComparison.OrdinalIgnoreCase)),
    "Diagnostic findings sanitize raw C/C++ stacktrace paths");
foreach (var iss in issues) Console.WriteLine($"  [FINDING] [{iss.Severity}] {iss.TitleEn} [{iss.FixActionId}] -> {iss.DetailEn}");

// 4. Real-time SpeedTestService check (graceful notice in CI datacenter runners)
var speed = await SpeedTestService.RunAsync();
if (isCi && !speed.Success)
{
    Console.WriteLine($"[INFO] SpeedTestService skipped in CI runner: {speed.Error}");
}
else
{
    Assert(speed.Success && speed.DownloadMbps > 0 && speed.UploadMbps > 0,
        $"SpeedTestService live check: Down={speed.DownloadMbps} Mbps, Up={speed.UploadMbps} Mbps, Ping={speed.PingMs} ms, IP={speed.PublicIp}");
}

// 5. Safe Fix execution test (flush-dns & disable-proxy read/verify)
var dnsRes = await RepairEngine.ExecuteAsync("flush-dns");
Assert(dnsRes.Success, $"Safe fix flush-dns succeeded: {dnsRes.SummaryEn}");

// 6. LiveMonitor real-time telemetry check
var live = new LiveMonitor();
live.SampleCpuMemoryUptime();
await Task.Delay(350);
var m2 = live.SampleCpuMemoryUptime();
var (liveLat, liveIp) = await live.ProbeNetworkQuickAsync();
Assert(m2.RamTotalGb > 0 && m2.RamPercent is > 0 and <= 100 && m2.CpuPercent is >= 0 and <= 100,
    $"LiveMonitor real-time sample: CPU={m2.CpuPercent}%, RAM={m2.RamPercent}% ({m2.RamUsedGb}/{m2.RamTotalGb} GB)");
Assert(!string.IsNullOrWhiteSpace(liveLat) && !string.IsNullOrWhiteSpace(liveIp),
    $"LiveMonitor network probe: Latency={liveLat}, IP={liveIp}");

// 7. NetworkAdminEngine & Network Basic checks
var sub = NetworkAdminEngine.CalculateSubnet("192.168.10.55/24");
Assert(sub.IsValid && sub.NetworkAddress == "192.168.10.0" && sub.BroadcastAddress == "192.168.10.255" && sub.UsableHosts == 254,
    $"Subnet calculator: {sub.Input} -> Net={sub.NetworkAddress}, Hosts={sub.UsableHosts}");
Assert(NetworkAdminEngine.LookupVendorFromMac("44:19:B6:11:22:33") == "Hikvision", "MAC OUI lookup identifies Hikvision");
string dnsResText = await NetworkAdminEngine.RunDnsLookupAsync("google.com", "A");
Assert(!string.IsNullOrWhiteSpace(dnsResText) && dnsResText.Contains("google.com", StringComparison.OrdinalIgnoreCase),
    "DNS Lookup resolves google.com");

// 8. CctvEngine 4-calculator engineering checks (Storage/RAID TiB, Lens/DORI, 12V Voltage Drop & UPS)
var cctvCalc = CctvEngine.CalculateStorage(8, "1080p (2MP)", "H.265", 25, 30, 100, "RAID 5");
Assert(cctvCalc.PerCameraMbps == 1.65 && cctvCalc.TotalBandwidthMbps == 13.2 && cctvCalc.TotalStorageTb > 4.0 && cctvCalc.FormattedTiB > 3.5 && cctvCalc.RaidRawRequiredTb > cctvCalc.TotalStorageTb,
    $"CCTV Storage & RAID 5 calculator: 8x1080p H.265 30d = {cctvCalc.TotalBandwidthMbps} Mbps / {cctvCalc.TotalStorageTb} TB ({cctvCalc.FormattedTiB} TiB, RAID5={cctvCalc.RaidRawRequiredTb} TB)");
var lensCalc = CctvEngine.CalculateLensAndDori("1/2.8\"", "2K (4MP)", 6.0, 10.0);
Assert(lensCalc.HorizontalFovDeg is > 40 and < 55 && lensCalc.PixelsPerMeterAtTarget >= 250 && lensCalc.PassesRecognition,
    $"CCTV Lens & DORI calculator: 4MP 6mm @ 10m -> HFoV={lensCalc.HorizontalFovDeg} deg, PPM={lensCalc.PixelsPerMeterAtTarget}, Identify={lensCalc.IdentifyDistanceM}m");
var dcGood = CctvEngine.CalculateDcPowerAndUps(8, 0.6, 30, "Power 2x0.75mm² (18AWG)", 1000);
var dcDrop = CctvEngine.CalculateDcPowerAndUps(4, 1.0, 45, "Cat5e 1-Pair (24AWG)", 650);
Assert(dcGood.VoltageOk && dcGood.RecommendedPsuAmps >= 10 && dcGood.EstimatedUpsMinutes > 20 && !dcDrop.VoltageOk,
    $"CCTV 12V Voltage Drop & UPS calculator: 18AWG@30m={dcGood.VoltageAtCamera}V (OK, PSU={dcGood.RecommendedPsuAmps}A, UPS={dcGood.EstimatedUpsMinutes}m) vs 24AWG@45m={dcDrop.VoltageAtCamera}V (Drop alert)");
string rtspTpl = CctvEngine.GenerateRtspUrls("Hikvision", "192.168.1.64", 554, "admin");
Assert(rtspTpl.Contains("Streaming/Channels/101"), "CCTV RTSP URL template generates Hikvision channel 101");

// 9. DesktopEngineerEngine & Workplace checks
var deskEnv = await DesktopEngineerEngine.GetDesktopEnvironmentAsync();
Assert(!string.IsNullOrWhiteSpace(deskEnv.JoinType), $"Desktop Environment detected: {deskEnv.JoinType} ({deskEnv.DomainOrWorkgroup})");
var apps = DesktopEngineerEngine.GetInstalledSoftware();
Assert(apps.Count > 5, $"Installed software inventory loaded: {apps.Count} apps");
var hogs = DesktopEngineerEngine.GetTopResourceHogs(10);
Assert(hogs.Count > 0 && hogs.All(h => h.MemoryMb >= 0), $"Top Resource Hogs loaded: {hogs.Count} processes (top: {hogs[0].Name} {hogs[0].MemoryMb} MB)");
var wifiList = await DesktopEngineerEngine.GetSavedWifiCredentialsAsync();
Assert(wifiList != null, $"Saved Wi-Fi credentials check executed cleanly ({wifiList?.Count ?? 0} profile(s))");

// 10. CyberSecurityEngine AI-Era Anti-Hack checks
var cyber = await CyberSecurityEngine.RunCyberAuditAsync();
Assert(cyber.CyberScore is >= 10 and <= 100 && cyber.Checks.Count >= 3,
    $"CyberSecurityEngine 8-vector audit: Score={cyber.CyberScore}/100, Checks={cyber.Checks.Count}, Outbound={cyber.ExternalConnections.Count}, Ext={cyber.BrowserExtensions.Count}");
Assert(cyber.BrowserExtensions.All(e => e.ManageUrl.Contains("://extensions/?id=") && Directory.Exists(e.FolderPath)),
    $"All {cyber.BrowserExtensions.Count} Browser Extensions resolve valid Profile, ManageUrl & FolderPath");

string cmdExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
var cmdInspect = await CyberSecurityEngine.InspectSuspectFileAsync(cmdExe);
Assert(cmdInspect.Exists && cmdInspect.Sha256.Length == 64 && !cmdInspect.HasDoubleExtensionTrap,
    $"File Verifier SHA-256 & signature check on cmd.exe: Sig={cmdInspect.SignatureStatus}, SHA256={cmdInspect.Sha256[..16]}...");

string fakePhishFile = Path.Combine(Path.GetTempPath(), $"ITS_Phish_Test_{Guid.NewGuid():N}.pdf.exe");
await File.WriteAllTextAsync(fakePhishFile, "dummy-non-executable-test");
try
{
    var phishInspect = await CyberSecurityEngine.InspectSuspectFileAsync(fakePhishFile);
    Assert(phishInspect.Exists && phishInspect.HasDoubleExtensionTrap && !phishInspect.IsTrustedSignature,
        "File Verifier detects double-extension (.pdf.exe) phishing disguise");
}
finally
{
    try { File.Delete(fakePhishFile); } catch { }
}

// 11. Live Reactive v5.1 Self-Healing & Native Win32 Sync Engine checks
var swSvc = System.Diagnostics.Stopwatch.StartNew();
var nativeSvcs = DesktopEngineerEngine.GetWindowsServicesNative();
swSvc.Stop();
Assert(nativeSvcs.Count > 30 && nativeSvcs.Any(s => s.Name.Equals("RpcSs", StringComparison.OrdinalIgnoreCase)),
    $"Native Win32 SCM service enumeration loaded {nativeSvcs.Count} services in {swSvc.ElapsedMilliseconds}ms");
Assert(DesktopEngineerEngine.IsProtectedCoreService("RpcSs") && !DesktopEngineerEngine.IsProtectedCoreService("Spooler"),
    "Service controller protects critical core OS services (RpcSs) while allowing non-core services (Spooler)");
Assert(apps.Any(a => !string.IsNullOrWhiteSpace(a.UninstallString)),
    "Installed software inventory captures UninstallString for 1-click uninstallation");

var swFastCyber = System.Diagnostics.Stopwatch.StartNew();
var fastCyber = CyberSecurityEngine.RefreshLiveCyberStateFast(cyber);
swFastCyber.Stop();
Assert(fastCyber.CyberScore is >= 10 and <= 100 && fastCyber.Checks.Count >= 3,
    $"Fast pure-C# live cyber sync completed in {swFastCyber.ElapsedMilliseconds}ms (Score={fastCyber.CyberScore}/100, Ext={fastCyber.BrowserExtensions.Count})");
Assert(CyberSecurityEngine.GetWatchableDirectories().Count >= 1,
    $"Live FileSystemWatcher directory targets discovered: {CyberSecurityEngine.GetWatchableDirectories().Count}");

string dummyExtDir = Path.Combine(Path.GetTempPath(), $"ITS_ExtTest_{Guid.NewGuid():N}", "1.0.0");
Directory.CreateDirectory(dummyExtDir);
string dummyManifest = Path.Combine(dummyExtDir, "manifest.json");
await File.WriteAllTextAsync(dummyManifest, "{\"name\":\"Dummy\",\"version\":\"1.0.0\"}");
var dummyExtInfo = new BrowserExtensionRiskInfo
{
    Browser = "Brave",
    ProfileName = "Default",
    ProfilePath = "-",
    ExtensionId = "dummyext",
    Name = "Dummy",
    Version = "1.0.0",
    FolderPath = dummyExtDir
};
Assert(CyberSecurityEngine.IsExtensionStillInstalled(dummyExtInfo), "IsExtensionStillInstalled detects active extension folder");
Directory.Delete(Path.GetDirectoryName(dummyExtDir)!, recursive: true);
Assert(!CyberSecurityEngine.IsExtensionStillInstalled(dummyExtInfo), "Self-healing IsExtensionStillInstalled immediately detects deleted extension folder");

var swDelta = System.Diagnostics.Stopwatch.StartNew();
var (deltaIssues, _) = DiagnosticEngine.RefreshLiveDiagnosticDelta(snap, issues, measureTemp: false);
swDelta.Stop();
Assert(deltaIssues.Count >= 1 && deltaIssues.All(i => !string.IsNullOrWhiteSpace(i.FixActionId)) && snap.HealthScore is >= 10 and <= 100,
    $"Fast pure-C# diagnostic delta refresh completed in {swDelta.ElapsedMilliseconds}ms ({deltaIssues.Count} finding(s), Score={snap.HealthScore}/100)");

// 12. v5.2 Smart Symptom/Purpose Metadata, Winget App Updater Parser & Bulk Extension Delete checks
Assert(RepairEngine.Catalog.All(a =>
    !string.IsNullOrWhiteSpace(a.SymptomEn) &&
    !string.IsNullOrWhiteSpace(a.SymptomKh) &&
    !string.IsNullOrWhiteSpace(a.DescriptionEn) &&
    !string.IsNullOrWhiteSpace(a.DescriptionKh)),
    $"All {RepairEngine.Catalog.Count} repair tools provide bilingual Symptom (problem) & Purpose explanations");

const string sampleWingetTable = """
    -
    \
    Name                                    Id                            Version          Available        Source
    ---------------------------------------------------------------------------------------------------------------
    AnyDesk                                 AnyDesk.AnyDesk               ad 9.0.17        9.8.5            winget
    Google Chrome                           Google.Chrome                 158.0.8127.109   159.0.8154.59    winget
    Python Launcher                         Python.Launcher               < 3.14.7         3.15.3           winget
    3 upgrades available.
    """;
var parsedUpgrades = RepairEngine.ParseWingetUpgradeOutput(sampleWingetTable);
Assert(parsedUpgrades.Count == 3 &&
       parsedUpgrades[0].PackageId == "AnyDesk.AnyDesk" && parsedUpgrades[0].CurrentVersion == "ad 9.0.17" && parsedUpgrades[0].AvailableVersion == "9.8.5" &&
       parsedUpgrades[1].PackageId == "Google.Chrome" && parsedUpgrades[1].AvailableVersion == "159.0.8154.59" &&
       parsedUpgrades[2].PackageId == "Python.Launcher" && parsedUpgrades[2].CurrentVersion == "< 3.14.7" && parsedUpgrades[2].AvailableVersion == "3.15.3",
    $"Winget upgrade table parser accurately handles spaced versions ({parsedUpgrades.Count} apps parsed)");

string bulkRoot = Path.Combine(Path.GetTempPath(), $"ITS_BulkExt_{Guid.NewGuid():N}", "Extensions");
string ext1Ver = Path.Combine(bulkRoot, "ext_alpha_111", "1.0.0");
string ext2Ver = Path.Combine(bulkRoot, "ext_beta_222", "2.1.0");
Directory.CreateDirectory(ext1Ver);
Directory.CreateDirectory(ext2Ver);
await File.WriteAllTextAsync(Path.Combine(ext1Ver, "manifest.json"), "{\"name\":\"Alpha\",\"version\":\"1.0.0\"}");
await File.WriteAllTextAsync(Path.Combine(ext2Ver, "manifest.json"), "{\"name\":\"Beta\",\"version\":\"2.1.0\"}");

var bulkTargets = new List<BrowserExtensionRiskInfo>
{
    new() { Browser = "TestBrowser", ProfileName = "Default", ExtensionId = "ext_alpha_111", Name = "Alpha", Version = "1.0.0", FolderPath = ext1Ver },
    new() { Browser = "TestBrowser", ProfileName = "Default", ExtensionId = "ext_beta_222", Name = "Beta", Version = "2.1.0", FolderPath = ext2Ver }
};
var bulkDelRes = await CyberSecurityEngine.DeleteBrowserExtensionsAsync(bulkTargets, closeRunningBrowsers: false);
Assert(bulkDelRes.RemovedCount == 2 && bulkDelRes.FailedCount == 0 &&
       !Directory.Exists(Path.Combine(bulkRoot, "ext_alpha_111")) &&
       !Directory.Exists(Path.Combine(bulkRoot, "ext_beta_222")) &&
       Directory.Exists(bulkDelRes.BackupVaultDir),
    $"Bulk DeleteBrowserExtensionsAsync removed {bulkDelRes.RemovedCount} extensions cleanly with Vault backup");
try { Directory.Delete(Path.GetDirectoryName(bulkRoot)!, recursive: true); } catch { }
try { if (Directory.Exists(bulkDelRes.BackupVaultDir)) Directory.Delete(bulkDelRes.BackupVaultDir, recursive: true); } catch { }

// 13. v5.3 Real-Time Live Per-Process CPU %, Win32 Limited-Info ExePath & Live Network Traffic checks
string ownExe = DesktopEngineerEngine.TryGetProcessExecutablePath(Environment.ProcessId);
Assert(ownExe != "-" && File.Exists(ownExe), $"Win32 TryGetProcessExecutablePath resolves live exe without Admin: {Path.GetFileName(ownExe)}");

_ = DesktopEngineerEngine.GetTopResourceHogs(10, sortByCpu: false); // baseline sample
await Task.Delay(320);
var hogsByRam = DesktopEngineerEngine.GetTopResourceHogs(10, sortByCpu: false);
var hogsByCpu = DesktopEngineerEngine.GetTopResourceHogs(10, sortByCpu: true);
Assert(hogsByRam.Count >= 5 &&
       hogsByRam.All(h => !h.Name.Equals("Memory Compression", StringComparison.OrdinalIgnoreCase) &&
                          !h.Name.Equals("Registry", StringComparison.OrdinalIgnoreCase) &&
                          h.CpuPercent is >= 0.0 and <= 100.0) &&
       hogsByRam.Count(h => h.ExePath != "-") >= 5,
    $"Live GetTopResourceHogs excludes pseudo-processes, resolves Win32 ExePaths ({hogsByRam.Count(h => h.ExePath != "-")}/{hogsByRam.Count}), and computes live CPU %");
Assert(hogsByCpu.Count >= 5, $"GetTopResourceHogs supports CPU % sorting ({hogsByCpu[0].Name}: {hogsByCpu[0].CpuPercent:F1}% CPU, {hogsByCpu[0].MemoryMb:N0} MB)");

LiveMonitor liveMon = new();
_ = liveMon.SampleCpuMemoryUptime();
await Task.Delay(200);
var liveSample = liveMon.SampleCpuMemoryUptime();
Assert(liveSample.DownKbps >= 0 && liveSample.UpKbps >= 0 &&
       LiveMetrics.FormatTransferRate(1536) == "1.50 MB/s" &&
       LiveMetrics.FormatTransferRate(240) == "240 KB/s",
    $"LiveMonitor samples real-time network throughput cleanly (RX={LiveMetrics.FormatTransferRate(liveSample.DownKbps)}, TX={LiveMetrics.FormatTransferRate(liveSample.UpKbps)})");

// 14. v5.4 Native Win32 Speed, 40,465 IEEE OUI Database, Private MAC LAA, Local LAN Identity & Multi-Stream Ookla/MPTC Trimmed-Mean checks
string selfExtractDll = Path.Combine(Path.GetTempPath(), ".net", "ITS", "cache_v54", "wpfgfx_cor3.dll");
Assert(!SafetyGuard.IsPathSafeForTempCleanup(selfExtractDll),
    "SafetyGuard protects %TEMP%\\.net\\ITS runtime cache so Clean Temp never causes slow cold re-extraction");

string zteVendor = NetworkAdminEngine.LookupVendorFromMac("F4-E8-4F-D7-9D-88");
Assert(zteVendor.Contains("ZTE", StringComparison.OrdinalIgnoreCase),
    $"40,465-entry embedded IEEE OUI database resolves F4-E8-4F-D7-9D-88 -> {zteVendor}");

string privVendor = NetworkAdminEngine.LookupVendorFromMac("BA-DD-BA-22-FD-DF");
Assert(privVendor != "Unknown" && (privVendor.Contains("Private", StringComparison.OrdinalIgnoreCase) || privVendor.Contains("MAC", StringComparison.OrdinalIgnoreCase)),
    $"IEEE Locally-Administered MAC detector identifies BA-DD-BA-22-FD-DF -> {privVendor}");

var (localIps, gateways) = NetworkAdminEngine.GetLocalNetworkIdentity();
if (!isCi && localIps.Count > 0)
{
    var firstLocal = localIps.First();
    Assert(firstLocal.Value.Mac != "-",
        $"Local PC LAN identity resolves physical MAC without ARP self-miss: {firstLocal.Key} -> {firstLocal.Value.Mac} ({firstLocal.Value.AdapterVendor})");
}

double trimmedMbps = SpeedTestService.ComputeTrimmedMeanMbps([4.0, 12.0, 96.0, 99.0, 100.0, 101.0, 103.0, 104.0, 105.0, 160.0]);
Assert(trimmedMbps is >= 98.0 and <= 105.0,
    $"Ookla/MPTC 30%/10% Trimmed-Mean filter discards slow-start & burst outliers accurately: {trimmedMbps:F2} Mbps");
if (!isCi && speed.Success)
{
    Assert(!string.IsNullOrWhiteSpace(speed.ServerName) && speed.ServerName != "-" && !speed.ServerName.Contains("Fallback", StringComparison.OrdinalIgnoreCase) && speed.PublicIp != "-" && speed.StreamsUsed >= 4,
        $"Multi-Stream Ookla/MPTC SpeedTest server selected: {speed.ServerName} | IP={speed.PublicIp} | ISP={speed.Isp} ({speed.StreamsUsed} parallel TCP streams)");
}

if (!isCi)
{
    string? lanPrefix = NetworkAdminEngine.GetPrimarySubnetPrefix();
    if (!string.IsNullOrWhiteSpace(lanPrefix))
    {
        var swLan = System.Diagnostics.Stopwatch.StartNew();
        var lanDevs = await NetworkAdminEngine.ScanLanDevicesAsync(lanPrefix);
        swLan.Stop();
        Assert(lanDevs.Count >= 1 && swLan.ElapsedMilliseconds < 4500 && lanDevs.All(d => d.MacAddress != "-" && d.Vendor != "Unknown" && d.Hostname != "-"),
            $"Live LAN /24 IOCP ARP+OUI+NetBIOS+HTTP scan found {lanDevs.Count} device(s) ultra-fast in {swLan.ElapsedMilliseconds}ms with zero '-' or 'Unknown'");
        foreach (var d in lanDevs)
            Console.WriteLine($"  [LAN] {d.IpAddress,-15} | Host={d.Hostname,-30} | MAC={d.MacAddress} | Vendor={d.Vendor} | Ports={d.OpenPorts}");
    }
}

var swDesk = System.Diagnostics.Stopwatch.StartNew();
_ = await DesktopEngineerEngine.GetDesktopEnvironmentAsync();
swDesk.Stop();
Assert(swDesk.ElapsedMilliseconds < 800,
    $"Native Win32 GetDesktopEnvironmentAsync (Domain/Entra/Admins/Printers) completed in {swDesk.ElapsedMilliseconds}ms");

var swVerify = System.Diagnostics.Stopwatch.StartNew();
var fastInspect = await CyberSecurityEngine.InspectSuspectFileAsync(cmdExe);
swVerify.Stop();
Assert(fastInspect.IsTrustedSignature && swVerify.ElapsedMilliseconds < 800,
    $"Native Win32 WinVerifyTrust signature check on cmd.exe completed in {swVerify.ElapsedMilliseconds}ms ({fastInspect.SignatureStatus})");

// 15. Ticket summary check
string summary = ReportExporter.BuildPlainTextTicketSummary(snap, issues);
Assert(summary.Contains(snap.SerialNumber) && summary.Contains("BSOD / Dump"), "Ticket summary includes Serial & BSOD fields");

Console.WriteLine($"Verification complete. Failures: {failed}");
return failed == 0 ? 0 : 1;
