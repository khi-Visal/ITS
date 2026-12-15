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

// 2. RepairEngine catalog checks (including Desktop & IT Technician tools)
Assert(RepairEngine.Catalog.Count >= 32, $"RepairEngine catalog count: {RepairEngine.Catalog.Count}");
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
Assert(RepairEngine.Catalog.All(a => !string.IsNullOrWhiteSpace(a.TitleKh) && !string.IsNullOrWhiteSpace(a.SafetyGuaranteeKh)),
    "All repair actions have Khmer localization & safety guarantees");

// 3. DiagnosticEngine end-to-end read-only scan (Asset/Serial/License/BitLocker/BSOD)
var engine = new DiagnosticEngine();
var (snap, issues) = await engine.RunFullDiagnosisAsync();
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
foreach (var iss in issues) Console.WriteLine($"  [FINDING] [{iss.Severity}] {iss.TitleEn} -> {iss.DetailEn}");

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

// 8. CctvEngine checks
var cctvCalc = CctvEngine.CalculateStorage(8, "1080p (2MP)", "H.265", 25, 30, 100);
Assert(cctvCalc.PerCameraMbps == 1.65 && cctvCalc.TotalBandwidthMbps == 13.2 && cctvCalc.TotalStorageTb > 4.0,
    $"CCTV Storage calculator: 8x1080p H.265 30d = {cctvCalc.TotalBandwidthMbps} Mbps / {cctvCalc.TotalStorageTb} TB");
string rtspTpl = CctvEngine.GenerateRtspUrls("Hikvision", "192.168.1.64", 554, "admin");
Assert(rtspTpl.Contains("Streaming/Channels/101"), "CCTV RTSP URL template generates Hikvision channel 101");

// 9. DesktopEngineerEngine checks
var deskEnv = await DesktopEngineerEngine.GetDesktopEnvironmentAsync();
Assert(!string.IsNullOrWhiteSpace(deskEnv.JoinType), $"Desktop Environment detected: {deskEnv.JoinType} ({deskEnv.DomainOrWorkgroup})");
var apps = DesktopEngineerEngine.GetInstalledSoftware();
Assert(apps.Count > 5, $"Installed software inventory loaded: {apps.Count} apps");

// 10. Ticket summary check
string summary = ReportExporter.BuildPlainTextTicketSummary(snap, issues);
Assert(summary.Contains(snap.SerialNumber) && summary.Contains("BSOD / Dump"), "Ticket summary includes Serial & BSOD fields");

Console.WriteLine($"Verification complete. Failures: {failed}");
return failed == 0 ? 0 : 1;
