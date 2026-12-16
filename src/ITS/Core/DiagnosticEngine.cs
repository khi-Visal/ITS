using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ITS.Core;

public sealed class DiagnosticEngine
{
    public async Task<(SystemSnapshot Snapshot, List<DiagnosticIssue> Issues)> RunFullDiagnosisAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        SystemSnapshot snapshot = new()
        {
            IsAdmin = CommandRunner.IsAdministrator(),
            Uptime = TimeSpan.FromMilliseconds(Environment.TickCount64)
        };
        List<DiagnosticIssue> issues = [];

        progress?.Report(L.T("Running 5 specialist checks + Serial/BSOD analysis (read-only)...", "កំពុងឱ្យអ្នកជំនាញទាំង ៥ ស្កេនរកបញ្ហា Serial, BSOD និងប្រព័ន្ធ..."));

        Task sysHardwareTask = InspectSystemAndHardwareAsync(snapshot, issues, ct);
        Task networkTask = InspectNetworkAsync(snapshot, issues, ct);
        Task storageTask = InspectStorageAndTempAsync(snapshot, issues, ct);
        Task securityTask = InspectSecurityAndStartupAsync(snapshot, issues, ct);
        Task eventsAndBsodTask = InspectEventsAndBsodAsync(snapshot, issues, ct);

        await Task.WhenAll(sysHardwareTask, networkTask, storageTask, securityTask, eventsAndBsodTask);

        int score = 100;
        foreach (var issue in issues)
        {
            score -= issue.Severity switch
            {
                IssueSeverity.Critical => 18,
                IssueSeverity.Warning => 7,
                IssueSeverity.Info => 1,
                _ => 0
            };
        }
        snapshot.HealthScore = Math.Clamp(score, 10, 100);
        snapshot.CapturedAt = DateTime.Now;

        issues = [.. issues.OrderByDescending(i => i.Severity)];

        if (issues.Count == 0)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "all-clear",
                Specialist = SpecialistArea.System,
                Severity = IssueSeverity.Ok,
                TitleEn = "System looks healthy across all 5 specialist checks",
                TitleKh = "ប្រព័ន្ធកុំព្យូទ័រមានសុខភាពល្អប្រសើរលើគ្រប់ផ្នែកទាំង ៥",
                DetailEn = "No critical errors, disk bottlenecks, network drops, BSODs, or suspicious startup entries were detected.",
                DetailKh = "ពុំមានកំហុសធ្ងន់ធ្ងរ បញ្ហាថាសផ្ទុក បញ្ហា Network បញ្ហា Blue Screen ឬកម្មវិធីចម្លែកពេលបើកម៉ាស៊ីនត្រូវបានរកឃើញឡើយ។",
                RecommendationEn = "Consider creating a System Restore Point as preventive protection.",
                RecommendationKh = "អ្នកអាចបង្កើត System Restore Point ទុកជាការការពារបន្ថែម។",
                FixActionId = "create-restore-point",
                RequiresAdmin = true
            });
        }

        return (snapshot, issues);
    }

    private static async Task InspectSystemAndHardwareAsync(SystemSnapshot snapshot, List<DiagnosticIssue> issues, CancellationToken ct)
    {
        const string ps = """
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
            $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
            $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
            $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
            $gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Name) } | ForEach-Object { $_.Name.Trim() })
            $bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
            $errDev = @(Get-CimInstance Win32_PnPEntity -Filter "ConfigManagerErrorCode != 0" -ErrorAction SilentlyContinue | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Name) } | Select-Object -First 8 -ExpandProperty Name)
            $lic = $null
            try {
                $lic = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction SilentlyContinue |
                    Select-Object -First 1 Name, LicenseStatus, PartialProductKey
            } catch {}

            $bl = $null
            try {
                $ev = Get-CimInstance -Namespace 'root\cimv2\security\microsoftvolumeencryption' -ClassName 'Win32_EncryptableVolume' -Filter "DriveLetter = '$($env:SystemDrive)'" -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($ev) {
                    $bl = switch ([int]$ev.ProtectionStatus) {
                        1 { 1 }
                        0 { 2 }
                        2 { 6 }
                        default { -1 }
                    }
                }
            } catch {}
            if ($null -eq $bl -and [Environment]::UserInteractive) {
                try { $bl = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
            }

            [PSCustomObject]@{
                OsCaption = if ($os -and -not [string]::IsNullOrWhiteSpace($os.Caption)) { $os.Caption.Trim() } else { [Environment]::OSVersion.VersionString }
                OsBuild = if ($os) { "$($os.Version) (Build $($os.BuildNumber))" } else { [Environment]::OSVersion.Version.ToString() }
                TotalRamGb = if ($os) { [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) } else { 0 }
                FreeRamGb = if ($os) { [math]::Round($os.FreePhysicalMemory / 1MB, 2) } else { 0 }
                CpuName = if ($cpu -and -not [string]::IsNullOrWhiteSpace($cpu.Name)) { $cpu.Name.Trim() } else { "Windows CPU" }
                CpuLoad = if ($cpu -and $null -ne $cpu.LoadPercentage) { [int]$cpu.LoadPercentage } else { 0 }
                Manufacturer = if ($cs -and -not [string]::IsNullOrWhiteSpace($cs.Manufacturer)) { $cs.Manufacturer.Trim() } else { "-" }
                Model = if ($cs -and -not [string]::IsNullOrWhiteSpace($cs.Model)) { $cs.Model.Trim() } else { "-" }
                SerialNumber = if ($bios -and -not [string]::IsNullOrWhiteSpace($bios.SerialNumber)) { $bios.SerialNumber.Trim() } else { "-" }
                BiosVersion = if ($bios -and -not [string]::IsNullOrWhiteSpace($bios.SMBIOSBIOSVersion)) { $bios.SMBIOSBIOSVersion.Trim() } else { "-" }
                GpuSummary = if ($gpus.Count -gt 0) { ($gpus -join ' | ') } else { "-" }
                Battery = if ($bat) { "$($bat.EstimatedChargeRemaining)% (Status $($bat.BatteryStatus))" } else { "AC / Desktop" }
                LicenseStatus = if ($lic -and $null -ne $lic.LicenseStatus) { [int]$lic.LicenseStatus } else { -1 }
                PartialKey = if ($lic -and $lic.PartialProductKey) { "$($lic.PartialProductKey)" } else { "" }
                BitLocker = if ($null -ne $bl) { [int]$bl } else { -1 }
                ProblemDevices = $errDev
            } | ConvertTo-Json -Compress
            """;

        var (_, output) = await CommandRunner.RunPowerShellCleanJsonAsync(ps, 35000, ct);
        bool unlicensed = false;
        try
        {
            if (CommandRunner.TryParseJson(output, out JsonDocument? parsedDoc) && parsedDoc != null)
            {
                using JsonDocument doc = parsedDoc;
                var root = doc.RootElement;
                snapshot.OsCaption = root.TryGetProperty("OsCaption", out var osCap) ? (osCap.GetString() ?? snapshot.OsCaption) : snapshot.OsCaption;
                snapshot.OsBuild = root.TryGetProperty("OsBuild", out var osBld) ? (osBld.GetString() ?? snapshot.OsBuild) : snapshot.OsBuild;
                if (root.TryGetProperty("TotalRamGb", out var totRam) && totRam.TryGetDouble(out double totGb))
                    snapshot.RamTotalGb = totGb;
                double freeRam = root.TryGetProperty("FreeRamGb", out var fRam) && fRam.TryGetDouble(out double frGb) ? frGb : 0;
                snapshot.RamUsedGb = Math.Max(0, Math.Round(snapshot.RamTotalGb - freeRam, 2));
                snapshot.CpuName = root.TryGetProperty("CpuName", out var cpuEl) ? (cpuEl.GetString() ?? "Unknown CPU") : "Unknown CPU";
                snapshot.CpuLoadPercent = root.TryGetProperty("CpuLoad", out var ldEl) && ldEl.TryGetInt32(out int loadVal) ? loadVal : 0;
                snapshot.Manufacturer = root.TryGetProperty("Manufacturer", out var mfgEl) ? (mfgEl.GetString() ?? "-") : "-";
                snapshot.DeviceModel = root.TryGetProperty("Model", out var modEl) ? (modEl.GetString() ?? "-") : "-";
                snapshot.SerialNumber = root.TryGetProperty("SerialNumber", out var snEl) ? (snEl.GetString() ?? "-") : "-";
                snapshot.BiosVersion = root.TryGetProperty("BiosVersion", out var bvEl) ? (bvEl.GetString() ?? "-") : "-";
                snapshot.GpuSummary = root.TryGetProperty("GpuSummary", out var gpuEl) ? (gpuEl.GetString() ?? "-") : "-";
                snapshot.BatterySummary = root.TryGetProperty("Battery", out var batEl) ? (batEl.GetString() ?? "AC / Desktop") : "AC / Desktop";

                int licStatus = root.TryGetProperty("LicenseStatus", out var lsEl) && lsEl.TryGetInt32(out int lsVal) ? lsVal : -1;
                string pKey = root.TryGetProperty("PartialKey", out var pkEl) ? (pkEl.GetString() ?? "") : "";
                snapshot.WindowsLicenseStatus = licStatus switch
                {
                    1 => string.IsNullOrEmpty(pKey) ? "Activated (Licensed)" : $"Activated (Key: ...{pKey})",
                    0 => "Unlicensed",
                    2 or 3 or 5 => "Grace / Notification",
                    _ => "Unknown"
                };
                if (licStatus is 0 or 2 or 3 or 5) unlicensed = true;

                int blCode = root.TryGetProperty("BitLocker", out var blEl) && blEl.TryGetInt32(out int blVal) ? blVal : -1;
                snapshot.BitLockerStatus = blCode switch
                {
                    1 => "Encrypted (ON)",
                    2 => "Off (Unencrypted)",
                    3 => "Encrypting...",
                    5 => "Suspended",
                    6 => "Locked",
                    _ => "Unavailable"
                };

                if (root.TryGetProperty("ProblemDevices", out var devEl))
                {
                    if (devEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in devEl.EnumerateArray())
                        {
                            string? name = item.GetString();
                            if (!string.IsNullOrWhiteSpace(name)) snapshot.ProblemDevices.Add(name);
                        }
                    }
                    else if (devEl.ValueKind == JsonValueKind.String)
                    {
                        string? single = devEl.GetString();
                        if (!string.IsNullOrWhiteSpace(single)) snapshot.ProblemDevices.Add(single);
                    }
                }
            }
        }
        catch { }

        if (snapshot.WindowsLicenseStatus == "Checking...")
            snapshot.WindowsLicenseStatus = "Unknown";
        if (snapshot.BitLockerStatus == "Checking...")
            snapshot.BitLockerStatus = "Unavailable";
        if (snapshot.CpuName == "Detecting...")
            snapshot.CpuName = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? "Windows CPU";
        if (string.IsNullOrWhiteSpace(snapshot.SerialNumber))
            snapshot.SerialNumber = "-";
        if (string.IsNullOrWhiteSpace(snapshot.DeviceModel))
            snapshot.DeviceModel = "-";

        if (unlicensed)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "windows-not-activated",
                Specialist = SpecialistArea.System,
                Severity = IssueSeverity.Info,
                TitleEn = $"Windows Activation Notice ({snapshot.WindowsLicenseStatus})",
                TitleKh = $"ស្ថានភាព Windows License ({snapshot.WindowsLicenseStatus})",
                DetailEn = "Windows does not show active LicenseStatus=1. Activation watermark or personalization limits may occur.",
                DetailKh = "ប្រព័ន្ធ Windows មិនទាន់បាន Activate ពេញលេញទេ អាចលោតសញ្ញា Activate Windows លើអេក្រង់។",
                RecommendationEn = "Verify organization KMS/MAK or OEM digital license in Windows Activation settings.",
                RecommendationKh = "បើកផ្ទាំង Windows Activation ដើម្បីពិនិត្យ License ឬភ្ជាប់ KMS របស់ស្ថាប័ន។",
                FixActionId = "nav:activation"
            });
        }

        if (snapshot.RamTotalGb > 0 && snapshot.RamPercent >= 88)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "high-ram",
                Specialist = SpecialistArea.Hardware,
                Severity = snapshot.RamPercent >= 95 ? IssueSeverity.Critical : IssueSeverity.Warning,
                TitleEn = $"High Memory Usage ({snapshot.RamPercent}%)",
                TitleKh = $"ការប្រើប្រាស់ RAM ខ្ពស់ ({snapshot.RamPercent}%)",
                DetailEn = $"{snapshot.RamUsedGb:F1} GB of {snapshot.RamTotalGb:F1} GB RAM is currently in use, which may cause freezes.",
                DetailKh = $"RAM ត្រូវបានប្រើ {snapshot.RamUsedGb:F1} GB ក្នុងចំណោម {snapshot.RamTotalGb:F1} GB ដែលអាចធ្វើឱ្យម៉ាស៊ីនគាំង ឬយឺត។",
                RecommendationEn = "Inspect Top Memory & CPU Hogs to find and close heavy apps or startup bloat.",
                RecommendationKh = "ចុចពិនិត្យបញ្ជីកម្មវិធីស៊ី RAM/CPU ខ្ពស់បំផុត ដើម្បីបិទកម្មវិធីធ្ងន់ៗ។",
                FixActionId = "nav:hogs"
            });
        }

        if (snapshot.CpuLoadPercent >= 90)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "high-cpu",
                Specialist = SpecialistArea.Hardware,
                Severity = IssueSeverity.Warning,
                TitleEn = $"High CPU Load ({snapshot.CpuLoadPercent}%)",
                TitleKh = $"CPU ដំណើរការខ្ពស់ខ្លាំង ({snapshot.CpuLoadPercent}%)",
                DetailEn = $"Processor '{snapshot.CpuName}' was measured at {snapshot.CpuLoadPercent}% utilization.",
                DetailKh = $"CPU '{snapshot.CpuName}' កំពុងដំណើរការដល់ {snapshot.CpuLoadPercent}%។",
                RecommendationEn = "Inspect Top Memory & CPU Hogs to identify background tasks or runaway processes.",
                RecommendationKh = "ចុចពិនិត្យកម្មវិធីដែលកំពុងស៊ី CPU ខ្ពស់នៅផ្ទៃខាងក្រោយភ្លាមៗ។",
                FixActionId = "nav:hogs"
            });
        }

        if (snapshot.ProblemDevices.Count > 0)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "driver-errors",
                Specialist = SpecialistArea.Hardware,
                Severity = IssueSeverity.Warning,
                TitleEn = $"{snapshot.ProblemDevices.Count} Device Driver Error(s) Found",
                TitleKh = $"រកឃើញបញ្ហា Driver ចំនួន {snapshot.ProblemDevices.Count}",
                DetailEn = "Affected hardware: " + string.Join(", ", snapshot.ProblemDevices),
                DetailKh = "ឧបករណ៍មានបញ្ហា៖ " + string.Join(", ", snapshot.ProblemDevices),
                RecommendationEn = "Open Device Manager or run hardware device rescan.",
                RecommendationKh = "បើក Device Manager ដើម្បីពិនិត្យ Code error ឬ Update Driver។",
                FixActionId = "open-devmgmt"
            });
        }

        snapshot.PendingReboot = CheckPendingReboot();
        if (snapshot.PendingReboot)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "pending-reboot",
                Specialist = SpecialistArea.System,
                Severity = IssueSeverity.Warning,
                TitleEn = "Windows Reboot Pending",
                TitleKh = "Windows កំពុងរង់ចាំការ Restart ដើម្បីបញ្ចប់ការកែសម្រួល",
                DetailEn = "Pending updates or file renames are waiting for a restart. Some repairs/installs may fail until rebooted.",
                DetailKh = "មាន Windows Update ឬប្រព័ន្ធកំពុងរង់ចាំ Restart ដែលអាចប៉ះពាល់ដល់ការដំឡើងកម្មវិធីផ្សេងៗ។",
                RecommendationEn = "Check Windows Update status, save work, and restart the PC cleanly.",
                RecommendationKh = "ពិនិត្យស្ថានភាព Windows Update រួចរក្សាទុកឯកសារ ហើយ Restart កុំព្យូទ័រ។",
                FixActionId = "nav:windowsupdate"
            });
        }
        else if (snapshot.Uptime.TotalDays >= 10)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "long-uptime",
                Specialist = SpecialistArea.System,
                Severity = IssueSeverity.Info,
                TitleEn = $"Long System Uptime ({snapshot.Uptime.Days} days)",
                TitleKh = $"កុំព្យូទ័រមិនបាន Restart យូរហើយ ({snapshot.Uptime.Days} ថ្ងៃ)",
                DetailEn = "Fast Startup hybrid hibernation prevents a clean kernel reset when clicking Shut down.",
                DetailKh = "មុខងារ Fast Startup អាចធ្វើឱ្យការចុច Shut down មិនបានសម្អាត Kernel/Driver ពេញលេញឡើយ។",
                RecommendationEn = "Disable Fast Startup for clean shutdowns and perform a full Restart when convenient.",
                RecommendationKh = "អាចបិទ Fast Startup ដើម្បីឱ្យម៉ាស៊ីនបិទបើកស្រស់ស្រាយ និងធ្វើ Restart ពេលទំនេរ។",
                FixActionId = "disable-fast-startup",
                RequiresAdmin = true
            });
        }
    }

    private static bool CheckPendingReboot()
    {
        try
        {
            using var cbs = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            if (cbs != null) return true;
            using var wu = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            if (wu != null) return true;
        }
        catch { }
        return false;
    }

    private static async Task InspectNetworkAsync(SystemSnapshot snapshot, List<DiagnosticIssue> issues, CancellationToken ct)
    {
        string? primaryGateway = null;
        bool hasUpAdapter = false;

        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;

                var props = nic.GetIPProperties();
                string ipv4 = string.Join(", ", props.UnicastAddresses
                    .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(a => a.Address.ToString()));

                if (string.IsNullOrWhiteSpace(ipv4) && nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                string gw = string.Join(", ", props.GatewayAddresses
                    .Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(g => g.Address.ToString()));

                string dns = string.Join(", ", props.DnsAddresses
                    .Where(d => d.AddressFamily == AddressFamily.InterNetwork)
                    .Select(d => d.ToString()));

                if (nic.OperationalStatus == OperationalStatus.Up)
                {
                    hasUpAdapter = true;
                    if (string.IsNullOrWhiteSpace(snapshot.PublicOrPrimaryIp) || snapshot.PublicOrPrimaryIp == "-")
                        snapshot.PublicOrPrimaryIp = string.IsNullOrWhiteSpace(ipv4) ? "-" : ipv4;
                    if (primaryGateway == null && !string.IsNullOrWhiteSpace(gw))
                        primaryGateway = gw.Split(',')[0].Trim();
                }

                // Skip internal Windows filter/miniport drivers unless they have a real IPv4 address
                bool isKernelFilter = nic.Description.Contains("WAN Miniport", StringComparison.OrdinalIgnoreCase)
                    || nic.Description.Contains("Packet Filter", StringComparison.OrdinalIgnoreCase)
                    || nic.Description.Contains("Packet Scheduler", StringComparison.OrdinalIgnoreCase)
                    || nic.Description.Contains("LightWeight Filter", StringComparison.OrdinalIgnoreCase);

                if (isKernelFilter && string.IsNullOrWhiteSpace(ipv4))
                    continue;

                snapshot.Adapters.Add(new NetworkAdapterSummary
                {
                    Name = nic.Name,
                    Description = nic.Description,
                    Status = nic.OperationalStatus.ToString(),
                    IpAddress = string.IsNullOrWhiteSpace(ipv4) ? "-" : ipv4,
                    Gateway = string.IsNullOrWhiteSpace(gw) ? "-" : gw,
                    DnsServers = string.IsNullOrWhiteSpace(dns) ? "-" : dns,
                    Speed = nic.Speed > 0 ? $"{nic.Speed / 1_000_000} Mbps" : "-"
                });
            }

            await PopulateListeningPortsAsync(snapshot, ct);
        }
        catch { }

        if (!hasUpAdapter)
        {
            snapshot.GatewayLatencyMs = "No Adapter";
            snapshot.InternetLatencyMs = "Offline";
            snapshot.DnsStatus = "Offline";
            issues.Add(new DiagnosticIssue
            {
                Id = "net-offline",
                Specialist = SpecialistArea.Network,
                Severity = IssueSeverity.Critical,
                TitleEn = "No Active Network Adapter Connected",
                TitleKh = "មិនមានការភ្ជាប់ Network (Wi-Fi ឬ LAN ផ្តាច់)",
                DetailEn = "No operational Ethernet or Wi-Fi adapter with an IP connection was found.",
                DetailKh = "ពុំមានខ្សែ LAN ឬ Wi-Fi កំពុងភ្ជាប់និងទទួលបាន IP ឡើយ។",
                RecommendationEn = "Check Wi-Fi/cable, or run Network Stack Reset if adapter is stuck.",
                RecommendationKh = "សូមពិនិត្យ Wi-Fi ឬខ្សែ LAN ឬប្រើមុខងារជួសជុល Network។",
                FixActionId = "flush-dns"
            });
            return;
        }

        if (!string.IsNullOrWhiteSpace(primaryGateway))
        {
            try
            {
                using Ping p = new();
                var reply = await p.SendPingAsync(primaryGateway, 1800);
                snapshot.GatewayLatencyMs = reply.Status == IPStatus.Success ? $"{reply.RoundtripTime} ms" : reply.Status.ToString();
                if (reply.Status != IPStatus.Success)
                {
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "gateway-unreachable",
                        Specialist = SpecialistArea.Network,
                        Severity = IssueSeverity.Critical,
                        TitleEn = $"Default Gateway ({primaryGateway}) Unreachable",
                        TitleKh = $"មិនអាចភ្ជាប់ទៅ Router/Gateway ({primaryGateway}) បានទេ",
                        DetailEn = $"Ping to gateway returned {reply.Status}. Local router or DHCP lease may be stuck.",
                        DetailKh = $"ការ Ping ទៅ Gateway បរាជ័យ ({reply.Status})។ Router ឬ IP អាចមានបញ្ហា។",
                        RecommendationEn = "Renew IP lease and flush DNS / reset network stack.",
                        RecommendationKh = "សាកល្បង Renew IP និង Flush DNS ឬ Reset Winsock។",
                        FixActionId = "renew-dhcp",
                        RequiresAdmin = true
                    });
                }
            }
            catch { snapshot.GatewayLatencyMs = "Failed"; }
        }

        bool internetReachable = false;
        try
        {
            using Ping p = new();
            var reply = await p.SendPingAsync("1.1.1.1", 1800);
            if (reply.Status != IPStatus.Success)
                reply = await p.SendPingAsync("8.8.8.8", 1800);

            if (reply.Status == IPStatus.Success)
            {
                internetReachable = true;
                snapshot.InternetLatencyMs = $"{reply.RoundtripTime} ms";
            }
        }
        catch { }

        if (!internetReachable)
        {
            // Fallback to Microsoft NCSI HTTP probe (works when ICMP is blocked by firewall/ISP)
            try
            {
                using HttpClient http = new() { Timeout = TimeSpan.FromSeconds(3) };
                var sw = System.Diagnostics.Stopwatch.StartNew();
                string ncsi = await http.GetStringAsync("http://www.msftconnecttest.com/connecttest.txt", ct);
                sw.Stop();
                if (ncsi.Contains("Microsoft Connect Test", StringComparison.OrdinalIgnoreCase))
                {
                    internetReachable = true;
                    snapshot.InternetLatencyMs = $"Online ({sw.ElapsedMilliseconds} ms HTTP)";
                }
                else
                {
                    snapshot.InternetLatencyMs = "Captive / Limited";
                }
            }
            catch
            {
                snapshot.InternetLatencyMs = "No Internet";
            }
        }

        bool dnsOk = false;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(2500);
            var entry = await Dns.GetHostEntryAsync("www.microsoft.com", cts.Token);
            dnsOk = entry.AddressList.Length > 0;
            snapshot.DnsStatus = dnsOk ? "OK (Resolving)" : "Failed";
        }
        catch { snapshot.DnsStatus = "DNS Error"; }

        if (internetReachable && !dnsOk)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "dns-broken",
                Specialist = SpecialistArea.Network,
                Severity = IssueSeverity.Critical,
                TitleEn = "Internet Reachable, But DNS Resolution Failed",
                TitleKh = "មានអ៊ីនធឺណិត ប៉ុន្តែ DNS មិនដំណើរការ (បើកវេបសាយមិនចេញ)",
                DetailEn = "Network reached external endpoint, but domain names failed to resolve.",
                DetailKh = "ការភ្ជាប់ខាងក្រៅដំណើរការ ប៉ុន្តែបម្លែងឈ្មោះវេបសាយ (DNS) មិនបានទេ។",
                RecommendationEn = "Run Safe DNS Flush & Renew right away.",
                RecommendationKh = "ចុចជួសជុល Flush DNS Cache ភ្លាមៗ។",
                FixActionId = "flush-dns"
            });
        }
        else if (!internetReachable)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "no-internet",
                Specialist = SpecialistArea.Network,
                Severity = IssueSeverity.Warning,
                TitleEn = "No External Internet Reachability",
                TitleKh = "មិនអាចភ្ជាប់អ៊ីនធឺណិតខាងក្រៅបានទេ",
                DetailEn = "Both ICMP (1.1.1.1/8.8.8.8) and Microsoft NCSI HTTP checks failed.",
                DetailKh = "ការតេស្ត Ping និង HTTP ទៅអ៊ីនធឺណិតមិនឆ្លើយតប (អាចដាច់អ៊ីនធឺណិត ឬត្រូវការ Login Wi-Fi)។",
                RecommendationEn = "Check ISP/Wi-Fi login or reset Winsock/IP stack.",
                RecommendationKh = "ពិនិត្យការភ្ជាប់អ៊ីនធឺណិត ឬសាកល្បង Flush DNS / Reset Winsock។",
                FixActionId = "reset-winsock",
                RequiresAdmin = true
            });
        }

        try
        {
            using var inet = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (inet?.GetValue("ProxyEnable") is int proxyEnabled && proxyEnabled == 1)
            {
                string proxyServer = inet.GetValue("ProxyServer")?.ToString() ?? "Unknown";
                issues.Add(new DiagnosticIssue
                {
                    Id = "proxy-enabled",
                    Specialist = SpecialistArea.Network,
                    Severity = IssueSeverity.Warning,
                    TitleEn = $"Windows System Proxy Is Enabled ({proxyServer})",
                    TitleKh = $"កុំព្យូទ័រកំពុងបើក Proxy ({proxyServer})",
                    DetailEn = "An enabled proxy (often left behind by VPNs or adware) can block browsers and apps.",
                    DetailKh = "ការបើក Proxy ចោល (ជួនកាលដោយសារ VPN ឬមេរោគ) អាចធ្វើឱ្យបើកវេបសាយមិនបាន។",
                    RecommendationEn = "Disable system proxy if your organization does not require one.",
                    RecommendationKh = "បិទ System Proxy ប្រសិនបើស្ថាប័នមិនតម្រូវឱ្យប្រើ។",
                    FixActionId = "disable-proxy"
                });
            }
        }
        catch { }

        try
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
            if (File.Exists(hostsPath))
            {
                var customEntries = File.ReadAllLines(hostsPath)
                    .Select(l => l.Trim())
                    .Where(l => !string.IsNullOrEmpty(l) && !l.StartsWith('#'))
                    .Where(l => !l.Contains("localhost", StringComparison.OrdinalIgnoreCase))
                    .ToList();

                if (customEntries.Count > 10)
                {
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "hosts-modified",
                        Specialist = SpecialistArea.Security,
                        Severity = IssueSeverity.Info,
                        TitleEn = $"Hosts File Contains {customEntries.Count} Custom Entries",
                        TitleKh = $"ឯកសារ Hosts មានការកែប្រែច្រើន ({customEntries.Count} បន្ទាត់)",
                        DetailEn = "Many custom hosts entries can block updates or redirect domains.",
                        DetailKh = "ការបញ្ចូលទិន្នន័យច្រើនក្នុង hosts file អាចបិទការ Update ឬបង្វែរវេបសាយ។",
                        RecommendationEn = "Review or safely restore clean hosts file (automatic backup saved to Vault).",
                        RecommendationKh = "អាច Restore hosts file ដើមដោយស្វ័យប្រវត្តិមាន Backup ទុកក្នុង Vault។",
                        FixActionId = "restore-hosts",
                        RequiresAdmin = true
                    });
                }
            }
        }
        catch { }
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        nint pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    private static List<ListeningPortInfo> GetNativeListeningTcpPorts()
    {
        List<ListeningPortInfo> ports = [];
        const int AfInet = 2;
        const int TcpTableOwnerPidListener = 3;

        Dictionary<int, (string Name, string ExePath)> procMap = new()
        {
            [0] = ("Idle", "-"),
            [4] = ("System", "-")
        };
        foreach (Process p in Process.GetProcesses())
        {
            try
            {
                int pid = p.Id;
                string pName = p.ProcessName;
                string pPath = DesktopEngineerEngine.TryGetProcessExecutablePath(pid, p);
                procMap[pid] = (pName, pPath);
            }
            catch { }
            finally { p.Dispose(); }
        }

        int size = 0;
        _ = GetExtendedTcpTable(nint.Zero, ref size, true, AfInet, TcpTableOwnerPidListener, 0);
        if (size <= 0) return ports;

        nint buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, true, AfInet, TcpTableOwnerPidListener, 0) != 0)
                return ports;

            int numEntries = Marshal.ReadInt32(buffer);
            nint rowPtr = nint.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                MIB_TCPROW_OWNER_PID row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr = nint.Add(rowPtr, rowSize);

                int port = (int)(((row.dwLocalPort & 0xFF) << 8) | ((row.dwLocalPort >> 8) & 0xFF));
                if (port <= 0) continue;

                string addr = new IPAddress(BitConverter.GetBytes(row.dwLocalAddr)).ToString();
                int pid = (int)row.dwOwningPid;
                var (procName, exePath) = procMap.TryGetValue(pid, out var pInfo) && !string.IsNullOrWhiteSpace(pInfo.Name)
                    ? pInfo
                    : ("System", "-");

                ports.Add(CreatePortInfo(port, addr, procName, pid, exePath));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return ports;
    }

    private static async Task PopulateListeningPortsAsync(SystemSnapshot snapshot, CancellationToken ct)
    {
        try
        {
            snapshot.ListeningPorts.AddRange(GetNativeListeningTcpPorts());
        }
        catch { }

        if (snapshot.ListeningPorts.Count == 0)
        {
            try
            {
                const string ps = """
                    $pMap = @{}
                    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $pMap[$_.Id] = $_.ProcessName }
                    @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                        Where-Object { $_.LocalAddress -notmatch ':' } |
                        Select-Object LocalAddress, LocalPort, OwningProcess, @{N='Proc';E={ if ($pMap.ContainsKey([int]$_.OwningProcess)) { $pMap[[int]$_.OwningProcess] } else { 'System' } }}) |
                        ConvertTo-Json -Compress
                    """;
                var (_, jsonOut) = await CommandRunner.RunPowerShellCleanJsonAsync(ps, 20000, ct);
                if (CommandRunner.TryParseJson(jsonOut, out JsonDocument? parsedDoc) && parsedDoc != null)
                {
                    using JsonDocument doc = parsedDoc;
                    if (doc.RootElement.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var el in doc.RootElement.EnumerateArray())
                            AddPortItem(el, snapshot.ListeningPorts);
                    }
                    else if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        AddPortItem(doc.RootElement, snapshot.ListeningPorts);
                    }
                }
            }
            catch { }
        }

        // Last-resort fallback if both Win32 table and PowerShell returned nothing
        if (snapshot.ListeningPorts.Count == 0)
        {
            try
            {
                foreach (var ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                             .Where(e => e.AddressFamily == AddressFamily.InterNetwork))
                {
                    string addr = ep.Address.ToString();
                    snapshot.ListeningPorts.Add(CreatePortInfo(ep.Port, addr, "-", 0));
                }
            }
            catch { }
        }

        // Deduplicate & sort: Exposed well-known ports first, then Localhost well-known, then Dynamic >= 49152
        snapshot.ListeningPorts = snapshot.ListeningPorts
            .GroupBy(p => (p.BindAddress, p.Port))
            .Select(g => g.First())
            .OrderByDescending(p => p.IsExposed && p.Port < 49152)
            .ThenByDescending(p => p.Port < 49152)
            .ThenBy(p => p.Port)
            .Take(25)
            .ToList();

        snapshot.ActivePortsSummary = snapshot.ListeningPorts
            .Select(p => $"{p.BindAddress}:{p.Port} ({p.ProcessName})")
            .ToList();
    }

    private static void AddPortItem(JsonElement el, List<ListeningPortInfo> list)
    {
        string addr = el.TryGetProperty("LocalAddress", out var a) ? (a.GetString() ?? "0.0.0.0") : "0.0.0.0";
        int port = el.TryGetProperty("LocalPort", out var p) ? p.GetInt32() : 0;
        int pid = el.TryGetProperty("OwningProcess", out var o) ? o.GetInt32() : 0;
        string proc = el.TryGetProperty("Proc", out var pr) ? (pr.GetString() ?? "-") : "-";
        if (port > 0) list.Add(CreatePortInfo(port, addr, proc, pid));
    }

    private static ListeningPortInfo CreatePortInfo(int port, string addr, string proc, int pid, string exePath = "-")
    {
        bool isExposed = !addr.StartsWith("127.");
        bool isSensitive = isExposed && port is 21 or 22 or 23 or 135 or 139 or 445 or 1433 or 3306 or 3389 or 5432 or 5900;
        string note = port switch
        {
            21 => "FTP File Transfer",
            22 => "SSH Remote Shell",
            23 => "Telnet (Unencrypted!)",
            53 => "DNS Server",
            80 => "HTTP Web Server",
            135 => "Windows RPC Endpoint Mapper",
            139 => "NetBIOS / SMB Session",
            443 => "HTTPS Secure Web",
            445 => "SMB File & Printer Sharing",
            1433 => "Microsoft SQL Server",
            1434 => "SQL Server Browser",
            3306 => "MySQL / MariaDB",
            3389 => "Remote Desktop (RDP)",
            5040 => "Windows Connected Devices (CDP)",
            5357 => "Windows Web Services (WSD)",
            5432 => "PostgreSQL Database",
            5900 => "VNC Remote Screen",
            6379 => "Redis Cache",
            7070 => "Remote / AnyDesk Service",
            8080 or 8443 => "Web App / Local Proxy",
            27015 => "App / Device Sync Service",
            >= 49152 => "Windows Dynamic RPC / System",
            _ => "Application Listener"
        };

        return new ListeningPortInfo
        {
            Port = port,
            BindAddress = addr,
            ProcessName = proc,
            Pid = pid,
            ExePath = exePath,
            IsExposed = isExposed,
            IsSensitive = isSensitive,
            ServiceNote = note
        };
    }

    private static async Task InspectStorageAndTempAsync(SystemSnapshot snapshot, List<DiagnosticIssue> issues, CancellationToken ct)
    {
        Dictionary<int, (string Health, string Media)> diskSmart = [];
        Dictionary<string, string> volHealthMap = new(StringComparer.OrdinalIgnoreCase);

        try
        {
            const string storPs = """
                $pd = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Select-Object DeviceId, HealthStatus, MediaType)
                $vol = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | Select-Object DriveLetter, HealthStatus, OperationalStatus)
                [PSCustomObject]@{ Disks = $pd; Volumes = $vol } | ConvertTo-Json -Compress
                """;
            var (_, outStor) = await CommandRunner.RunPowerShellCleanJsonAsync(storPs, 25000, ct);
            if (CommandRunner.TryParseJson(outStor, out JsonDocument? parsedStor) && parsedStor != null)
            {
                using JsonDocument doc = parsedStor;
                if (doc.RootElement.TryGetProperty("Disks", out var dArr) && dArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in dArr.EnumerateArray()) AddDiskSmart(el, diskSmart);
                }
                if (doc.RootElement.TryGetProperty("Volumes", out var vArr) && vArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in vArr.EnumerateArray())
                    {
                        string dl = el.TryGetProperty("DriveLetter", out var dlEl) ? dlEl.ToString() : "";
                        string vh = el.TryGetProperty("HealthStatus", out var vhEl) ? vhEl.ToString() : "Healthy";
                        if (!string.IsNullOrWhiteSpace(dl)) volHealthMap[$"{dl}:"] = vh;
                    }
                }
            }
        }
        catch { }

        string overallSmart = diskSmart.Values.Any(v => !v.Health.Equals("Healthy", StringComparison.OrdinalIgnoreCase))
            ? "Attention"
            : (diskSmart.Count > 0 ? "Healthy" : "OK");
        string mediaSummary = string.Join("/", diskSmart.Values.Select(v => v.Media).Where(m => !string.IsNullOrWhiteSpace(m)).Distinct());

        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            double totalGb = Math.Round(drive.TotalSize / 1024.0 / 1024.0 / 1024.0, 1);
            double freeGb = Math.Round(drive.AvailableFreeSpace / 1024.0 / 1024.0 / 1024.0, 1);
            string driveKey = drive.Name.TrimEnd('\\');
            string vHealth = volHealthMap.TryGetValue(driveKey, out var vh) ? vh : "Healthy";

            var info = new DriveHealthInfo
            {
                Name = driveKey,
                Label = string.IsNullOrWhiteSpace(drive.VolumeLabel) ? "Local Disk" : drive.VolumeLabel,
                FileSystem = drive.DriveFormat,
                TotalGb = totalGb,
                FreeGb = freeGb,
                SmartStatus = overallSmart,
                VolumeHealth = vHealth,
                MediaType = string.IsNullOrWhiteSpace(mediaSummary) ? "Fixed" : mediaSummary
            };
            snapshot.Drives.Add(info);

            if (!vHealth.Equals("Healthy", StringComparison.OrdinalIgnoreCase))
            {
                issues.Add(new DiagnosticIssue
                {
                    Id = $"chkdsk-needed-{info.Name}",
                    Specialist = SpecialistArea.Storage,
                    Severity = IssueSeverity.Critical,
                    TitleEn = $"Drive {info.Name} Filesystem Needs CHKDSK Scan ({vHealth})",
                    TitleKh = $"ថាស {info.Name} ត្រូវការស្កេនជួសជុល CHKDSK ({vHealth})",
                    DetailEn = $"Windows Volume Health reported '{vHealth}' on drive {info.Name}.",
                    DetailKh = $"Windows រាយការណ៍ថាប្រព័ន្ធឯកសារថាស {info.Name} មានស្ថានភាព '{vHealth}'។",
                    RecommendationEn = "Run Online CHKDSK /scan safely to inspect filesystem integrity.",
                    RecommendationKh = "ដំណើរការ CHKDSK /scan ដោយសុវត្ថិភាពដើម្បីពិនិត្យ File System។",
                    FixActionId = "chkdsk-scan",
                    RequiresAdmin = true
                });
            }

            if (info.UsedPercent >= 93 || freeGb < 8)
            {
                issues.Add(new DiagnosticIssue
                {
                    Id = $"disk-critical-{info.Name}",
                    Specialist = SpecialistArea.Storage,
                    Severity = IssueSeverity.Critical,
                    TitleEn = $"Drive {info.Name} Critically Low Space ({freeGb:F1} GB free)",
                    TitleKh = $"ថាស {info.Name} ជិតពេញខ្លាំង (សល់តែ {freeGb:F1} GB)",
                    DetailEn = $"Drive {info.Name} is {info.UsedPercent}% full. Windows performance and updates will degrade.",
                    DetailKh = $"ថាស {info.Name} ពេញ {info.UsedPercent}% ហើយ ដែលធ្វើឱ្យ Windows យឺត និង Update មិនកើត។",
                    RecommendationEn = "Run Safe Temp Cleanup & Cleanmgr Disk Cleanup.",
                    RecommendationKh = "ប្រើ Safe Temp Cleanup ឬ Cleanmgr Disk Cleanup ដើម្បីបង្កើនទំហំទំនេរ។",
                    FixActionId = "clean-temp"
                });
            }
            else if (info.UsedPercent >= 85)
            {
                issues.Add(new DiagnosticIssue
                {
                    Id = $"disk-warn-{info.Name}",
                    Specialist = SpecialistArea.Storage,
                    Severity = IssueSeverity.Warning,
                    TitleEn = $"Drive {info.Name} Getting Full ({info.UsedPercent}% used)",
                    TitleKh = $"ថាស {info.Name} ចាប់ផ្តើមពេញ ({info.UsedPercent}%)",
                    DetailEn = $"{freeGb:F1} GB free out of {totalGb:F1} GB.",
                    DetailKh = $"នៅសល់ទំហំទំនេរ {freeGb:F1} GB ក្នុងចំណោម {totalGb:F1} GB។",
                    RecommendationEn = "Clear safe temporary cache files or run Cleanmgr.",
                    RecommendationKh = "សម្អាតឯកសារ Temp ចាស់ៗដោយសុវត្ថិភាព ឬបើក Cleanmgr។",
                    FixActionId = "clean-temp"
                });
            }
        }

        if (overallSmart == "Attention")
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "disk-smart-warning",
                Specialist = SpecialistArea.Storage,
                Severity = IssueSeverity.Critical,
                TitleEn = "Physical Disk SMART Health Warning!",
                TitleKh = "ប្រកាសអាសន្ន៖ Hard Disk/SSD អាចមានបញ្ហាខូចខាត (SMART Warning)!",
                DetailEn = "Windows Storage reported a non-Healthy physical disk status.",
                DetailKh = "ប្រព័ន្ធ Storage រាយការណ៍ថា Drive មិនស្ថិតក្នុងស្ថានភាព Healthy ទេ។",
                RecommendationEn = "Back up critical user data immediately and inspect disk health details.",
                RecommendationKh = "សូម Copy/Backup ឯកសារសំខាន់ៗភ្លាមៗ និងពិនិត្យស្ថានភាពថាសផ្ទុក!",
                FixActionId = "nav:drives"
            });
        }

        snapshot.TempFolderSizeBytes = await Task.Run(() =>
        {
            long sum = MeasureDirectoryBytesSafe(Path.GetTempPath(), ct);
            string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
            sum += MeasureDirectoryBytesSafe(winTemp, ct);
            return sum;
        }, ct);

        double tempGb = snapshot.TempFolderSizeBytes / 1024.0 / 1024.0 / 1024.0;
        if (tempGb >= 1.0)
        {
            bool heavyTemp = tempGb >= 2.0;
            issues.Add(new DiagnosticIssue
            {
                Id = "large-temp",
                Specialist = SpecialistArea.Storage,
                Severity = heavyTemp ? IssueSeverity.Warning : IssueSeverity.Info,
                TitleEn = $"Temporary Junk Cache Occupying {tempGb:F2} GB",
                TitleKh = $"ឯកសារសំណល់ Temp កំពុងស៊ីទំហំ {tempGb:F2} GB",
                DetailEn = $"Windows and User Temp folders hold {tempGb:F2} GB of stale temporary cache files that can be reclaimed safely.",
                DetailKh = $"ថត Temp របស់ Windows និង User មានឯកសារសំណល់ចាស់ៗសរុប {tempGb:F2} GB ដែលអាចសម្អាតចេញដើម្បីបង្កើនទំហំទំនេរ។",
                RecommendationEn = "Run Safe Temp Cleanup (100% guarded — never touches Desktop, Documents, or Downloads).",
                RecommendationKh = "ចុចសម្អាត Temp ដោយសុវត្ថិភាព (ការពារ 100% មិនប៉ះពាល់ Desktop, Documents ឬ Downloads)។",
                FixActionId = "clean-temp"
            });
        }
    }

    private static void AddDiskSmart(JsonElement el, Dictionary<int, (string Health, string Media)> dict)
    {
        int id = dict.Count;
        if (el.TryGetProperty("DeviceId", out var idEl) && int.TryParse(idEl.ToString(), out int parsed))
            id = parsed;
        string health = el.TryGetProperty("HealthStatus", out var hEl) ? hEl.ToString() : "Unknown";
        string media = el.TryGetProperty("MediaType", out var mEl) ? mEl.ToString() : "";
        dict[id] = (health, media);
    }

    private static long MeasureDirectoryBytesSafe(string root, CancellationToken ct)
    {
        long total = 0;
        try
        {
            if (!Directory.Exists(root)) return 0;
            var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            int count = 0;
            foreach (var file in new DirectoryInfo(root).EnumerateFiles("*", opts))
            {
                if (ct.IsCancellationRequested || ++count > 15000) break;
                try { total += file.Length; } catch { }
            }
        }
        catch { }
        return total;
    }

    private static async Task InspectSecurityAndStartupAsync(SystemSnapshot snapshot, List<DiagnosticIssue> issues, CancellationToken ct)
    {
        const string secPs = """
            $def = $null
            try { $def = Get-MpComputerStatus -ErrorAction Stop } catch {}
            $fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled)
            [PSCustomObject]@{
                DefenderOk = if ($def) { [bool]$def.RealTimeProtectionEnabled } else { $null }
                AntivirusEnabled = if ($def) { [bool]$def.AntivirusEnabled } else { $null }
                Fw = $fw
            } | ConvertTo-Json -Compress
            """;

        var (_, secOut) = await CommandRunner.RunPowerShellCleanJsonAsync(secPs, 25000, ct);
        try
        {
            if (CommandRunner.TryParseJson(secOut, out JsonDocument? parsedSec) && parsedSec != null)
            {
                using JsonDocument doc = parsedSec;
                var root = doc.RootElement;
                if (root.TryGetProperty("DefenderOk", out var defEl) && defEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    snapshot.DefenderEnabled = defEl.GetBoolean();
                    snapshot.DefenderNote = snapshot.DefenderEnabled ? "Real-Time Active" : "Real-Time OFF";
                    if (!snapshot.DefenderEnabled)
                    {
                        issues.Add(new DiagnosticIssue
                        {
                            Id = "defender-off",
                            Specialist = SpecialistArea.Security,
                            Severity = IssueSeverity.Critical,
                            TitleEn = "Windows Defender Real-Time Protection Is OFF",
                            TitleKh = "ប្រព័ន្ធការពារមេរោគ Windows Defender Real-Time ត្រូវបានបិទ",
                            DetailEn = "Without real-time antivirus (unless another AV is managing it), the PC is exposed to malware.",
                            DetailKh = "ការបិទ Real-Time Protection ធ្វើឱ្យកុំព្យូទ័រងាយរងគ្រោះពីមេរោគ និង Ransomware។",
                            RecommendationEn = "Verify third-party AV or re-enable Windows Security real-time protection.",
                            RecommendationKh = "សូមពិនិត្យ ឬបើក Windows Security ឡើងវិញជាបន្ទាន់។",
                            FixActionId = "open-security"
                        });
                    }
                }
                else
                {
                    snapshot.DefenderNote = "Managed / Third-Party";
                }

                if (root.TryGetProperty("Fw", out var fwEl) && fwEl.ValueKind == JsonValueKind.Array)
                {
                    List<string> disabled = [];
                    foreach (var p in fwEl.EnumerateArray())
                    {
                        string name = p.GetProperty("Name").GetString() ?? "";
                        int enabled = p.GetProperty("Enabled").ValueKind == JsonValueKind.Number
                            ? p.GetProperty("Enabled").GetInt32()
                            : (p.GetProperty("Enabled").GetBoolean() ? 1 : 0);
                        if (enabled == 0) disabled.Add(name);
                    }
                    snapshot.FirewallStatus = disabled.Count == 0
                        ? "All Profiles ON"
                        : $"OFF: {string.Join(", ", disabled)}";

                    if (disabled.Count > 0)
                    {
                        issues.Add(new DiagnosticIssue
                        {
                            Id = "firewall-off",
                            Specialist = SpecialistArea.Security,
                            Severity = IssueSeverity.Warning,
                            TitleEn = $"Windows Firewall Disabled ({string.Join(", ", disabled)})",
                            TitleKh = $"ជញ្ជាំងភ្លើង Firewall ត្រូវបានបិទ ({string.Join(", ", disabled)})",
                            DetailEn = "Disabling Windows Firewall exposes network ports to lateral movement and unauthorized access.",
                            DetailKh = "ការបិទ Firewall អាចឱ្យមានការជ្រៀតចូលតាមបណ្តាញ Network។",
                            RecommendationEn = "Re-enable Windows Firewall profiles.",
                            RecommendationKh = "គួរបើក Windows Firewall ឡើងវិញដើម្បីការពារ។",
                            FixActionId = "enable-firewall",
                            RequiresAdmin = true
                        });
                    }
                }
            }
        }
        catch { }

        if (snapshot.DefenderNote == "Checking...")
            snapshot.DefenderNote = "Managed / Unavailable";
        if (snapshot.FirewallStatus == "Checking...")
            snapshot.FirewallStatus = "Unknown";

        ScanStartupHive(Registry.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run", snapshot);
        ScanStartupHive(Registry.LocalMachine, "HKLM", @"Software\Microsoft\Windows\CurrentVersion\Run", snapshot);

        var suspicious = snapshot.StartupItems.Where(s => s.IsSuspicious).ToList();
        if (suspicious.Count > 0)
        {
            issues.Add(new DiagnosticIssue
            {
                Id = "suspicious-startup",
                Specialist = SpecialistArea.Security,
                Severity = IssueSeverity.Warning,
                TitleEn = $"{suspicious.Count} Suspicious Startup Entry(s) Detected",
                TitleKh = $"រកឃើញកម្មវិធីបើកស្វ័យប្រវត្តិគួរឱ្យសង្ស័យ ({suspicious.Count})",
                DetailEn = string.Join("; ", suspicious.Select(s => $"{s.Name} ({s.RiskReason})")),
                DetailKh = string.Join("; ", suspicious.Select(s => $"{s.Name} ({s.RiskReason})")),
                RecommendationEn = "Open Cyber & Security Shield tab to Quarantine safely (reversible backup saved to Vault).",
                RecommendationKh = "ចុចបើកផ្នែកការពារសុវត្ថិភាព ដើម្បី Quarantine ទុកដាច់ដោយឡែក (មាន Backup ក្នុង Vault)។",
                FixActionId = "nav:security"
            });
        }
    }

    private static void ScanStartupHive(RegistryKey root, string hiveLabel, string subKey, SystemSnapshot snapshot)
    {
        try
        {
            using RegistryKey? key = root.OpenSubKey(subKey, writable: false);
            if (key == null) return;
            foreach (string valueName in key.GetValueNames())
            {
                string cmd = key.GetValue(valueName)?.ToString() ?? "";
                if (string.IsNullOrWhiteSpace(cmd)) continue;

                string risk = EvaluateStartupRisk(cmd);
                snapshot.StartupItems.Add(new StartupItemInfo
                {
                    Name = valueName,
                    Command = cmd,
                    Location = $"{hiveLabel}\\...\\Run",
                    RegistryHive = hiveLabel,
                    RegistrySubKey = subKey,
                    IsSuspicious = !string.IsNullOrEmpty(risk),
                    RiskReason = risk
                });
            }
        }
        catch { }
    }

    private static string EvaluateStartupRisk(string command)
    {
        string low = command.ToLowerInvariant();
        if (low.Contains("\\temp\\") || low.Contains("\\appdata\\local\\temp"))
            return "Runs from Temp directory";
        if (low.Contains("powershell") && (low.Contains("-enc") || low.Contains("-encodedcommand") || low.Contains("hidden")))
            return "Encoded/hidden PowerShell";
        if (low.Contains("mshta.exe") || low.Contains("wscript.exe") || low.Contains("cscript.exe") || low.Contains("regsvr32"))
            return "Script/LOLBin execution at login";
        if (low.Contains("\\users\\public\\"))
            return "Runs from Users\\Public";
        return "";
    }

    private static async Task InspectEventsAndBsodAsync(SystemSnapshot snapshot, List<DiagnosticIssue> issues, CancellationToken ct)
    {
        // Minidump files inspection
        try
        {
            string dumpDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Minidump");
            if (Directory.Exists(dumpDir))
            {
                var dmps = new DirectoryInfo(dumpDir).GetFiles("*.dmp").OrderByDescending(f => f.LastWriteTime).ToList();
                snapshot.MinidumpCount = dmps.Count;
                if (dmps.Count > 0)
                    snapshot.LatestMinidumpTime = dmps[0].LastWriteTime.ToString("yyyy-MM-dd HH:mm");
            }
        }
        catch { }

        const string ps = """
            $since24 = (Get-Date).AddHours(-24)
            $since30d = (Get-Date).AddDays(-30)
            function Format-Ev($ev) {
                $m = $ev.Message
                if ([string]::IsNullOrWhiteSpace($m) -and $ev.Properties.Count -gt 0) {
                    $m = ($ev.Properties | ForEach-Object { $_.Value }) -join ' '
                }
                ($m -replace '\r?\n', ' ').Trim()
            }
            $sysAll = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=$since24} -MaxEvents 40 -ErrorAction SilentlyContinue)
            $appAll = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2; StartTime=$since24} -MaxEvents 40 -ErrorAction SilentlyContinue)

            $sysGrouped = @($sysAll | Group-Object ProviderName | Sort-Object Count -Descending | ForEach-Object {
                $first = $_.Group[0]
                $txt = Format-Ev $first
                if ($txt.Length -gt 140) { $txt = $txt.Substring(0, 140) + '...' }
                "[SYS $($_.Count)x] $($first.TimeCreated.ToString('HH:mm')) [$($_.Name)] $txt"
            })
            $appGrouped = @($appAll | Group-Object ProviderName | Sort-Object Count -Descending | ForEach-Object {
                $first = $_.Group[0]
                $rawSample = Format-Ev $first
                $lineTxt = if ($rawSample.Length -gt 160) { $rawSample.Substring(0, 160) + '...' } else { $rawSample }
                $cleanSample = if ($rawSample.Length -gt 340) { $rawSample.Substring(0, 340) } else { $rawSample }
                [PSCustomObject]@{
                    Count = $_.Count
                    Provider = $_.Name
                    Line = "[APP $($_.Count)x] $($first.TimeCreated.ToString('HH:mm')) [$($_.Name)] $lineTxt"
                    Sample = $cleanSample
                }
            })

            $sysSeriousCount = @($sysAll | Where-Object {
                $_.ProviderName -notmatch 'Firewall With Advanced Security' -and
                (Format-Ev $_) -notmatch 'Downloaded Maps Manager'
            }).Count

            $bsod = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001,41; StartTime=$since30d} -MaxEvents 10 -ErrorAction SilentlyContinue |
                Where-Object { $_.Id -eq 41 -or $_.ProviderName -match 'BugCheck|WER-SystemErrorReporting' } |
                ForEach-Object { [PSCustomObject]@{ Time=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Id=$_.Id; Msg=(Format-Ev $_) } })
            $spool = (Get-Service -Name Spooler -ErrorAction SilentlyContinue).Status
            [PSCustomObject]@{
                SysSeriousCount = $sysSeriousCount
                SysGrouped = $sysGrouped
                AppGrouped = $appGrouped
                Bsod = $bsod
                Spooler = "$spool"
            } | ConvertTo-Json -Depth 4 -Compress
            """;

        var (_, output) = await CommandRunner.RunPowerShellCleanJsonAsync(ps, 30000, ct);
        try
        {
            if (CommandRunner.TryParseJson(output, out JsonDocument? parsedEv) && parsedEv != null)
            {
                using JsonDocument doc = parsedEv;
                var root = doc.RootElement;

                int sysSerious = root.TryGetProperty("SysSeriousCount", out var scEl) ? scEl.GetInt32() : 0;

                if (root.TryGetProperty("SysGrouped", out var sysEl) && sysEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in sysEl.EnumerateArray())
                    {
                        string? line = item.GetString();
                        if (!string.IsNullOrWhiteSpace(line)) snapshot.RecentErrors.Add(line);
                    }
                }

                List<(int Count, string Provider, string Sample)> noisyApps = [];
                if (root.TryGetProperty("AppGrouped", out var appEl))
                {
                    void ReadApp(JsonElement el)
                    {
                        int c = el.TryGetProperty("Count", out var cEl) ? cEl.GetInt32() : 0;
                        string prov = el.TryGetProperty("Provider", out var pEl) ? (pEl.GetString() ?? "") : "";
                        string line = el.TryGetProperty("Line", out var lEl) ? (lEl.GetString() ?? "") : "";
                        string sample = el.TryGetProperty("Sample", out var sEl) ? (sEl.GetString() ?? "") : "";
                        if (!string.IsNullOrWhiteSpace(line)) snapshot.RecentErrors.Add(line);
                        if (c >= 5 && !string.IsNullOrWhiteSpace(prov)) noisyApps.Add((c, prov, sample));
                    }

                    if (appEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in appEl.EnumerateArray()) ReadApp(item);
                    }
                    else if (appEl.ValueKind == JsonValueKind.Object)
                    {
                        ReadApp(appEl);
                    }
                }

                snapshot.RecentErrorEventsCount = sysSerious;

                if (root.TryGetProperty("Bsod", out var bsodEl))
                {
                    if (bsodEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in bsodEl.EnumerateArray())
                            ParseBsodElement(item, snapshot);
                    }
                    else if (bsodEl.ValueKind == JsonValueKind.Object)
                    {
                        ParseBsodElement(bsodEl, snapshot);
                    }
                }

                int bugChecks = snapshot.BsodCrashes.Count(c => c.EventId == 1001);
                if (bugChecks > 0 || snapshot.MinidumpCount > 0)
                {
                    var latest = snapshot.BsodCrashes.FirstOrDefault(c => c.EventId == 1001);
                    string codeNote = latest != null ? $"{latest.StopCode} ({latest.Meaning})" : $"{snapshot.MinidumpCount} minidump(s)";
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "bsod-detected",
                        Specialist = SpecialistArea.System,
                        Severity = IssueSeverity.Critical,
                        TitleEn = $"Blue Screen (BSOD) Crash History Detected: {codeNote}",
                        TitleKh = $"រកឃើញប្រវត្តិគាំងអេក្រង់ខៀវ (Blue Screen / BSOD)៖ {codeNote}",
                        DetailEn = $"Found {bugChecks} BugCheck event(s) in 30 days and {snapshot.MinidumpCount} Minidump file(s).",
                        DetailKh = $"រកឃើញកំណត់ត្រា BugCheck ចំនួន {bugChecks} ដងក្នុង 30 ថ្ងៃ និង Minidump ចំនួន {snapshot.MinidumpCount} ឯកសារ។",
                        RecommendationEn = "Inspect BSOD tab, update graphics/chipset drivers, and run SFC / CHKDSK.",
                        RecommendationKh = "ចូលមើលផ្នែក BSOD Crash Analyzer រួចដំណើរការ SFC / CHKDSK និងពិនិត្យ Driver។",
                        FixActionId = "run-sfc",
                        RequiresAdmin = true
                    });
                }
                else if (snapshot.BsodCrashes.Count > 0)
                {
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "kernel-power-41",
                        Specialist = SpecialistArea.Hardware,
                        Severity = IssueSeverity.Warning,
                        TitleEn = $"{snapshot.BsodCrashes.Count} Unexpected Shutdown(s) (Kernel-Power 41)",
                        TitleKh = $"កុំព្យូទ័ររលត់ ឬ Restart ភ្លាមៗចំនួន {snapshot.BsodCrashes.Count} ដង (Kernel-Power 41)",
                        DetailEn = "System rebooted without cleanly shutting down (power loss, freeze, or thermal shutdown).",
                        DetailKh = "ម៉ាស៊ីនបានរលត់ឬគាំងដោយមិនបាន Shut down ត្រឹមត្រូវ (អាចបញ្ហាភ្លើង, កម្តៅ ឬ Driver)។",
                        RecommendationEn = "Check power adapter/battery, thermal fans, and run SFC scan.",
                        RecommendationKh = "ពិនិត្យខ្សែភ្លើង/ថ្ម កម្តៅកុំព្យូទ័រ និងស្កេន SFC។",
                        FixActionId = "run-sfc",
                        RequiresAdmin = true
                    });
                }

                if (sysSerious >= 10)
                {
                    string rawSys = snapshot.RecentErrors.FirstOrDefault(l => l.StartsWith("[SYS")) ?? "";
                    string cleanSys = CleanEventMessageSample(rawSys);
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "event-errors",
                        Specialist = SpecialistArea.System,
                        Severity = IssueSeverity.Warning,
                        TitleEn = $"{sysSerious} Serious Windows System Events in Last 24h",
                        TitleKh = $"មានកំហុស Windows System សំខាន់ចំនួន {sysSerious} ក្នុងរយៈពេល 24 ម៉ោងចុងក្រោយ",
                        DetailEn = string.IsNullOrWhiteSpace(cleanSys)
                            ? "Repeated Windows System errors were logged in the last 24 hours."
                            : $"Latest system event summary: {cleanSys}",
                        DetailKh = string.IsNullOrWhiteSpace(cleanSys)
                            ? "ប្រព័ន្ធបានកត់ត្រាកំហុស Windows System ជាបន្តបន្ទាប់ក្នុងរយៈពេល 24 ម៉ោងចុងក្រោយ។"
                            : $"សារកំហុសចុងក្រោយ៖ {cleanSys}",
                        RecommendationEn = "Run SFC /scannow system file repair if core Windows services are malfunctioning.",
                        RecommendationKh = "ដំណើរការជួសជុលឯកសារប្រព័ន្ធ SFC /scannow ប្រសិនបើសេវាកម្ម Windows មានបញ្ហា។",
                        FixActionId = "run-sfc",
                        RequiresAdmin = true
                    });
                }

                if (noisyApps.Count > 0)
                {
                    var top = noisyApps[0];
                    string cleanAppMsg = CleanEventMessageSample(top.Sample);
                    string summaryEn = string.IsNullOrWhiteSpace(cleanAppMsg) ? "" : $" Latest log: \"{cleanAppMsg}\"";
                    string summaryKh = string.IsNullOrWhiteSpace(cleanAppMsg) ? "" : $" សារសង្ខេប៖ \"{cleanAppMsg}\"";
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "noisy-app-events",
                        Specialist = SpecialistArea.System,
                        Severity = IssueSeverity.Info,
                        TitleEn = $"Background App Repeated Errors: {top.Provider} ({top.Count}x in 24h)",
                        TitleKh = $"កម្មវិធីខាងក្រៅកត់ត្រា Error ដដែលៗ៖ {top.Provider} ({top.Count} ដងក្នុង 24 ម៉ោង)",
                        DetailEn = $"Third-party app/service '{top.Provider}' recorded {top.Count} background errors (not a Windows OS file corruption).{summaryEn}",
                        DetailKh = $"កម្មវិធី ឬសេវាកម្មខាងក្រៅ '{top.Provider}' បានបង្កើតកំណត់ត្រា Error ផ្ទៃខាងក្រោយចំនួន {top.Count} ដង (មិនមែនខូចប្រព័ន្ធ Windows ទេ)។{summaryKh}",
                        RecommendationEn = $"Inspect '{top.Provider}' in Installed Apps & Windows Services to update or disable it if unused.",
                        RecommendationKh = $"ចុចពិនិត្យ '{top.Provider}' ក្នុងបញ្ជីកម្មវិធី និង Services ដើម្បី Update ឬបិទប្រសិនបើមិនប្រើ។",
                        FixActionId = $"nav:inspect-app:{top.Provider}"
                    });
                }

                string spooler = root.TryGetProperty("Spooler", out var spEl) ? (spEl.GetString() ?? "") : "";
                if (spooler.Equals("Stopped", StringComparison.OrdinalIgnoreCase))
                {
                    issues.Add(new DiagnosticIssue
                    {
                        Id = "spooler-stopped",
                        Specialist = SpecialistArea.System,
                        Severity = IssueSeverity.Info,
                        TitleEn = "Print Spooler Service Is Stopped",
                        TitleKh = "សេវាកម្មព្រីន Print Spooler កំពុងបិទ",
                        DetailEn = "Printing will not work while the Spooler service is stopped.",
                        DetailKh = "មិនអាចព្រីនឯកសារបានទេនៅពេល Print Spooler ឈប់ដំណើរការ។",
                        RecommendationEn = "Reset & start Print Spooler if this PC needs to print.",
                        RecommendationKh = "ចុចជួសជុល Print Spooler ប្រសិនបើកុំព្យូទ័រនេះត្រូវការព្រីន។",
                        FixActionId = "fix-spooler",
                        RequiresAdmin = true
                    });
                }
            }
        }
        catch { }
    }

    private static void ParseBsodElement(JsonElement item, SystemSnapshot snapshot)
    {
        string time = item.TryGetProperty("Time", out var t) ? (t.GetString() ?? "") : "";
        int id = item.TryGetProperty("Id", out var i) ? i.GetInt32() : 0;
        string msg = item.TryGetProperty("Msg", out var m) ? (m.GetString() ?? "") : "";

        string stopCode = "-";
        string meaning = id == 41 ? "Kernel-Power (Unexpected Shutdown / Freeze)" : "BugCheck";

        if (id == 1001)
        {
            var match = Regex.Match(msg, @"0x[0-9a-fA-F]{6,8}");
            if (match.Success)
            {
                stopCode = match.Value.ToUpperInvariant();
                meaning = MapBugCheckCode(stopCode);
            }
        }

        snapshot.BsodCrashes.Add(new BsodCrashInfo
        {
            Time = time,
            EventId = id,
            StopCode = stopCode,
            Meaning = meaning,
            Detail = msg.Length > 180 ? msg[..180] + "..." : msg
        });
    }

    private static string MapBugCheckCode(string hex)
    {
        string norm = hex.Replace("0X", "").TrimStart('0').ToUpperInvariant();
        return norm switch
        {
            "EF" => "CRITICAL_PROCESS_DIED (System process crashed)",
            "D1" => "DRIVER_IRQL_NOT_LESS_OR_EQUAL (Faulty network/storage driver)",
            "9F" => "DRIVER_POWER_STATE_FAILURE (Driver sleep/wake hang)",
            "1A" => "MEMORY_MANAGEMENT (RAM error or driver memory leak)",
            "116" => "VIDEO_TDR_FAILURE (GPU / Graphics driver crash)",
            "133" => "DPC_WATCHDOG_VIOLATION (SSD firmware or driver freeze)",
            "7E" => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
            "50" => "PAGE_FAULT_IN_NONPAGED_AREA (RAM / Disk / Driver)",
            "7B" => "INACCESSIBLE_BOOT_DEVICE (Storage controller / Disk fault)",
            "3B" => "SYSTEM_SERVICE_EXCEPTION (Driver / Graphics)",
            "124" => "WHEA_UNCORRECTABLE_ERROR (Hardware CPU/Voltage/Thermal)",
            "A" => "IRQL_NOT_LESS_OR_EQUAL (Driver / RAM)",
            _ => "Windows Stop Error (Inspect Minidump/Driver)"
        };
    }

    private static string CleanEventMessageSample(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";

        string s = raw.Trim();
        // Strip internal grouped header like "[SYS 12x] 03:07 [Provider] "
        s = Regex.Replace(s, @"^\[(?:SYS|APP)\s+\d+x\]\s*(?:\d{2}:\d{2}(?::\d{2})?\s*)?(?:\[[^\]]{1,64}\]\s*)?", "", RegexOptions.IgnoreCase);
        // Strip leading ISO-8601 or date/time stamps like "2026-12-16T03:07:23 "
        s = Regex.Replace(s, @"^\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s*", "");
        // Strip leading bracketed logger tags like "[sbprotect] "
        s = Regex.Replace(s, @"^(?:\[[^\]]{1,48}\]\s*)+", "");
        // Strip hex thread/process/GUID blocks like "{00001ed0:0000498c} "
        s = Regex.Replace(s, @"\{[0-9a-fA-F:\-]{4,48}\}\s*", "");
        // Strip angle-bracket log level tags like "<5:Fatal> "
        s = Regex.Replace(s, @"<[^>]{1,28}>\s*", "");
        // Strip C/C++/C#/Rust build path & line references like "(afed701e7bfe12d2\src\sbprotect\main.cpp:95) "
        s = Regex.Replace(s, @"[\(\[][^)\]]*\.(?:cpp|cc|cxx|c|cs|h|hpp|rs|go|java|py):\d+[\)\]]\s*", "", RegexOptions.IgnoreCase);
        // Collapse repeated spaces
        s = Regex.Replace(s, @"\s+", " ").Trim();

        if (s.Length > 125)
        {
            int cut = s.LastIndexOf(' ', 125);
            if (cut < 75) cut = 122;
            s = s[..cut].TrimEnd('.', ',', ';', ':') + "...";
        }
        return s;
    }

    public static List<ListeningPortInfo> GetLiveListeningPorts()
    {
        try
        {
            return GetNativeListeningTcpPorts()
                .GroupBy(p => (p.BindAddress, p.Port))
                .Select(g => g.First())
                .OrderByDescending(p => p.IsExposed && p.Port < 49152)
                .ThenByDescending(p => p.Port < 49152)
                .ThenBy(p => p.Port)
                .Take(25)
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    public static bool IsStartupRegistryItemPresent(StartupItemInfo item)
    {
        try
        {
            RegistryKey root = item.RegistryHive.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
                ? Registry.LocalMachine
                : Registry.CurrentUser;
            using RegistryKey? key = root.OpenSubKey(item.RegistrySubKey, writable: false);
            return key?.GetValue(item.Name) != null;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Fast (<45ms) pure-C# delta refresh for live auto-sync on Window.Activated and background ticks.
    /// Automatically removes resolved findings (Temp cleaned, RAM lowered, Proxy disabled, Startup quarantined, Spooler started)
    /// and updates HealthScore without spawning PowerShell or flashing busy spinners.
    /// </summary>
    public static (List<DiagnosticIssue> UpdatedIssues, bool IssuesChanged) RefreshLiveDiagnosticDelta(
        SystemSnapshot snap,
        List<DiagnosticIssue> currentIssues,
        bool measureTemp = true)
    {
        string beforeSig = string.Join("|", currentIssues.Select(i => $"{i.Id}:{i.Severity}:{i.TitleEn}")) +
                           $"#ports={snap.ListeningPorts.Count}#startup={snap.StartupItems.Count}";

        // 1. Live Listening Ports
        var livePorts = GetLiveListeningPorts();
        if (livePorts.Count > 0)
            snap.ListeningPorts = livePorts;

        // 2. Live Startup Registry
        SystemSnapshot tempStartupSnap = new();
        ScanStartupHive(Registry.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run", tempStartupSnap);
        ScanStartupHive(Registry.LocalMachine, "HKLM", @"Software\Microsoft\Windows\CurrentVersion\Run", tempStartupSnap);
        snap.StartupItems = tempStartupSnap.StartupItems;

        // 3. Live Drives Free Space & Temp Size
        Dictionary<string, DriveHealthInfo> prevDriveMap = snap.Drives.ToDictionary(d => d.Name, StringComparer.OrdinalIgnoreCase);
        List<DriveHealthInfo> liveDrives = [];
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            double totalGb = Math.Round(drive.TotalSize / 1024.0 / 1024.0 / 1024.0, 1);
            double freeGb = Math.Round(drive.AvailableFreeSpace / 1024.0 / 1024.0 / 1024.0, 1);
            string driveKey = drive.Name.TrimEnd('\\');
            prevDriveMap.TryGetValue(driveKey, out var oldInfo);

            liveDrives.Add(new DriveHealthInfo
            {
                Name = driveKey,
                Label = string.IsNullOrWhiteSpace(drive.VolumeLabel) ? "Local Disk" : drive.VolumeLabel,
                FileSystem = drive.DriveFormat,
                TotalGb = totalGb,
                FreeGb = freeGb,
                SmartStatus = oldInfo?.SmartStatus ?? "Healthy",
                VolumeHealth = oldInfo?.VolumeHealth ?? "Healthy",
                MediaType = oldInfo?.MediaType ?? "Fixed"
            });
        }
        if (liveDrives.Count > 0)
            snap.Drives = liveDrives;

        if (measureTemp)
        {
            long sum = MeasureDirectoryBytesSafe(Path.GetTempPath(), CancellationToken.None);
            string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
            sum += MeasureDirectoryBytesSafe(winTemp, CancellationToken.None);
            snap.TempFolderSizeBytes = sum;
        }

        // 4. Rebuild issue list by keeping non-dynamic issues and re-evaluating dynamic live ones
        HashSet<string> dynamicIds = new(StringComparer.OrdinalIgnoreCase)
        {
            "all-clear", "high-ram", "high-cpu", "large-temp", "proxy-enabled", "suspicious-startup", "spooler-stopped", "net-offline"
        };

        List<DiagnosticIssue> next = currentIssues
            .Where(i => !dynamicIds.Contains(i.Id) &&
                        !i.Id.StartsWith("disk-critical-", StringComparison.OrdinalIgnoreCase) &&
                        !i.Id.StartsWith("disk-warn-", StringComparison.OrdinalIgnoreCase))
            .ToList();

        // Re-evaluate RAM & CPU
        if (snap.RamTotalGb > 0 && snap.RamPercent >= 88)
        {
            next.Add(new DiagnosticIssue
            {
                Id = "high-ram",
                Specialist = SpecialistArea.Hardware,
                Severity = snap.RamPercent >= 95 ? IssueSeverity.Critical : IssueSeverity.Warning,
                TitleEn = $"High Memory Usage ({snap.RamPercent}%)",
                TitleKh = $"ការប្រើប្រាស់ RAM ខ្ពស់ ({snap.RamPercent}%)",
                DetailEn = $"{snap.RamUsedGb:F1} GB of {snap.RamTotalGb:F1} GB RAM is currently in use, which may cause freezes.",
                DetailKh = $"RAM ត្រូវបានប្រើ {snap.RamUsedGb:F1} GB ក្នុងចំណោម {snap.RamTotalGb:F1} GB ដែលអាចធ្វើឱ្យម៉ាស៊ីនគាំង ឬយឺត។",
                RecommendationEn = "Inspect Top Memory & CPU Hogs to find and close heavy apps or startup bloat.",
                RecommendationKh = "ចុចពិនិត្យបញ្ជីកម្មវិធីស៊ី RAM/CPU ខ្ពស់បំផុត ដើម្បីបិទកម្មវិធីធ្ងន់ៗ។",
                FixActionId = "nav:hogs"
            });
        }

        if (snap.CpuLoadPercent >= 90)
        {
            next.Add(new DiagnosticIssue
            {
                Id = "high-cpu",
                Specialist = SpecialistArea.Hardware,
                Severity = IssueSeverity.Warning,
                TitleEn = $"High CPU Load ({snap.CpuLoadPercent}%)",
                TitleKh = $"CPU ដំណើរការខ្ពស់ខ្លាំង ({snap.CpuLoadPercent}%)",
                DetailEn = $"Processor '{snap.CpuName}' was measured at {snap.CpuLoadPercent}% utilization.",
                DetailKh = $"CPU '{snap.CpuName}' កំពុងដំណើរការដល់ {snap.CpuLoadPercent}%។",
                RecommendationEn = "Inspect Top Memory & CPU Hogs to identify background tasks or runaway processes.",
                RecommendationKh = "ចុចពិនិត្យកម្មវិធីដែលកំពុងស៊ី CPU ខ្ពស់នៅផ្ទៃខាងក្រោយភ្លាមៗ។",
                FixActionId = "nav:hogs"
            });
        }

        // Re-evaluate Disk Free Space & Temp Junk
        foreach (var info in snap.Drives)
        {
            if (info.UsedPercent >= 93 || info.FreeGb < 8)
            {
                next.Add(new DiagnosticIssue
                {
                    Id = $"disk-critical-{info.Name}",
                    Specialist = SpecialistArea.Storage,
                    Severity = IssueSeverity.Critical,
                    TitleEn = $"Drive {info.Name} Critically Low Space ({info.FreeGb:F1} GB free)",
                    TitleKh = $"ថាស {info.Name} ជិតពេញខ្លាំង (សល់តែ {info.FreeGb:F1} GB)",
                    DetailEn = $"Drive {info.Name} is {info.UsedPercent}% full. Windows performance and updates will degrade.",
                    DetailKh = $"ថាស {info.Name} ពេញ {info.UsedPercent}% ហើយ ដែលធ្វើឱ្យ Windows យឺត និង Update មិនកើត។",
                    RecommendationEn = "Run Safe Temp Cleanup & Cleanmgr Disk Cleanup.",
                    RecommendationKh = "ប្រើ Safe Temp Cleanup ឬ Cleanmgr Disk Cleanup ដើម្បីបង្កើនទំហំទំនេរ។",
                    FixActionId = "clean-temp"
                });
            }
            else if (info.UsedPercent >= 85)
            {
                next.Add(new DiagnosticIssue
                {
                    Id = $"disk-warn-{info.Name}",
                    Specialist = SpecialistArea.Storage,
                    Severity = IssueSeverity.Warning,
                    TitleEn = $"Drive {info.Name} Getting Full ({info.UsedPercent}% used)",
                    TitleKh = $"ថាស {info.Name} ចាប់ផ្តើមពេញ ({info.UsedPercent}%)",
                    DetailEn = $"{info.FreeGb:F1} GB free out of {info.TotalGb:F1} GB.",
                    DetailKh = $"នៅសល់ទំហំទំនេរ {info.FreeGb:F1} GB ក្នុងចំណោម {info.TotalGb:F1} GB។",
                    RecommendationEn = "Clear safe temporary cache files or run Cleanmgr.",
                    RecommendationKh = "សម្អាតឯកសារ Temp ចាស់ៗដោយសុវត្ថិភាព ឬបើក Cleanmgr។",
                    FixActionId = "clean-temp"
                });
            }
        }

        double tempGb = snap.TempFolderSizeBytes / 1024.0 / 1024.0 / 1024.0;
        if (tempGb >= 1.0)
        {
            bool heavyTemp = tempGb >= 2.0;
            next.Add(new DiagnosticIssue
            {
                Id = "large-temp",
                Specialist = SpecialistArea.Storage,
                Severity = heavyTemp ? IssueSeverity.Warning : IssueSeverity.Info,
                TitleEn = $"Temporary Junk Cache Occupying {tempGb:F2} GB",
                TitleKh = $"ឯកសារសំណល់ Temp កំពុងស៊ីទំហំ {tempGb:F2} GB",
                DetailEn = $"Windows and User Temp folders hold {tempGb:F2} GB of stale temporary cache files that can be reclaimed safely.",
                DetailKh = $"ថត Temp របស់ Windows និង User មានឯកសារសំណល់ចាស់ៗសរុប {tempGb:F2} GB ដែលអាចសម្អាតចេញដើម្បីបង្កើនទំហំទំនេរ។",
                RecommendationEn = "Run Safe Temp Cleanup (100% guarded — never touches Desktop, Documents, or Downloads).",
                RecommendationKh = "ចុចសម្អាត Temp ដោយសុវត្ថិភាព (ការពារ 100% មិនប៉ះពាល់ Desktop, Documents ឬ Downloads)។",
                FixActionId = "clean-temp"
            });
        }

        // Re-evaluate Proxy
        try
        {
            using var inet = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (inet?.GetValue("ProxyEnable") is int proxyEnabled && proxyEnabled == 1)
            {
                string proxyServer = inet.GetValue("ProxyServer")?.ToString() ?? "Unknown";
                next.Add(new DiagnosticIssue
                {
                    Id = "proxy-enabled",
                    Specialist = SpecialistArea.Network,
                    Severity = IssueSeverity.Warning,
                    TitleEn = $"Windows System Proxy Is Enabled ({proxyServer})",
                    TitleKh = $"កុំព្យូទ័រកំពុងបើក Proxy ({proxyServer})",
                    DetailEn = "An enabled proxy (often left behind by VPNs or adware) can block browsers and apps.",
                    DetailKh = "ការបើក Proxy ចោល (ជួនកាលដោយសារ VPN ឬមេរោគ) អាចធ្វើឱ្យបើកវេបសាយមិនបាន។",
                    RecommendationEn = "Disable system proxy if your organization does not require one.",
                    RecommendationKh = "បិទ System Proxy ប្រសិនបើស្ថាប័នមិនតម្រូវឱ្យប្រើ។",
                    FixActionId = "disable-proxy"
                });
            }
        }
        catch { }

        // Re-evaluate Suspicious Startup
        var suspicious = snap.StartupItems.Where(s => s.IsSuspicious).ToList();
        if (suspicious.Count > 0)
        {
            next.Add(new DiagnosticIssue
            {
                Id = "suspicious-startup",
                Specialist = SpecialistArea.Security,
                Severity = IssueSeverity.Warning,
                TitleEn = $"{suspicious.Count} Suspicious Startup Entry(s) Detected",
                TitleKh = $"រកឃើញកម្មវិធីបើកស្វ័យប្រវត្តិគួរឱ្យសង្ស័យ ({suspicious.Count})",
                DetailEn = string.Join("; ", suspicious.Select(s => $"{s.Name} ({s.RiskReason})")),
                DetailKh = string.Join("; ", suspicious.Select(s => $"{s.Name} ({s.RiskReason})")),
                RecommendationEn = "Open Cyber & Security Shield tab to Quarantine safely (reversible backup saved to Vault).",
                RecommendationKh = "ចុចបើកផ្នែកការពារសុវត្ថិភាព ដើម្បី Quarantine ទុកដាច់ដោយឡែក (មាន Backup ក្នុង Vault)។",
                FixActionId = "nav:security"
            });
        }

        // Re-evaluate Print Spooler via fast native Win32 SCM
        var spoolSvc = DesktopEngineerEngine.GetWindowsServicesNative("Spooler")
            .FirstOrDefault(s => s.Name.Equals("Spooler", StringComparison.OrdinalIgnoreCase));
        if (spoolSvc != null && spoolSvc.Status.Equals("Stopped", StringComparison.OrdinalIgnoreCase))
        {
            next.Add(new DiagnosticIssue
            {
                Id = "spooler-stopped",
                Specialist = SpecialistArea.System,
                Severity = IssueSeverity.Info,
                TitleEn = "Print Spooler Service Is Stopped",
                TitleKh = "សេវាកម្មព្រីន Print Spooler កំពុងបិទ",
                DetailEn = "Printing will not work while the Spooler service is stopped.",
                DetailKh = "មិនអាចព្រីនឯកសារបានទេនៅពេល Print Spooler ឈប់ដំណើរការ។",
                RecommendationEn = "Reset & start Print Spooler if this PC needs to print.",
                RecommendationKh = "ចុចជួសជុល Print Spooler ប្រសិនបើកុំព្យូទ័រនេះត្រូវការព្រីន។",
                FixActionId = "fix-spooler",
                RequiresAdmin = true
            });
        }

        // Recompute HealthScore
        int score = 100;
        foreach (var issue in next)
        {
            score -= issue.Severity switch
            {
                IssueSeverity.Critical => 18,
                IssueSeverity.Warning => 7,
                IssueSeverity.Info => 1,
                _ => 0
            };
        }
        snap.HealthScore = Math.Clamp(score, 10, 100);
        next = [.. next.OrderByDescending(i => i.Severity)];

        if (next.Count == 0)
        {
            next.Add(new DiagnosticIssue
            {
                Id = "all-clear",
                Specialist = SpecialistArea.System,
                Severity = IssueSeverity.Ok,
                TitleEn = "System looks healthy across all 5 specialist checks",
                TitleKh = "ប្រព័ន្ធកុំព្យូទ័រមានសុខភាពល្អប្រសើរលើគ្រប់ផ្នែកទាំង ៥",
                DetailEn = "No critical errors, disk bottlenecks, network drops, BSODs, or suspicious startup entries were detected.",
                DetailKh = "ពុំមានកំហុសធ្ងន់ធ្ងរ បញ្ហាថាសផ្ទុក បញ្ហា Network បញ្ហា Blue Screen ឬកម្មវិធីចម្លែកពេលបើកម៉ាស៊ីនត្រូវបានរកឃើញឡើយ។",
                RecommendationEn = "Consider creating a System Restore Point as preventive protection.",
                RecommendationKh = "អ្នកអាចបង្កើត System Restore Point ទុកជាការការពារបន្ថែម។",
                FixActionId = "create-restore-point",
                RequiresAdmin = true
            });
        }

        string afterSig = string.Join("|", next.Select(i => $"{i.Id}:{i.Severity}:{i.TitleEn}")) +
                          $"#ports={snap.ListeningPorts.Count}#startup={snap.StartupItems.Count}";
        return (next, beforeSig != afterSig);
    }
}
