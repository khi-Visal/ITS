using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ITS.Core;

public static class DesktopEngineerEngine
{
    public static async Task<DesktopEnvironmentInfo> GetDesktopEnvironmentAsync(CancellationToken ct = default)
    {
        DesktopEnvironmentInfo info = new()
        {
            LogonServer = Environment.GetEnvironmentVariable("LOGONSERVER")?.TrimStart('\\') ?? "-"
        };

        const string ps = """
            $cs = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1 PartOfDomain, Domain
            $ds = ""
            try { $ds = (dsregcmd.exe /status 2>&1 | Out-String) } catch {}
            $aad = if ($ds -match 'AzureAdJoined\s*:\s*YES') { 'AzureAD / Entra Joined' } elseif ($ds -match 'WorkplaceJoined\s*:\s*YES') { 'Workplace Registered' } else { 'Not Joined' }
            $admins = @()
            try { $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object -ExpandProperty Name) } catch {
                try {
                    $raw = net.exe localgroup Administrators 2>$null
                    $inList = $false
                    foreach ($l in $raw) {
                        if ($l -match '^-+$') { $inList = $true; continue }
                        if ($l -match 'The command completed') { break }
                        if ($inList -and $l.Trim()) { $admins += $l.Trim() }
                    }
                } catch {}
            }
            $mapped = @(Get-CimInstance Win32_MappedLogicalDisk -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DeviceID) -> $($_.ProviderName)" })
            $printers = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Select-Object Name, PortName, DriverName, WorkOffline, PrinterStatus, Default)
            [PSCustomObject]@{
                PartOfDomain = [bool]$cs.PartOfDomain
                Domain = $cs.Domain
                AzureAd = $aad
                Admins = $admins
                Mapped = $mapped
                Printers = $printers
            } | ConvertTo-Json -Depth 4 -Compress
            """;

        var (_, output) = await CommandRunner.RunPowerShellCleanJsonAsync(ps, 25000, ct);
        try
        {
            if (!CommandRunner.TryParseJson(output, out JsonDocument? parsedDoc) || parsedDoc == null) return info;
            using JsonDocument doc = parsedDoc;
            var root = doc.RootElement;

            bool isDom = root.TryGetProperty("PartOfDomain", out var dEl) && dEl.GetBoolean();
            info.JoinType = isDom ? "Active Directory Domain" : "Workgroup";
            info.DomainOrWorkgroup = root.TryGetProperty("Domain", out var domEl) ? (domEl.GetString() ?? "-") : "-";
            info.AzureAdStatus = root.TryGetProperty("AzureAd", out var aadEl) ? (aadEl.GetString() ?? "Not Joined") : "Not Joined";

            if (root.TryGetProperty("Admins", out var admEl))
            {
                List<string> admList = [];
                if (admEl.ValueKind == JsonValueKind.Array)
                    foreach (var x in admEl.EnumerateArray()) if (x.GetString() is string s) admList.Add(s);
                else if (admEl.ValueKind == JsonValueKind.String && admEl.GetString() is string single)
                    admList.Add(single);
                if (admList.Count > 0) info.LocalAdmins = string.Join(", ", admList);
            }

            if (root.TryGetProperty("Mapped", out var mapEl))
            {
                List<string> maps = [];
                if (mapEl.ValueKind == JsonValueKind.Array)
                    foreach (var x in mapEl.EnumerateArray()) if (x.GetString() is string s) maps.Add(s);
                else if (mapEl.ValueKind == JsonValueKind.String && mapEl.GetString() is string single)
                    maps.Add(single);
                if (maps.Count > 0) info.MappedDrives = string.Join(" | ", maps);
            }

            if (root.TryGetProperty("Printers", out var prEl))
            {
                void ReadPrinter(JsonElement p)
                {
                    string name = p.TryGetProperty("Name", out var n) ? (n.GetString() ?? "") : "";
                    if (string.IsNullOrWhiteSpace(name)) return;
                    bool offline = p.TryGetProperty("WorkOffline", out var o) && o.ValueKind == JsonValueKind.True;
                    bool def = p.TryGetProperty("Default", out var df) && df.ValueKind == JsonValueKind.True;
                    info.Printers.Add(new PrinterSummaryInfo
                    {
                        Name = name,
                        PortName = p.TryGetProperty("PortName", out var pt) ? (pt.GetString() ?? "-") : "-",
                        DriverName = p.TryGetProperty("DriverName", out var dr) ? (dr.GetString() ?? "-") : "-",
                        Status = offline ? "Offline" : "Ready",
                        IsDefault = def
                    });
                }

                if (prEl.ValueKind == JsonValueKind.Array)
                    foreach (var p in prEl.EnumerateArray()) ReadPrinter(p);
                else if (prEl.ValueKind == JsonValueKind.Object)
                    ReadPrinter(prEl);
            }
        }
        catch { }

        return info;
    }

    public static List<InstalledAppInfo> GetInstalledSoftware(string? filter = null)
    {
        List<InstalledAppInfo> apps = [];
        ReadUninstallKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "Machine (64-bit)", apps);
        ReadUninstallKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "Machine (32-bit)", apps);
        ReadUninstallKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "Current User", apps);

        var deduped = apps
            .GroupBy(a => (a.Name.ToLowerInvariant(), a.Version.ToLowerInvariant()))
            .Select(g => g.First())
            .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(filter))
        {
            string q = filter.Trim();
            deduped = deduped.Where(a =>
                a.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase))
                .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase);
        }

        return deduped.ToList();
    }

    private static void ReadUninstallKey(RegistryKey root, string subKey, string source, List<InstalledAppInfo> list)
    {
        try
        {
            using RegistryKey? key = root.OpenSubKey(subKey, writable: false);
            if (key == null) return;
            foreach (string childName in key.GetSubKeyNames())
            {
                try
                {
                    using RegistryKey? child = key.OpenSubKey(childName, writable: false);
                    if (child == null) continue;
                    string? name = child.GetValue("DisplayName")?.ToString();
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (child.GetValue("SystemComponent") is int sc && sc == 1) continue;

                    list.Add(new InstalledAppInfo
                    {
                        Name = name.Trim(),
                        Version = child.GetValue("DisplayVersion")?.ToString() ?? "-",
                        Publisher = child.GetValue("Publisher")?.ToString() ?? "-",
                        InstallDate = FormatInstallDate(child.GetValue("InstallDate")?.ToString()),
                        Source = source,
                        UninstallString = child.GetValue("UninstallString")?.ToString()?.Trim() ?? ""
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    private static string FormatInstallDate(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length != 8) return "-";
        return $"{raw[..4]}-{raw[4..6]}-{raw[6..8]}";
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenSCManagerW(string? machineName, string? databaseName, uint dwAccess);

    [DllImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(
        nint hSCManager,
        int infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        nint lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint hSCObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESSW
    {
        public nint lpServiceName;
        public nint lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    private static readonly HashSet<string> CriticalCoreWindowsServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "PlugPlay",
        "EventLog", "BFE", "mpssvc", "WinDefend", "WdNisSvc", "SecurityHealthService",
        "ProfSvc", "CryptSvc", "gpsvc", "nsi", "Dhcp", "Dnscache"
    };

    public static bool IsProtectedCoreService(string serviceName) =>
        CriticalCoreWindowsServices.Contains(serviceName);

    public static List<ServiceStatusInfo> GetWindowsServicesNative(string? filter = null)
    {
        List<ServiceStatusInfo> list = [];
        const uint ScManagerEnumerateService = 0x0004;
        const uint ServiceWin32 = 0x00000030;
        const uint ServiceStateAll = 0x00000003;

        nint scm = OpenSCManagerW(null, null, ScManagerEnumerateService);
        if (scm == nint.Zero) return list;

        try
        {
            uint resume = 0;
            _ = EnumServicesStatusExW(scm, 0, ServiceWin32, ServiceStateAll, nint.Zero, 0, out uint bytesNeeded, out _, ref resume, null);
            if (bytesNeeded == 0) return list;

            nint buf = Marshal.AllocHGlobal((int)bytesNeeded + 256);
            try
            {
                resume = 0;
                if (!EnumServicesStatusExW(scm, 0, ServiceWin32, ServiceStateAll, buf, bytesNeeded + 256, out _, out uint count, ref resume, null))
                    return list;

                using RegistryKey? servicesRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
                int structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESSW>();
                nint cur = buf;

                for (int i = 0; i < count; i++)
                {
                    ENUM_SERVICE_STATUS_PROCESSW item = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESSW>(cur);
                    cur = nint.Add(cur, structSize);

                    string name = Marshal.PtrToStringUni(item.lpServiceName) ?? "";
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    string disp = Marshal.PtrToStringUni(item.lpDisplayName) ?? name;

                    string status = item.ServiceStatusProcess.dwCurrentState switch
                    {
                        4 => "Running",
                        1 => "Stopped",
                        2 => "StartPending",
                        3 => "StopPending",
                        7 => "Paused",
                        _ => "Other"
                    };

                    string startType = "Manual";
                    try
                    {
                        using RegistryKey? sk = servicesRoot?.OpenSubKey(name, writable: false);
                        if (sk?.GetValue("Start") is int stVal)
                        {
                            bool delayed = sk.GetValue("DelayedAutoStart") is int da && da == 1;
                            startType = stVal switch
                            {
                                2 => delayed ? "Auto (Delayed)" : "Automatic",
                                3 => "Manual",
                                4 => "Disabled",
                                0 or 1 => "Boot/System",
                                _ => "Manual"
                            };
                        }
                    }
                    catch { }

                    list.Add(new ServiceStatusInfo
                    {
                        Name = name,
                        DisplayName = disp,
                        Status = status,
                        StartType = startType
                    });
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }

        if (!string.IsNullOrWhiteSpace(filter))
        {
            string q = filter.Trim();
            list = list.Where(s =>
                s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.Status.Equals(q, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        return list.OrderBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static async Task<List<ServiceStatusInfo>> GetWindowsServicesAsync(string? filter = null, CancellationToken ct = default)
    {
        List<ServiceStatusInfo> fast = await Task.Run(() => GetWindowsServicesNative(filter), ct);
        if (fast.Count > 0) return fast;

        List<ServiceStatusInfo> list = [];
        const string ps = "Get-Service -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, @{N='Status';E={$_.Status.ToString()}}, @{N='StartType';E={$_.StartType.ToString()}} | ConvertTo-Json -Compress";
        var (_, output) = await CommandRunner.RunPowerShellCleanJsonAsync(ps, 25000, ct);
        try
        {
            if (!CommandRunner.TryParseJson(output, out JsonDocument? parsedDoc) || parsedDoc == null) return list;
            using JsonDocument doc = parsedDoc;
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    string name = el.TryGetProperty("Name", out var n) ? (n.GetString() ?? "") : "";
                    string disp = el.TryGetProperty("DisplayName", out var d) ? (d.GetString() ?? "") : "";
                    string st = el.TryGetProperty("Status", out var s) ? (s.GetString() ?? "") : "";
                    string start = el.TryGetProperty("StartType", out var stt) ? (stt.GetString() ?? "") : "";
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        list.Add(new ServiceStatusInfo
                        {
                            Name = name,
                            DisplayName = disp,
                            Status = st,
                            StartType = start
                        });
                    }
                }
            }
        }
        catch { }

        if (!string.IsNullOrWhiteSpace(filter))
        {
            string q = filter.Trim();
            list = list.Where(s =>
                s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                s.Status.Equals(q, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        return list.OrderBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static async Task<(bool Success, string Message)> ControlWindowsServiceAsync(string serviceName, bool startOrRestart, CancellationToken ct = default)
    {
        if (IsProtectedCoreService(serviceName) && !startOrRestart)
        {
            return (false, L.T(
                $"'{serviceName}' is a critical core Windows security/RPC service and cannot be stopped.",
                $"'{serviceName}' ជាសេវាកម្មស្នូលសំខាន់របស់ Windows ដែលត្រូវបានការពារមិនឱ្យបិទ។"));
        }

        string safeName = serviceName.Replace("'", "''");
        string ps = startOrRestart
            ? $"if ((Get-Service -Name '{safeName}').StartType -eq 'Disabled') {{ Set-Service -Name '{safeName}' -StartupType Manual -ErrorAction SilentlyContinue }}; Restart-Service -Name '{safeName}' -Force -ErrorAction Stop; (Get-Service -Name '{safeName}').Status"
            : $"Stop-Service -Name '{safeName}' -Force -ErrorAction Stop; (Get-Service -Name '{safeName}').Status";

        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 25000, ct);
        if (cancelled)
            return (false, L.T("UAC permission prompt was cancelled.", "ការស្នើសិទ្ធិ Admin ត្រូវបានបោះបង់។"));

        bool ok = code == 0;
        return (ok, ok
            ? L.T($"Service '{serviceName}' updated: {output.Trim()}", $"បានកែប្រែស្ថានភាពសេវាកម្ម '{serviceName}' ទៅជា៖ {output.Trim()}")
            : L.T($"Could not change '{serviceName}': {output.Trim()}", $"មិនអាចប្តូរស្ថានភាព '{serviceName}' បានទេ៖ {output.Trim()}"));
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private static readonly HashSet<string> HiddenKernelPseudoProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Idle", "System", "Registry", "Memory Compression", "Secure System"
    };

    private static readonly object ProcCpuLock = new();
    private static Dictionary<int, long> _prevProcCpu100Ns = new();
    private static Dictionary<int, double> _lastProcCpuPct = new();
    private static long _prevProcSampleTs;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        int dwFlags,
        StringBuilder lpExeName,
        ref int lpdwSize);

    public static string TryGetProcessExecutablePath(int pid, Process? fallbackProcess = null)
    {
        if (pid <= 4) return "-";
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc != IntPtr.Zero)
        {
            try
            {
                StringBuilder sb = new(1024);
                int cap = sb.Capacity;
                if (QueryFullProcessImageNameW(hProc, 0, sb, ref cap) && cap > 0)
                    return sb.ToString();
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        if (fallbackProcess != null)
        {
            try { return fallbackProcess.MainModule?.FileName ?? "-"; } catch { }
        }
        return "-";
    }

    public static List<ProcessHogInfo> GetTopResourceHogs(int topCount = 12, bool sortByCpu = false)
    {
        List<ProcessHogInfo> hogs = [];
        int cpuCores = Math.Max(1, Environment.ProcessorCount);

        lock (ProcCpuLock)
        {
            long nowTs = Stopwatch.GetTimestamp();
            double elapsed100Ns = _prevProcSampleTs > 0
                ? (nowTs - _prevProcSampleTs) * 10_000_000.0 / Stopwatch.Frequency
                : 0;
            bool commitNewBaseline = _prevProcSampleTs == 0 || elapsed100Ns >= 2_500_000; // >= 250ms window

            Dictionary<int, long> nextCpuMap = new();
            Dictionary<int, double> nextPctMap = new();
            StringBuilder pathBuf = new(1024);

            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    int pid = p.Id;
                    if (pid <= 4) continue;
                    string procName = p.ProcessName;
                    if (HiddenKernelPseudoProcesses.Contains(procName))
                        continue;

                    double memMb = Math.Round(p.WorkingSet64 / 1024.0 / 1024.0, 1);
                    double cpuSec = 0;
                    double cpuPct = 0;
                    string path = "-";

                    IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                    if (hProc != IntPtr.Zero)
                    {
                        try
                        {
                            if (GetProcessTimes(hProc, out _, out _, out long kTime, out long uTime))
                            {
                                long total100Ns = kTime + uTime;
                                cpuSec = Math.Round(total100Ns / 10_000_000.0, 1);
                                nextCpuMap[pid] = total100Ns;

                                if (commitNewBaseline && elapsed100Ns > 0 && _prevProcCpu100Ns.TryGetValue(pid, out long prev100Ns) && total100Ns >= prev100Ns)
                                {
                                    double rawPct = ((total100Ns - prev100Ns) / (elapsed100Ns * cpuCores)) * 100.0;
                                    cpuPct = Math.Round(Math.Clamp(rawPct, 0.0, 100.0), 1);
                                }
                                else if (_lastProcCpuPct.TryGetValue(pid, out double cachedPct))
                                {
                                    cpuPct = cachedPct;
                                }
                                nextPctMap[pid] = cpuPct;
                            }

                            pathBuf.Clear();
                            int cap = pathBuf.Capacity;
                            if (QueryFullProcessImageNameW(hProc, 0, pathBuf, ref cap) && cap > 0)
                                path = pathBuf.ToString();
                        }
                        finally
                        {
                            CloseHandle(hProc);
                        }
                    }

                    if (path == "-")
                    {
                        try { path = p.MainModule?.FileName ?? "-"; } catch { }
                    }

                    string low = path.ToLowerInvariant();
                    bool suspicious = low != "-" && (low.Contains("\\appdata\\local\\temp\\") ||
                                                     low.Contains("\\windows\\temp\\") ||
                                                     low.Contains("\\users\\public\\") ||
                                                     low.Contains("\\downloads\\"));

                    hogs.Add(new ProcessHogInfo
                    {
                        Name = procName,
                        Pid = pid,
                        MemoryMb = memMb,
                        CpuPercent = cpuPct,
                        CpuSeconds = cpuSec,
                        ExePath = path,
                        IsSuspiciousPath = suspicious
                    });
                }
                catch { }
                finally { p.Dispose(); }
            }

            if (commitNewBaseline)
            {
                _prevProcCpu100Ns = nextCpuMap;
                _lastProcCpuPct = nextPctMap;
                _prevProcSampleTs = nowTs;
            }
        }

        return sortByCpu
            ? hogs
                .OrderByDescending(h => h.IsSuspiciousPath)
                .ThenByDescending(h => h.CpuPercent)
                .ThenByDescending(h => h.MemoryMb)
                .Take(topCount)
                .ToList()
            : hogs
                .OrderByDescending(h => h.IsSuspiciousPath)
                .ThenByDescending(h => h.MemoryMb)
                .ThenByDescending(h => h.CpuPercent)
                .Take(topCount)
                .ToList();
    }

    public static async Task<List<WifiCredentialInfo>> GetSavedWifiCredentialsAsync(CancellationToken ct = default)
    {
        List<WifiCredentialInfo> list = [];
        var (code, rawProfiles) = await CommandRunner.RunProcessAsync("netsh.exe", "wlan show profiles", 8000, ct);
        if (code != 0 || string.IsNullOrWhiteSpace(rawProfiles))
            return list;

        List<string> ssids = [];
        foreach (string rawLine in rawProfiles.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var m = Regex.Match(rawLine, @"All User Profile\s*:\s*(.+)$", RegexOptions.IgnoreCase);
            if (!m.Success) continue;
            string ssid = m.Groups[1].Value.Trim();
            if (!string.IsNullOrWhiteSpace(ssid) && !ssids.Contains(ssid, StringComparer.OrdinalIgnoreCase))
                ssids.Add(ssid);
        }

        using SemaphoreSlim sem = new(6);
        var tasks = ssids.Take(25).Select(async ssid =>
        {
            await sem.WaitAsync(ct);
            try
            {
                string safeArg = ssid.Replace("\"", "");
                var (_, detail) = await CommandRunner.RunProcessAsync("netsh.exe", $"wlan show profile name=\"{safeArg}\" key=clear", 5000, ct);
                string auth = "WPA2/WPA3";
                string key = "-";
                foreach (string dl in detail.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    var am = Regex.Match(dl, @"Authentication\s*:\s*(.+)$", RegexOptions.IgnoreCase);
                    if (am.Success) auth = am.Groups[1].Value.Trim();
                    var km = Regex.Match(dl, @"Key Content\s*:\s*(.+)$", RegexOptions.IgnoreCase);
                    if (km.Success) key = km.Groups[1].Value.Trim();
                }
                return new WifiCredentialInfo { Ssid = ssid, Security = auth, Password = key };
            }
            catch
            {
                return new WifiCredentialInfo { Ssid = ssid };
            }
            finally
            {
                sem.Release();
            }
        });

        list.AddRange(await Task.WhenAll(tasks));
        return list;
    }
}
