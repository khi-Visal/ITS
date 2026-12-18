using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ITS.Core;

public static class DesktopEngineerEngine
{
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetGetJoinInformation(string? server, out IntPtr nameBuffer, out int bufferType);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetLocalGroupGetMembers(
        string? serverName,
        string localGroupName,
        int level,
        out IntPtr bufptr,
        int prefmaxlen,
        out int entriesRead,
        out int totalEntries,
        ref IntPtr resumeHandle);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_2
    {
        public IntPtr lgrmi2_sid;
        public int lgrmi2_sidusage;
        public string lgrmi2_domainandname;
    }

    [DllImport("winspool.drv", EntryPoint = "EnumPrintersW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumPrintersW(
        uint flags,
        string? name,
        uint level,
        IntPtr pPrinterEnum,
        uint cbBuf,
        out uint pcbNeeded,
        out uint pcReturned);

    [DllImport("winspool.drv", EntryPoint = "GetDefaultPrinterW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDefaultPrinterW(StringBuilder pszBuffer, ref int pcchBuffer);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PRINTER_INFO_2
    {
        public string? pServerName;
        public string? pPrinterName;
        public string? pShareName;
        public string? pPortName;
        public string? pDriverName;
        public string? pComment;
        public string? pLocation;
        public IntPtr pDevMode;
        public string? pSepFile;
        public string? pPrintProcessor;
        public string? pDatatype;
        public string? pParameters;
        public IntPtr pSecurityDescriptor;
        public uint Attributes;
        public uint Priority;
        public uint DefaultPriority;
        public uint StartTime;
        public uint UntilTime;
        public uint Status;
        public uint cJobs;
        public uint AveragePPM;
    }

    /// <summary>
    /// Ultra-fast (< 5ms) 100% Native Win32 Desktop Environment & Printer Inspector (Zero PowerShell spawns!).
    /// </summary>
    public static Task<DesktopEnvironmentInfo> GetDesktopEnvironmentAsync(CancellationToken ct = default) => Task.Run(() =>
    {
        DesktopEnvironmentInfo info = new()
        {
            LogonServer = Environment.GetEnvironmentVariable("LOGONSERVER")?.TrimStart('\\') ?? Environment.MachineName
        };

        // 1. Domain / Workgroup via Win32 NetGetJoinInformation (< 0.2ms)
        try
        {
            if (NetGetJoinInformation(null, out IntPtr nameBuf, out int joinStatus) == 0 && nameBuf != IntPtr.Zero)
            {
                try
                {
                    string joinedName = Marshal.PtrToStringUni(nameBuf) ?? "-";
                    // NetSetupDomainName == 3
                    info.JoinType = joinStatus == 3 ? "Active Directory Domain" : "Workgroup";
                    info.DomainOrWorkgroup = string.IsNullOrWhiteSpace(joinedName) ? "WORKGROUP" : joinedName;
                }
                finally
                {
                    NetApiBufferFree(nameBuf);
                }
            }
        }
        catch { }

        // 2. Entra ID / Azure AD / Workplace Join via Registry (< 0.1ms instead of 1.8s dsregcmd.exe)
        try
        {
            using var cdj = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo");
            if (cdj != null && cdj.SubKeyCount > 0)
            {
                info.AzureAdStatus = "AzureAD / Entra Joined";
            }
            else
            {
                using var wpj = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin\JoinInfo");
                info.AzureAdStatus = (wpj != null && wpj.SubKeyCount > 0) ? "Workplace Registered" : "Not Joined";
            }
        }
        catch { }

        // 3. Local Administrators via Win32 NetLocalGroupGetMembers (< 0.5ms)
        try
        {
            IntPtr resume = IntPtr.Zero;
            int rc = NetLocalGroupGetMembers(null, "Administrators", 2, out IntPtr buf, -1, out int read, out _, ref resume);
            if (rc == 0 && buf != IntPtr.Zero)
            {
                try
                {
                    List<string> admins = [];
                    int sz = Marshal.SizeOf<LOCALGROUP_MEMBERS_INFO_2>();
                    for (int i = 0; i < read; i++)
                    {
                        var entry = Marshal.PtrToStructure<LOCALGROUP_MEMBERS_INFO_2>(IntPtr.Add(buf, i * sz));
                        if (!string.IsNullOrWhiteSpace(entry.lgrmi2_domainandname))
                            admins.Add(entry.lgrmi2_domainandname);
                    }
                    if (admins.Count > 0)
                        info.LocalAdmins = string.Join(", ", admins);
                }
                finally
                {
                    NetApiBufferFree(buf);
                }
            }
        }
        catch { }

        // 4. Mapped Network Drives via Registry HKCU\Network + DriveInfo (< 0.2ms)
        try
        {
            List<string> maps = [];
            using (var netKey = Registry.CurrentUser.OpenSubKey("Network"))
            {
                if (netKey != null)
                {
                    foreach (string letter in netKey.GetSubKeyNames())
                    {
                        using var sub = netKey.OpenSubKey(letter);
                        string? remote = sub?.GetValue("RemotePath")?.ToString();
                        if (!string.IsNullOrWhiteSpace(remote))
                            maps.Add($"{letter.ToUpperInvariant()}: -> {remote}");
                    }
                }
            }
            if (maps.Count == 0)
            {
                foreach (var d in DriveInfo.GetDrives().Where(x => x.DriveType == DriveType.Network))
                    maps.Add($"{d.Name.TrimEnd('\\')} (Network)");
            }
            if (maps.Count > 0)
                info.MappedDrives = string.Join(" | ", maps);
        }
        catch { }

        // 5. Installed Printers via Win32 EnumPrintersW + GetDefaultPrinterW (< 1.5ms)
        try
        {
            string defaultPrinter = "";
            StringBuilder defSb = new(512);
            int defLen = defSb.Capacity;
            if (GetDefaultPrinterW(defSb, ref defLen) && defLen > 0)
                defaultPrinter = defSb.ToString().Trim();

            const uint PRINTER_ENUM_LOCAL = 0x00000002;
            const uint PRINTER_ENUM_CONNECTIONS = 0x00000004;
            const uint PRINTER_ATTRIBUTE_WORK_OFFLINE = 0x00000400;
            const uint PRINTER_STATUS_OFFLINE = 0x00000080;

            uint flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
            _ = EnumPrintersW(flags, null, 2, IntPtr.Zero, 0, out uint needed, out _);
            if (needed > 0)
            {
                IntPtr pBuf = Marshal.AllocHGlobal((int)needed);
                try
                {
                    if (EnumPrintersW(flags, null, 2, pBuf, needed, out _, out uint returned))
                    {
                        int itemSize = Marshal.SizeOf<PRINTER_INFO_2>();
                        for (int i = 0; i < returned; i++)
                        {
                            var pi = Marshal.PtrToStructure<PRINTER_INFO_2>(IntPtr.Add(pBuf, i * itemSize));
                            string pName = pi.pPrinterName?.Trim() ?? "";
                            if (string.IsNullOrWhiteSpace(pName)) continue;

                            bool offline = (pi.Attributes & PRINTER_ATTRIBUTE_WORK_OFFLINE) != 0 ||
                                           (pi.Status & PRINTER_STATUS_OFFLINE) != 0;
                            bool isDef = !string.IsNullOrEmpty(defaultPrinter) &&
                                         pName.Equals(defaultPrinter, StringComparison.OrdinalIgnoreCase);

                            info.Printers.Add(new PrinterSummaryInfo
                            {
                                Name = pName,
                                PortName = string.IsNullOrWhiteSpace(pi.pPortName) ? "-" : pi.pPortName.Trim(),
                                DriverName = string.IsNullOrWhiteSpace(pi.pDriverName) ? "-" : pi.pDriverName.Trim(),
                                Status = offline ? "Offline" : "Ready",
                                IsDefault = isDef
                            });
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pBuf);
                }
            }
        }
        catch { }

        return info;
    }, ct);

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
