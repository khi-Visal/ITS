using System.Diagnostics;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace ITS.Core;

public sealed record LiveMetrics(
    int CpuPercent,
    double RamUsedGb,
    double RamTotalGb,
    double RamPercent,
    TimeSpan Uptime,
    string? NetworkLatencyText,
    string? PrimaryIp);

/// <summary>
/// Zero-overhead native Win32 real-time monitor (GlobalMemoryStatusEx + GetSystemTimes)
/// so CPU, RAM, Uptime, and Network Latency update live without spawning PowerShell.
/// </summary>
public sealed class LiveMonitor
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
        public ulong ToUInt64() => ((ulong)dwHighDateTime << 32) | dwLowDateTime;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(out FILETIME lpIdleTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);

    private static readonly HttpClient NetProbeHttp = new() { Timeout = TimeSpan.FromSeconds(2.5) };

    private ulong _prevIdle;
    private ulong _prevKernel;
    private ulong _prevUser;
    private bool _hasCpuBaseline;

    public LiveMetrics SampleCpuMemoryUptime()
    {
        int cpu = SampleCpuPercent();
        var (usedGb, totalGb, ramPct) = SampleMemory();
        return new LiveMetrics(
            CpuPercent: cpu,
            RamUsedGb: usedGb,
            RamTotalGb: totalGb,
            RamPercent: ramPct,
            Uptime: TimeSpan.FromMilliseconds(Environment.TickCount64),
            NetworkLatencyText: null,
            PrimaryIp: null);
    }

    private int SampleCpuPercent()
    {
        if (!GetSystemTimes(out var idleFt, out var kernelFt, out var userFt))
            return 0;

        ulong idle = idleFt.ToUInt64();
        ulong kernel = kernelFt.ToUInt64();
        ulong user = userFt.ToUInt64();

        if (!_hasCpuBaseline)
        {
            _prevIdle = idle;
            _prevKernel = kernel;
            _prevUser = user;
            _hasCpuBaseline = true;
            return 0;
        }

        ulong idleDelta = idle - _prevIdle;
        ulong totalDelta = (kernel - _prevKernel) + (user - _prevUser);

        _prevIdle = idle;
        _prevKernel = kernel;
        _prevUser = user;

        if (totalDelta == 0) return 0;
        double busy = (double)(totalDelta - idleDelta) / totalDelta * 100.0;
        return Math.Clamp((int)Math.Round(busy), 0, 100);
    }

    private static (double UsedGb, double TotalGb, double Percent) SampleMemory()
    {
        MEMORYSTATUSEX mem = new() { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        if (!GlobalMemoryStatusEx(ref mem) || mem.ullTotalPhys == 0)
            return (0, 0, 0);

        double totalGb = Math.Round(mem.ullTotalPhys / 1024.0 / 1024.0 / 1024.0, 2);
        double availGb = mem.ullAvailPhys / 1024.0 / 1024.0 / 1024.0;
        double usedGb = Math.Max(0, Math.Round(totalGb - availGb, 2));
        double pct = Math.Round((mem.ullTotalPhys - mem.ullAvailPhys) / (double)mem.ullTotalPhys * 100.0, 1);
        return (usedGb, totalGb, pct);
    }

    public async Task<(string LatencyText, string PrimaryIp)> ProbeNetworkQuickAsync(CancellationToken ct = default)
    {
        string primaryIp = "-";
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                string? ip = nic.GetIPProperties().UnicastAddresses
                    .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?
                    .Address.ToString();
                if (!string.IsNullOrWhiteSpace(ip))
                {
                    primaryIp = ip;
                    break;
                }
            }
        }
        catch { }

        if (primaryIp == "-")
            return ("Offline", "-");

        try
        {
            using Ping ping = new();
            var rep = await ping.SendPingAsync("1.1.1.1", 1200);
            if (rep.Status == IPStatus.Success)
                return ($"{rep.RoundtripTime} ms", primaryIp);
        }
        catch { }

        try
        {
            Stopwatch sw = Stopwatch.StartNew();
            string res = await NetProbeHttp.GetStringAsync("http://www.msftconnecttest.com/connecttest.txt", ct);
            sw.Stop();
            if (res.Contains("Microsoft Connect Test", StringComparison.OrdinalIgnoreCase))
                return ($"{sw.ElapsedMilliseconds} ms (HTTP)", primaryIp);
        }
        catch { }

        return ("Limited", primaryIp);
    }
}
