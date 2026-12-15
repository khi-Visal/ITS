using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace ITS.Core;

public static class NetworkAdminEngine
{
    private static readonly Dictionary<string, string> OuiVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        // CCTV / NVR Vendors
        ["00-12-12"] = "Hikvision", ["18-68-CB"] = "Hikvision", ["28-57-BE"] = "Hikvision",
        ["44-19-B6"] = "Hikvision", ["4C-BD-8F"] = "Hikvision", ["54-C4-15"] = "Hikvision",
        ["64-DB-8B"] = "Hikvision", ["80-7C-62"] = "Hikvision", ["A4-14-37"] = "Hikvision",
        ["BC-AD-28"] = "Hikvision", ["C0-56-E3"] = "Hikvision", ["C4-2F-90"] = "Hikvision",
        ["E0-BA-AD"] = "Hikvision", ["EC-C8-9C"] = "Hikvision",
        ["00-1F-54"] = "Dahua", ["14-A7-8B"] = "Dahua", ["3C-EF-8C"] = "Dahua",
        ["4C-11-BF"] = "Dahua", ["90-02-A9"] = "Dahua", ["A0-BD-1D"] = "Dahua",
        ["BC-32-5F"] = "Dahua", ["E0-50-8B"] = "Dahua", ["F8-CE-72"] = "Dahua",
        ["48-EA-63"] = "Uniview", ["6C-F1-7E"] = "Uniview", ["C4-79-05"] = "Uniview",
        ["00-40-8C"] = "Axis Communications", ["AC-CC-8E"] = "Axis Communications", ["B8-A4-4F"] = "Axis Communications",
        ["EC-71-DB"] = "Reolink", ["B0-95-75"] = "TP-Link / Tapo", ["50-C7-BF"] = "TP-Link / Tapo",
        ["60-32-B1"] = "TP-Link / Tapo", ["98-DA-C4"] = "TP-Link / Tapo", ["E4-C3-2A"] = "TP-Link / Tapo",
        ["00-18-DD"] = "Silicondust / Media", ["54-8C-A0"] = "Ezviz", ["84-9A-40"] = "Ezviz",
        ["00-09-18"] = "Hanwha / Samsung Techwin", ["00-16-6C"] = "Samsung / Hanwha",
        // Network & Enterprise Infrastructure
        ["00-0C-29"] = "VMware", ["00-50-56"] = "VMware", ["08-00-27"] = "VirtualBox",
        ["00-15-5D"] = "Microsoft Hyper-V",
        ["18-E8-29"] = "Ubiquiti", ["24-5A-4C"] = "Ubiquiti", ["68-D7-9A"] = "Ubiquiti",
        ["74-83-C2"] = "Ubiquiti", ["78-8A-20"] = "Ubiquiti", ["B4-FB-E4"] = "Ubiquiti",
        ["F0-9F-C2"] = "Ubiquiti", ["FC-EC-DA"] = "Ubiquiti",
        ["00-0C-42"] = "MikroTik", ["48-8F-5A"] = "MikroTik", ["4C-5E-0C"] = "MikroTik",
        ["64-D1-54"] = "MikroTik", ["74-4D-28"] = "MikroTik", ["B8-69-F4"] = "MikroTik",
        ["CC-2D-E0"] = "MikroTik", ["D4-CA-6D"] = "MikroTik", ["E4-8D-8C"] = "MikroTik",
        ["00-1E-13"] = "Cisco", ["00-1B-D5"] = "Cisco", ["3C-08-F6"] = "Cisco",
        ["00-0B-86"] = "Aruba / HPE", ["20-4C-03"] = "Aruba / HPE",
        ["00-09-0F"] = "Fortinet", ["70-4C-A5"] = "Fortinet", ["90-6C-AC"] = "Fortinet",
        ["00-11-32"] = "Synology", ["00-08-9B"] = "QNAP",
        ["1C-69-7A"] = "Intel", ["3C-97-0E"] = "Intel / Lenovo", ["A4-BB-6D"] = "Intel",
        ["D8-BB-C1"] = "Micro-Star / MSI", ["2C-F0-5D"] = "Micro-Star / MSI",
        ["F4-4D-30"] = "Intel", ["84-A9-38"] = "Intel", ["A8-5E-45"] = "ASUSTek",
        ["B4-2E-99"] = "Giga-Byte", ["00-E0-4C"] = "Realtek", ["00-23-24"] = "G-Pro / Realtek",
        ["00-17-88"] = "Philips Hue", ["D4-6E-0E"] = "TP-Link", ["C8-3A-35"] = "Tenda",
        ["30-B5-C2"] = "TP-Link", ["58-69-6C"] = "Ruijie Networks", ["00-74-9C"] = "Ruijie Networks",
        ["C0-25-E9"] = "TP-Link", ["28-6C-07"] = "Xiaomi", ["64-09-80"] = "Xiaomi",
        ["AC-84-C6"] = "TP-Link", ["F8-1A-67"] = "TP-Link"
    };

    public static string LookupVendorFromMac(string mac)
    {
        if (string.IsNullOrWhiteSpace(mac) || mac.Length < 8) return "Unknown";
        string norm = mac.Trim().Replace(':', '-').ToUpperInvariant();
        if (norm.Length >= 8 && OuiVendors.TryGetValue(norm[..8], out string? vendor))
            return vendor;
        return "Unknown";
    }

    public static string? GetPrimarySubnetPrefix()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    byte[] b = ua.Address.GetAddressBytes();
                    if (b[0] == 169 && b[1] == 254) continue;
                    return $"{b[0]}.{b[1]}.{b[2]}";
                }
            }
        }
        catch { }
        return null;
    }

    public static SubnetCalculationResult CalculateSubnet(string cidrOrIp)
    {
        string raw = cidrOrIp.Trim();
        if (string.IsNullOrWhiteSpace(raw))
            return new SubnetCalculationResult { IsValid = false, Error = L.T("Enter IPv4 CIDR (e.g. 192.168.1.10/24).", "សូមបញ្ចូល IPv4 CIDR (ឧ. 192.168.1.10/24)។") };

        string ipPart = raw;
        int prefix = 24;

        if (raw.Contains('/'))
        {
            var parts = raw.Split('/', 2);
            ipPart = parts[0].Trim();
            if (!int.TryParse(parts[1].Trim(), out prefix) || prefix < 0 || prefix > 32)
                return new SubnetCalculationResult { IsValid = false, Error = L.T("Prefix must be between /0 and /32.", "Prefix ត្រូវតែនៅចន្លោះ /0 ដល់ /32។") };
        }
        else if (raw.Contains(' '))
        {
            var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 && IPAddress.TryParse(parts[1], out var maskAddr) && maskAddr.AddressFamily == AddressFamily.InterNetwork)
            {
                ipPart = parts[0];
                uint mVal = IpToUint(maskAddr);
                prefix = CountBits(mVal);
            }
        }

        if (!IPAddress.TryParse(ipPart, out IPAddress? ipAddr) || ipAddr.AddressFamily != AddressFamily.InterNetwork)
            return new SubnetCalculationResult { IsValid = false, Error = L.T("Invalid IPv4 address.", "IPv4 Address មិនត្រឹមត្រូវទេ។") };

        uint ip = IpToUint(ipAddr);
        uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
        uint wildcard = ~mask;
        uint network = ip & mask;
        uint broadcast = network | wildcard;

        long total = 1L << (32 - prefix);
        long usable = prefix switch
        {
            32 => 1,
            31 => 2,
            _ => Math.Max(0, total - 2)
        };

        uint first = prefix >= 31 ? network : network + 1;
        uint last = prefix >= 31 ? broadcast : broadcast - 1;

        byte[] b = ipAddr.GetAddressBytes();
        string scope = (b[0] == 10) ||
                       (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                       (b[0] == 192 && b[1] == 168)
            ? "Private (RFC 1918)"
            : (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                ? "CGNAT (RFC 6598)"
                : (b[0] == 127) ? "Loopback"
                : (b[0] == 169 && b[1] == 254) ? "APIPA Link-Local"
                : "Public IPv4";

        return new SubnetCalculationResult
        {
            IsValid = true,
            Input = $"{ipAddr}/{prefix}",
            NetworkAddress = UintToIp(network).ToString(),
            BroadcastAddress = UintToIp(broadcast).ToString(),
            SubnetMask = UintToIp(mask).ToString(),
            WildcardMask = UintToIp(wildcard).ToString(),
            FirstUsable = UintToIp(first).ToString(),
            LastUsable = UintToIp(last).ToString(),
            TotalAddresses = total,
            UsableHosts = usable,
            IpScope = scope,
            BinaryMask = string.Join(".", UintToIp(mask).GetAddressBytes().Select(x => Convert.ToString(x, 2).PadLeft(8, '0')))
        };
    }

    private static uint IpToUint(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private static IPAddress UintToIp(uint val) => new([
        (byte)(val >> 24),
        (byte)((val >> 16) & 0xFF),
        (byte)((val >> 8) & 0xFF),
        (byte)(val & 0xFF)
    ]);

    private static int CountBits(uint mask)
    {
        int count = 0;
        while ((mask & 0x80000000u) != 0)
        {
            count++;
            mask <<= 1;
        }
        return count;
    }

    public static async Task<List<LanDeviceInfo>> ScanLanDevicesAsync(
        string subnetPrefix,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        string prefix = subnetPrefix.Trim().TrimEnd('.');
        int[] commonProbePorts = [80, 443, 22, 445, 3389, 554, 8000, 37777, 8080];
        var aliveIps = new System.Collections.Concurrent.ConcurrentDictionary<string, (long Rtt, List<int> Ports)>();

        progress?.Report(L.T($"Scanning {prefix}.1-254 on LAN...", $"កំពុងស្កេនឧបករណ៍ក្នុង {prefix}.1-254..."));

        using SemaphoreSlim sem = new(64);
        var tasks = Enumerable.Range(1, 254).Select(async i =>
        {
            await sem.WaitAsync(ct);
            string ip = $"{prefix}.{i}";
            try
            {
                long rtt = -1;
                using (Ping p = new())
                {
                    var rep = await p.SendPingAsync(ip, 380);
                    if (rep.Status == IPStatus.Success) rtt = rep.RoundtripTime;
                }

                List<int> openPorts = [];
                if (rtt >= 0)
                {
                    foreach (int port in commonProbePorts)
                    {
                        if (await IsTcpOpenAsync(ip, port, 250, ct))
                            openPorts.Add(port);
                    }
                    aliveIps[ip] = (rtt, openPorts);
                }
                else
                {
                    // Some devices block ICMP ping but accept port 80/443/445/554
                    foreach (int port in new[] { 80, 445, 554, 22 })
                    {
                        if (await IsTcpOpenAsync(ip, port, 220, ct))
                            openPorts.Add(port);
                    }
                    if (openPorts.Count > 0)
                        aliveIps[ip] = (0, openPorts);
                }
            }
            catch { }
            finally
            {
                sem.Release();
            }
        });

        await Task.WhenAll(tasks);

        // Read ARP table to match MAC & Vendor
        progress?.Report(L.T("Reading ARP table & resolving hostnames...", "កំពុងផ្ទៀងផ្ទាត់ MAC Address & ឈ្មោះម៉ាស៊ីន..."));
        Dictionary<string, string> arpMap = await GetArpTableAsync(ct);

        List<LanDeviceInfo> results = [];
        foreach (string ip in aliveIps.Keys.Union(arpMap.Keys.Where(k => k.StartsWith(prefix + "."))))
        {
            ct.ThrowIfCancellationRequested();
            string mac = arpMap.TryGetValue(ip, out var m) ? m : "-";
            string vendor = LookupVendorFromMac(mac);
            var (rtt, ports) = aliveIps.TryGetValue(ip, out var info) ? info : (-1L, []);

            if (rtt < 0 && ports.Count == 0 && mac == "-") continue;

            string host = "-";
            try
            {
                using var hCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                hCts.CancelAfter(350);
                var entry = await Dns.GetHostEntryAsync(ip, hCts.Token);
                if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != ip)
                    host = entry.HostName;
            }
            catch { }

            results.Add(new LanDeviceInfo
            {
                IpAddress = ip,
                Hostname = host,
                MacAddress = mac,
                Vendor = vendor,
                OpenPorts = ports.Count > 0 ? string.Join(", ", ports) : "-",
                LatencyMs = rtt >= 0 ? rtt : 0
            });
        }

        return results
            .OrderBy(d => int.TryParse(d.IpAddress.Split('.').LastOrDefault(), out int oct) ? oct : 999)
            .ToList();
    }

    public static async Task<Dictionary<string, string>> GetArpTableAsync(CancellationToken ct = default)
    {
        Dictionary<string, string> map = new(StringComparer.OrdinalIgnoreCase);
        var (_, output) = await CommandRunner.RunProcessAsync("arp.exe", "-a", 8000, ct);
        foreach (Match match in Regex.Matches(output, @"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(dynamic|static)"))
        {
            string ip = match.Groups[1].Value;
            string mac = match.Groups[2].Value.ToUpperInvariant();
            if (!mac.StartsWith("FF-FF-FF") && !mac.StartsWith("01-00-5E"))
                map[ip] = mac;
        }
        return map;
    }

    public static async Task<bool> IsTcpOpenAsync(string host, int port, int timeoutMs, CancellationToken ct = default)
    {
        try
        {
            using TcpClient client = new();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            await client.ConnectAsync(host, port, cts.Token);
            return client.Connected;
        }
        catch
        {
            return false;
        }
    }

    public static async Task<string> RunTraceRouteAsync(string target, int maxHops = 20, CancellationToken ct = default)
    {
        StringBuilder sb = new();
        sb.AppendLine($"Traceroute to {target} (max {maxHops} hops):");

        IPAddress targetIp;
        try
        {
            var addrs = await Dns.GetHostAddressesAsync(target, ct);
            targetIp = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs[0];
            sb.AppendLine($"Resolved: {targetIp}\n");
        }
        catch (Exception ex)
        {
            return $"DNS resolve failed for '{target}': {ex.Message}";
        }

        byte[] buffer = Encoding.ASCII.GetBytes("ITS-TRACE-PROBE-1234567890");
        using Ping ping = new();
        for (int ttl = 1; ttl <= maxHops; ttl++)
        {
            ct.ThrowIfCancellationRequested();
            PingOptions opts = new(ttl, dontFragment: true);
            Stopwatch sw = Stopwatch.StartNew();
            var reply = await ping.SendPingAsync(targetIp, 1500, buffer, opts);
            sw.Stop();

            string addrStr = reply.Address?.ToString() ?? "*";
            string hostName = "";
            if (reply.Address != null && reply.Status is IPStatus.TtlExpired or IPStatus.Success)
            {
                try
                {
                    using var hCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    hCts.CancelAfter(300);
                    var he = await Dns.GetHostEntryAsync(reply.Address.ToString(), hCts.Token);
                    if (!string.IsNullOrWhiteSpace(he.HostName) && he.HostName != addrStr)
                        hostName = $" ({he.HostName})";
                }
                catch { }
            }

            string rttStr = reply.Status is IPStatus.Success or IPStatus.TtlExpired
                ? $"{Math.Max(1, sw.ElapsedMilliseconds)} ms"
                : reply.Status.ToString();

            sb.AppendLine($"{ttl,2}   {rttStr,-12}  {addrStr}{hostName}");

            if (reply.Status == IPStatus.Success)
            {
                sb.AppendLine("\nTrace complete.");
                break;
            }
        }
        return sb.ToString();
    }

    public static async Task<string> RunDnsLookupAsync(string domain, string recordType, CancellationToken ct = default)
    {
        string safeDomain = Regex.Replace(domain.Trim(), @"[^a-zA-Z0-9\.\-]", "");
        string safeType = recordType.Trim().ToUpperInvariant() switch
        {
            "A" or "AAAA" or "MX" or "TXT" or "NS" or "CNAME" or "PTR" or "ANY" => recordType.Trim().ToUpperInvariant(),
            _ => "A"
        };

        string ps = $"Resolve-DnsName -Name '{safeDomain}' -Type {safeType} -ErrorAction Stop | Format-Table -AutoSize | Out-String -Width 140";
        var (code, output) = await CommandRunner.RunPowerShellAsync(ps, 20000, ct);
        if (code == 0 && !string.IsNullOrWhiteSpace(output))
            return output;

        var (_, nslookup) = await CommandRunner.RunProcessAsync("nslookup.exe", $"-type={safeType} {safeDomain}", 15000, ct);
        if (!string.IsNullOrWhiteSpace(nslookup) && nslookup.Contains(safeDomain, StringComparison.OrdinalIgnoreCase))
            return nslookup;

        try
        {
            var addrs = await Dns.GetHostAddressesAsync(safeDomain, ct);
            if (addrs.Length > 0)
                return $"{safeDomain} ({safeType}):\n" + string.Join("\n", addrs.Select(a => $"  {a}"));
        }
        catch { }

        return string.IsNullOrWhiteSpace(nslookup) ? output : nslookup;
    }

    public static async Task<string> ScanTargetPortsAsync(string host, int[] ports, CancellationToken ct = default)
    {
        StringBuilder sb = new();
        sb.AppendLine($"Port Scan on {host} ({ports.Length} ports):");
        int openCount = 0;

        var results = await Task.WhenAll(ports.Select(async p =>
        {
            bool open = await IsTcpOpenAsync(host, p, 700, ct);
            return (Port: p, Open: open);
        }));

        foreach (var r in results.OrderBy(x => x.Port))
        {
            if (r.Open)
            {
                openCount++;
                sb.AppendLine($"  [OPEN]  Port {r.Port,-6} ({GuessService(r.Port)})");
            }
        }
        if (openCount == 0)
            sb.AppendLine("  No probed TCP ports responded as open.");
        else
            sb.AppendLine($"\nSummary: {openCount} open port(s) out of {ports.Length} probed.");

        return sb.ToString();
    }

    private static string GuessService(int port) => port switch
    {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        135 => "RPC",
        139 => "NetBIOS",
        143 => "IMAP",
        443 => "HTTPS",
        445 => "SMB",
        554 => "RTSP (Camera)",
        1433 => "SQL Server",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        8000 => "Hikvision SDK / App",
        8080 => "HTTP Alt / Proxy",
        8443 => "HTTPS Alt",
        37777 => "Dahua SDK",
        _ => "Service"
    };
}
