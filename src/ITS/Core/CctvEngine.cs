using System.Net.Sockets;
using System.Text;

namespace ITS.Core;

public static class CctvEngine
{
    private static readonly int[] CctvProbePorts = [554, 80, 443, 8000, 37777, 8080, 34567, 3702, 5000];

    public static async Task<List<CctvDeviceInfo>> DiscoverCamerasOnSubnetAsync(
        string subnetPrefix,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        string prefix = subnetPrefix.Trim().TrimEnd('.');
        progress?.Report(L.T($"Scanning {prefix}.1-254 for IP Cameras / NVRs (RTSP 554, 8000, 37777, ONVIF)...",
            $"កំពុងស្កេនរក IP Camera / NVR ក្នុង {prefix}.1-254 (Port 554, 8000, 37777, ONVIF)..."));

        var found = new System.Collections.Concurrent.ConcurrentBag<CctvDeviceInfo>();
        using SemaphoreSlim sem = new(64);

        var tasks = Enumerable.Range(1, 254).Select(async i =>
        {
            await sem.WaitAsync(ct);
            string ip = $"{prefix}.{i}";
            try
            {
                List<int> open = [];
                foreach (int port in CctvProbePorts)
                {
                    if (await NetworkAdminEngine.IsTcpOpenAsync(ip, port, 280, ct))
                        open.Add(port);
                }

                // Only include likely cameras/NVRs (RTSP 554, Hikvision 8000, Dahua 37777, ONVIF 3702, XM 34567, or Web+RTSP)
                bool isCctvLike = open.Contains(554) || open.Contains(8000) || open.Contains(37777) ||
                                  open.Contains(34567) || open.Contains(3702);

                if (isCctvLike)
                {
                    found.Add(new CctvDeviceInfo
                    {
                        IpAddress = ip,
                        OpenCctvPorts = string.Join(", ", open),
                        HasRtsp = open.Contains(554),
                        HasWeb = open.Contains(80) || open.Contains(8080) || open.Contains(443),
                        VendorHint = GuessCctvBrandByPorts(open)
                    });
                }
            }
            catch { }
            finally
            {
                sem.Release();
            }
        });

        await Task.WhenAll(tasks);

        // Enrich with MAC vendor from ARP table
        var arp = await NetworkAdminEngine.GetArpTableAsync(ct);
        List<CctvDeviceInfo> finalList = [];
        foreach (var dev in found)
        {
            string mac = arp.TryGetValue(dev.IpAddress, out var m) ? m : "-";
            string ouiVendor = NetworkAdminEngine.LookupVendorFromMac(mac);
            string hint = ouiVendor != "Unknown" ? $"{ouiVendor} ({dev.VendorHint})" : dev.VendorHint;
            finalList.Add(new CctvDeviceInfo
            {
                IpAddress = dev.IpAddress,
                MacAddress = mac,
                VendorHint = hint,
                OpenCctvPorts = dev.OpenCctvPorts,
                HasRtsp = dev.HasRtsp,
                HasWeb = dev.HasWeb
            });
        }

        return finalList
            .OrderBy(d => int.TryParse(d.IpAddress.Split('.').LastOrDefault(), out int oct) ? oct : 999)
            .ToList();
    }

    private static string GuessCctvBrandByPorts(List<int> open)
    {
        if (open.Contains(8000)) return "Hikvision / HiLook / Ezviz";
        if (open.Contains(37777)) return "Dahua / IMOU";
        if (open.Contains(34567)) return "Xiongmai / Generic NVR";
        if (open.Contains(5000)) return "Synology / Surveillance";
        if (open.Contains(554) && open.Contains(80)) return "IP Camera / NVR (RTSP+Web)";
        return "ONVIF / RTSP Device";
    }

    public static async Task<string> ProbeCameraPortsAndRtspAsync(string ip, int rtspPort = 554, CancellationToken ct = default)
    {
        StringBuilder sb = new();
        sb.AppendLine($"=== CCTV Camera / NVR Probe: {ip} ===");

        int[] ports = [rtspPort, 80, 443, 8000, 37777, 8080, 34567, 3702];
        foreach (int p in ports.Distinct())
        {
            bool ok = await NetworkAdminEngine.IsTcpOpenAsync(ip, p, 900, ct);
            string label = p switch
            {
                80 => "HTTP Web UI",
                443 => "HTTPS Web UI",
                8000 => "Hikvision SDK",
                37777 => "Dahua Private TCP",
                34567 => "Xiongmai NVR Media",
                3702 => "ONVIF Discovery",
                8080 => "Alt HTTP",
                _ => p == rtspPort ? "RTSP Stream" : "Port"
            };
            sb.AppendLine($"  Port {p,-5} ({label,-20}): {(ok ? "OPEN" : "Closed")}");
        }

        sb.AppendLine();
        sb.AppendLine($"RTSP OPTIONS Handshake Test (rtsp://{ip}:{rtspPort}/):");
        try
        {
            using TcpClient tcp = new();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(2000);
            await tcp.ConnectAsync(ip, rtspPort, cts.Token);
            using var stream = tcp.GetStream();
            string req = $"OPTIONS rtsp://{ip}:{rtspPort}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: ITS-CCTV-Probe/3.0\r\n\r\n";
            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
            await stream.WriteAsync(reqBytes, cts.Token);

            byte[] buf = new byte[1024];
            int n = await stream.ReadAsync(buf, cts.Token);
            string resp = n > 0 ? Encoding.ASCII.GetString(buf, 0, n).Trim() : "(No RTSP header returned)";
            sb.AppendLine(resp);
        }
        catch (Exception ex)
        {
            sb.AppendLine($"  RTSP handshake failed: {ex.Message}");
        }

        return sb.ToString();
    }

    public static string GenerateRtspUrls(string brand, string ip, int port, string user)
    {
        string u = string.IsNullOrWhiteSpace(user) ? "admin" : user.Trim();
        string host = $"{ip.Trim()}:{port}";
        return brand switch
        {
            "Hikvision" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/Streaming/Channels/101\n" +
                $"Sub Stream  : rtsp://{u}:<PASS>@{host}/Streaming/Channels/102\n" +
                $"NVR Ch 2    : rtsp://{u}:<PASS>@{host}/Streaming/Channels/201",
            "Dahua" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/cam/realmonitor?channel=1&subtype=0\n" +
                $"Sub Stream  : rtsp://{u}:<PASS>@{host}/cam/realmonitor?channel=1&subtype=1",
            "Uniview" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/unicast/c1/s0/live\n" +
                $"Sub Stream  : rtsp://{u}:<PASS>@{host}/unicast/c1/s1/live",
            "TP-Link Tapo" =>
                $"High (HD)   : rtsp://{u}:<PASS>@{host}/stream1\n" +
                $"Low (SD)    : rtsp://{u}:<PASS>@{host}/stream2",
            "Reolink" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/h264Preview_01_main\n" +
                $"Sub Stream  : rtsp://{u}:<PASS>@{host}/h264Preview_01_sub",
            "Axis" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/axis-media/media.amp",
            _ =>
                $"Generic 1   : rtsp://{u}:<PASS>@{host}/live/ch0\n" +
                $"Generic 2   : rtsp://{u}:<PASS>@{host}/h264\n" +
                $"ONVIF       : rtsp://{u}:<PASS>@{host}/onvif1"
        };
    }

    public static CctvStorageResult CalculateStorage(
        int cameras,
        string resolution,
        string codec,
        int fps,
        int days,
        int dutyPercent)
    {
        // Typical practical bitrate in Mbps at 25fps H.264 baseline
        double baseH264MbpsAt25 = resolution switch
        {
            "720p (1MP)" => 1.5,
            "1080p (2MP)" => 3.0,
            "2K (4MP)" => 4.5,
            "5MP" => 6.0,
            "4K (8MP)" => 10.0,
            _ => 3.0
        };

        double codecFactor = codec switch
        {
            "H.265+" => 0.35,
            "H.265" => 0.55,
            _ => 1.0 // H.264
        };

        double fpsFactor = Math.Clamp(fps, 1, 60) / 25.0;
        double perCamMbps = Math.Round(baseH264MbpsAt25 * codecFactor * fpsFactor, 2);
        double totalMbps = Math.Round(perCamMbps * Math.Max(1, cameras), 2);

        double activeRatio = Math.Clamp(dutyPercent, 5, 100) / 100.0;
        // 1 Mbps = 0.45 GB/hour -> * 24h = 10.8 GB/day (decimal GB/TB matching HDD manufacturer labels)
        double dailyGb = Math.Round(totalMbps * 10.8 * activeRatio, 1);
        double totalTb = Math.Round(dailyGb * Math.Max(1, days) / 1000.0, 2);

        // Add ~10% filesystem overhead recommendation
        double recTb = totalTb * 1.1;
        string hdd = recTb switch
        {
            <= 1.0 => "1 TB Surveillance HDD (WD Purple / SkyHawk)",
            <= 2.0 => "2 TB Surveillance HDD",
            <= 4.0 => "4 TB Surveillance HDD",
            <= 6.0 => "6 TB Surveillance HDD",
            <= 8.0 => "8 TB Surveillance HDD",
            <= 12.0 => "12 TB (or 2x 6 TB NVR Bays)",
            <= 16.0 => "16 TB (or 2x 8 TB NVR Bays)",
            _ => $"{Math.Ceiling(recTb / 8.0)}x 8 TB Surveillance HDDs (RAID / Multi-Bay NVR)"
        };

        return new CctvStorageResult
        {
            PerCameraMbps = perCamMbps,
            TotalBandwidthMbps = totalMbps,
            DailyGb = dailyGb,
            TotalStorageTb = totalTb,
            RecommendedHdd = hdd
        };
    }
}
