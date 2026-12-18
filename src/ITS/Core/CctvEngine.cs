using System.Net.Sockets;
using System.Text;

namespace ITS.Core;

public static class CctvEngine
{
    private static readonly int[] CctvProbePorts = [554, 80, 443, 8000, 37777, 8080, 34567, 3702, 5000, 9000];

    public static async Task<List<CctvDeviceInfo>> DiscoverCamerasOnSubnetAsync(
        string subnetPrefix,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        string prefix = subnetPrefix.Trim().TrimEnd('.');
        progress?.Report(L.T($"Fast Layer-2 ARP + CCTV port discovery on {prefix}.1-254...",
            $"កំពុងស្កេនរហ័សរក IP Camera / NVR ក្នុង {prefix}.1-254 (Port 554, 8000, 37777, ONVIF)..."));

        // Sweep L2 ARP first (< 1s) so we probe alive LAN devices immediately; fallback to full 1..254 if routed remote VLAN
        Dictionary<string, string> arpMap = await NetworkAdminEngine.SweepSubnetArpAsync(prefix, ct);
        List<string> candidateIps = arpMap.Count > 1
            ? arpMap.Keys.ToList()
            : Enumerable.Range(1, 254).Select(i => $"{prefix}.{i}").ToList();

        var found = new System.Collections.Concurrent.ConcurrentBag<CctvDeviceInfo>();
        using SemaphoreSlim sem = new(48);

        var tasks = candidateIps.Select(async ip =>
        {
            await sem.WaitAsync(ct);
            try
            {
                var portChecks = await Task.WhenAll(CctvProbePorts.Select(async port =>
                    (Port: port, Open: await NetworkAdminEngine.IsTcpOpenAsync(ip, port, 260, ct))));
                List<int> open = portChecks.Where(x => x.Open).Select(x => x.Port).ToList();

                string mac = arpMap.TryGetValue(ip, out var m) ? m : "-";
                string ouiVendor = NetworkAdminEngine.LookupVendorFromMac(mac);
                bool knownCameraVendor = ouiVendor.Contains("Hikvision", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Dahua", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Uniview", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Reolink", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Axis", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Ezviz", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Hanwha", StringComparison.OrdinalIgnoreCase) ||
                                         ouiVendor.Contains("Tiandy", StringComparison.OrdinalIgnoreCase);

                bool isCctvLike = open.Contains(554) || open.Contains(8000) || open.Contains(37777) ||
                                  open.Contains(34567) || open.Contains(3702) || open.Contains(9000) ||
                                  (knownCameraVendor && open.Count > 0);

                if (isCctvLike)
                {
                    string portGuess = GuessCctvBrandByPorts(open);
                    string hint = (ouiVendor != "Unknown" && !ouiVendor.StartsWith("Private", StringComparison.OrdinalIgnoreCase))
                        ? $"{ouiVendor} ({portGuess})"
                        : portGuess;

                    found.Add(new CctvDeviceInfo
                    {
                        IpAddress = ip,
                        MacAddress = mac,
                        VendorHint = hint,
                        OpenCctvPorts = string.Join(", ", open),
                        HasRtsp = open.Contains(554),
                        HasWeb = open.Contains(80) || open.Contains(8080) || open.Contains(443)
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

        return found
            .OrderBy(d => int.TryParse(d.IpAddress.Split('.').LastOrDefault(), out int oct) ? oct : 999)
            .ToList();
    }

    private static string GuessCctvBrandByPorts(List<int> open)
    {
        if (open.Contains(8000)) return "Hikvision / HiLook / Ezviz";
        if (open.Contains(37777)) return "Dahua / IMOU";
        if (open.Contains(34567)) return "Xiongmai / Generic NVR";
        if (open.Contains(9000)) return "Reolink IP Camera / NVR";
        if (open.Contains(5000)) return "Synology / Surveillance";
        if (open.Contains(554) && open.Contains(80)) return "IP Camera / NVR (RTSP+Web)";
        return "ONVIF / RTSP Device";
    }

    public static async Task<string> ProbeCameraPortsAndRtspAsync(string ip, int rtspPort = 554, CancellationToken ct = default)
    {
        StringBuilder sb = new();
        sb.AppendLine($"=== CCTV Camera / NVR Multi-Port Probe: {ip} ===");

        int[] ports = [rtspPort, 80, 443, 8000, 37777, 8080, 34567, 9000, 3702];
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
                9000 => "Reolink Baichuan",
                3702 => "ONVIF Discovery",
                8080 => "Alt HTTP / ONVIF",
                _ => p == rtspPort ? "RTSP Stream" : "Port"
            };
            sb.AppendLine($"  Port {p,-5} ({label,-20}): {(ok ? "OPEN  [OK]" : "Closed")}");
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
            string req = $"OPTIONS rtsp://{ip}:{rtspPort}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: ITS-CCTV-Probe/5.0\r\n\r\n";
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
                $"NVR Ch 2    : rtsp://{u}:<PASS>@{host}/Streaming/Channels/201\n" +
                $"HTTP Snap   : http://{ip.Trim()}/ISAPI/Streaming/channels/101/picture",
            "Dahua" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/cam/realmonitor?channel=1&subtype=0\n" +
                $"Sub Stream  : rtsp://{u}:<PASS>@{host}/cam/realmonitor?channel=1&subtype=1\n" +
                $"HTTP Snap   : http://{ip.Trim()}/cgi-bin/snapshot.cgi?channel=1",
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
                $"Main Stream : rtsp://{u}:<PASS>@{host}/axis-media/media.amp\n" +
                $"HTTP Snap   : http://{ip.Trim()}/axis-cgi/jpg/image.cgi",
            "Tiandy" =>
                $"Main Stream : rtsp://{u}:<PASS>@{host}/1/1\n" +
                $"Sub Stream  : rtsp://{u}:<PASS>@{host}/1/2",
            _ =>
                $"Generic 1   : rtsp://{u}:<PASS>@{host}/live/ch0\n" +
                $"Generic 2   : rtsp://{u}:<PASS>@{host}/h264\n" +
                $"ONVIF       : rtsp://{u}:<PASS>@{host}/onvif1"
        };
    }

    public static string GetBrandFieldReference(string brand) => brand switch
    {
        "Hikvision" =>
            "Default IP: 192.168.1.64 (DHCP on newer)  |  Ports: HTTP 80, HTTPS 443, SDK 8000, RTSP 554\n" +
            "Discovery / Reset Tool: Hikvision SADP Tool  |  Ezviz Verification Code = Password on sticker",
        "Dahua" =>
            "Default IP: 192.168.1.108  |  Ports: HTTP 80, TCP 37777, UDP 37778, RTSP 554\n" +
            "Discovery / Reset Tool: Dahua ConfigTool  |  IMOU Default RTSP Password = Safety Code on label",
        "Uniview" =>
            "Default IP: 192.168.1.13 (or DHCP)  |  Ports: HTTP 80, RTSP 554, ONVIF 80\n" +
            "Discovery / Reset Tool: UNV EZTools (Default pass on old firmware: 123456)",
        "TP-Link Tapo" =>
            "Default IP: DHCP  |  Ports: RTSP 554, ONVIF 2020\n" +
            "Note: Create Camera Account inside Tapo App -> Advanced Settings -> Camera Account (VIGI default IP: 192.168.0.60)",
        "Reolink" =>
            "Default IP: DHCP / 192.168.0.250  |  Ports: Baichuan 9000, HTTP 80, RTMP 1935, RTSP 554\n" +
            "Note: Enable RTSP/ONVIF under Network Settings -> Server Settings in Reolink Client",
        "Axis" =>
            "Default IP: DHCP / 192.168.0.90  |  Ports: HTTP 80, HTTPS 443, RTSP 554\n" +
            "Discovery Tool: AXIS IP Utility / AXIS Device Manager",
        "Tiandy" =>
            "Default IP: 192.168.1.2  |  Ports: HTTP 80, Data 3000, RTSP 554\n" +
            "Discovery Tool: Tiandy SearchConfig Tool",
        _ =>
            "ONVIF Discovery UDP Port: 3702  |  Standard RTSP: 554  |  Xiongmai (XMeye) TCP Port: 34567 (Default IP: 192.168.1.10)"
    };

    public static CctvStorageResult CalculateStorage(
        int cameras,
        string resolution,
        string codec,
        int fps,
        int days,
        int dutyPercent,
        string raidMode = "Single / JBOD",
        bool includeAudio = false)
    {
        double baseH264MbpsAt25 = resolution switch
        {
            "720p (1MP)" => 1.5,
            "1080p (2MP)" => 3.0,
            "2K (4MP)" => 4.5,
            "5MP" => 6.0,
            "4K (8MP)" => 10.0,
            "12MP" => 14.0,
            _ => 3.0
        };

        double codecFactor = codec switch
        {
            "H.265+" => 0.35,
            "H.265" => 0.55,
            _ => 1.0
        };

        double fpsFactor = Math.Clamp(fps, 1, 60) / 25.0;
        double audioMbps = includeAudio ? 0.064 : 0.0;
        double perCamMbps = Math.Round((baseH264MbpsAt25 * codecFactor * fpsFactor) + audioMbps, 2);
        double totalMbps = Math.Round(perCamMbps * Math.Max(1, cameras), 2);

        double nvrTarget = totalMbps * 1.25;
        int recNvrMbps = nvrTarget switch
        {
            <= 40 => 40,
            <= 80 => 80,
            <= 160 => 160,
            <= 256 => 256,
            <= 320 => 320,
            _ => 512
        };

        double activeRatio = Math.Clamp(dutyPercent, 5, 100) / 100.0;
        // 1 Mbps = 0.45 GB/hour -> * 24h = 10.8 GB/day (decimal GB/TB matching HDD manufacturer labels)
        double dailyGb = Math.Round(totalMbps * 10.8 * activeRatio, 1);
        double totalTb = Math.Round(dailyGb * Math.Max(1, days) / 1000.0, 2);

        // Actual binary TiB shown inside Linux-based Hikvision/Dahua NVR (1 TB = 0.9095 TiB)
        double formattedTiB = Math.Round(totalTb * 0.9095, 2);

        // Add ~10% filesystem overhead recommendation
        double recTb = totalTb * 1.1;

        (double raidMultiplier, string raidEn, string raidKh) = raidMode switch
        {
            "RAID 1" => (2.0, "RAID 1 Mirror (2x raw HDD needed, survives 1 disk fault)", "RAID 1 ចម្លងការពារ (ត្រូវការ HDD ទ្វេដង, ខូច ១ គ្រាប់មិនបាត់វីដេអូ)"),
            "RAID 5" => (1.34, "RAID 5 Parity (min 3-4 bays, +34% parity overhead, survives 1 disk fault)", "RAID 5 (យ៉ាងតិច 3-4 គ្រាប់, បម្រុង ~34%, ខូច ១ គ្រាប់មិនបាត់វីដេអូ)"),
            "RAID 6" => (1.5, "RAID 6 Dual-Parity (min 4 bays, +50% overhead, survives 2 disk faults)", "RAID 6 (យ៉ាងតិច 4 គ្រាប់, បម្រុង 50%, ខូច ២ គ្រាប់មិនបាត់វីដេអូ)"),
            "RAID 10" => (2.0, "RAID 10 Striped Mirror (min 4 bays, 2x raw HDD, high speed)", "RAID 10 (យ៉ាងតិច 4 គ្រាប់, ត្រូវការទំហំ 2 ដង, លឿននិងសុវត្ថិភាពខ្ពស់)"),
            _ => (1.0, "Standard NVR Single/JBOD (no parity redundancy)", "ធម្មតា Single/JBOD (ប្រើទំហំ HDD ពេញ 100%)")
        };

        double rawRaidTb = Math.Round(recTb * raidMultiplier, 2);

        string hdd = rawRaidTb switch
        {
            <= 1.0 => "1 TB Surveillance HDD (WD Purple / SkyHawk)",
            <= 2.0 => "2 TB Surveillance HDD",
            <= 4.0 => "4 TB Surveillance HDD (NVR shows ~3.63 TiB)",
            <= 6.0 => "6 TB Surveillance HDD (NVR shows ~5.45 TiB)",
            <= 8.0 => "8 TB Surveillance HDD (NVR shows ~7.27 TiB)",
            <= 10.0 => "10 TB Surveillance HDD (or 2x 6 TB)",
            <= 12.0 => "12 TB (or 2x 6 TB NVR Bays)",
            <= 16.0 => "16 TB (2x 8 TB NVR Bays)",
            <= 24.0 => "24 TB (3x 8 TB or 4x 6 TB Multi-Bay NVR)",
            _ => $"{Math.Ceiling(rawRaidTb / 8.0)}x 8 TB Surveillance HDDs (Multi-Bay NVR)"
        };

        return new CctvStorageResult
        {
            PerCameraMbps = perCamMbps,
            TotalBandwidthMbps = totalMbps,
            RecommendedNvrMbps = recNvrMbps,
            DailyGb = dailyGb,
            TotalStorageTb = totalTb,
            FormattedTiB = formattedTiB,
            RaidRawRequiredTb = rawRaidTb,
            RaidNoteEn = raidEn,
            RaidNoteKh = raidKh,
            RecommendedHdd = hdd
        };
    }

    /// <summary>
    /// IEC 62676-4 CCTV Optical Lens Focal Length, Horizontal FoV Angle, Scene Coverage Width, and DORI PPM Calculator.
    /// </summary>
    public static CctvLensDoriResult CalculateLensAndDori(
        string sensorSize,
        string resolution,
        double focalLengthMm,
        double targetDistanceM)
    {
        double f = Math.Clamp(focalLengthMm, 1.8, 120.0);
        double dist = Math.Clamp(targetDistanceM, 0.5, 500.0);

        (double sensorW, double sensorH) = sensorSize switch
        {
            "1/3\"" => (4.80, 2.70),
            "1/2.7\"" => (5.37, 3.02),
            "1/1.8\"" => (7.18, 4.04),
            _ => (5.14, 2.89) // 1/2.8" industry standard
        };

        int horizPixels = resolution switch
        {
            "720p (1MP)" => 1280,
            "1080p (2MP)" => 1920,
            "2K (4MP)" => 2560,
            "5MP" => 2880,
            "4K (8MP)" => 3840,
            "12MP" => 4000,
            _ => 1920
        };

        double hfovRad = 2.0 * Math.Atan(sensorW / (2.0 * f));
        double hfovDeg = Math.Round(hfovRad * (180.0 / Math.PI), 1);

        double sceneW = Math.Round(dist * (sensorW / f), 2);
        double sceneH = Math.Round(dist * (sensorH / f), 2);
        double ppm = sceneW > 0 ? Math.Round(horizPixels / sceneW, 0) : 0;

        // Max distances for IEC 62676-4 DORI thresholds: Detect=25, Observe=63, Recognize=125, Identify=250 PPM
        double factor = (horizPixels * f) / sensorW;
        double dDetect = Math.Round(factor / 25.0, 1);
        double dObserve = Math.Round(factor / 63.0, 1);
        double dRecognize = Math.Round(factor / 125.0, 1);
        double dIdentify = Math.Round(factor / 250.0, 1);

        string verdictEn;
        string verdictKh;
        bool goodDetail = ppm >= 125;

        if (ppm >= 250)
        {
            verdictEn = $"IDENTIFY ({ppm} PPM) — Crystal-clear unfamiliar face & license plate detail at {dist}m.";
            verdictKh = $"ច្បាស់កម្រិតខ្ពស់ IDENTIFY ({ppm} PPM) — មើលមុខមនុស្សប្លែក និងស្លាកលេខឡានច្បាស់ល្អនៅចម្ងាយ {dist}m។";
        }
        else if (ppm >= 125)
        {
            verdictEn = $"RECOGNIZE ({ppm} PPM) — Clear facial recognition & general counter/gate detail at {dist}m.";
            verdictKh = $"ច្បាស់ល្មម RECOGNIZE ({ppm} PPM) — ស្គាល់មុខមនុស្ស និងសកម្មភាពច្បាស់នៅចម្ងាយ {dist}m។";
        }
        else if (ppm >= 63)
        {
            verdictEn = $"OBSERVE ({ppm} PPM) — Good wide activity view, but faces/plates at {dist}m will look small (use >=6mm lens for plates).";
            verdictKh = $"មើលសកម្មភាពទូទៅ OBSERVE ({ppm} PPM) — ឃើញទូលាយល្អ តែមុខ/ស្លាកលេខនៅ {dist}m តូច (បើចង់ចាប់ស្លាកលេខ គួរប្រើ Lens 6mm-12mm)។";
        }
        else
        {
            verdictEn = $"DETECT ONLY ({ppm} PPM) — Too far for {f}mm lens! Upgrade to higher MP or longer telephoto lens (6mm/8mm/12mm).";
            verdictKh = $"ឆ្ងាយពេកសម្រាប់ Lens {f}mm ({ppm} PPM) — ឃើញត្រឹមមនុស្សដើរឆ្លងកាត់! គួរប្តូរទៅ Lens 6mm/8mm/12mm ឬ 4K។";
        }

        return new CctvLensDoriResult
        {
            FocalLengthMm = f,
            HorizontalFovDeg = hfovDeg,
            SceneWidthMeters = sceneW,
            SceneHeightMeters = sceneH,
            PixelsPerMeterAtTarget = ppm,
            DetectDistanceM = dDetect,
            ObserveDistanceM = dObserve,
            RecognizeDistanceM = dRecognize,
            IdentifyDistanceM = dIdentify,
            VerdictEn = verdictEn,
            VerdictKh = verdictKh,
            PassesRecognition = goodDetail
        };
    }

    /// <summary>
    /// DC 12V Central PSU Box Sizing, Copper Cable Night-IR Voltage Drop, and UPS Battery Backup Runtime Calculator.
    /// </summary>
    public static CctvDcPowerResult CalculateDcPowerAndUps(
        int cameras,
        double ampsPerCameraIrOn,
        double longestCableMeters,
        string wireGauge,
        int upsVa)
    {
        int cams = Math.Max(1, cameras);
        double amps = Math.Clamp(ampsPerCameraIrOn, 0.1, 5.0);
        double meters = Math.Clamp(longestCableMeters, 1.0, 500.0);
        int va = Math.Clamp(upsVa, 300, 10000);

        // Round-trip loop DC resistance in Ohms per meter of copper cable
        double loopOhmPerMeter = wireGauge switch
        {
            "Cat5e 1-Pair (24AWG)" => 0.168,
            "Cat6 2-Pair (23AWG x2)" => 0.066,
            "Power 2x0.5mm² (20AWG)" => 0.070,
            "Power 2x0.75mm² (18AWG)" => 0.046,
            "Power 2x1.0mm² (17AWG)" => 0.035,
            "Power 2x1.5mm² (16AWG)" => 0.023,
            _ => 0.046
        };

        double vDrop = Math.Round(amps * meters * loopOhmPerMeter, 2);
        double vAtCam = Math.Round(Math.Max(0.0, 12.0 - vDrop), 2);
        double dropPct = Math.Round((vDrop / 12.0) * 100.0, 1);

        // 12V CCTV cameras require >= 10.8V (max 10% drop) so Night IR LEDs don't cause reboots/video loss
        bool vOk = vAtCam >= 10.8;

        double totalAmps = Math.Round(cams * amps, 2);
        double neededWithSafety = totalAmps * 1.30; // 30% continuous-load headroom
        int recPsuAmps = neededWithSafety switch
        {
            <= 5 => 5,
            <= 10 => 10,
            <= 15 => 15,
            <= 20 => 20,
            <= 30 => 30,
            _ => (int)(Math.Ceiling(neededWithSafety / 20.0) * 20)
        };

        // Total AC Watts = (DC Camera Watts / 0.82 PSU efficiency) + ~18W NVR & HDD
        double camDcWatts = totalAmps * 12.0;
        double totalAcWatts = Math.Round((camDcWatts / 0.82) + 18.0, 1);

        // Practical usable battery energy in Wh for typical office UPS (e.g. 650VA ~ 65Wh, 1000VA ~ 110Wh, 1500VA ~ 165Wh)
        double usableBatteryWh = va * 0.11;
        int estMinutes = Math.Max(3, (int)Math.Round((usableBatteryWh / Math.Max(15.0, totalAcWatts)) * 60.0));

        return new CctvDcPowerResult
        {
            CameraCount = cams,
            TotalCurrentAmps = totalAmps,
            RecommendedPsuAmps = recPsuAmps,
            VoltageDropVolts = vDrop,
            VoltageAtCamera = vAtCam,
            DropPercent = dropPct,
            VoltageOk = vOk,
            EstimatedUpsMinutes = estMinutes,
            TotalSystemWatts = totalAcWatts
        };
    }
}
