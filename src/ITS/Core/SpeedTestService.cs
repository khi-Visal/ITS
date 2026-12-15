using System.Diagnostics;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text.Json;

namespace ITS.Core;

public static class SpeedTestService
{
    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        MaxConnectionsPerServer = 8
    })
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    public static async Task<SpeedTestResult> RunAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        try
        {
            // 1. Ping latency & jitter (ICMP first; keep-alive HTTP RTT fallback if ICMP is firewalled)
            progress?.Report(L.T("Measuring latency & jitter...", "កំពុងវាស់ Ping Latency & Jitter..."));
            List<double> rtts = [];
            using (Ping ping = new())
            {
                for (int i = 0; i < 4; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var rep = await ping.SendPingAsync("1.1.1.1", 1000);
                        if (rep.Status == IPStatus.Success)
                            rtts.Add(rep.RoundtripTime);
                    }
                    catch { }
                }
            }

            if (rtts.Count == 0)
            {
                // Warm up TLS connection once, then measure 4 keep-alive HTTP RTTs
                try
                {
                    using var warm = await Http.GetAsync("https://speed.cloudflare.com/__down?bytes=0", ct);
                }
                catch { }

                for (int i = 0; i < 4; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        Stopwatch sw = Stopwatch.StartNew();
                        using HttpResponseMessage r = await Http.GetAsync("https://speed.cloudflare.com/__down?bytes=0", ct);
                        sw.Stop();
                        if (r.IsSuccessStatusCode)
                            rtts.Add(sw.Elapsed.TotalMilliseconds);
                    }
                    catch { }
                }
            }

            if (rtts.Count == 0)
            {
                return new SpeedTestResult
                {
                    Success = false,
                    Error = L.T("No internet response (both ICMP and HTTPS probes failed).", "មិនអាចភ្ជាប់អ៊ីនធឺណិតបានទេ (Ping និង HTTPS បរាជ័យ)។")
                };
            }

            double avgPing = Math.Round(rtts.Average(), 1);
            double jitter = rtts.Count > 1
                ? Math.Round(rtts.Zip(rtts.Skip(1), (a, b) => Math.Abs(a - b)).Average(), 1)
                : 0;

            // 2. Public IP & ISP lookup
            progress?.Report(L.T("Checking Public IP & ISP...", "កំពុងពិនិត្យ Public IP និងក្រុមហ៊ុនអ៊ីនធឺណិត (ISP)..."));
            string pubIp = "-", isp = "-", loc = "-";
            try
            {
                using var ipCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                ipCts.CancelAfter(4000);
                string json = await Http.GetStringAsync("https://ipinfo.io/json", ipCts.Token);
                using JsonDocument doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                pubIp = root.TryGetProperty("ip", out var p) ? (p.GetString() ?? "-") : "-";
                isp = root.TryGetProperty("org", out var o) ? (o.GetString() ?? "-") : "-";
                string city = root.TryGetProperty("city", out var c) ? (c.GetString() ?? "") : "";
                string country = root.TryGetProperty("country", out var co) ? (co.GetString() ?? "") : "";
                loc = string.Join(", ", new[] { city, country }.Where(s => !string.IsNullOrWhiteSpace(s)));
            }
            catch { }

            // 3. Steady-State Download Speed (streams up to ~6.5s, skipping first 1.5s ISP burst/slow-start)
            progress?.Report(L.T("Testing Download Speed (steady-state 6s)...", "កំពុងវាស់ល្បឿន Download (6 វិនាទី)..."));
            double downMbps = await MeasureSteadyDownloadMbpsAsync(progress, ct);
            if (downMbps <= 0)
            {
                return new SpeedTestResult
                {
                    Success = false,
                    PingMs = avgPing,
                    JitterMs = jitter,
                    PublicIp = pubIp,
                    Isp = isp,
                    Location = string.IsNullOrWhiteSpace(loc) ? "-" : loc,
                    Error = L.T("Download stream timed out or was blocked.", "ការទាញយកទិន្នន័យតេស្តត្រូវបានកាត់ផ្តាច់ ឬរាំងខ្ទប់។")
                };
            }

            // 4. Steady-State Upload Speed (warm-up + adaptive chunk upload over ~5.5s)
            progress?.Report(L.T("Testing Upload Speed (steady-state 5s)...", "កំពុងវាស់ល្បឿន Upload (5 វិនាទី)..."));
            double upMbps = await MeasureSteadyUploadMbpsAsync(progress, ct);

            return new SpeedTestResult
            {
                Success = true,
                PingMs = avgPing,
                JitterMs = jitter,
                DownloadMbps = downMbps,
                UploadMbps = upMbps,
                PublicIp = pubIp,
                Isp = isp,
                Location = string.IsNullOrWhiteSpace(loc) ? "-" : loc
            };
        }
        catch (Exception ex)
        {
            return new SpeedTestResult
            {
                Success = false,
                Error = ex.Message
            };
        }
    }

    private static async Task<double> MeasureSteadyDownloadMbpsAsync(IProgress<string>? progress, CancellationToken ct)
    {
        const double totalDurationSec = 6.5;
        const double warmupCutoffSec = 1.5;

        Stopwatch sw = Stopwatch.StartNew();
        long totalBytes = 0;
        long steadyBytes = 0;
        double steadyStartSec = -1;
        byte[] buffer = new byte[65536];

        using CancellationTokenSource dlCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        dlCts.CancelAfter(TimeSpan.FromSeconds(14));

        while (sw.Elapsed.TotalSeconds < totalDurationSec && !dlCts.IsCancellationRequested)
        {
            using HttpResponseMessage resp = await Http.GetAsync(
                "https://speed.cloudflare.com/__down?bytes=50000000",
                HttpCompletionOption.ResponseHeadersRead,
                dlCts.Token);

            resp.EnsureSuccessStatusCode();
            await using var stream = await resp.Content.ReadAsStreamAsync(dlCts.Token);

            while (sw.Elapsed.TotalSeconds < totalDurationSec)
            {
                int read = await stream.ReadAsync(buffer, dlCts.Token);
                if (read <= 0) break;

                totalBytes += read;
                double elapsed = sw.Elapsed.TotalSeconds;
                if (elapsed >= warmupCutoffSec)
                {
                    if (steadyStartSec < 0) steadyStartSec = elapsed;
                    steadyBytes += read;

                    double steadyElapsed = elapsed - steadyStartSec;
                    if (steadyElapsed >= 0.5)
                    {
                        double liveMbps = Math.Round((steadyBytes * 8.0 / 1_000_000.0) / steadyElapsed, 1);
                        progress?.Report(L.T($"Downloading... ~{liveMbps} Mbps", $"កំពុងវាស់ Download... ~{liveMbps} Mbps"));
                    }
                }
            }
        }

        double totalSec = sw.Elapsed.TotalSeconds;
        if (steadyStartSec >= 0 && steadyBytes > 512_000 && (totalSec - steadyStartSec) >= 1.5)
        {
            return Math.Round((steadyBytes * 8.0 / 1_000_000.0) / (totalSec - steadyStartSec), 2);
        }

        return totalSec > 0 ? Math.Round((totalBytes * 8.0 / 1_000_000.0) / totalSec, 2) : 0;
    }

    private static async Task<double> MeasureSteadyUploadMbpsAsync(IProgress<string>? progress, CancellationToken ct)
    {
        // Step A: Warm-up probe (2 MB) to skip initial ISP burst and pick adaptive chunk size
        byte[] warmPayload = new byte[2_000_000];
        Random.Shared.NextBytes(warmPayload);

        Stopwatch swWarm = Stopwatch.StartNew();
        using (ByteArrayContent warmContent = new(warmPayload))
        using (HttpResponseMessage rWarm = await Http.PostAsync("https://speed.cloudflare.com/__up", warmContent, ct))
        {
            rWarm.EnsureSuccessStatusCode();
        }
        swWarm.Stop();
        double warmMbps = swWarm.Elapsed.TotalSeconds > 0
            ? (warmPayload.Length * 8.0 / 1_000_000.0) / swWarm.Elapsed.TotalSeconds
            : 10;

        // Choose chunk size so each POST takes ~0.7–1.5s (accurate HTTP ACK timing without TCP send-buffer skew)
        int chunkSize = warmMbps switch
        {
            >= 120 => 12_000_000,
            >= 40 => 6_000_000,
            >= 10 => 2_500_000,
            _ => 800_000
        };

        byte[] chunk = new byte[chunkSize];
        Random.Shared.NextBytes(chunk);

        Stopwatch sw = Stopwatch.StartNew();
        long ackedBytes = 0;
        const double targetUploadSec = 5.0;

        while (sw.Elapsed.TotalSeconds < targetUploadSec || ackedBytes == 0)
        {
            ct.ThrowIfCancellationRequested();
            using ByteArrayContent content = new(chunk);
            using HttpResponseMessage resp = await Http.PostAsync("https://speed.cloudflare.com/__up", content, ct);
            if (!resp.IsSuccessStatusCode) break;

            ackedBytes += chunkSize;
            double liveMbps = Math.Round((ackedBytes * 8.0 / 1_000_000.0) / sw.Elapsed.TotalSeconds, 1);
            progress?.Report(L.T($"Uploading... ~{liveMbps} Mbps", $"កំពុងវាស់ Upload... ~{liveMbps} Mbps"));

            if (sw.Elapsed.TotalSeconds >= targetUploadSec) break;
        }

        sw.Stop();
        if (ackedBytes == 0 || sw.Elapsed.TotalSeconds <= 0)
            return Math.Round(warmMbps, 2);

        return Math.Round((ackedBytes * 8.0 / 1_000_000.0) / sw.Elapsed.TotalSeconds, 2);
    }
}
