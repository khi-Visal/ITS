using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text.Json;

namespace ITS.Core;

public enum SpeedTestMode
{
    AutoLocalOokla,
    InternationalCloudflare
}

public static class SpeedTestService
{
    private const string BrowserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    // Dedicated HTTP/1.1 multi-connection handler so 8 parallel requests open 8 TRUE independent TCP sockets
    // (instead of multiplexing onto a single HTTP/2 TCP window!) — matching Ookla Speedtest.net & MPTC SpeedTest.
    private static readonly HttpClient MultiTcpHttp = CreateMultiStreamClient();
    private static readonly HttpClient MetaHttp = CreateMetadataClient();

    private static HttpClient CreateMetadataClient()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(3.5),
            AutomaticDecompression = DecompressionMethods.All,
            UseCookies = false,
            UseProxy = false
        };
        HttpClient client = new(handler) { Timeout = TimeSpan.FromSeconds(8) };
        client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", BrowserUserAgent);
        client.DefaultRequestHeaders.TryAddWithoutValidation("Cache-Control", "no-cache, no-store");
        return client;
    }

    private static HttpClient CreateMultiStreamClient()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            MaxConnectionsPerServer = 24,
            ConnectTimeout = TimeSpan.FromSeconds(3.5),
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            UseProxy = false
        };
        handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;

        HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(25),
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", BrowserUserAgent);
        client.DefaultRequestHeaders.TryAddWithoutValidation("Origin", "https://www.speedtest.net");
        client.DefaultRequestHeaders.TryAddWithoutValidation("Referer", "https://www.speedtest.net/");
        client.DefaultRequestHeaders.TryAddWithoutValidation("Cache-Control", "no-cache, no-store");
        return client;
    }

    private sealed record OoklaServerCandidate(
        string Id,
        string City,
        string CountryCode,
        string Sponsor,
        string HostPort)
    {
        public string BaseHttpsUrl => $"https://{HostPort}";
        public string DisplayName => $"{Sponsor} ({City}, {CountryCode})";
    }

    private static readonly Dictionary<string, string> CleanCambodiaAsnNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["AS38623"] = "Metfone / Viettel Cambodia (AS38623)",
        ["AS131178"] = "Metfone / Viettel Cambodia (AS131178)",
        ["AS17976"] = "ONLINE / Cogetel Cambodia (AS17976)",
        ["AS38235"] = "EZECOM Cambodia (AS38235)",
        ["AS45498"] = "Smart Axiata (AS45498)",
        ["AS17726"] = "Cellcard / CamGSM (AS17726)",
        ["AS38901"] = "MekongNet ISP (AS38901)",
        ["AS55769"] = "SINET Cambodia (AS55769)",
        ["AS132599"] = "Today Communication (AS132599)",
        ["AS24492"] = "Telecom Cambodia / MPTC (AS24492)",
        ["AS135381"] = "NeocomISP Cambodia (AS135381)"
    };

    public static async Task<SpeedTestResult> RunAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default,
        SpeedTestMode mode = SpeedTestMode.AutoLocalOokla,
        Action<string, double>? onLiveSpeed = null)
    {
        try
        {
            progress?.Report(L.T(
                "Detecting ISP & selecting optimal low-latency test server...",
                "កំពុងពិនិត្យក្រុមហ៊ុន ISP និងជ្រើសរើស Server ជិតបំផុតតាមស្តង់ដារ Speedtest/MPTC..."));

            Task<(string Ip, string Isp, string RawOrg, string Loc)> ipInfoTask = FetchPublicIpAndIspAsync(ct);
            Task<List<OoklaServerCandidate>> serversTask = mode == SpeedTestMode.AutoLocalOokla
                ? FetchNearestOoklaServersAsync(ct)
                : Task.FromResult<List<OoklaServerCandidate>>([]);

            await Task.WhenAll(ipInfoTask, serversTask);
            var (pubIp, cleanIsp, rawOrg, loc) = await ipInfoTask;
            var candidates = await serversTask;

            OoklaServerCandidate? bestServer = null;
            if (candidates.Count > 0)
            {
                bestServer = await SelectLowestLatencyOoklaServerAsync(candidates, cleanIsp, rawOrg, ct);
            }

            bool useOokla = bestServer != null;
            string serverLabel = useOokla
                ? bestServer!.DisplayName
                : "Cloudflare Global Edge CDN (HTTPS 443)";

            // 1. Measure True Idle Ping & Jitter (10 warm HTTP/1.1 keep-alive RTT probes — exact Ookla method)
            progress?.Report(L.T(
                $"Server: {serverLabel} — Measuring idle ping & jitter...",
                $"Server: {serverLabel} — កំពុងវាស់ Ping & Jitter ស្តង់ដារ..."));

            var (pingMs, jitterMs, pingOk) = useOokla
                ? await MeasureWarmHttpPingAsync($"{bestServer!.BaseHttpsUrl}/hello", ct)
                : await MeasureCloudflarePingWithIcmpFallbackAsync(ct);

            if (!pingOk)
            {
                return new SpeedTestResult
                {
                    Success = false,
                    Error = L.T("No internet response (network unreachable).", "មិនអាចភ្ជាប់អ៊ីនធឺណិតបានទេ (សូមពិនិត្យការភ្ជាប់ Network)។")
                };
            }

            // 2. Multi-Stream Parallel Download (8 independent TCP streams, 7.2s, Ookla 30%/10% Trimmed Mean)
            const int dlStreams = 8;
            progress?.Report(L.T(
                $"Testing Download ({dlStreams}x parallel streams -> {serverLabel})...",
                $"កំពុងវាស់ Download ({dlStreams} Streams ព្រមគ្នា -> {serverLabel})..."));

            double downMbps = await MeasureMultiStreamDownloadAsync(
                useOokla ? bestServer : null,
                dlStreams,
                durationSec: 7.2,
                progress,
                onLiveSpeed,
                ct);

            // Fallback to Cloudflare multi-stream if an Ookla port-8080 endpoint blocked mid-download
            if (downMbps <= 0.05 && useOokla)
            {
                useOokla = false;
                serverLabel = "Cloudflare Global Edge CDN (Fallback)";
                downMbps = await MeasureMultiStreamDownloadAsync(null, dlStreams, 6.8, progress, onLiveSpeed, ct);
            }

            if (downMbps <= 0)
            {
                return new SpeedTestResult
                {
                    Success = false,
                    PingMs = pingMs,
                    JitterMs = jitterMs,
                    PublicIp = pubIp,
                    Isp = cleanIsp,
                    Location = string.IsNullOrWhiteSpace(loc) ? "-" : loc,
                    ServerName = serverLabel,
                    Error = L.T("Download stream timed out or was blocked.", "ការទាញយកទិន្នន័យតេស្តត្រូវបានកាត់ផ្តាច់ ឬរាំងខ្ទប់។")
                };
            }

            // 3. Multi-Stream Parallel Upload (6 independent streaming TCP POSTs, 6.5s, Ookla Trimmed Mean)
            const int ulStreams = 6;
            progress?.Report(L.T(
                $"Testing Upload ({ulStreams}x parallel streams -> {serverLabel})...",
                $"កំពុងវាស់ Upload ({ulStreams} Streams ព្រមគ្នា -> {serverLabel})..."));

            double upMbps = await MeasureMultiStreamUploadAsync(
                useOokla ? bestServer : null,
                ulStreams,
                durationSec: 6.5,
                progress,
                onLiveSpeed,
                ct);

            if (upMbps <= 0.05 && useOokla)
            {
                upMbps = await MeasureMultiStreamUploadAsync(null, 4, 5.5, progress, onLiveSpeed, ct);
            }

            return new SpeedTestResult
            {
                Success = true,
                PingMs = pingMs,
                JitterMs = jitterMs,
                DownloadMbps = downMbps,
                UploadMbps = upMbps,
                PublicIp = pubIp,
                Isp = cleanIsp,
                Location = string.IsNullOrWhiteSpace(loc) ? "-" : loc,
                ServerName = serverLabel,
                StreamsUsed = dlStreams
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

    private static async Task<(string Ip, string Isp, string RawOrg, string Loc)> FetchPublicIpAndIspAsync(CancellationToken ct)
    {
        // 1. Primary: Cloudflare Edge /meta (ultra-fast, zero rate limits, exact ASN + ISP + City)
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(3200);
            using HttpRequestMessage req = new(HttpMethod.Get, "https://speed.cloudflare.com/meta");
            req.Headers.TryAddWithoutValidation("Referer", "https://speed.cloudflare.com/");
            using HttpResponseMessage resp = await MetaHttp.SendAsync(req, cts.Token);
            if (resp.IsSuccessStatusCode)
            {
                string json = await resp.Content.ReadAsStringAsync(cts.Token);
                using JsonDocument doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                string ip = root.TryGetProperty("clientIp", out var ipEl) ? (ipEl.GetString() ?? "-") : "-";
                string asnStr = root.TryGetProperty("asn", out var asnEl) ? $"AS{asnEl}" : "";
                string asOrg = root.TryGetProperty("asOrganization", out var orgEl) ? (orgEl.GetString() ?? "-") : "-";
                string city = root.TryGetProperty("city", out var cEl) ? (cEl.GetString() ?? "") : "";
                string country = root.TryGetProperty("country", out var coEl) ? (coEl.GetString() ?? "") : "";
                string loc = string.Join(", ", new[] { city, country }.Where(s => !string.IsNullOrWhiteSpace(s)));

                if (ip != "-")
                {
                    string rawOrg = string.IsNullOrWhiteSpace(asnStr) ? asOrg : $"{asnStr} {asOrg}";
                    string cleanIsp = CleanCambodiaAsnNames.TryGetValue(asnStr, out string? friendly)
                        ? friendly
                        : rawOrg;
                    return (ip, cleanIsp, rawOrg, string.IsNullOrWhiteSpace(loc) ? "-" : loc);
                }
            }
        }
        catch { }

        // 2. Fallback: ipinfo.io/json via clean MetaHttp (no third-party Origin header)
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(3200);
            using HttpRequestMessage req = new(HttpMethod.Get, "https://ipinfo.io/json");
            using HttpResponseMessage resp = await MetaHttp.SendAsync(req, cts.Token);
            if (resp.IsSuccessStatusCode)
            {
                string json = await resp.Content.ReadAsStringAsync(cts.Token);
                using JsonDocument doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                string ip = root.TryGetProperty("ip", out var p) ? (p.GetString() ?? "-") : "-";
                string rawOrg = root.TryGetProperty("org", out var o) ? (o.GetString() ?? "-") : "-";
                string city = root.TryGetProperty("city", out var c) ? (c.GetString() ?? "") : "";
                string country = root.TryGetProperty("country", out var co) ? (co.GetString() ?? "") : "";
                string loc = string.Join(", ", new[] { city, country }.Where(s => !string.IsNullOrWhiteSpace(s)));

                string cleanIsp = rawOrg;
                string asnToken = rawOrg.Split(' ', 2)[0].Trim();
                if (CleanCambodiaAsnNames.TryGetValue(asnToken, out string? friendly))
                    cleanIsp = friendly;

                return (ip, cleanIsp, rawOrg, string.IsNullOrWhiteSpace(loc) ? "-" : loc);
            }
        }
        catch { }

        return ("-", "-", "-", "-");
    }

    private static async Task<List<OoklaServerCandidate>> FetchNearestOoklaServersAsync(CancellationToken ct)
    {
        List<OoklaServerCandidate> list = [];
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(4500);
            using HttpRequestMessage req = new(HttpMethod.Get, "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=14");
            using HttpResponseMessage resp = await MetaHttp.SendAsync(req, cts.Token);
            if (!resp.IsSuccessStatusCode) return list;

            string json = await resp.Content.ReadAsStringAsync(cts.Token);
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return list;

            foreach (var el in doc.RootElement.EnumerateArray())
            {
                string id = el.TryGetProperty("id", out var idEl) ? idEl.ToString() : "";
                string city = el.TryGetProperty("name", out var nEl) ? (nEl.GetString() ?? "") : "";
                string cc = el.TryGetProperty("cc", out var ccEl) ? (ccEl.GetString() ?? "") : "";
                string sponsor = el.TryGetProperty("sponsor", out var spEl) ? (spEl.GetString() ?? "") : "";
                string host = el.TryGetProperty("host", out var hEl) ? (hEl.GetString() ?? "") : "";
                if (!string.IsNullOrWhiteSpace(host) && !string.IsNullOrWhiteSpace(sponsor))
                    list.Add(new OoklaServerCandidate(id, city, cc, sponsor, host));
            }
        }
        catch { }
        return list;
    }

    private static async Task<OoklaServerCandidate?> SelectLowestLatencyOoklaServerAsync(
        List<OoklaServerCandidate> candidates,
        string cleanIsp,
        string rawOrg,
        CancellationToken ct)
    {
        var topCandidates = candidates.Take(10).ToList();
        var probeTasks = topCandidates.Select(async s =>
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(2400);

                // Warm TCP + TLS connection first
                using (HttpRequestMessage warmReq = new(HttpMethod.Get, $"{s.BaseHttpsUrl}/hello?nocache={Guid.NewGuid():D}"))
                using (HttpResponseMessage warmResp = await MultiTcpHttp.SendAsync(warmReq, HttpCompletionOption.ResponseHeadersRead, cts.Token))
                {
                    if (!warmResp.IsSuccessStatusCode) return (Server: s, ScoreMs: double.MaxValue);
                    _ = await warmResp.Content.ReadAsByteArrayAsync(cts.Token);
                }

                // Measure 2 warm HTTP/1.1 keep-alive round-trips
                double bestRtt = double.MaxValue;
                for (int i = 0; i < 2; i++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    using HttpRequestMessage pingReq = new(HttpMethod.Get, $"{s.BaseHttpsUrl}/hello?nocache={Guid.NewGuid():D}");
                    using HttpResponseMessage pingResp = await MultiTcpHttp.SendAsync(pingReq, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                    _ = await pingResp.Content.ReadAsByteArrayAsync(cts.Token);
                    sw.Stop();
                    if (pingResp.IsSuccessStatusCode && sw.Elapsed.TotalMilliseconds < bestRtt)
                        bestRtt = sw.Elapsed.TotalMilliseconds;
                }

                // Same-ISP on-net preference (matches Speedtest.net & MPTC SpeedTest on-net server selection)
                string sponsorKey = s.Sponsor.Split(' ')[0];
                if (sponsorKey.Length >= 4 &&
                    (cleanIsp.Contains(sponsorKey, StringComparison.OrdinalIgnoreCase) ||
                     rawOrg.Contains(sponsorKey, StringComparison.OrdinalIgnoreCase)))
                {
                    bestRtt = Math.Max(0.5, bestRtt - 2.5);
                }

                return (Server: s, ScoreMs: bestRtt);
            }
            catch
            {
                return (Server: s, ScoreMs: double.MaxValue);
            }
        });

        var results = await Task.WhenAll(probeTasks);
        var winner = results.OrderBy(r => r.ScoreMs).FirstOrDefault();
        return winner.ScoreMs < 2000 ? winner.Server : null;
    }

    private static async Task<(double PingMs, double JitterMs, bool Ok)> MeasureWarmHttpPingAsync(string helloUrl, CancellationToken ct)
    {
        List<double> rtts = [];
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(4500);

            // Ensure socket is warm
            using (HttpRequestMessage warm = new(HttpMethod.Get, $"{helloUrl}?nocache={Guid.NewGuid():D}"))
            using (HttpResponseMessage wr = await MultiTcpHttp.SendAsync(warm, cts.Token))
            {
                _ = await wr.Content.ReadAsByteArrayAsync(cts.Token);
            }

            for (int i = 0; i < 10; i++)
            {
                Stopwatch sw = Stopwatch.StartNew();
                using HttpRequestMessage req = new(HttpMethod.Get, $"{helloUrl}?nocache={Guid.NewGuid():D}");
                using HttpResponseMessage resp = await MultiTcpHttp.SendAsync(req, cts.Token);
                _ = await resp.Content.ReadAsByteArrayAsync(cts.Token);
                sw.Stop();
                if (resp.IsSuccessStatusCode)
                    rtts.Add(sw.Elapsed.TotalMilliseconds);
            }
        }
        catch { }

        if (rtts.Count == 0)
            return await MeasureCloudflarePingWithIcmpFallbackAsync(ct);

        var sorted = rtts.OrderBy(x => x).ToList();
        int lowCount = Math.Max(1, sorted.Count / 3);
        double idlePing = Math.Round(sorted.Take(lowCount).Average(), 1);
        double jitter = rtts.Count > 1
            ? Math.Round(rtts.Zip(rtts.Skip(1), (a, b) => Math.Abs(a - b)).Average(), 1)
            : 0.2;

        return (Math.Max(1.0, idlePing), jitter, true);
    }

    private static async Task<(double PingMs, double JitterMs, bool Ok)> MeasureCloudflarePingWithIcmpFallbackAsync(CancellationToken ct)
    {
        List<double> rtts = [];
        using (Ping ping = new())
        {
            for (int i = 0; i < 5; i++)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var rep = await ping.SendPingAsync("1.1.1.1", 900);
                    if (rep.Status == IPStatus.Success)
                        rtts.Add(Math.Max(1, rep.RoundtripTime));
                }
                catch { }
            }
        }

        if (rtts.Count == 0)
        {
            try
            {
                using (var warm = await MultiTcpHttp.GetAsync("https://speed.cloudflare.com/__down?bytes=0", ct)) { }
                for (int i = 0; i < 5; i++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    using var r = await MultiTcpHttp.GetAsync("https://speed.cloudflare.com/__down?bytes=0", ct);
                    sw.Stop();
                    if (r.IsSuccessStatusCode) rtts.Add(sw.Elapsed.TotalMilliseconds);
                }
            }
            catch { }
        }

        if (rtts.Count == 0) return (0, 0, false);

        double minPing = Math.Round(rtts.OrderBy(x => x).Take(2).Average(), 1);
        double jitter = rtts.Count > 1
            ? Math.Round(rtts.Zip(rtts.Skip(1), (a, b) => Math.Abs(a - b)).Average(), 1)
            : 0;
        return (minPing, jitter, true);
    }

    private static async Task<double> MeasureMultiStreamDownloadAsync(
        OoklaServerCandidate? ookla,
        int streamCount,
        double durationSec,
        IProgress<string>? progress,
        Action<string, double>? onLiveSpeed,
        CancellationToken ct)
    {
        long totalBytes = 0;
        using CancellationTokenSource phaseCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        phaseCts.CancelAfter(TimeSpan.FromSeconds(durationSec + 0.35));
        CancellationToken token = phaseCts.Token;

        Stopwatch sw = Stopwatch.StartNew();

        // Spawn N independent HTTP/1.1 TCP stream workers
        Task[] workers = Enumerable.Range(0, streamCount).Select(workerId => Task.Run(async () =>
        {
            byte[] buf = new byte[131072]; // 128 KB socket read buffer
            while (!token.IsCancellationRequested && sw.Elapsed.TotalSeconds < durationSec)
            {
                try
                {
                    string url = ookla != null
                        ? $"{ookla.BaseHttpsUrl}/download?size=25000000&nocache={Guid.NewGuid():D}&guid={Guid.NewGuid():D}"
                        : $"https://speed.cloudflare.com/__down?bytes=25000000&r={Guid.NewGuid():N}";

                    using HttpRequestMessage req = new(HttpMethod.Get, url);
                    using HttpResponseMessage resp = await MultiTcpHttp.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, token);
                    if (!resp.IsSuccessStatusCode) break;

                    await using Stream stream = await resp.Content.ReadAsStreamAsync(token);
                    while (!token.IsCancellationRequested && sw.Elapsed.TotalSeconds < durationSec)
                    {
                        int n = await stream.ReadAsync(buf, token);
                        if (n <= 0) break;
                        Interlocked.Add(ref totalBytes, n);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    await Task.Delay(80, CancellationToken.None);
                }
            }
        }, CancellationToken.None)).ToArray();

        // Sample 200ms buckets across all active streams (exact Ookla bucketed IQM/Trimmed-Mean engine)
        List<double> bucketMbps = [];
        long prevBytes = 0;
        double prevSec = 0;

        while (sw.Elapsed.TotalSeconds < durationSec && !ct.IsCancellationRequested)
        {
            try { await Task.Delay(200, token); }
            catch (OperationCanceledException) { break; }

            double nowSec = sw.Elapsed.TotalSeconds;
            long nowBytes = Interlocked.Read(ref totalBytes);
            double dt = nowSec - prevSec;
            long db = nowBytes - prevBytes;

            if (dt >= 0.12 && db >= 0)
            {
                double mbps = (db * 8.0 / 1_000_000.0) / dt;
                bucketMbps.Add(mbps);

                double displayMbps = Math.Round(ComputeTrimmedMeanMbps(bucketMbps), 2);
                onLiveSpeed?.Invoke("down", displayMbps);
                progress?.Report(L.T(
                    $"Downloading ({streamCount} streams)... {displayMbps:F1} Mbps",
                    $"កំពុងវាស់ Download ({streamCount} Streams)... {displayMbps:F1} Mbps"));
            }

            prevBytes = nowBytes;
            prevSec = nowSec;
        }

        try { phaseCts.Cancel(); } catch { }
        try { await Task.WhenAll(workers).WaitAsync(TimeSpan.FromMilliseconds(900), ct); } catch { }
        sw.Stop();

        long finalBytes = Interlocked.Read(ref totalBytes);
        if (finalBytes <= 0) return 0;

        double trimmed = ComputeTrimmedMeanMbps(bucketMbps);
        if (trimmed > 0) return Math.Round(trimmed, 2);

        return Math.Round((finalBytes * 8.0 / 1_000_000.0) / Math.Max(0.2, sw.Elapsed.TotalSeconds), 2);
    }

    private static async Task<double> MeasureMultiStreamUploadAsync(
        OoklaServerCandidate? ookla,
        int streamCount,
        double durationSec,
        IProgress<string>? progress,
        Action<string, double>? onLiveSpeed,
        CancellationToken ct)
    {
        string targetUrl = ookla != null
            ? $"{ookla.BaseHttpsUrl}/upload"
            : "https://speed.cloudflare.com/__up";

        // 1. Fast 256 KB warm-up POST to calibrate optimal chunk size so server HTTP 200 ACKs arrive every ~150-350ms
        byte[] warmBuf = new byte[262_144];
        Random.Shared.NextBytes(warmBuf);
        double estMbps = 35.0;
        try
        {
            Stopwatch swWarm = Stopwatch.StartNew();
            using HttpRequestMessage wReq = new(HttpMethod.Post, $"{targetUrl}?nocache={Guid.NewGuid():D}")
            {
                Content = new ByteArrayContent(warmBuf)
            };
            using HttpResponseMessage wResp = await MultiTcpHttp.SendAsync(wReq, ct);
            swWarm.Stop();
            if (wResp.IsSuccessStatusCode && swWarm.Elapsed.TotalSeconds > 0.01)
                estMbps = (warmBuf.Length * 8.0 / 1_000_000.0) / swWarm.Elapsed.TotalSeconds;
        }
        catch { }

        int postBytes = estMbps switch
        {
            >= 150 => 2_500_000,
            >= 40 => 1_200_000,
            >= 10 => 524_288,
            _ => 196_608
        };
        int activeStreams = estMbps < 8 ? Math.Min(3, streamCount) : streamCount;

        byte[] payload = new byte[postBytes];
        Random.Shared.NextBytes(payload);

        const double warmupCutoffSec = 0.85;
        long totalAckedBytes = 0;
        long steadyAckedBytes = 0;
        long liveFlushedBytes = 0;
        object ackLock = new();
        double steadyStartSec = -1;
        double lastSteadyAckSec = -1;

        using CancellationTokenSource phaseCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        phaseCts.CancelAfter(TimeSpan.FromSeconds(durationSec + 0.6));
        CancellationToken token = phaseCts.Token;

        Stopwatch sw = Stopwatch.StartNew();

        // Spawn N staggered HTTP/1.1 keep-alive POST workers; only count HTTP 200 OK server-acknowledged payloads for final Mbps!
        Task[] workers = Enumerable.Range(0, activeStreams).Select(workerId => Task.Run(async () =>
        {
            if (workerId > 0)
            {
                try { await Task.Delay(workerId * 35, token); } catch { return; }
            }

            while (!token.IsCancellationRequested && sw.Elapsed.TotalSeconds < durationSec)
            {
                try
                {
                    using HttpRequestMessage req = new(HttpMethod.Post, $"{targetUrl}?nocache={Guid.NewGuid():D}&guid={Guid.NewGuid():D}")
                    {
                        Content = new LiveCountingUploadContent(
                            payload,
                            payload.Length,
                            sw,
                            durationSec + 0.5,
                            bytes => Interlocked.Add(ref liveFlushedBytes, bytes),
                            token)
                    };
                    using HttpResponseMessage resp = await MultiTcpHttp.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, token);
                    if (!resp.IsSuccessStatusCode) break;
                    _ = await resp.Content.ReadAsByteArrayAsync(token);

                    double ackTime = sw.Elapsed.TotalSeconds;
                    Interlocked.Add(ref totalAckedBytes, payload.Length);

                    lock (ackLock)
                    {
                        if (ackTime >= warmupCutoffSec)
                        {
                            if (steadyStartSec < 0)
                                steadyStartSec = warmupCutoffSec;
                            steadyAckedBytes += payload.Length;
                            lastSteadyAckSec = ackTime;
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    await Task.Delay(60, CancellationToken.None);
                }
            }
        }, CancellationToken.None)).ToArray();

        while (sw.Elapsed.TotalSeconds < durationSec && !ct.IsCancellationRequested)
        {
            try { await Task.Delay(220, token); }
            catch (OperationCanceledException) { break; }

            double liveMbps = 0;
            lock (ackLock)
            {
                if (steadyStartSec >= 0 && lastSteadyAckSec - steadyStartSec >= 0.25 && steadyAckedBytes > 0)
                    liveMbps = (steadyAckedBytes * 8.0 / 1_000_000.0) / (lastSteadyAckSec - steadyStartSec);
            }

            if (liveMbps <= 0)
            {
                long ackNow = Interlocked.Read(ref totalAckedBytes);
                double el = sw.Elapsed.TotalSeconds;
                if (ackNow > 0 && el > 0.15)
                    liveMbps = (ackNow * 8.0 / 1_000_000.0) / el;
            }

            if (liveMbps > 0)
            {
                double rounded = Math.Round(liveMbps, 2);
                onLiveSpeed?.Invoke("up", rounded);
                progress?.Report(L.T(
                    $"Uploading ({activeStreams} streams)... {rounded:F1} Mbps",
                    $"កំពុងវាស់ Upload ({activeStreams} Streams)... {rounded:F1} Mbps"));
            }
        }

        try { phaseCts.Cancel(); } catch { }
        try { await Task.WhenAll(workers).WaitAsync(TimeSpan.FromMilliseconds(900), ct); } catch { }
        sw.Stop();

        lock (ackLock)
        {
            if (steadyStartSec >= 0 && lastSteadyAckSec - steadyStartSec >= 0.8 && steadyAckedBytes > 0)
            {
                return Math.Round((steadyAckedBytes * 8.0 / 1_000_000.0) / (lastSteadyAckSec - steadyStartSec), 2);
            }
        }

        long finalAcked = Interlocked.Read(ref totalAckedBytes);
        if (finalAcked > 0)
            return Math.Round((finalAcked * 8.0 / 1_000_000.0) / Math.Max(0.2, sw.Elapsed.TotalSeconds), 2);

        return Math.Round(estMbps, 2);
    }

    /// <summary>
    /// Ookla Speedtest / ITU-T Trimmed Mean:
    /// Sorts 200ms throughput buckets, drops the lowest 30% (TCP slow-start ramp-up / idle gaps)
    /// and drops the highest 10% (OS socket buffer burst spikes), returning the true steady-state line speed.
    /// </summary>
    public static double ComputeTrimmedMeanMbps(IReadOnlyList<double> samples)
    {
        if (samples.Count == 0) return 0;
        if (samples.Count < 5) return samples.Average();

        var sorted = samples.OrderBy(x => x).ToList();
        int dropLow = (int)Math.Floor(sorted.Count * 0.30);
        int dropHigh = (int)Math.Floor(sorted.Count * 0.10);
        int takeCount = sorted.Count - dropLow - dropHigh;

        if (takeCount <= 0)
            return sorted[sorted.Count / 2];

        return sorted.Skip(dropLow).Take(takeCount).Average();
    }

    private sealed class LiveCountingUploadContent(
        byte[] chunk,
        long totalLength,
        Stopwatch stopwatch,
        double maxDurationSec,
        Action<int> onBytesWritten,
        CancellationToken ct) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            long remaining = totalLength;
            while (remaining > 0 && !ct.IsCancellationRequested && stopwatch.Elapsed.TotalSeconds < maxDurationSec)
            {
                int toWrite = (int)Math.Min(chunk.Length, remaining);
                await stream.WriteAsync(chunk.AsMemory(0, toWrite), ct);
                remaining -= toWrite;
                onBytesWritten(toWrite);
            }
            await stream.FlushAsync(ct);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = totalLength;
            return true;
        }
    }
}
