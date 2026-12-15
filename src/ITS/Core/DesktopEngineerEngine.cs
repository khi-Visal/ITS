using System.Text.Json;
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
                        Source = source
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

    public static async Task<List<ServiceStatusInfo>> GetWindowsServicesAsync(string? filter = null, CancellationToken ct = default)
    {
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
}
