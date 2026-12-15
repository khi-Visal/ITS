using System.IO;
using System.Net;
using System.Text;

namespace ITS.Core;

public static class ReportExporter
{
    public static string BuildPlainTextTicketSummary(SystemSnapshot snap, IReadOnlyList<DiagnosticIssue> issues)
    {
        StringBuilder sb = new();
        sb.AppendLine("=== ITS DIAGNOSTIC TICKET SUMMARY ===");
        sb.AppendLine($"Generated   : {snap.CapturedAt:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"PC / User   : {snap.MachineName} \\ {snap.UserName} (Admin: {(snap.IsAdmin ? "Yes" : "No")})");
        sb.AppendLine($"Device      : {snap.Manufacturer} {snap.DeviceModel} | S/N: {snap.SerialNumber} | BIOS: {snap.BiosVersion}");
        sb.AppendLine($"OS / License: {snap.OsCaption} [{snap.OsBuild}] | {snap.WindowsLicenseStatus}");
        sb.AppendLine($"BitLocker   : {snap.BitLockerStatus} | Battery: {snap.BatterySummary}");
        sb.AppendLine($"Uptime      : {snap.Uptime.Days}d {snap.Uptime.Hours}h {snap.Uptime.Minutes}m | Pending Reboot: {(snap.PendingReboot ? "YES" : "No")}");
        sb.AppendLine($"CPU / GPU   : {snap.CpuName} ({snap.CpuLoadPercent}%) | GPU: {snap.GpuSummary}");
        sb.AppendLine($"RAM         : {snap.RamUsedGb:F1}/{snap.RamTotalGb:F1} GB ({snap.RamPercent}%)");
        sb.AppendLine($"Network     : IP={snap.PublicOrPrimaryIp} | GW={snap.GatewayLatencyMs} | Net={snap.InternetLatencyMs} | DNS={snap.DnsStatus}");
        sb.AppendLine($"Security    : Defender={snap.DefenderNote} | Firewall={snap.FirewallStatus}");
        sb.AppendLine($"BSOD / Dump : {snap.MinidumpCount} Minidump(s) | {snap.BsodCrashes.Count} Crash/Power-41 event(s)");
        sb.AppendLine($"Health Score: {snap.HealthScore}/100");
        sb.AppendLine();
        sb.AppendLine("Drives:");
        foreach (var d in snap.Drives)
            sb.AppendLine($"  - {d.Name} ({d.Label}) {d.FreeGb:F1} GB free / {d.TotalGb:F1} GB ({d.UsedPercent}% used) [SMART: {d.SmartStatus}, Vol: {d.VolumeHealth}]");
        sb.AppendLine();
        sb.AppendLine($"Detected Issues ({issues.Count}):");
        foreach (var issue in issues)
            sb.AppendLine($"  [{issue.Severity}] {issue.TitleEn} -> {issue.RecommendationEn}");
        return sb.ToString();
    }

    public static string ExportHtmlReport(SystemSnapshot snap, IReadOnlyList<DiagnosticIssue> issues)
    {
        Directory.CreateDirectory(SafetyGuard.ReportsRoot);
        string fileName = $"ITS_Report_{snap.MachineName}_{DateTime.Now:yyyyMMdd_HHmmss}.html";
        string path = Path.Combine(SafetyGuard.ReportsRoot, fileName);

        StringBuilder issueRows = new();
        foreach (var i in issues)
        {
            string badgeColor = i.Severity switch
            {
                IssueSeverity.Critical => "#ef4444",
                IssueSeverity.Warning => "#f59e0b",
                IssueSeverity.Ok => "#10b981",
                _ => "#3b82f6"
            };
            issueRows.AppendLine($"""
                <tr>
                    <td><span style="background:{badgeColor};color:#fff;padding:3px 8px;border-radius:6px;font-size:12px;font-weight:600;">{WebUtility.HtmlEncode(i.Severity.ToString())}</span></td>
                    <td>{WebUtility.HtmlEncode(i.Specialist.ToString())}</td>
                    <td><strong>{WebUtility.HtmlEncode(i.TitleEn)}</strong><br><span style="color:#94a3b8">{WebUtility.HtmlEncode(i.TitleKh)}</span></td>
                    <td>{WebUtility.HtmlEncode(i.DetailEn)}<br><em>Rec: {WebUtility.HtmlEncode(i.RecommendationEn)}</em></td>
                </tr>
                """);
        }

        StringBuilder driveRows = new();
        foreach (var d in snap.Drives)
        {
            driveRows.AppendLine($"<tr><td>{WebUtility.HtmlEncode(d.Name)}</td><td>{WebUtility.HtmlEncode(d.Label)}</td><td>{d.FreeGb:F1} GB / {d.TotalGb:F1} GB</td><td>{d.UsedPercent}%</td><td>{WebUtility.HtmlEncode(d.SmartStatus)} / {WebUtility.HtmlEncode(d.VolumeHealth)}</td></tr>");
        }

        StringBuilder bsodRows = new();
        foreach (var b in snap.BsodCrashes)
        {
            bsodRows.AppendLine($"<tr><td>{WebUtility.HtmlEncode(b.Time)}</td><td>Event {b.EventId}</td><td><code>{WebUtility.HtmlEncode(b.StopCode)}</code></td><td>{WebUtility.HtmlEncode(b.Meaning)}</td></tr>");
        }
        if (snap.BsodCrashes.Count == 0)
            bsodRows.AppendLine("<tr><td colspan='4' style='color:#10b981;'>No BSOD or Kernel-Power 41 events in the last 30 days.</td></tr>");

        string html = $$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <title>ITS Diagnostic Report - {{WebUtility.HtmlEncode(snap.MachineName)}}</title>
              <style>
                body { font-family: 'Segoe UI Variable Text', 'Segoe UI', 'Noto Sans Khmer', sans-serif; background:#0b1020; color:#f1f5f9; margin:0; padding:32px; }
                .wrap { max-width:1080px; margin:0 auto; }
                .card { background:#151e36; border:1px solid #263458; border-radius:12px; padding:20px; margin-bottom:20px; }
                h1, h2 { margin-top:0; }
                .grid { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-top:12px; }
                .stat { background:#1e2b4a; padding:14px; border-radius:10px; }
                .label { color:#94a3b8; font-size:12px; }
                .val { font-size:15px; font-weight:700; margin-top:4px; }
                table { width:100%; border-collapse:collapse; margin-top:10px; }
                th, td { text-align:left; padding:10px; border-bottom:1px solid #263458; vertical-align:top; font-size:13px; }
                th { color:#22d3ee; }
              </style>
            </head>
            <body>
              <div class="wrap">
                <div class="card">
                  <h1>ITS — IT Support Diagnostic Report</h1>
                  <p style="color:#94a3b8;">
                    PC: <strong>{{WebUtility.HtmlEncode(snap.MachineName)}}</strong> |
                    User: <strong>{{WebUtility.HtmlEncode(snap.UserName)}}</strong> |
                    Model: <strong>{{WebUtility.HtmlEncode(snap.Manufacturer)}} {{WebUtility.HtmlEncode(snap.DeviceModel)}}</strong> |
                    Serial: <strong>{{WebUtility.HtmlEncode(snap.SerialNumber)}}</strong> |
                    Generated: {{snap.CapturedAt:yyyy-MM-dd HH:mm:ss}}
                  </p>
                  <div class="grid">
                    <div class="stat"><div class="label">Health Score</div><div class="val" style="color:#22d3ee;font-size:22px;">{{snap.HealthScore}} / 100</div></div>
                    <div class="stat"><div class="label">OS &amp; License</div><div class="val">{{WebUtility.HtmlEncode(snap.OsCaption)}}<br><span style="color:#94a3b8;font-size:12px;">{{WebUtility.HtmlEncode(snap.WindowsLicenseStatus)}}</span></div></div>
                    <div class="stat"><div class="label">CPU / RAM / GPU</div><div class="val">{{snap.RamUsedGb:F1}} / {{snap.RamTotalGb:F1}} GB ({{snap.RamPercent}}%)<br><span style="color:#94a3b8;font-size:12px;">{{WebUtility.HtmlEncode(snap.GpuSummary)}}</span></div></div>
                    <div class="stat"><div class="label">BitLocker &amp; Network</div><div class="val">{{WebUtility.HtmlEncode(snap.BitLockerStatus)}}<br><span style="color:#94a3b8;font-size:12px;">{{WebUtility.HtmlEncode(snap.InternetLatencyMs)}} | {{WebUtility.HtmlEncode(snap.DnsStatus)}}</span></div></div>
                  </div>
                </div>
                <div class="card">
                  <h2>Detected Findings ({{issues.Count}})</h2>
                  <table>
                    <thead><tr><th>Severity</th><th>Specialist</th><th>Issue</th><th>Details &amp; Recommendation</th></tr></thead>
                    <tbody>{{issueRows}}</tbody>
                  </table>
                </div>
                <div class="card">
                  <h2>Storage Drives &amp; Volume Health</h2>
                  <table>
                    <thead><tr><th>Drive</th><th>Label</th><th>Free / Total</th><th>Used</th><th>SMART / Volume</th></tr></thead>
                    <tbody>{{driveRows}}</tbody>
                  </table>
                </div>
                <div class="card">
                  <h2>Blue Screen (BSOD) &amp; Unexpected Shutdown History (30d)</h2>
                  <p style="color:#94a3b8;">Minidump files: <strong>{{snap.MinidumpCount}}</strong> (Latest: {{WebUtility.HtmlEncode(snap.LatestMinidumpTime)}})</p>
                  <table>
                    <thead><tr><th>Time</th><th>Event</th><th>Stop Code</th><th>Meaning</th></tr></thead>
                    <tbody>{{bsodRows}}</tbody>
                  </table>
                </div>
              </div>
            </body>
            </html>
            """;

        File.WriteAllText(path, html, Encoding.UTF8);
        return path;
    }
}
