using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace ITS.Core;

public static class CommandRunner
{
    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public static void NotifyInternetSettingsChanged()
    {
        try
        {
            const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
            const int INTERNET_OPTION_REFRESH = 37;
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }
        catch { }
    }

    public static bool IsAdministrator()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool RelaunchAsAdministrator()
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath)) return false;

            ProcessStartInfo psi = new()
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static async Task<(int ExitCode, string Output)> RunProcessAsync(
        string fileName,
        string arguments,
        int timeoutMs = 45000,
        CancellationToken ct = default,
        Encoding? encoding = null,
        bool captureStderr = true)
    {
        Encoding enc = encoding ?? Encoding.UTF8;
        using Process process = new()
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = enc,
                StandardErrorEncoding = enc
            }
        };

        StringBuilder sb = new();
        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data != null)
                sb.AppendLine(e.Data.Replace("\0", ""));
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (captureStderr && e.Data != null)
                sb.AppendLine(e.Data.Replace("\0", ""));
        };

        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token);
            return (process.ExitCode, sb.ToString().Trim());
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            return (-1, sb + "\n[Timed out or cancelled]");
        }
    }

    public static Task<(int ExitCode, string Output)> RunPowerShellAsync(
        string script,
        int timeoutMs = 30000,
        CancellationToken ct = default)
    {
        string wrapped = $"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; {script}";
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped));
        return RunProcessAsync(
            "powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            timeoutMs,
            ct,
            Encoding.UTF8,
            captureStderr: true);
    }

    /// <summary>
    /// Executes PowerShell for JSON telemetry queries without polluting stdout with non-terminating warnings/stderr.
    /// </summary>
    public static Task<(int ExitCode, string Output)> RunPowerShellCleanJsonAsync(
        string script,
        int timeoutMs = 35000,
        CancellationToken ct = default)
    {
        string wrapped =
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " +
            "$ProgressPreference = 'SilentlyContinue'; " +
            "$ErrorActionPreference = 'SilentlyContinue'; " +
            "$WarningPreference = 'SilentlyContinue'; " +
            "$VerbosePreference = 'SilentlyContinue'; " +
            "$InformationPreference = 'SilentlyContinue'; " +
            script;
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped));
        return RunProcessAsync(
            "powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            timeoutMs,
            ct,
            Encoding.UTF8,
            captureStderr: false);
    }

    /// <summary>
    /// Extracts and parses the JSON object/array payload even if stray text preceded or followed it.
    /// </summary>
    public static bool TryParseJson(string? raw, out JsonDocument? doc)
    {
        doc = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        string trimmed = raw.Trim();
        try
        {
            doc = JsonDocument.Parse(trimmed);
            return true;
        }
        catch { }

        int firstObj = trimmed.IndexOf('{');
        int firstArr = trimmed.IndexOf('[');
        int start = (firstObj >= 0 && firstArr >= 0) ? Math.Min(firstObj, firstArr) : Math.Max(firstObj, firstArr);
        if (start < 0) return false;

        char endChar = trimmed[start] == '{' ? '}' : ']';
        int end = trimmed.LastIndexOf(endChar);
        if (end <= start) return false;

        try
        {
            doc = JsonDocument.Parse(trimmed.Substring(start, end - start + 1));
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Runs an Administrator-privileged PowerShell script WITHOUT closing or restarting the main ITS app.
    /// If already elevated, runs directly; otherwise triggers a single UAC prompt for a hidden PowerShell worker.
    /// </summary>
    public static async Task<(int ExitCode, string Output, bool UserCancelledUac)> RunElevatedPowerShellAsync(
        string script,
        int timeoutMs = 180000,
        CancellationToken ct = default)
    {
        if (IsAdministrator())
        {
            var (code, output) = await RunPowerShellAsync(script, timeoutMs, ct);
            return (code, output, false);
        }

        string workDir = Path.Combine(Path.GetTempPath(), $"its_elev_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDir);
        string scriptPath = Path.Combine(workDir, "task.ps1");
        string outPath = Path.Combine(workDir, "out.txt");
        string codePath = Path.Combine(workDir, "code.txt");

        string escapedOut = outPath.Replace("'", "''");
        string escapedCode = codePath.Replace("'", "''");

        string wrapper = $$"""
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            $OutputEncoding = [System.Text.Encoding]::UTF8
            $ProgressPreference = 'SilentlyContinue'
            $ErrorActionPreference = 'Continue'
            $global:LASTEXITCODE = 0
            try {
                $res = & {
            {{script}}
                } 2>&1 | Out-String
                $res = $res -replace "`0", ""
                [System.IO.File]::WriteAllText('{{escapedOut}}', $res, [System.Text.Encoding]::UTF8)
                $ec = if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } elseif (-not $?) { 1 } else { 0 }
                [System.IO.File]::WriteAllText('{{escapedCode}}', "$ec", [System.Text.Encoding]::ASCII)
            } catch {
                [System.IO.File]::WriteAllText('{{escapedOut}}', $_.Exception.Message, [System.Text.Encoding]::UTF8)
                [System.IO.File]::WriteAllText('{{escapedCode}}', '1', [System.Text.Encoding]::ASCII)
            }
            """;

        try
        {
            await File.WriteAllTextAsync(scriptPath, wrapper, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct);

            using Process proc = new()
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true
                }
            };

            try
            {
                proc.Start();
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                return (-1, L.T("UAC elevation was cancelled by user.", "អ្នកប្រើបានបោះបង់ការអនុញ្ញាត UAC។"), true);
            }

            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token);
            }
            catch (OperationCanceledException)
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return (-1, "[Timed out or cancelled]", false);
            }

            string output = File.Exists(outPath) ? await File.ReadAllTextAsync(outPath, Encoding.UTF8, CancellationToken.None) : "";
            int exitCode = proc.ExitCode;
            if (File.Exists(codePath) && int.TryParse((await File.ReadAllTextAsync(codePath, CancellationToken.None)).Trim(), out int parsed))
                exitCode = parsed;

            return (exitCode, output.Trim(), false);
        }
        finally
        {
            try { Directory.Delete(workDir, recursive: true); } catch { }
        }
    }
}
