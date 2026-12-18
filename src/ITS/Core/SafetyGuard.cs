using System.IO;
using System.Text.Json;
using Microsoft.Win32;

namespace ITS.Core;

/// <summary>
/// Enforces strict data-loss prevention (DLP) rules and reversible backup/quarantine
/// so ITS never deletes or damages user documents, Desktop, Downloads, or OneDrive files.
/// </summary>
public static class SafetyGuard
{
    public static string AppDataRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ITS");

    public static string VaultRoot { get; } = Path.Combine(AppDataRoot, "Vault");
    public static string ReportsRoot { get; } = Path.Combine(AppDataRoot, "Reports");
    public static string LogsRoot { get; } = Path.Combine(AppDataRoot, "Logs");

    private static readonly string[] ProtectedSpecialFolders =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
        Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
        Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
    ];

    static SafetyGuard()
    {
        Directory.CreateDirectory(VaultRoot);
        Directory.CreateDirectory(ReportsRoot);
        Directory.CreateDirectory(LogsRoot);
    }

    /// <summary>
    /// Returns true ONLY if the path is strictly inside an approved temporary/cache directory
    /// and is NOT a protected user folder or reparse point.
    /// </summary>
    public static bool IsPathSafeForTempCleanup(string candidatePath)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
            return false;

        try
        {
            string full = Path.GetFullPath(candidatePath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string userTemp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar);
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string winTemp = Path.GetFullPath(Path.Combine(winDir, "Temp"));
            string winPrefetch = Path.GetFullPath(Path.Combine(winDir, "Prefetch"));
            string wuDownload = Path.GetFullPath(Path.Combine(winDir, "SoftwareDistribution", "Download"));
            string spoolPrinters = Path.GetFullPath(Path.Combine(winDir, "System32", "spool", "PRINTERS"));

            // Never touch protected user locations or OneDrive
            if (IsProtectedUserPath(full))
                return false;

            // Keep Windows Prefetch Layout.ini intact
            if (IsUnderDirectory(full, winPrefetch) &&
                Path.GetFileName(full).Equals("Layout.ini", StringComparison.OrdinalIgnoreCase))
                return false;

            // Keep .NET single-file runtime extraction cache (%TEMP%\.net\ITS) intact so ITS launches instantaneously
            string dotnetSelfExtract = Path.Combine(userTemp, ".net", "ITS");
            if (IsSameOrUnder(full, dotnetSelfExtract))
                return false;

            // Never follow junctions/symlinks outside temp
            if (File.Exists(full) || Directory.Exists(full))
            {
                var attrs = File.GetAttributes(full);
                if (attrs.HasFlag(FileAttributes.ReparsePoint))
                    return false;
            }

            return IsUnderDirectory(full, userTemp)
                || IsUnderDirectory(full, winTemp)
                || IsUnderDirectory(full, winPrefetch)
                || IsUnderDirectory(full, wuDownload)
                || IsUnderDirectory(full, spoolPrinters);
        }
        catch
        {
            return false;
        }
    }

    public static bool IsProtectedUserPath(string fullPath)
    {
        string normalized = Path.GetFullPath(fullPath).TrimEnd(Path.DirectorySeparatorChar);

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(userProfile))
        {
            string downloads = Path.Combine(userProfile, "Downloads");
            if (IsSameOrUnder(normalized, downloads)) return true;
        }

        string? oneDrive = Environment.GetEnvironmentVariable("OneDrive");
        if (!string.IsNullOrWhiteSpace(oneDrive) && IsSameOrUnder(normalized, oneDrive))
            return true;

        foreach (string folder in ProtectedSpecialFolders)
        {
            if (!string.IsNullOrWhiteSpace(folder) && IsSameOrUnder(normalized, folder))
                return true;
        }

        return false;
    }

    private static bool IsUnderDirectory(string candidate, string allowedParent)
    {
        return candidate.StartsWith(allowedParent + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSameOrUnder(string candidate, string protectedFolder)
    {
        string p = Path.GetFullPath(protectedFolder).TrimEnd(Path.DirectorySeparatorChar);
        return candidate.Equals(p, StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith(p + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Saves a copy of a configuration file (e.g., hosts file) to the Vault before modifying it.
    /// </summary>
    public static string? BackupFileToVault(string sourceFilePath, string tag)
    {
        if (!File.Exists(sourceFilePath)) return null;
        string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        string safeTag = string.Concat(tag.Where(c => char.IsLetterOrDigit(c) || c == '_' || c == '-'));
        string dir = Path.Combine(VaultRoot, $"{stamp}_{safeTag}");
        Directory.CreateDirectory(dir);
        string dest = Path.Combine(dir, Path.GetFileName(sourceFilePath));
        File.Copy(sourceFilePath, dest, overwrite: true);
        return dest;
    }

    /// <summary>
    /// Quarantines a suspicious startup registry value into the Vault JSON backup before removing it.
    /// </summary>
    public static string QuarantineStartupRegistryItem(StartupItemInfo item)
    {
        string backupFile = WriteStartupVaultBackup(item);

        RegistryKey root = item.RegistryHive.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
            ? Registry.LocalMachine
            : Registry.CurrentUser;

        using RegistryKey? key = root.OpenSubKey(item.RegistrySubKey, writable: true);
        key?.DeleteValue(item.Name, throwOnMissingValue: false);

        return backupFile;
    }

    public static async Task<(bool Success, string BackupFile, string Message)> QuarantineStartupRegistryItemAsync(StartupItemInfo item)
    {
        string backupFile = WriteStartupVaultBackup(item);
        if (!item.RegistryHive.Equals("HKLM", StringComparison.OrdinalIgnoreCase) || CommandRunner.IsAdministrator())
        {
            RegistryKey root = item.RegistryHive.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
                ? Registry.LocalMachine
                : Registry.CurrentUser;
            using RegistryKey? key = root.OpenSubKey(item.RegistrySubKey, writable: true);
            key?.DeleteValue(item.Name, throwOnMissingValue: false);
            return (true, backupFile, "OK");
        }

        string sub = item.RegistrySubKey.Replace("'", "''");
        string val = item.Name.Replace("'", "''");
        string ps = $"Remove-ItemProperty -Path 'HKLM:\\{sub}' -Name '{val}' -ErrorAction Stop";
        var (code, output, cancelled) = await CommandRunner.RunElevatedPowerShellAsync(ps, 20000);
        if (cancelled) return (false, backupFile, L.T("UAC cancelled.", "បានបោះបង់ UAC។"));
        return (code == 0, backupFile, output);
    }

    private static string WriteStartupVaultBackup(StartupItemInfo item)
    {
        string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        string safeName = string.Concat(item.Name.Where(c => char.IsLetterOrDigit(c) || c == '_' || c == '-'));
        string dir = Path.Combine(VaultRoot, $"{stamp}_startup_{safeName}");
        Directory.CreateDirectory(dir);
        string backupFile = Path.Combine(dir, "quarantined_startup.json");

        string json = JsonSerializer.Serialize(item, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(backupFile, json);
        return backupFile;
    }

    public static void AppendAuditLog(AuditEntry entry)
    {
        try
        {
            string logPath = Path.Combine(LogsRoot, "its_audit.log");
            string line = $"[{entry.Time}] [{entry.Status}] {entry.Action} | {entry.Details} | Backup: {entry.BackupPath}";
            File.AppendAllLines(logPath, [line]);
        }
        catch
        {
            // Never crash application over audit file write failure.
        }
    }
}
