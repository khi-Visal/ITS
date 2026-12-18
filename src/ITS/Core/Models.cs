namespace ITS.Core;

public enum AppLanguage
{
    En,
    Kh
}

public enum IssueSeverity
{
    Ok,
    Info,
    Warning,
    Critical
}

public enum SpecialistArea
{
    System,
    Network,
    Storage,
    Security,
    Hardware
}

public enum FixRiskLevel
{
    ReadOnly,
    SafeFix,
    SystemRepair,
    AdminRequired
}

public sealed class DiagnosticIssue
{
    public required string Id { get; init; }
    public required SpecialistArea Specialist { get; init; }
    public required IssueSeverity Severity { get; init; }
    public required string TitleEn { get; init; }
    public required string TitleKh { get; init; }
    public required string DetailEn { get; init; }
    public required string DetailKh { get; init; }
    public required string RecommendationEn { get; init; }
    public required string RecommendationKh { get; init; }
    public string? FixActionId { get; init; }
    public bool RequiresAdmin { get; init; }
    public string DetectedAt { get; init; } = DateTime.Now.ToString("HH:mm:ss");
}

public sealed class DriveHealthInfo
{
    public required string Name { get; init; }
    public string Label { get; init; } = "";
    public string FileSystem { get; init; } = "";
    public double TotalGb { get; set; }
    public double FreeGb { get; set; }
    public double UsedPercent => TotalGb > 0 ? Math.Round((TotalGb - FreeGb) / TotalGb * 100, 1) : 0;
    public string SmartStatus { get; init; } = "Unknown";
    public string VolumeHealth { get; init; } = "Healthy";
    public string MediaType { get; init; } = "";
}

public sealed class NetworkAdapterSummary
{
    public required string Name { get; init; }
    public string Description { get; init; } = "";
    public string Status { get; init; } = "";
    public string IpAddress { get; init; } = "-";
    public string Gateway { get; init; } = "-";
    public string DnsServers { get; init; } = "-";
    public string Speed { get; init; } = "-";
}

public sealed class StartupItemInfo
{
    public required string Name { get; init; }
    public required string Command { get; init; }
    public required string Location { get; init; }
    public required string RegistryHive { get; init; }
    public required string RegistrySubKey { get; init; }
    public bool IsSuspicious { get; init; }
    public string RiskReason { get; init; } = "";
}

public sealed class BsodCrashInfo
{
    public string Time { get; init; } = "";
    public int EventId { get; init; }
    public string StopCode { get; init; } = "-";
    public string Meaning { get; init; } = "";
    public string Detail { get; init; } = "";
}

public sealed class ListeningPortInfo
{
    public int Port { get; init; }
    public required string BindAddress { get; init; }
    public string ProcessName { get; init; } = "-";
    public int Pid { get; init; }
    public string ExePath { get; init; } = "-";
    public bool IsExposed { get; init; }
    public bool IsSensitive { get; init; }
    public string ServiceNote { get; init; } = "";
}

public sealed class SubnetCalculationResult
{
    public bool IsValid { get; init; }
    public string Error { get; init; } = "";
    public string Input { get; init; } = "";
    public string NetworkAddress { get; init; } = "-";
    public string BroadcastAddress { get; init; } = "-";
    public string SubnetMask { get; init; } = "-";
    public string WildcardMask { get; init; } = "-";
    public string FirstUsable { get; init; } = "-";
    public string LastUsable { get; init; } = "-";
    public long TotalAddresses { get; init; }
    public long UsableHosts { get; init; }
    public string IpScope { get; init; } = "-";
    public string BinaryMask { get; init; } = "-";
}

public sealed class LanDeviceInfo
{
    public required string IpAddress { get; init; }
    public string Hostname { get; init; } = "-";
    public string MacAddress { get; init; } = "-";
    public string Vendor { get; init; } = "Unknown";
    public string OpenPorts { get; init; } = "-";
    public long LatencyMs { get; init; }
    public bool IsLocalPc { get; init; }
    public bool IsGateway { get; init; }
}

public sealed class CctvDeviceInfo
{
    public required string IpAddress { get; init; }
    public string MacAddress { get; init; } = "-";
    public string VendorHint { get; init; } = "IP Camera / NVR";
    public string OpenCctvPorts { get; init; } = "";
    public bool HasRtsp { get; init; }
    public bool HasWeb { get; init; }
    public string WebUrl => HasWeb ? $"http://{IpAddress}" : "-";
    public string RtspSample => HasRtsp ? $"rtsp://{IpAddress}:554" : "-";
}

public sealed class CctvStorageResult
{
    public double PerCameraMbps { get; init; }
    public double TotalBandwidthMbps { get; init; }
    public int RecommendedNvrMbps { get; init; }
    public double DailyGb { get; init; }
    public double TotalStorageTb { get; init; }
    public double FormattedTiB { get; init; }
    public double RaidRawRequiredTb { get; init; }
    public string RaidNoteEn { get; init; } = "";
    public string RaidNoteKh { get; init; } = "";
    public string RecommendedHdd { get; init; } = "";
}

public sealed class CctvLensDoriResult
{
    public double FocalLengthMm { get; init; }
    public double HorizontalFovDeg { get; init; }
    public double SceneWidthMeters { get; init; }
    public double SceneHeightMeters { get; init; }
    public double PixelsPerMeterAtTarget { get; init; }
    public double DetectDistanceM { get; init; }
    public double ObserveDistanceM { get; init; }
    public double RecognizeDistanceM { get; init; }
    public double IdentifyDistanceM { get; init; }
    public string VerdictEn { get; init; } = "";
    public string VerdictKh { get; init; } = "";
    public bool PassesRecognition { get; init; }
}

public sealed class CctvDcPowerResult
{
    public int CameraCount { get; init; }
    public double TotalCurrentAmps { get; init; }
    public int RecommendedPsuAmps { get; init; }
    public double VoltageDropVolts { get; init; }
    public double VoltageAtCamera { get; init; }
    public double DropPercent { get; init; }
    public bool VoltageOk { get; init; }
    public int EstimatedUpsMinutes { get; init; }
    public double TotalSystemWatts { get; init; }
}

public sealed class InstalledAppInfo
{
    public required string Name { get; init; }
    public string Version { get; init; } = "-";
    public string Publisher { get; init; } = "-";
    public string InstallDate { get; init; } = "-";
    public string Source { get; init; } = "Machine";
    public string UninstallString { get; init; } = "";
}

public sealed class ServiceStatusInfo
{
    public required string Name { get; init; }
    public string DisplayName { get; init; } = "";
    public string Status { get; init; } = "";
    public string StartType { get; init; } = "";
}

public sealed class PrinterSummaryInfo
{
    public required string Name { get; init; }
    public string PortName { get; init; } = "-";
    public string DriverName { get; init; } = "-";
    public string Status { get; init; } = "-";
    public bool IsDefault { get; init; }
}

public sealed class DesktopEnvironmentInfo
{
    public string JoinType { get; set; } = "Workgroup";
    public string DomainOrWorkgroup { get; set; } = "-";
    public string AzureAdStatus { get; set; } = "Not Joined";
    public string LogonServer { get; set; } = "-";
    public string LocalAdmins { get; set; } = "-";
    public string MappedDrives { get; set; } = "None";
    public List<PrinterSummaryInfo> Printers { get; set; } = [];
}

public sealed class SpeedTestResult
{
    public bool Success { get; init; }
    public double PingMs { get; init; }
    public double JitterMs { get; init; }
    public double DownloadMbps { get; init; }
    public double UploadMbps { get; init; }
    public string PublicIp { get; init; } = "-";
    public string Isp { get; init; } = "-";
    public string Location { get; init; } = "-";
    public string ServerName { get; init; } = "-";
    public int StreamsUsed { get; init; }
    public string Error { get; init; } = "";
}

public sealed class SystemSnapshot
{
    public string MachineName { get; set; } = Environment.MachineName;
    public string UserName { get; set; } = Environment.UserName;
    public string OsCaption { get; set; } = Environment.OSVersion.VersionString;
    public string OsBuild { get; set; } = Environment.OSVersion.Version.ToString();
    public bool IsAdmin { get; set; }
    public TimeSpan Uptime { get; set; }

    // Hardware & Asset Identity
    public string Manufacturer { get; set; } = "-";
    public string DeviceModel { get; set; } = "-";
    public string SerialNumber { get; set; } = "-";
    public string BiosVersion { get; set; } = "-";
    public string CpuName { get; set; } = "Detecting...";
    public int CpuLoadPercent { get; set; }
    public string GpuSummary { get; set; } = "-";
    public double RamTotalGb { get; set; }
    public double RamUsedGb { get; set; }
    public double RamPercent => RamTotalGb > 0 ? Math.Round(RamUsedGb / RamTotalGb * 100, 1) : 0;
    public string BatterySummary { get; set; } = "AC / Desktop";
    public string WindowsLicenseStatus { get; set; } = "Checking...";
    public string BitLockerStatus { get; set; } = "Checking...";

    // Network
    public string PublicOrPrimaryIp { get; set; } = "-";
    public string GatewayLatencyMs { get; set; } = "-";
    public string InternetLatencyMs { get; set; } = "-";
    public string DnsStatus { get; set; } = "-";

    // Security & Health
    public bool DefenderEnabled { get; set; }
    public string DefenderNote { get; set; } = "Checking...";
    public string FirewallStatus { get; set; } = "Checking...";
    public bool PendingReboot { get; set; }
    public long TempFolderSizeBytes { get; set; }
    public int RecentErrorEventsCount { get; set; }
    public int MinidumpCount { get; set; }
    public string LatestMinidumpTime { get; set; } = "-";
    public int HealthScore { get; set; } = 100;

    public List<DriveHealthInfo> Drives { get; set; } = [];
    public List<NetworkAdapterSummary> Adapters { get; set; } = [];
    public List<StartupItemInfo> StartupItems { get; set; } = [];
    public List<string> RecentErrors { get; set; } = [];
    public List<BsodCrashInfo> BsodCrashes { get; set; } = [];
    public List<ListeningPortInfo> ListeningPorts { get; set; } = [];
    public List<string> ActivePortsSummary { get; set; } = [];
    public List<string> ProblemDevices { get; set; } = [];
    public DateTime CapturedAt { get; set; } = DateTime.Now;
}

public sealed class FixAction
{
    public required string Id { get; init; }
    public required SpecialistArea Specialist { get; init; }
    public required string TitleEn { get; init; }
    public required string TitleKh { get; init; }
    public string SymptomEn { get; init; } = "";
    public string SymptomKh { get; init; } = "";
    public required string DescriptionEn { get; init; }
    public required string DescriptionKh { get; init; }
    public required string SafetyGuaranteeEn { get; init; }
    public required string SafetyGuaranteeKh { get; init; }
    public FixRiskLevel RiskLevel { get; init; }
    public bool RequiresAdmin { get; init; }
}

public sealed class OutdatedAppInfo
{
    public required string Name { get; init; }
    public required string PackageId { get; init; }
    public required string CurrentVersion { get; init; }
    public required string AvailableVersion { get; init; }
    public string Source { get; init; } = "winget";
}

public sealed class ExtensionDeleteResult
{
    public int RemovedCount { get; init; }
    public int FailedCount { get; init; }
    public string BackupVaultDir { get; init; } = "-";
    public string SummaryEn { get; init; } = "";
    public string SummaryKh { get; init; } = "";
}

public sealed class ActionExecutionResult
{
    public bool Success { get; init; }
    public required string SummaryEn { get; init; }
    public required string SummaryKh { get; init; }
    public string OutputLog { get; init; } = "";
    public string? BackupPath { get; init; }
}

public sealed class AuditEntry
{
    public string Time { get; init; } = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
    public required string Action { get; init; }
    public required string Status { get; init; }
    public required string Details { get; init; }
    public string BackupPath { get; init; } = "-";
}

public sealed class WifiCredentialInfo
{
    public required string Ssid { get; init; }
    public string Security { get; init; } = "WPA2/WPA3";
    public string Password { get; init; } = "-";
}

public sealed class ProcessHogInfo
{
    public required string Name { get; init; }
    public int Pid { get; init; }
    public double MemoryMb { get; init; }
    public double CpuPercent { get; init; }
    public double CpuSeconds { get; init; }
    public string ExePath { get; init; } = "-";
    public bool IsSuspiciousPath { get; init; }
}

public sealed class ExternalConnectionInfo
{
    public required string ProcessName { get; init; }
    public int Pid { get; init; }
    public string LocalEndpoint { get; init; } = "-";
    public required string RemoteAddress { get; init; }
    public int RemotePort { get; init; }
    public string ExePath { get; init; } = "-";
    public bool IsSuspicious { get; init; }
    public string RiskReasonEn { get; init; } = "";
    public string RiskReasonKh { get; init; } = "";
}

public sealed class BrowserExtensionRiskInfo
{
    public required string Browser { get; init; }
    public string ProfileName { get; init; } = "Default";
    public required string ExtensionId { get; init; }
    public required string Name { get; init; }
    public string Version { get; init; } = "-";
    public string FolderPath { get; init; } = "-";
    public string ProfilePath { get; init; } = "-";
    public string ManageUrl { get; init; } = "-";
    public string PermissionsSummary { get; init; } = "-";
    public bool IsEnabledInBrowser { get; init; } = true;
    public bool IsHighRisk { get; init; }
    public string RiskNoteEn { get; init; } = "";
    public string RiskNoteKh { get; init; } = "";
}

public sealed class CyberPostureCheck
{
    public required string Id { get; init; }
    public required string TitleEn { get; init; }
    public required string TitleKh { get; init; }
    public required string DetailEn { get; init; }
    public required string DetailKh { get; init; }
    public IssueSeverity Severity { get; init; }
    public string? FixActionId { get; init; }
    public bool RequiresAdmin { get; init; }
}

public sealed class CyberAuditReport
{
    public int CyberScore { get; set; } = 100;
    public int SuspiciousConnectionsCount { get; set; }
    public int HighRiskExtensionsCount { get; set; }
    public List<string> ActiveRemoteTools { get; set; } = [];
    public List<CyberPostureCheck> Checks { get; set; } = [];
    public List<ExternalConnectionInfo> ExternalConnections { get; set; } = [];
    public List<BrowserExtensionRiskInfo> BrowserExtensions { get; set; } = [];
    public bool CachedRealTimeOn { get; set; } = true;
    public bool CachedPuaOn { get; set; }
    public bool CachedRemoteRegRunning { get; set; }
    public List<string> CachedSuspiciousTasks { get; set; } = [];
    public DateTime CapturedAt { get; set; } = DateTime.Now;
}

public sealed class FileInspectionResult
{
    public bool Exists { get; init; }
    public string FilePath { get; init; } = "";
    public string FileName { get; init; } = "";
    public double SizeMb { get; init; }
    public string Sha256 { get; init; } = "-";
    public string SignatureStatus { get; init; } = "Unknown";
    public string SignerSubject { get; init; } = "-";
    public string OriginUrl { get; init; } = "-";
    public bool HasDoubleExtensionTrap { get; init; }
    public bool IsTrustedSignature { get; init; }
    public string VerdictEn { get; init; } = "";
    public string VerdictKh { get; init; } = "";
}
