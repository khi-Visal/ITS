param(
    [string]$PortableExe = "",
    [string]$UserGuidePdf = "",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "dist"
}
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

if ([string]::IsNullOrWhiteSpace($PortableExe)) {
    $PortableExe = Join-Path $OutputDir "ITS.exe"
}
$PortableExe = [System.IO.Path]::GetFullPath($PortableExe)

if ([string]::IsNullOrWhiteSpace($UserGuidePdf)) {
    $candidatePdf = Join-Path $repoRoot "docs\ITS_User_Guide.pdf"
    if (Test-Path $candidatePdf) { $UserGuidePdf = $candidatePdf }
    else { $UserGuidePdf = Join-Path $OutputDir "ITS_User_Guide.pdf" }
}
$UserGuidePdf = [System.IO.Path]::GetFullPath($UserGuidePdf)

if (-not (Test-Path $PortableExe)) {
    throw "Portable ITS.exe not found at '$PortableExe'. Publish src/ITS first."
}

Write-Host "[1/4] Building Uninstall_ITS.exe (net48 standalone uninstaller)..."
$uninstallOut = Join-Path $OutputDir "_build_uninstaller"
if (Test-Path $uninstallOut) { Remove-Item $uninstallOut -Recurse -Force }
dotnet build (Join-Path $repoRoot "src\ITS.Uninstaller\ITS.Uninstaller.csproj") -c Release -o $uninstallOut
if ($LASTEXITCODE -ne 0) { throw "Failed to build ITS.Uninstaller" }
$uninstallerExe = Join-Path $uninstallOut "Uninstall_ITS.exe"
if (-not (Test-Path $uninstallerExe)) { throw "Uninstall_ITS.exe missing after build" }

Write-Host "[2/4] Assembling compressed setup payload..."
$stageDir = Join-Path $OutputDir "_stage_payload"
if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

Copy-Item $PortableExe (Join-Path $stageDir "ITS.exe") -Force
Copy-Item $uninstallerExe (Join-Path $stageDir "Uninstall_ITS.exe") -Force
Copy-Item (Join-Path $repoRoot "src\ITS\Assets\its.ico") (Join-Path $stageDir "its.ico") -Force
if (Test-Path $UserGuidePdf) {
    Copy-Item $UserGuidePdf (Join-Path $stageDir "ITS_User_Guide.pdf") -Force
}

$payloadZip = Join-Path $OutputDir "_setup_payload.zip"
if (Test-Path $payloadZip) { Remove-Item $payloadZip -Force }

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stageDir,
    $payloadZip,
    [System.IO.Compression.CompressionLevel]::Fastest,
    $false)

Write-Host "[3/4] Building standalone single-file ITS_Setup.exe..."
$setupBuildDir = Join-Path $OutputDir "_build_setup"
if (Test-Path $setupBuildDir) { Remove-Item $setupBuildDir -Recurse -Force }
dotnet build (Join-Path $repoRoot "src\ITS.Setup\ITS.Setup.csproj") -c Release -p:PayloadZipPath="$payloadZip" -o $setupBuildDir
if ($LASTEXITCODE -ne 0) { throw "Failed to build ITS.Setup" }

$finalSetupExe = Join-Path $OutputDir "ITS_Setup.exe"
Copy-Item (Join-Path $setupBuildDir "ITS_Setup.exe") $finalSetupExe -Force

# Clean temporary staging folders
Remove-Item $uninstallOut -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $stageDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $payloadZip -Force -ErrorAction SilentlyContinue
Remove-Item $setupBuildDir -Recurse -Force -ErrorAction SilentlyContinue

$setupHash = (Get-FileHash -Path $finalSetupExe -Algorithm SHA256).Hash.ToLowerInvariant()
"$setupHash  ITS_Setup.exe" | Out-File -FilePath "$finalSetupExe.sha256" -Encoding ascii -NoNewline
$sizeMb = [math]::Round((Get-Item $finalSetupExe).Length / 1MB, 2)
Write-Host "[4/4] Built ITS_Setup.exe ($sizeMb MB) | SHA-256: $setupHash"
