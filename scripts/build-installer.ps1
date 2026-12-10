#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the Windows installers for Arcón locally. There is no CI/CD release pipeline by design:
    every artefact is produced on this machine with pinned package versions from Directory.Packages.props.

.DESCRIPTION
    Produces, under artifacts\:
      Arcon-<version>-win-x64.zip        portable, self-contained (no .NET install needed)
      Arcon-Setup-<version>-win-x64.exe  per-user installer (Inno Setup 6, no admin rights)

.PARAMETER Version
    Overrides the version taken from Directory.Build.props (the same value every assembly uses).

.PARAMETER SkipInstaller
    Only produce the portable zip (useful when Inno Setup is not installed).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1
#>
[CmdletBinding()]
param(
    [string]$Version,
    [switch]$SkipInstaller
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'src/Arcon.Desktop/Arcon.Desktop.csproj'
$publishDir = Join-Path $root 'artifacts/publish/win-x64'
$artifactsDir = Join-Path $root 'artifacts'

function Find-Dotnet {
    $globalJson = Get-Content (Join-Path $root 'global.json') -Raw | ConvertFrom-Json
    $required = "$($globalJson.sdk.version)"

    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft/dotnet/dotnet.exe'),
        (Get-Command dotnet -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
        (Join-Path $env:ProgramFiles 'dotnet/dotnet.exe')
    ) | Where-Object { $_ -and (Test-Path $_) }

    $probeErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        foreach ($candidate in $candidates) {
            # --list-sdks never fails because of global.json, unlike --version.
            try {
                $sdks = (& $candidate --list-sdks 2>&1 | Out-String)
            }
            catch {
                continue
            }

            # global.json uses rollForward=latestFeature, so any 10.0.x feature band satisfies 10.0.100.
            $band = (($required -split '\.')[0..1] -join '\.')
            if ($sdks -match "(?m)^\s*$band\.\d+\s+\[") { return $candidate }
        }    }
    finally {
        $ErrorActionPreference = $probeErrorAction
    }

    throw "No .NET SDK $required (pinned in global.json) was found. Install it or add it to PATH."
}

if (-not $Version) {
    # The version lives in Directory.Build.props (one place for every assembly). Fall back to the project file
    # only if that property disappears, so a stale script never silently ships the wrong number.
    foreach ($props in @((Join-Path $root 'Directory.Build.props'), $project)) {
        if (-not (Test-Path $props)) { continue }
        [xml]$xml = Get-Content $props
        $found = $xml.Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
        if ($found) { $Version = $found; break }
    }
    if (-not $Version) { throw 'Could not determine the release version (expected <Version> in Directory.Build.props).' }
}

$dotnet = Find-Dotnet
Write-Host "Using $dotnet (SDK $(& $dotnet --version))" -ForegroundColor Cyan
Write-Host "Version $Version" -ForegroundColor Cyan

# Self-contained publish pulls the .NET runtime packs (~200 MB). Keep every cache, scratch file and package under
# artifacts/ so the build never depends on spare room on the system drive - but honour an existing NUGET_PACKAGES
# (for example a redirected global cache on another drive) instead of re-downloading everything.
$cacheRoot = Join-Path $artifactsDir '.cache'
New-Item -ItemType Directory -Path $cacheRoot -Force | Out-Null
if (-not $env:NUGET_PACKAGES) { $env:NUGET_PACKAGES = Join-Path $cacheRoot 'packages' }
$env:NUGET_HTTP_CACHE_PATH = Join-Path $cacheRoot 'http-cache'
$env:DOTNET_CLI_HOME = Join-Path $cacheRoot 'dotnet-home'
$env:TEMP = Join-Path $cacheRoot 'temp'
$env:TMP = $env:TEMP
foreach ($dir in @($env:NUGET_PACKAGES, $env:NUGET_HTTP_CACHE_PATH, $env:DOTNET_CLI_HOME, $env:TEMP)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }
New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
New-Item -ItemType Directory -Path $artifactsDir -Force | Out-Null

# Restore with the target runtime: without this the asset graph has no RID section, so RID-specific native assets
# (libSkiaSharp.dll) are left out of the publish output and the app crashes at startup with DllNotFoundException.
# The head multi-targets net10.0 and net10.0-windows10.0.19041.0 (the latter carries the WinRT projection used by
# Windows Hello quick unlock); restore covers both, and publish names the Windows target because -o cannot be used
# with a multi-targeted project.
$windowsTarget = 'net10.0-windows10.0.19041.0'
Write-Host 'restore (win-x64)...' -ForegroundColor Cyan
& $dotnet restore $project -r win-x64
if ($LASTEXITCODE -ne 0) { throw 'dotnet restore (win-x64) failed.' }

Write-Host 'publish (self-contained folder)...' -ForegroundColor Cyan
& $dotnet publish $project `
    -f $windowsTarget `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:Version=$Version `
    -p:PublishSingleFile=false `
    -o $publishDir
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed.' }

$exe = Join-Path $publishDir 'Arcon.exe'
if (-not (Test-Path $exe)) { throw "Expected $exe to exist after publish." }

# Single-file publish still leaves the .pdb and (sometimes) native libraries next to the exe; ship only what runs.
Get-ChildItem $publishDir -Filter '*.pdb' | Remove-Item -Force

$zip = Join-Path $artifactsDir "Arcon-$Version-win-x64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $publishDir '*') -DestinationPath $zip -CompressionLevel Optimal
Write-Host "portable: $zip" -ForegroundColor Green

if ($SkipInstaller) {
    Write-Host 'Skipping the installer (-SkipInstaller).' -ForegroundColor Yellow
    return
}

$iscc = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6/ISCC.exe'),
    (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

if (-not $iscc) {
    Write-Warning 'Inno Setup 6 (ISCC.exe) was not found. Install it from https://jrsoftware.org/isdl.php or use -SkipInstaller.'
    return
}

Write-Host "inno setup: $iscc" -ForegroundColor Cyan
& $iscc (Join-Path $root 'installer/arcon.iss') "/DAppVersion=$Version" "/DSourceDir=$publishDir"
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed.' }

$installer = Join-Path $artifactsDir "Arcon-Setup-$Version-win-x64.exe"
if (-not (Test-Path $installer)) { throw "Expected $installer to exist after compilation." }

foreach ($file in @($zip, $installer)) {
    $size = [math]::Round((Get-Item $file).Length / 1MB, 1)
    Write-Host ("{0} ({1} MB)" -f $file, $size) -ForegroundColor Green
}
