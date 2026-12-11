#Requires -Version 5.1
<#
.SYNOPSIS
    Generates the SPDX 2.2 SBOM for the published Windows build (docs/02 checklist, roadmap 6.7).

.DESCRIPTION
    Uses Microsoft's sbom-tool (Microsoft.Sbom.DotNetTool, command `sbom-tool`) over the published payload:

      -b  artifacts/publish/win-x64      the files that actually ship -> 100 % of the SBOM file inventory
      -bc src                            every shipping project (desktop + mobile heads), tests/ excluded so a
                                         test-only package such as xunit never shows up as a shipped dependency
      -m  artifacts/sbom                 where the manifest lands

    The result is artifacts/sbom/_manifest/spdx_2.2/manifest.spdx.json. It is a release artefact, not source:
    artifacts/ is git-ignored on purpose, the same way the binaries are.

    The Android head is part of src/, so its packages are in the graph too. That is deliberate: one SBOM covers every
    head the product can ship, and the file inventory still describes exactly the Windows payload.

.PARAMETER BuildDir
    Published payload to inventory. Default: artifacts/publish/win-x64 (created by scripts/build-installer.ps1).

.PARAMETER Version
    Package version written into the SBOM. Default: <Version> in Directory.Build.props.

.PARAMETER OutputDir
    Manifest root. Default: artifacts/sbom.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\make-sbom.ps1

.EXAMPLE
    dotnet tool install --global Microsoft.Sbom.DotNetTool   # once, then re-run this script
#>
[CmdletBinding()]
param(
    [string]$BuildDir,
    [string]$Version,
    [string]$OutputDir
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not $BuildDir) { $BuildDir = Join-Path $root 'artifacts/publish/win-x64' }
if (-not $OutputDir) { $OutputDir = Join-Path $root 'artifacts/sbom' }

if (-not (Test-Path -LiteralPath $BuildDir)) {
    throw "No published payload at $BuildDir. Run scripts\build-installer.ps1 first."
}

if (-not $Version) {
    $props = Join-Path $root 'Directory.Build.props'
    $found = Select-String -Path $props -Pattern '<Version>([^<]+)</Version>' | Select-Object -First 1
    if (-not $found) { throw "Could not read <Version> from $props." }
    $Version = $found.Matches[0].Groups[1].Value
}

$tool = Get-Command sbom-tool -ErrorAction SilentlyContinue
if (-not $tool) {
    throw 'sbom-tool is not on PATH. Install the pinned version once with: dotnet tool install --global Microsoft.Sbom.DotNetTool --version 4.1.13'
}

# The version is pinned in dotnet-tools.json, which also serves as the written record of what produced the SBOM. A
# different sbom-tool can silently change the SPDX shape, so refuse to generate with one.
$manifestFile = Join-Path $root '.config/dotnet-tools.json'
if (Test-Path -LiteralPath $manifestFile) {
    $pinned = (Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json).tools.'microsoft.sbom.dotnettool'.version
    $actual = (& sbom-tool --version | Select-Object -First 1).Trim()
    if ($pinned -and $actual -ne $pinned) {
        throw "sbom-tool $actual is installed but dotnet-tools.json pins $pinned. Run: dotnet tool update --global Microsoft.Sbom.DotNetTool --version $pinned"
    }
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$manifest = Join-Path $OutputDir '_manifest/spdx_2.2/manifest.spdx.json'
if (Test-Path -LiteralPath $manifest) { Remove-Item -LiteralPath $manifest -Force }

# -bc src, not the repository root: including tests/ would put xunit into a shipping SBOM, and a vulnerability scanner
# cannot tell that it never reaches the artefact.
& sbom-tool generate -b $BuildDir -bc (Join-Path $root 'src') -pn 'Arcon' -pv $Version -ps 'Arcon' -nsb 'https://arcon.example.invalid' -m $OutputDir
if ($LASTEXITCODE -ne 0) { throw "sbom-tool failed with exit code $LASTEXITCODE." }

if (-not (Test-Path -LiteralPath $manifest)) { throw "sbom-tool reported success but $manifest does not exist." }

$document = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
$packages = @($document.packages)
$files = @($document.files)

if ($packages.Count -le 1) { throw 'The SBOM contains no packages: the dependency graph was not resolved.' }

# The SBOM is only useful if its file inventory is the payload, so prove it: Arcon.exe must be listed with the same
# SHA-256 the file has on disk.
$exe = Join-Path $BuildDir 'Arcon.exe'
if (Test-Path -LiteralPath $exe) {
    $expected = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    $listed = $files | Where-Object { $_.fileName -eq './Arcon.exe' } | Select-Object -First 1
    if (-not $listed) { throw 'Arcon.exe is missing from the SBOM file inventory.' }
    $actual = ($listed.checksums | Where-Object { $_.algorithm -eq 'SHA256' } | Select-Object -First 1).checksumValue
    if ($actual -ne $expected) { throw "Arcon.exe checksum mismatch: SBOM $actual vs disk $expected." }
}

$sizeKb = [Math]::Round((Get-Item -LiteralPath $manifest).Length / 1KB, 1)
Write-Host ''
Write-Host "SBOM written: $manifest" -ForegroundColor Green
Write-Host "  version  : $Version"
Write-Host "  packages : $($packages.Count) (src/ projects; tests/ excluded on purpose)"
Write-Host "  files    : $($files.Count) (the published win-x64 payload)"
Write-Host "  size     : $sizeKb KB"
Write-Host ''
Write-Host 'Attach it to the release next to the artefacts, with its .sha256 file.' -ForegroundColor DarkGray
