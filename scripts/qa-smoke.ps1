#Requires -Version 5.1
<#
.SYNOPSIS
    The mechanical half of the manual QA pass in docs/08-MANUAL-QA.md: build, tests, package audit, isolated-profile
    launch, on-disk leak scan and "no network" check. Optionally installs and removes the real installer.

.DESCRIPTION
    This is a filter, not a replacement for the manual pass. Everything that needs eyes, ears, a real phone or a real
    website stays in docs/08-MANUAL-QA.md and is recorded by hand in docs/qa/<date>-<version>.md.

    Every check runs against an isolated ARCON_HOME profile in the temp directory, so it never touches the developer's
    real vault at %APPDATA%\Arcon.

.PARAMETER SkipBuild
    Do not run `dotnet build` (assumes the binary in bin\Debug is current).

.PARAMETER SkipTests
    Do not run `dotnet test`.

.PARAMETER Installer
    Also build the installer and run the silent install / launch / uninstall smoke test (needs Inno Setup 6).

.PARAMETER KeepProfile
    Leave the isolated profile on disk for inspection (the path is printed).

.PARAMETER ProfileRoot
    Use this folder as the isolated ARCON_HOME instead of a fresh temp directory.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\qa-smoke.ps1 -Installer -KeepProfile
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$Installer,
    [switch]$KeepProfile,
    [string]$ProfileRoot
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$solution = Join-Path $root 'Arcon.sln'
$results = New-Object System.Collections.ArrayList

function Add-Result {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail = '')
    [void]$results.Add([pscustomobject]@{ Id = $Id; Check = $Name; Status = $Status; Detail = $Detail })
    $colour = switch ($Status) {
        'PASS' { 'Green' }
        'FAIL' { 'Red' }
        'SKIP' { 'Yellow' }
        default { 'Gray' }
    }
    Write-Host ("[{0}] {1,-28} {2}" -f $Status, $Name, $Detail) -ForegroundColor $colour
}

function Find-Dotnet {
    $globalJson = Get-Content (Join-Path $root 'global.json') -Raw | ConvertFrom-Json
    $required = "$($globalJson.sdk.version)"
    $band = (($required -split '\.')[0..1] -join '\.')

    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft/dotnet/dotnet.exe'),
        (Get-Command dotnet -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
        (Join-Path $env:ProgramFiles 'dotnet/dotnet.exe')
    ) | Where-Object { $_ -and (Test-Path $_) }

    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        foreach ($candidate in $candidates) {
            try { $sdks = (& $candidate --list-sdks 2>&1 | Out-String) } catch { continue }
            # global.json uses rollForward=latestFeature: any 10.0.x band satisfies a pinned 10.0.100.
            if ($sdks -match "(?m)^\s*$band\.\d+\s+\[") { return $candidate }
        }
    }
    finally {
        $ErrorActionPreference = $saved
    }

    throw "No .NET SDK matching $required (pinned in global.json) was found."
}

function Stop-Quietly {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process -or $Process.HasExited) { return }
    [void]$Process.CloseMainWindow()
    if (-not $Process.WaitForExit(10000)) {
        try { $Process.Kill() } catch { }
        [void]$Process.WaitForExit(5000)
    }
}

function Start-Arcon {
    param([string]$Exe, [string]$DataRoot, [int]$TimeoutSeconds = 30)

    $previous = $env:ARCON_HOME
    $env:ARCON_HOME = $DataRoot
    try {
        $process = Start-Process -FilePath $Exe -PassThru
    }
    finally {
        $env:ARCON_HOME = $previous
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
        if ($process.HasExited) { break }
        $process.Refresh()
        if ($process.MainWindowHandle -ne [IntPtr]::Zero -and $process.MainWindowTitle) { return $process }
    }

    if ($process.HasExited) {
        throw "Arcon exited during startup (exit code $($process.ExitCode))."
    }

    # Still running but never showed a window: return it anyway so the caller can report and close it.
    return $process
}

$dotnet = Find-Dotnet
$env:PATH = (Split-Path -Parent $dotnet) + ';' + $env:PATH
Write-Host "dotnet: $dotnet (SDK $(& $dotnet --version))" -ForegroundColor Cyan

# ---------------------------------------------------------------- build, tests, packages
if (-not $SkipBuild) {
    $output = & $dotnet build $solution -v m 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Add-Result 'S1' 'dotnet build' 'FAIL' (($output -split "`n" | Where-Object { $_ -match 'error' } | Select-Object -First 3) -join ' | ')
    }
    else {
        $warnings = '0'
        if ($output -match '(\d+)\s+Warning\(s\)') { $warnings = $Matches[1] }
        Add-Result 'S1' 'dotnet build' $(if ($warnings -eq '0') { 'PASS' } else { 'FAIL' }) "$warnings warning(s)"
    }
}

if (-not $SkipTests) {
    $output = & $dotnet test $solution --no-build 2>&1 | Out-String
    # One summary line per test project: add them up instead of trusting the first one.
    $failed = 0
    $passed = 0
    foreach ($match in [regex]::Matches($output, 'Failed:\s+(\d+),\s+Passed:\s+(\d+)')) {
        $failed += [int]$match.Groups[1].Value
        $passed += [int]$match.Groups[2].Value
    }
    if ($LASTEXITCODE -ne 0 -or $failed -ne 0 -or $passed -eq 0) {
        Add-Result 'S2' 'dotnet test' 'FAIL' "failed=$failed passed=$passed"
    }
    else {
        Add-Result 'S2' 'dotnet test' 'PASS' "$passed passed, 0 failed"
    }
}

$output = & $dotnet list $solution package --vulnerable --include-transitive 2>&1 | Out-String
if ($output -match 'has the following vulnerable packages') {
    Add-Result 'S3' 'vulnerable packages' 'FAIL' 'see the output above'
    Write-Host $output
}
else {
    Add-Result 'S3' 'vulnerable packages' 'PASS' 'no advisories'
}

# ---------------------------------------------------------------- isolated profile and launch
$profile = $ProfileRoot
if (-not $profile) {
    $profile = Join-Path ([System.IO.Path]::GetTempPath()) ('arcon-qa-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
New-Item -ItemType Directory -Path $profile -Force | Out-Null
Write-Host "profile: $profile" -ForegroundColor Cyan

$published = Join-Path $root 'artifacts/publish/win-x64/Arcon.exe'
$debug = Join-Path $root 'src/Arcon.Desktop/bin/Debug/net10.0/Arcon.exe'

# Test the newest binary: a stale artefacts/publish folder must not shadow the build that was just made.
$exe = $debug
$label = 'Debug build (bin/Debug)'
if ((Test-Path $published) -and ((Get-Item $published).LastWriteTime -gt (Get-Item $debug -ErrorAction SilentlyContinue).LastWriteTime)) {
    $exe = $published
    $label = 'published build (artifacts/publish)'
}

if (-not (Test-Path $exe)) {
    Add-Result 'S4' 'app launch' 'SKIP' 'no Arcon.exe: build first (or run scripts/build-installer.ps1)'
}
else {
    Add-Result 'S4' 'build under test' 'PASS' $label

    $process = $null
    try {
        $process = Start-Arcon -Exe $exe -DataRoot $profile
        if ($process.HasExited) {
            Add-Result 'S5' 'app starts' 'FAIL' "exited with $($process.ExitCode)"
        }
        elseif ($process.MainWindowHandle -eq [IntPtr]::Zero) {
            Add-Result 'S5' 'app starts' 'FAIL' 'no main window within the timeout'
        }
        else {
            Add-Result 'S5' 'app starts' 'PASS' "window '$($process.MainWindowTitle)'"

            # docs/08 H2: nothing may talk to the network (no telemetry, no update check, no HIBP by default).
            $connections = @()
            try {
                $connections = @(Get-NetTCPConnection -OwningProcess $process.Id -ErrorAction SilentlyContinue |
                    Where-Object { $_.State -in @('Established', 'SynSent') })
            }
            catch {
                Add-Result 'S6' 'no outbound network' 'SKIP' "could not query connections: $($_.Exception.Message)"
                $connections = $null
            }
            if ($null -ne $connections) {
                if ($connections.Count -gt 0) {
                    Add-Result 'S6' 'no outbound network' 'FAIL' (($connections | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" }) -join ', ')
                }
                else {
                    Add-Result 'S6' 'no outbound network' 'PASS' 'no established connections'
                }
            }
        }
    }
    catch {
        Add-Result 'S5' 'app starts' 'FAIL' $_.Exception.Message
    }
    finally {
        Stop-Quietly -Process $process
    }
}

# ---------------------------------------------------------------- on-disk leak scan (docs/08 H1/H3/H4)
$allowed = @(
    '^vault[\\/]vault\.arc$',
    '^vault[\\/]vault\.meta$',
    '^vault[\\/]vault\.arc\.bak-\d+$',
    '^vault[\\/]quick-unlock\.json$',
    '^device-key\.dat$',
    '^settings\.json$'
)

$files = @(Get-ChildItem -Path $profile -Recurse -File -ErrorAction SilentlyContinue)
$unexpected = @($files | ForEach-Object {
        $relative = $_.FullName.Substring($profile.Length).TrimStart('\', '/')
        if (-not ($allowed | Where-Object { $relative -match $_ })) { $relative }
    })

if ($unexpected.Count -gt 0) {
    Add-Result 'S7' 'profile file set' 'FAIL' ("unexpected: " + ($unexpected -join ', '))
}
else {
    Add-Result 'S7' 'profile file set' 'PASS' "$($files.Count) file(s), all expected"
}

$settings = Join-Path $profile 'settings.json'
if (Test-Path $settings) {
    try {
        $json = Get-Content $settings -Raw | ConvertFrom-Json
        $suspicious = @($json.PSObject.Properties | Where-Object { $_.Name -match '(?i)pass|secret|token|key|credential' })
        if ($suspicious.Count -gt 0) {
            Add-Result 'S8' 'settings is non-secret' 'FAIL' (($suspicious | ForEach-Object { $_.Name }) -join ', ')
        }
        else {
            Add-Result 'S8' 'settings is non-secret' 'PASS' 'no secret-looking settings'
        }
    }
    catch {
        Add-Result 'S8' 'settings is non-secret' 'FAIL' "settings.json is not valid JSON: $($_.Exception.Message)"
    }
}
else {
    Add-Result 'S8' 'settings is non-secret' 'SKIP' 'settings.json was not written (nothing changed in the app)'
}

# ---------------------------------------------------------------- optional installer smoke (docs/08 A1/A4)
if ($Installer) {
    $iscc = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6/ISCC.exe'),
        (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    ) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

    if (-not $iscc) {
        Add-Result 'S9' 'installer smoke' 'SKIP' 'Inno Setup 6 (ISCC.exe) not installed'
    }
    else {
        & (Join-Path $PSScriptRoot 'build-installer.ps1') | Out-Host
        $setup = Get-ChildItem (Join-Path $root 'artifacts') -Filter 'Arcon-Setup-*-win-x64.exe' -File |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1

        if (-not $setup) {
            Add-Result 'S9' 'installer smoke' 'FAIL' 'no setup executable in artifacts/'
        }
        else {
            $installDir = Join-Path ([System.IO.Path]::GetTempPath()) ('arcon-install-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            $installLog = Join-Path $installDir 'install.log'
            New-Item -ItemType Directory -Path $installDir -Force | Out-Null

            try {
                $install = Start-Process -FilePath $setup.FullName -PassThru -Wait -ArgumentList @(
                    '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CURRENTUSER',
                    "/DIR=$installDir", "/LOG=$installLog")
                $installed = Join-Path $installDir 'Arcon.exe'
                if ($install.ExitCode -ne 0 -or -not (Test-Path $installed)) {
                    Add-Result 'S9' 'installer smoke' 'FAIL' "install exit code $($install.ExitCode); log: $installLog"
                }
                else {
                    $uninstaller = Join-Path $installDir 'unins000.exe'
                    $proc = $null
                    try {
                        $proc = Start-Arcon -Exe $installed -DataRoot $profile
                        $started = -not $proc.HasExited -and $proc.MainWindowHandle -ne [IntPtr]::Zero
                    }
                    catch {
                        $started = $false
                    }
                    finally {
                        Stop-Quietly -Process $proc
                    }

                    if (-not $started) {
                        Add-Result 'S9' 'installer smoke' 'FAIL' 'the installed Arcon.exe did not start'
                    }
                    elseif (-not (Test-Path $uninstaller)) {
                        Add-Result 'S9' 'installer smoke' 'FAIL' 'no uninstaller next to Arcon.exe'
                    }
                    else {
                        $uninstall = Start-Process -FilePath $uninstaller -PassThru -Wait -ArgumentList @(
                            '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
                        Start-Sleep -Seconds 2
                        $gone = -not (Test-Path $installed)
                        $dataKept = Test-Path $profile
                        if ($uninstall.ExitCode -ne 0) {
                            Add-Result 'S9' 'installer smoke' 'FAIL' "uninstall exit code $($uninstall.ExitCode)"
                        }
                        elseif (-not $gone) {
                            Add-Result 'S9' 'installer smoke' 'FAIL' 'the uninstaller left Arcon.exe behind'
                        }
                        elseif (-not $dataKept) {
                            Add-Result 'S9' 'installer smoke' 'FAIL' 'the uninstaller deleted the ARCON_HOME profile (must survive)'
                        }
                        else {
                            Add-Result 'S9' 'installer smoke' 'PASS' 'install → start → uninstall, profile kept'
                        }
                    }
                }
            }
            finally {
                if (Test-Path $installDir) {
                    try { Remove-Item $installDir -Recurse -Force } catch { }
                }
            }
        }
    }
}
else {
    Add-Result 'S9' 'installer smoke' 'SKIP' 'use -Installer (needs Inno Setup 6)'
}

# ---------------------------------------------------------------- summary
if (-not $KeepProfile) {
    try { Remove-Item $profile -Recurse -Force } catch { }
}
else {
    Write-Host "profile kept: $profile" -ForegroundColor Yellow
}

Write-Host ''
$results | Format-Table -AutoSize | Out-Host

$failed = @($results | Where-Object { $_.Status -eq 'FAIL' })
$total = $results.Count
$passed = @($results | Where-Object { $_.Status -eq 'PASS' }).Count
Write-Host ("{0}/{1} checks passed, {2} failed" -f $passed, $total, $failed.Count) `
    -ForegroundColor $(if ($failed.Count -eq 0) { 'Green' } else { 'Red' })
Write-Host 'Reminder: this does not replace the manual pass in docs/08-MANUAL-QA.md.' -ForegroundColor Yellow

if ($failed.Count -gt 0) { exit 1 }
