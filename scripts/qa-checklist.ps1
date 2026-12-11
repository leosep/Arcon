#Requires -Version 5.1
<#
.SYNOPSIS
    Walks the manual QA pass of docs/08-MANUAL-QA.md and records the result in docs/qa/<date>-<version>-manual.md.

.DESCRIPTION
    The playbook is the single source of truth: this script parses its case tables, filters them by severity and
    section, prints each case, and writes exactly what the human answers. It never marks anything PASS on its own and
    it never touches the real vault: the app is launched with ARCON_HOME pointing at a throwaway profile.

    P0 = release blocker, P1 = core flow, P2 = polish. A release ships only when every included P0 and P1 is PASS, so
    the script computes that decision for you at the end.

    Answer per case: p (PASS), f (FAIL), s (skip = NOT-RUN, it will ask why). q stops the pass and records the rest as
    NOT-RUN.

    The record is written after every answer to <Output>.partial, so a closed console, a crash or simply stopping for the
    day does not cost the cases already judged. -Resume reads the previous record and asks again only the cases that were
    not PASS/FAIL.

.PARAMETER Build
    The artefact under test (default: the newest Arcon-Setup-*-win-x64.exe in artifacts/). Its SHA-256 is written into
    the record so the results cannot be attributed to a different build.

.PARAMETER Sections
    Which playbook sections to run, e.g. 'A,B,C,G,H'. Default: every desktop section (A-J). K (mobile/macOS) and L
    (cloud sync) are excluded by default because the 0.9.x build is Windows local-only.

.PARAMETER IncludeP2
    Also ask the P2 (polish) cases.

.PARAMETER Launch
    Start the app (artifacts/publish/win-x64/Arcon.exe) with the throwaway ARCON_HOME before the first case.

.PARAMETER Resume
    Continue a previous record: PASS and FAIL answers are kept, NOT-RUN is asked again. Reads <Output> if it exists,
    otherwise <Output>.partial. Implies permission to overwrite <Output>.

.PARAMETER NonInteractive
    Write every included case as NOT-RUN without asking. Useful to pre-create the record or in CI-less automation.

.PARAMETER Output
    Path of the record. Default: docs/qa/<yyyy-MM-dd>-<version>-manual.md.

.PARAMETER ProfileRoot
    Throwaway data root. Default: %TEMP%\arcon-qa-<8 hex chars>. Never point this at %APPDATA%\Arcon.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Launch

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Sections A,B,G,H -IncludeP2

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\qa-checklist.ps1 -Resume
#>
[CmdletBinding()]
param(
    [string]$Playbook,
    [string]$Build,
    [string]$Sections = 'A,B,C,D,E,F,G,H,I,J',
    [switch]$IncludeP2,
    [switch]$Launch,
    [switch]$Resume,
    [switch]$NonInteractive,
    [string]$Output,
    [string]$ProfileRoot,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Playbook) { $Playbook = Join-Path $root 'docs\08-MANUAL-QA.md' }

# Sections K/L/M have a different table (a Platform column instead of Steps) and need hardware this script cannot
# provide: they are recorded by hand in docs/08 #13-15. Refuse loudly instead of guessing their columns.
$hardwareSections = @($Sections.Split(',') | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ -in @('K', 'L', 'M') })
if ($hardwareSections.Count -gt 0) {
    throw "Sections $($hardwareSections -join ', ') need a device/browser/cloud account: run them by hand and copy the rows from docs/08 sections 13-15."
}

# ---------------------------------------------------------------- version + artefact

function Get-ProjectVersion {
    $props = Join-Path $root 'Directory.Build.props'
    if (Test-Path $props) {
        $found = Select-String -Path $props -Pattern '<Version>([^<]+)</Version>' | Select-Object -First 1
        if ($found) { return $found.Matches[0].Groups[1].Value }
    }

    return 'unknown'
}

$version = Get-ProjectVersion
if (-not $Output) { $Output = Join-Path $root ('docs/qa/{0}-{1}-manual.md' -f (Get-Date -Format 'yyyy-MM-dd'), $version) }

if (-not $Build) {
    $Build = Get-ChildItem (Join-Path $root 'artifacts') -Filter 'Arcon-Setup-*-win-x64.exe' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
}

$buildName = 'not built (results apply to the source tree only)'
$buildHash = 'n/a'
if ($Build) {
    if (-not (Test-Path -LiteralPath $Build)) { throw "Build not found: $Build" }
    $buildName = Split-Path -Leaf $Build
    $buildHash = (Get-FileHash -LiteralPath $Build -Algorithm SHA256).Hash.ToLower()
}

# ---------------------------------------------------------------- playbook parsing

function ConvertFrom-MarkdownTableRow {
    param([string]$Line)

    # "| A1 | P0 | steps | expected |" -> cells; a literal pipe inside a cell would split, which the playbook avoids.
    $cells = $Line.Trim().Trim('|').Split('|') | ForEach-Object { $_.Trim() }
    return , $cells
}

function Read-PlaybookCases {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw "Playbook not found: $Path" }

    $cases = New-Object System.Collections.ArrayList
    $section = ''
    $sectionTitle = ''

    foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
        if ($line -match '^##\s+(?<title>.+)$') {
            $sectionTitle = $Matches.title.Trim()
            $section = ''
            # "## 3. A - Install, upgrade, uninstall *(now)*" -> section A, title "A: Install, upgrade, uninstall".
            if ($sectionTitle -match '^\d+\.\s+(?<letter>[A-Z])\s*[-\u2013\u2014]\s+(?<rest>.+)$') {
                $section = $Matches.letter
                $sectionTitle = '{0}: {1}' -f $Matches.letter, ($Matches.rest -replace '\s*\*\(.*\)\*\s*$', '')
            }
            elseif ($sectionTitle -match '^\d+\.\s+(?<letter>[A-Z])\s') { $section = $Matches.letter }
            continue
        }

        if ($line -notmatch '^\|\s*(?<id>[A-Z]\d+)\s*\|\s*(?<sev>P\d)\s*\|') { continue }

        $cells = ConvertFrom-MarkdownTableRow -Line $line
        if ($cells.Count -lt 4) { continue }

        if ($cells.Count -ge 5) {
            $steps = $cells[3]
            $expected = $cells[4]
        }
        else {
            $steps = $cells[2]
            $expected = $cells[3]
        }

        $null = $cases.Add([pscustomobject]@{
                Id       = $cells[0]
                Severity = $cells[1]
                Section  = $section
                Title    = $sectionTitle
                Steps    = $steps
                Expected = $expected
            })
    }

    return $cases
}

$wanted = @($Sections.Split(',') | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ })
$all = Read-PlaybookCases -Path $Playbook
$selected = @($all | Where-Object { $wanted -contains $_.Section -and ($IncludeP2 -or $_.Severity -ne 'P2') })

if ($selected.Count -eq 0) { throw "No cases matched sections '$Sections' in $Playbook" }

# ---------------------------------------------------------------- isolated profile

if (-not $ProfileRoot) {
    $ProfileRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('arcon-qa-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}

New-Item -ItemType Directory -Path $ProfileRoot -Force | Out-Null
$env:ARCON_HOME = $ProfileRoot

# ---------------------------------------------------------------- header answers

$tester = $env:USERNAME
$machine = "$([System.Environment]::OSVersion.VersionString) ($env:PROCESSOR_ARCHITECTURE)"
$display = 'not recorded'

if (-not $NonInteractive) {
    Write-Host ''
    Write-Host 'Arcon manual QA' -ForegroundColor Cyan
    Write-Host "  playbook : $Playbook"
    Write-Host "  build    : $buildName"
    Write-Host "  sha256   : $buildHash"
    Write-Host "  profile  : $ProfileRoot   (ARCON_HOME; throwaway, never your real vault)"
    Write-Host "  cases    : $($selected.Count) ($(($selected | Where-Object { $_.Severity -eq 'P0' }).Count) P0, $(($selected | Where-Object { $_.Severity -eq 'P1' }).Count) P1)"
    Write-Host ''
    $answer = Read-Host "Tester name [$tester]"
    if ($answer) { $tester = $answer }
    $answer = Read-Host "Display scaling and theme, e.g. '150 %, dark' [$display]"
    if ($answer) { $display = $answer }
}

if ($Launch) {
    $app = Join-Path $root 'artifacts/publish/win-x64/Arcon.exe'
    if (-not (Test-Path $app)) { throw "No published build at $app - run scripts\build-installer.ps1 first." }

    Write-Host "Starting $app with ARCON_HOME=$ProfileRoot" -ForegroundColor Cyan
    $process = Start-Process -FilePath $app -PassThru
    Write-Host "  pid $($process.Id). Do not close it unless a case tells you to." -ForegroundColor DarkGray
}

# ---------------------------------------------------------------- record helpers

function Format-Counts {
    param([object[]]$Items)

    if ($Items.Count -eq 0) { return 'n/a' }
    return '{0}/{1}' -f (@($Items | Where-Object { $_.Result -eq 'PASS' }).Count), $Items.Count
}

function Get-Decision {
    param([object[]]$Rows, [int]$Total)

    # Inlined on purpose: a helper that returns a 0/1-element array from a function comes back as $null or a scalar,
    # whose .Count is empty on PS 5.1 and would make one FAIL look like zero blockers.
    $blockers = @($Rows | Where-Object { $_.Case.Severity -in @('P0', 'P1') -and $_.Result -ne 'PASS' })
    if ($Rows.Count -lt $Total) {
        return 'IN PROGRESS: {0} of {1} case(s) answered, {2} P0/P1 not PASS so far' -f $Rows.Count, $Total, $blockers.Count
    }

    if ($blockers.Count -eq 0) {
        return 'READY (P0 and P1 all PASS) - pending the artefact SHA-256 publication'
    }

    return 'BLOCKED: {0} P0/P1 case(s) not PASS ({1})' -f $blockers.Count, (($blockers | ForEach-Object { $_.Case.Id }) -join ', ')
}

function Write-QaRecord {
    param([string]$Path, [object[]]$Rows, [int]$Total, [string]$Status)

    $p0 = @($Rows | Where-Object { $_.Case.Severity -eq 'P0' })
    $p1 = @($Rows | Where-Object { $_.Case.Severity -eq 'P1' })
    $p2 = @($Rows | Where-Object { $_.Case.Severity -eq 'P2' })

    $lines = New-Object System.Collections.ArrayList
    $null = $lines.Add("# QA $version - manual pass - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
    $null = $lines.Add('')
    $null = $lines.Add("Build: ``$buildName`` | sha256 ``$buildHash``")
    $null = $lines.Add("Tester: $tester | Machine: $machine | Display/theme: $display")
    $null = $lines.Add("Playbook: docs/08-MANUAL-QA.md sections $Sections | Profile: ARCON_HOME=$ProfileRoot")
    $null = $lines.Add("Answered: $($Rows.Count) of $Total case(s)")
    $null = $lines.Add('')
    $null = $lines.Add('| ID | Sev | Result | Notes / issue link |')
    $null = $lines.Add('|---|---|---|---|')
    foreach ($row in $Rows) {
        $note = $row.Note
        if (-not $note) { $note = '' }
        $note = $note.Replace('|', '\|')
        $null = $lines.Add("| $($row.Case.Id) | $($row.Case.Severity) | $($row.Result) | $note |")
    }

    $null = $lines.Add('')
    $null = $lines.Add("Summary: P0 $(Format-Counts $p0) | P1 $(Format-Counts $p1) | P2 $(Format-Counts $p2)")
    $null = $lines.Add("Release decision: $(Get-Decision -Rows $Rows -Total $Total)")
    $null = $lines.Add('')
    $null = $lines.Add($Status)

    Set-Content -LiteralPath $Path -Value $lines -Encoding UTF8
}

# ---------------------------------------------------------------- the pass

$results = New-Object System.Collections.ArrayList
$journalPath = $Output + '.partial'
$previous = @{}

if ($Resume) {
    $source = $null
    if (Test-Path -LiteralPath $Output) { $source = $Output }
    elseif (Test-Path -LiteralPath $journalPath) { $source = $journalPath }

    if ($source) {
        foreach ($line in Get-Content -LiteralPath $source -Encoding UTF8) {
            if ($line -match '^\|\s*(?<id>[A-Z]\d+)\s*\|\s*P\d\s*\|\s*(?<res>PASS|FAIL|NOT-RUN)\s*\|\s*(?<note>.*?)\s*\|\s*$') {
                $previous[$Matches.id] = [pscustomobject]@{
                    Result = $Matches.res
                    Note   = $Matches.note.Replace('\|', '|')
                }
            }
        }

        Write-Host "Resuming from $source : $($previous.Count) case(s) already answered (PASS/FAIL are kept, NOT-RUN is asked again)." -ForegroundColor Cyan
    }
    else {
        Write-Host "Nothing to resume at $Output (no .partial either); starting at the first case." -ForegroundColor Yellow
    }
}

$stopped = $false

foreach ($case in $selected) {
    if ($stopped) {
        $null = $results.Add([pscustomobject]@{ Case = $case; Result = 'NOT-RUN'; Note = 'the pass was stopped before this case' })
        continue
    }

    Write-Host ''
    Write-Host ("[{0}] {1}  {2}" -f $case.Id, $case.Severity, $case.Title) -ForegroundColor Yellow
    Write-Host "  Steps:    $($case.Steps)"
    Write-Host "  Expected: $($case.Expected)" -ForegroundColor DarkGray

    if ($previous.ContainsKey($case.Id) -and $previous[$case.Id].Result -ne 'NOT-RUN') {
        $kept = $previous[$case.Id]
        $null = $results.Add([pscustomobject]@{ Case = $case; Result = $kept.Result; Note = $kept.Note })
        Write-Host ("  kept from the previous pass: {0} {1}" -f $kept.Result, $kept.Note) -ForegroundColor DarkGray
        continue
    }

    if ($NonInteractive) {
        $null = $results.Add([pscustomobject]@{ Case = $case; Result = 'NOT-RUN'; Note = '-NonInteractive: not executed' })
        continue
    }

    $result = ''
    $invalid = 0
    while ($result -eq '') {
        # "$key" not $key.Trim(): at EOF (piped or closed stdin) Read-Host returns $null and a method call on it would
        # end the pass with an exception instead of the journal.
        $key = "$(Read-Host '  [P]ass [F]ail [S]kip(NOT-RUN) [Q]uit')".Trim().ToLowerInvariant()
        switch ($key) {
            'p' { $result = 'PASS' }
            'f' { $result = 'FAIL' }
            's' { $result = 'NOT-RUN' }
            'q' { $stopped = $true; $result = 'NOT-RUN' }
            default {
                $invalid++
                if ($invalid -ge 20) {
                    throw 'Too many invalid answers (or standard input closed). The journal in <Output>.partial keeps what was already answered: re-run with -Resume.'
                }
                Write-Host '  p, f, s or q.' -ForegroundColor DarkGray
            }
        }
    }

    if ($stopped) {
        $null = $results.Add([pscustomobject]@{ Case = $case; Result = 'NOT-RUN'; Note = 'the pass was stopped at this case' })
        continue
    }

    $note = ''
    if ($result -ne 'PASS') {
        $note = Read-Host '  Why? (one line; a FAIL needs an issue link before release)'
    }

    $null = $results.Add([pscustomobject]@{ Case = $case; Result = $result; Note = $note })

    # Journal after every answer: a closed console or a crash must not cost the cases already judged.
    Write-QaRecord -Path $journalPath -Rows $results.ToArray() -Total $selected.Count -Status 'JOURNAL: the pass is still running. Re-run with -Resume to continue from here.'
}

# ---------------------------------------------------------------- the record

if ((Test-Path $Output) -and -not $Force -and -not $Resume) {
    throw "Refusing to overwrite $Output. Re-run with -Force if that pass is obsolete."
}

Write-QaRecord -Path $Output -Rows $results.ToArray() -Total $selected.Count -Status 'NOT-RUN is an honest result; PASS on a platform that was not touched is not. Record why a case was skipped.'
if (Test-Path -LiteralPath $journalPath) { Remove-Item -LiteralPath $journalPath -Force }

# ---------------------------------------------------------------- console summary

$decision = Get-Decision -Rows $results.ToArray() -Total $selected.Count
$blockers = @($results | Where-Object { $_.Case.Severity -in @('P0', 'P1') -and $_.Result -ne 'PASS' })
$p0 = @($results | Where-Object { $_.Case.Severity -eq 'P0' })
$p1 = @($results | Where-Object { $_.Case.Severity -eq 'P1' })
$p2 = @($results | Where-Object { $_.Case.Severity -eq 'P2' })

Write-Host ''
Write-Host 'Summary' -ForegroundColor Cyan
Write-Host "  P0 $(Format-Counts $p0) | P1 $(Format-Counts $p1) | P2 $(Format-Counts $p2)"
Write-Host "  $decision" -ForegroundColor $(if ($blockers.Count -eq 0) { 'Green' } else { 'Red' })
Write-Host "  record: $Output" -ForegroundColor Cyan
Write-Host ''
Write-Host "Clean up when you are done: close Arcon, then 'Remove-Item -Recurse -Force $ProfileRoot'." -ForegroundColor DarkGray

if ($blockers.Count -gt 0) { exit 2 }
