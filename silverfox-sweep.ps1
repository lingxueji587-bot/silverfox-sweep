#Requires -Version 5.1
<#
.SYNOPSIS
    silverfox-sweep -- read-only host triage for SilverFox / ValleyRAT indicators.

.DESCRIPTION
    Collects run keys, the Micrkusite registry key, Defender exclusions,
    services/drivers, suspicious scheduled tasks, known file paths/hashes,
    TCP connections, DNS cache entries and mutexes; then reports findings.

    Nothing is modified. Works against the live host or a saved snapshot
    (-SnapshotPath) for offline/repeatable analysis.

.PARAMETER SnapshotPath
    Analyze a previously saved snapshot JSON instead of the live host.

.PARAMETER OutFile
    Write the JSON report to this path.

.PARAMETER CollectOnly
    Only collect and print/save the snapshot JSON.

.PARAMETER CollectOut
    Snapshot output path for -CollectOnly.

.PARAMETER Json
    Emit JSON report instead of a table.

.PARAMETER Deep
    Also scan the configured directories recursively for known file names.

.EXAMPLE
    .\silverfox-sweep.ps1
.EXAMPLE
    .\silverfox-sweep.ps1 -Json -OutFile report.json
.EXAMPLE
    .\silverfox-sweep.ps1 -SnapshotPath .\tests\fixtures\snapshot_hit.json -Json
#>
[CmdletBinding()]
param(
    [string]$SnapshotPath,
    [string]$OutFile,
    [string]$CollectOut,
    [switch]$Json,
    [switch]$CollectOnly,
    [switch]$Deep
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'SilverFoxSweep.psm1') -Force

if ($SnapshotPath) {
    $snap = Get-Content -Raw -LiteralPath $SnapshotPath | ConvertFrom-Json
} else {
    $snap = Get-SilverFoxSnapshot -Deep:$Deep
}

if ($CollectOnly) {
    $snapJson = $snap | ConvertTo-Json -Depth 12
    if ($CollectOut) { Set-Content -LiteralPath $CollectOut -Value $snapJson -Encoding UTF8 }
    else { Write-Output $snapJson }
    exit 0
}

$report = Invoke-SilverFoxSweep -Snapshot $snap

if ($Json) {
    $out = $report | ConvertTo-Json -Depth 10
    if ($OutFile) { Set-Content -LiteralPath $OutFile -Value $out -Encoding UTF8 }
    Write-Output $out
} else {
    Write-Host ("silverfox-sweep {0} - host {1}" -f $report.version, $report.host)
    Write-Host ("collected: {0}" -f $report.collected_at)
    if ($report.summary.total -eq 0) {
        Write-Host 'No SilverFox indicators found.'
    } else {
        $report.findings | Format-Table Id, Severity, Category, Title -AutoSize |
            Out-String -Width 220 | Write-Host
        Write-Host ("total={0} high={1} medium={2} low={3}" -f $report.summary.total, $report.summary.high, $report.summary.medium, $report.summary.low)
        Write-Host ''
        Write-Host "Evidence:"
        foreach ($f in $report.findings) { Write-Host ("  [{0}] {1} :: {2}" -f $f.Id, $f.Title, $f.Evidence) }
    }
    if ($OutFile) {
        $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutFile -Encoding UTF8
        Write-Host ("report written to {0}" -f $OutFile)
    }
}

if ($report.summary.total -gt 0) { exit 1 } else { exit 0 }
