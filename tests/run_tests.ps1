# SilverFoxSweep test runner (no admin required)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'SilverFoxSweep.psm1') -Force

$script:fail = 0
function Assert {
    param([bool]$Cond, [string]$Msg)
    if ($Cond) { Write-Host "PASS $Msg" -ForegroundColor Green }
    else { Write-Host "FAIL $Msg" -ForegroundColor Red; $script:fail++ }
}

$hit = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fixtures\snapshot_hit.json') | ConvertFrom-Json
$clean = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fixtures\snapshot_clean.json') | ConvertFrom-Json

$rep = Invoke-SilverFoxSweep -Snapshot $hit
$ids = @($rep.findings | ForEach-Object { $_.Id })

$expected = @(
    'SF-SVC-001', 'SF-SVC-002', 'SF-REG-001', 'SF-REG-002', 'SF-REG-003',
    'SF-TASK-001', 'SF-TASK-002', 'SF-FILE-001', 'SF-FILE-002',
    'SF-NET-001', 'SF-DNS-001', 'SF-MUTEX-001'
)
foreach ($want in $expected) { Assert ($ids -contains $want) "hit fixture triggers $want" }

Assert ($rep.summary.total -gt 0) "hit fixture has findings (total=$($rep.summary.total))"
Assert ($rep.summary.high -ge 6) "hit fixture has high findings ($($rep.summary.high))"

$rep2 = Invoke-SilverFoxSweep -Snapshot $clean
Assert ($rep2.summary.total -eq 0) "clean fixture yields no findings (total=$($rep2.summary.total))"

# evidence sanity
$net = $rep.findings | Where-Object { $_.Id -eq 'SF-NET-001' }
Assert ($net.Evidence -match '8\.218\.106\.149') "SF-NET-001 evidence contains C2 IP"
$svc = $rep.findings | Where-Object { $_.Id -eq 'SF-SVC-001' }
Assert ($svc.Evidence -match 'TCLService') "SF-SVC-001 evidence names TCLService"

# CLI smoke (analyze snapshot, JSON out)
$out = Join-Path $env:TEMP ("sf-sweep-" + [guid]::NewGuid().ToString('N') + ".json")
$sweep = Join-Path $root 'silverfox-sweep.ps1'
$cleanPath = Join-Path $PSScriptRoot 'fixtures\snapshot_clean.json'
$hitPath = Join-Path $PSScriptRoot 'fixtures\snapshot_hit.json'
$null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sweep -SnapshotPath $cleanPath -Json -OutFile $out 2>&1
$code = $LASTEXITCODE
Assert ($code -eq 0) "CLI exit code 0 on clean snapshot (got $code)"
Assert (Test-Path -LiteralPath $out) "CLI wrote JSON report"
if (Test-Path -LiteralPath $out) {
    $j = Get-Content -Raw -LiteralPath $out | ConvertFrom-Json
    Assert ($j.tool -eq 'silverfox-sweep') "JSON report has tool name"
    Assert ($j.summary.total -eq 0) "JSON report total=0 for clean snapshot"
    Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
}

$null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sweep -SnapshotPath $hitPath -Json 2>&1
$code2 = $LASTEXITCODE
Assert ($code2 -eq 1) "CLI exit code 1 on hit snapshot (got $code2)"

# IOC data sanity
$ioc = Get-SilverFoxIocs
Assert ($ioc.hashes.Count -ge 6) "iocs.json has hashes"
Assert ($ioc.c2_ips -contains '8.218.106.149') "iocs.json has C2 ip"

if ($script:fail -gt 0) {
    Write-Host ("`nFAILED: {0} assertion(s)" -f $script:fail) -ForegroundColor Red
    exit 1
}
Write-Host "`nALL TESTS PASSED" -ForegroundColor Green
exit 0
