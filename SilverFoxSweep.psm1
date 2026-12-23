# SilverFoxSweep.psm1 -- read-only host triage for SilverFox / ValleyRAT (BYOVD + persistence + C2)
# No files are modified. Collect + analyze; everything is evidence/reporting only.

$script:ModuleRoot = $PSScriptRoot

function Get-SilverFoxIocs {
    [CmdletBinding()]
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path $script:ModuleRoot 'iocs\iocs.json' }
    return Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
}

function Get-SilverFoxSnapshot {
    [CmdletBinding()]
    param(
        [switch]$Deep,
        [int]$MaxHashFileMB = 256
    )

    $ioc = Get-SilverFoxIocs

    # --- Run keys -----------------------------------------------------------
    $runKeys = @()
    $runSpecs = @(
        @{ hive = 'HKLM'; key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; ps = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' },
        @{ hive = 'HKLM'; key = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; ps = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' },
        @{ hive = 'HKCU'; key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; ps = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' }
    )
    foreach ($spec in $runSpecs) {
        if (Test-Path -LiteralPath $spec.ps) {
            $item = Get-Item -LiteralPath $spec.ps -ErrorAction SilentlyContinue
            if ($item) {
                foreach ($n in @($item.GetValueNames())) {
                    if ($n) {
                        $runKeys += [pscustomobject]@{
                            hive  = $spec.hive
                            key   = $spec.key
                            name  = $n
                            value = [string]$item.GetValue($n)
                        }
                    }
                }
            }
        }
    }

    # --- Micrkusite registry key --------------------------------------------
    $mic = [pscustomobject]@{ exists = $false; values = @() }
    $micPaths = @('HKCU:\Software\Micrkusite', 'HKLM:\Software\Micrkusite')
    foreach ($mp in $micPaths) {
        if (Test-Path -LiteralPath $mp) {
            $k = Get-Item -LiteralPath $mp -ErrorAction SilentlyContinue
            $mic = [pscustomobject]@{ path = $mp; exists = $true; values = @($k.GetValueNames()) }
            break
        }
    }

    # --- Defender exclusions -------------------------------------------------
    $excl = @()
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        if ($pref.ExclusionPath) { $excl = @($pref.ExclusionPath) }
    } catch { }

    # --- Services / drivers ---------------------------------------------------
    $services = @()
    try {
        $services = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{
                    name         = [string]$_.Name
                    display_name = [string]$_.DisplayName
                    binary_path  = [string]$_.PathName
                    service_type = [string]$_.ServiceType
                    start_mode   = [string]$_.StartMode
                    state        = [string]$_.State
                }
            })
    } catch { }

    # --- Scheduled tasks (only names/actions of interest) ---------------------
    $tasks = @()
    try {
        $allTasks = Get-ScheduledTask -ErrorAction Stop
        foreach ($t in $allTasks) {
            $interesting = $false
            if ($t.TaskName -eq 'Task1' -or $t.TaskName -match '^MicrosoftEdgeUpdateTask') { $interesting = $true }
            if (-not $interesting) {
                foreach ($a in @($t.Actions)) {
                    $txt = ([string]$a.Execute + ' ' + [string]$a.Arguments)
                    if ($txt -match 'Defender\\Exclusions|Exclusions\\Paths|schtasks') { $interesting = $true; break }
                }
            }
            if ($interesting) {
                $acts = @()
                foreach ($a in @($t.Actions)) {
                    $acts += [pscustomobject]@{ execute = [string]$a.Execute; arguments = [string]$a.Arguments }
                }
                $tasks += [pscustomobject]@{
                    name    = [string]$t.TaskName
                    path    = [string]$t.TaskPath
                    state   = [string]$t.State
                    actions = $acts
                }
            }
        }
    } catch { }

    # --- Files: known paths + optional deep name scan -------------------------
    $files = @()

    function Add-SnapFile {
        param([string]$LiteralPath)
        try {
            $fi = Get-Item -LiteralPath $LiteralPath -ErrorAction Stop
            if ($fi -and -not $fi.PSIsContainer) {
                $h = ''
                if ($fi.Length -le ($MaxHashFileMB * 1MB)) {
                    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $fi.FullName -ErrorAction SilentlyContinue).Hash
                    if ($h) { $h = $h.ToLower() }
                }
                $script:filesAdd += [pscustomobject]@{ path = $fi.FullName; size = [int64]$fi.Length; sha256 = [string]$h }
            }
        } catch { }
    }
    $script:filesAdd = @()
    foreach ($p in @($ioc.known_paths)) {
        if ($p) { Add-SnapFile -LiteralPath $p }
    }
    if ($Deep) {
        foreach ($dir in @($ioc.deep_scan_dirs)) {
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            foreach ($nm in @($ioc.file_names)) {
                if (-not $nm) { continue }
                try {
                    $hits = Get-ChildItem -LiteralPath $dir -Recurse -File -Filter $nm -ErrorAction SilentlyContinue
                    foreach ($hh in @($hits)) { Add-SnapFile -LiteralPath $hh.FullName }
                } catch { }
            }
        }
    }
    $files = @($script:filesAdd)

    # --- TCP connections ------------------------------------------------------
    $tcp = @()
    try {
        $tcp = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object {
                $_.RemoteAddress -and $_.RemoteAddress -notin @('0.0.0.0', '::', '::1')
            } | ForEach-Object {
                [pscustomobject]@{
                    local_address  = [string]$_.LocalAddress
                    local_port     = [int]$_.LocalPort
                    remote_address = [string]$_.RemoteAddress
                    remote_port    = [int]$_.RemotePort
                    state          = [string]$_.State
                    owning_process = [int]$_.OwningProcess
                }
            })
    } catch { }

    # --- DNS cache ------------------------------------------------------------
    $dns = @()
    try {
        $dns = @(Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [string]$_.Entry } |
            Where-Object { $_ } | Sort-Object -Unique)
    } catch { }

    # --- Mutexes --------------------------------------------------------------
    $mutexes = @()
    foreach ($m in @($ioc.mutexes)) {
        if (-not $m) { continue }
        try {
            $h = [System.Threading.Mutex]::OpenExisting($m)
            $h.Dispose()
            $mutexes += $m
        } catch { }
    }

    return [pscustomobject]@{
        host         = [string]$env:COMPUTERNAME
        collected_at = (Get-Date).ToUniversalTime().ToString('o')
        os           = [string][System.Environment]::OSVersion.VersionString
        sectors      = [pscustomobject]@{
            run_keys            = @($runKeys)
            micrkusite          = $mic
            defender_exclusions = @($excl)
            services            = @($services)
            scheduled_tasks     = @($tasks)
            files               = @($files)
            tcp_connections     = @($tcp)
            dns_cache           = @($dns)
            mutexes             = @($mutexes)
        }
    }
}

function Invoke-SilverFoxSweep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Snapshot,
        [string]$IocPath
    )

    $ioc = Get-SilverFoxIocs -Path $IocPath
    $findings = New-Object System.Collections.Generic.List[object]
    $s = $Snapshot.sectors
    if (-not $s) { $s = $Snapshot }

    function Add-Finding {
        param([string]$Id, [string]$Severity, [string]$Category, [string]$Title, [string]$Evidence, [string]$Mitre, [string]$Ref)
        $findings.Add([pscustomobject]@{
                Id       = $Id
                Severity = $Severity
                Category = $Category
                Title    = $Title
                Evidence = $Evidence
                Mitre    = $Mitre
                Reference = $Ref
            }) | Out-Null
    }

    $runKeys = @($s.run_keys | Where-Object { $_ })
    $mic = $s.micrkusite
    $excl = @($s.defender_exclusions | Where-Object { $_ })
    $services = @($s.services | Where-Object { $_ })
    $tasks = @($s.scheduled_tasks | Where-Object { $_ })
    $files = @($s.files | Where-Object { $_ })
    $tcp = @($s.tcp_connections | Where-Object { $_ })
    $dns = @($s.dns_cache | Where-Object { $_ })
    $mutexes = @($s.mutexes | Where-Object { $_ })

    $hashes = @()
    foreach ($h in @($ioc.hashes)) { if ($h) { $hashes += ([string]$h).ToLower() } }
    $knownPaths = @()
    foreach ($p in @($ioc.known_paths)) { if ($p) { $knownPaths += ([string]$p).ToLower() } }

    # ---- SF-SVC-001: TCLService -------------------------------------------
    foreach ($svc in $services) {
        $nm = [string]$svc.name
        $dn = [string]$svc.display_name
        if ($nm -ieq 'TCLService' -or $dn -ieq 'TCLService') {
            Add-Finding -Id 'SF-SVC-001' -Severity 'High' -Category 'Persistence' `
                -Title 'TCLService kernel driver present (SilverFox service masquerade)' `
                -Evidence ("name=$nm; display=$dn; path=$($svc.binary_path); start=$($svc.start_mode); state=$($svc.state)") `
                -Mitre 'T1543.003' -Ref 'silverfox/docs/technical-report.md#persistence'
        }
    }

    # ---- SF-SVC-002: driver/service image with non-binary extension --------
    foreach ($svc in $services) {
        $bp = [string]$svc.binary_path
        if ($bp -and ($bp -match '\.(jpg|jpeg|png|bmp|gif|tmp)(\s|"|$)')) {
            Add-Finding -Id 'SF-SVC-002' -Severity 'High' -Category 'Defense Evasion' `
                -Title 'Service/driver image path uses a non-binary extension' `
                -Evidence ("name=$($svc.name); path=$bp; start=$($svc.start_mode)") `
                -Mitre 'T1543.003' -Ref 'silverfox/docs/technical-report.md#byovd'
        }
    }

    # ---- SF-REG-001: HKCU\Software\Micrkusite ------------------------------
    if ($mic -and $mic.exists) {
        Add-Finding -Id 'SF-REG-001' -Severity 'High' -Category 'Persistence' `
            -Title 'Registry key Software\Micrkusite exists (SilverFox config store)' `
            -Evidence ("values=" + (($mic.values | ForEach-Object { [string]$_ }) -join ',')) `
            -Mitre 'T1112' -Ref 'silverfox/docs/technical-report.md#c2-config'
    }

    # ---- SF-REG-002: Run value masquerading as AV --------------------------
    foreach ($rk in $runKeys) {
        $nm = [string]$rk.name
        if ($nm -match '^(Alibaba SecurityHealth|Tencent SecurityHealth)') {
            Add-Finding -Id 'SF-REG-002' -Severity 'Medium' -Category 'Persistence' `
                -Title 'Run key value masquerading as a security-health updater' `
                -Evidence ("$($rk.hive)\$($rk.key) -> $nm = $($rk.value)") `
                -Mitre 'T1547.001' -Ref 'silverfox/docs/technical-report.md#persistence'
        }
    }

    # ---- SF-REG-003: suspicious Defender exclusion --------------------------
    foreach ($e in $excl) {
        $es = [string]$e
        if ($es -match '\\lab\\|\\temp\\|users\\public') {
            Add-Finding -Id 'SF-REG-003' -Severity 'Medium' -Category 'Defense Evasion' `
                -Title 'Defender exclusion points at a staging/temp directory' `
                -Evidence ("ExclusionPath=$es") `
                -Mitre 'T1562.001' -Ref 'silverfox/docs/technical-report.md#defense-evasion'
        }
    }

    # ---- SF-TASK-001 / 002: scheduled tasks ----------------------------------
    foreach ($t in $tasks) {
        $tn = [string]$t.name
        $tpath = [string]$t.path
        if ($tn -match '^MicrosoftEdgeUpdateTask[a-z0-9]{6,8}$') {
            Add-Finding -Id 'SF-TASK-001' -Severity 'Medium' -Category 'Persistence' `
                -Title 'MicrosoftEdgeUpdateTask prefix with random suffix (SilverFox task masquerade)' `
                -Evidence ("task=$tpath$tn; state=$($t.state)") `
                -Mitre 'T1053.005' -Ref 'silverfox/docs/technical-report.md#persistence'
        }
        $actText = ''
        foreach ($a in @($t.actions)) { $actText += ([string]$a.execute + ' ' + [string]$a.arguments + ' ') }
        if ($tn -ieq 'Task1' -or $actText -match 'Defender\\Exclusions|Exclusions\\Paths') {
            Add-Finding -Id 'SF-TASK-002' -Severity 'High' -Category 'Defense Evasion' `
                -Title 'Scheduled task adding a Defender exclusion' `
                -Evidence ("task=$tpath$tn; actions=" + $actText.Trim()) `
                -Mitre 'T1562.001' -Ref 'silverfox/docs/technical-report.md#persistence'
        }
    }

    # ---- SF-FILE-001: known hash --------------------------------------------
    foreach ($f in $files) {
        $h = ([string]$f.sha256).ToLower()
        if ($h -and ($hashes -contains $h)) {
            Add-Finding -Id 'SF-FILE-001' -Severity 'High' -Category 'Execution' `
                -Title 'File matches a known SilverFox / ValleyRAT SHA-256' `
                -Evidence ("path=$($f.path); size=$($f.size); sha256=$h") `
                -Mitre 'T1204.002' -Ref 'silverfox/iocs/silverfox_ioc_list.md'
        }
    }

    # ---- SF-FILE-002: known path ---------------------------------------------
    foreach ($f in $files) {
        $fp = ([string]$f.path).ToLower()
        foreach ($kp in $knownPaths) {
            if ($fp -eq $kp -or $fp.EndsWith($kp)) {
                Add-Finding -Id 'SF-FILE-002' -Severity 'High' -Category 'Defense Evasion' `
                    -Title 'File exists at a known SilverFox drop path' `
                    -Evidence ("path=$($f.path); size=$($f.size); sha256=$($f.sha256)") `
                    -Mitre 'T1105' -Ref 'silverfox/iocs/silverfox_ioc_list.md'
            }
        }
    }

    # ---- SF-NET-001: C2 connection ---------------------------------------------
    $c2ips = @()
    foreach ($ip in @($ioc.c2_ips)) { if ($ip) { $c2ips += [string]$ip } }
    foreach ($c in $tcp) {
        $ra = [string]$c.remote_address
        if ($c2ips -contains $ra) {
            Add-Finding -Id 'SF-NET-001' -Severity 'High' -Category 'Command and Control' `
                -Title 'TCP connection to a known SilverFox C2 address' `
                -Evidence ("remote=$($ra):$($c.remote_port); state=$($c.state); pid=$($c.owning_process)") `
                -Mitre 'T1071.001' -Ref 'silverfox/iocs/silverfox_ioc_list.md'
        }
    }

    # ---- SF-DNS-001: OSS config/payload domain in DNS cache ---------------------
    $dnsDomains = @()
    foreach ($d in @($ioc.dns_domains)) { if ($d) { $dnsDomains += ([string]$d).ToLower() } }
    foreach ($q in $dns) {
        $ql = ([string]$q).ToLower()
        foreach ($dd in $dnsDomains) {
            if ($ql -eq $dd -or $ql.EndsWith('.' + $dd)) {
                Add-Finding -Id 'SF-DNS-001' -Severity 'Medium' -Category 'Command and Control' `
                    -Title 'DNS cache entry matches a SilverFox OSS staging domain' `
                    -Evidence ("query=$q") `
                    -Mitre 'T1071.001' -Ref 'silverfox/iocs/silverfox_ioc_list.md'
            }
        }
    }

    # ---- SF-MUTEX-001: known mutex ------------------------------------------------
    $knownMutexes = @()
    foreach ($m in @($ioc.mutexes)) { if ($m) { $knownMutexes += [string]$m } }
    foreach ($m in $mutexes) {
        $ms = [string]$m
        if ($knownMutexes -contains $ms) {
            Add-Finding -Id 'SF-MUTEX-001' -Severity 'Medium' -Category 'Execution' `
                -Title 'Known SilverFox mutex is present' `
                -Evidence ("mutex=$ms") `
                -Mitre 'T1055' -Ref 'silverfox/iocs/silverfox_ioc_list.md'
        }
    }

    $sorted = @($findings | Sort-Object -Property Id, Evidence)
    $high = @($sorted | Where-Object { $_.Severity -eq 'High' }).Count
    $med = @($sorted | Where-Object { $_.Severity -eq 'Medium' }).Count
    $low = @($sorted | Where-Object { $_.Severity -eq 'Low' }).Count

    return [pscustomobject]@{
        tool         = 'silverfox-sweep'
        version      = '0.1.0'
        host         = [string]$Snapshot.host
        collected_at = [string]$Snapshot.collected_at
        findings     = $sorted
        summary      = [pscustomobject]@{ total = $sorted.Count; high = $high; medium = $med; low = $low }
    }
}

Export-ModuleMember -Function Get-SilverFoxIocs, Get-SilverFoxSnapshot, Invoke-SilverFoxSweep
