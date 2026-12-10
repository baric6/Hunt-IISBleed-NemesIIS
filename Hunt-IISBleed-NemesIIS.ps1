#Requires -RunAsAdministrator
<#
  Hunt-IISBleed-NemesIIS.ps1   (READ-ONLY - changes nothing on the server)

  Checks a Windows Server IIS box for exposure to, and signs of, the Dec 2026 IIS bugs:
    IISBleed / iis2bleed  CVE-2026-145705  http.sys HTTP/2-3 range over-read -> leaks web.config/machineKey -> forged ViewState RCE
                                           Fix (Server): KB5133464 (Dec 8 2026 OS cumulative update)
    NemesIIS              CVE-2026-142748  ASP.NET (.NET Framework) runtime-compilation code injection -> unauth RCE
                                           Fix: Dec 8 2026 .NET Framework update + restart. Hallmark: w3wp.exe -> vbc.exe (x2 per request)

  Usage (elevated PowerShell):
    powershell -ExecutionPolicy Bypass -File .\Hunt-IISBleed-NemesIIS.ps1
    powershell -ExecutionPolicy Bypass -File .\Hunt-IISBleed-NemesIIS.ps1 -Since 2026-12-01

  Output: C:\IRHunt\<HOST>_<time>\  (findings.csv + supporting CSVs). IIS log times are UTC.
#>
param(
    [datetime]$Since   = '2026-11-25',
    [string]  $OutRoot = 'C:\IRHunt'
)

$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $OutRoot ("{0}_{1:yyyyMMdd_HHmm}" -f $env:COMPUTERNAME, (Get-Date))
New-Item -ItemType Directory -Path $out -Force | Out-Null
$findings = New-Object System.Collections.Generic.List[object]
function Hit($sev, $area, $detail) {
    $findings.Add([pscustomobject]@{ Severity = $sev; Area = $area; Detail = $detail })
    $color = @{ HIGH = 'Red'; MED = 'Yellow'; INFO = 'Cyan'; OK = 'Green' }[$sev]
    Write-Host ("[{0}] {1}: {2}" -f $sev, $area, $detail) -ForegroundColor $color
}
Write-Host "`n=== IISBleed / NemesIIS hunt on $env:COMPUTERNAME since $($Since.ToString('yyyy-MM-dd')) ===`n"

# ---------------------------------------------------------------- 1. Patch state
# Installed KBs from Get-HotFix plus Windows Update history (each misses some updates the other shows)
$hf = Get-HotFix | Sort-Object InstalledOn
$hf | Select-Object HotFixID, Description, InstalledOn | Export-Csv "$out\hotfixes.csv" -NoTypeInformation
$kbs = @($hf.HotFixID)
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $n = $searcher.GetTotalHistoryCount()
    if ($n -gt 0) {
        $wu = $searcher.QueryHistory(0, $n) | Where-Object { $_.ResultCode -in 2, 3 -and $_.Title } |
              Select-Object Date, Title, @{ n = 'KB'; e = { if ($_.Title -match '\((KB\d+)\)') { $Matches[1] } } }
        $wu | Export-Csv "$out\windows_update_history.csv" -NoTypeInformation
        $kbs += @($wu | ForEach-Object { $_.KB } | Where-Object { $_ })
    }
} catch { }
$kbs = @($kbs | Select-Object -Unique)

$os     = Get-CimInstance Win32_OperatingSystem
$build  = [int]$os.BuildNumber
$boot   = $os.LastBootUpTime
$osName = @{ 14393 = 'Server 2016'; 17763 = 'Server 2019'; 20348 = 'Server 2022'; 26100 = 'Server 2025' }[$build]
if (-not $osName) { $osName = "build $build" }
function FileVer($f) {
    foreach ($s in $f.VersionInfo.ProductVersion, $f.VersionInfo.FileVersion) { if ($s -match '^\d+(\.\d+){3}') { return [version]$Matches[0] } }
}

# IISBleed (CVE-2026-145705): December 8 2026 Windows cumulative update
$osKB = @{ 17763 = @('KB5134640'); 20348 = @('KB5133464'); 26100 = @('KB5134635', 'KB5134633') }[$build]
if ($osKB) {
    $have = $osKB | Where-Object { $kbs -contains $_ }
    if ($have) { Hit OK 'Patch: IISBleed' "$($have -join '/') (December 2026 Windows update for $osName) is installed" }
    else { Hit HIGH 'Patch: IISBleed' "$($osKB -join ' or ') (December 2026 Windows update for $osName) is NOT installed" }
} else {
    Hit INFO 'Patch: IISBleed' "No published IISBleed fix for $osName in this script - check MSRC CVE-2026-145705"
}

# NemesIIS (CVE-2026-142748): December 8 2026 .NET Framework update - a separate package from the Windows update
$netKB = @{ 14393 = @('KB5137295', 'KB5134786'); 17763 = @('KB5137289', 'KB5137290'); 20348 = @('KB5137284', 'KB5137287'); 26100 = @('KB5137282') }[$build]
$haveNet = $netKB | Where-Object { $kbs -contains $_ }
if ($haveNet) { Hit OK 'Patch: NemesIIS' "$($haveNet -join '/') (December 2026 .NET Framework update for $osName) is installed" }
elseif ($netKB) { Hit INFO 'Patch: NemesIIS' "None of $($netKB -join ', ') is listed as installed - the System.Web.dll check below decides" }

# Deciding test for NemesIIS: version of the patched System.Web.dll on disk (changes only once the update is in and the server restarted)
$sw4 = Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
if ($sw4) {
    $rel   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
    $need4 = if ($rel -ge 533320) { [version]'4.8.9366.0' } elseif ($rel -ge 528040) { [version]'4.8.4813.0' } else { [version]'4.7.4152.0' }
    $v4    = FileVer $sw4
    if ($v4 -and $v4 -ge $need4) { Hit OK 'Patch: NemesIIS' ".NET 4.x System.Web.dll is $v4 (fixed build $need4 or later) - patched" }
    elseif ($v4) { Hit HIGH 'Patch: NemesIIS' ".NET 4.x System.Web.dll is $v4, below fixed build $need4 - NOT patched, or patched but not restarted" }
}
$sw2   = Get-Item "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
$need2 = @{ 14393 = 8990; 17763 = 9077; 20348 = 9192; 26100 = 9192 }[$build]
if ($sw2 -and $need2) {
    $v2 = FileVer $sw2
    if ($v2 -and $v2.Revision -ge $need2) { Hit OK 'Patch: NemesIIS' ".NET 3.5 System.Web.dll is $v2 (fixed build 2.0.50727.$need2 or later) - patched" }
    elseif ($v2) { Hit HIGH 'Patch: NemesIIS' ".NET 3.5 System.Web.dll is $v2, below fixed build 2.0.50727.$need2 - NOT patched, or patched but not restarted" }
}

if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) {
    Hit HIGH 'Patch' "Restart pending - installed updates are not active yet (last boot $boot)"
} else { Hit INFO 'Patch' "No restart pending. Last boot: $boot" }

# ---------------------------------------------------------------- 2. HTTP.sys HTTP/2 / HTTP/3 (IISBleed only works over these)
$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
foreach ($v in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3') {
    $val = $hp.$v
    if ($val -eq 0) { Hit OK 'HTTP.sys' "$v = 0 (disabled)" }
    else { Hit INFO 'HTTP.sys' ("$v = " + $(if ($null -eq $val) { 'not set (OS default; HTTP/2 over TLS is ON by default)' } else { $val })) }
}

# ---------------------------------------------------------------- 3. Sites, web.config 8.3 names, explicit machineKeys
Import-Module WebAdministration
$sites = Get-Website
$sites | Select-Object name, id, state, physicalPath,
    @{ n = 'bindings'; e = { ($_.bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join '; ' } } |
    Export-Csv "$out\sites.csv" -NoTypeInformation
$roots = @($sites | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }) +
         @(Get-WebApplication | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) }) |
         Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

$configs = @($roots | ForEach-Object { Get-ChildItem $_ -Recurse -Filter web.config -File -Force }) +
           @(Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\web.config", "$env:windir\Microsoft.NET\Framework\v4.0.30319\Config\web.config")
foreach ($cfg in ($configs | Where-Object { $_ })) {
    $txt = Get-Content $cfg.FullName -Raw
    if ($txt -match '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}') {
        Hit MED 'machineKey' "Explicit machineKey in $($cfg.FullName) - IISBleed RCE target; rotate it if this server was exposed unpatched"
    }
    if ((cmd /c dir /x "`"$($cfg.FullName)`"") -match 'WEB~\d\.CON') { Hit INFO '8.3 names' "$($cfg.FullName) has a short name (WEB~n.CON route open)" }
}

# ---------------------------------------------------------------- 4. IIS logs
$logDirs = foreach ($s in $sites) { Join-Path ([Environment]::ExpandEnvironmentVariables($s.logFile.directory)) ("W3SVC{0}" -f $s.id) }
$logs = $logDirs | Where-Object { Test-Path $_ } | ForEach-Object { Get-ChildItem $_ -Filter *.log -File } |
        Where-Object { $_.LastWriteTime -ge $Since } | Sort-Object LastWriteTime
Hit INFO 'IIS logs' "Scanning $($logs.Count) log file(s) in: $(($logDirs | Select-Object -Unique) -join ', ')"

# NemesIIS request traits (Huntress / Searchlight): WinSxS aspnet_webadmin carrier, /.../ traversal, cookieless (X(..)),
# curly quotes / U+2028 breakouts, injected VB, o_xxxxxx.txt output fetches, marker strings
$nemRx     = [regex]'(?i)winsxs|aspnet_webadmin|/\.\.\./|\(X\(|/o_[a-z0-9]{6}\.txt|nemesiis|__nem_|shared\+sub|sub\+r\(|%23const|#const|%E2%80%9[CD]|%E2%80%A8|[\u201C\u201D\u2028]'
$shortRx   = [regex]'~[0-9]'
$webconRx  = [regex]'(?i)web~[0-9]\.con'
$nemHits   = New-Object System.Collections.Generic.List[object]
$clients   = @{}

foreach ($f in $logs) {
    $idx = $null
    foreach ($line in [IO.File]::ReadLines($f.FullName)) {
        if ($line.StartsWith('#Fields:')) {
            $cols = $line.Substring(9).Trim().Split(' '); $idx = @{}
            for ($i = 0; $i -lt $cols.Count; $i++) { $idx[$cols[$i]] = $i }
            continue
        }
        if ($line.StartsWith('#') -or -not $idx) { continue }
        $p   = $line.Split(' ')
        $uri = $p[$idx['cs-uri-stem']]; $st = $p[$idx['sc-status']]; $ip = $p[$idx['c-ip']]
        if ($idx.ContainsKey('X-Forwarded-For')) { $x = $p[$idx['X-Forwarded-For']]; if ($x -and $x -ne '-') { $ip = $x } }
        $ts  = "$($p[$idx['date']]) $($p[$idx['time']])"
        $q   = if ($idx.ContainsKey('cs-uri-query')) { $p[$idx['cs-uri-query']] } else { '' }
        $ua  = if ($idx.ContainsKey('cs(User-Agent)')) { $p[$idx['cs(User-Agent)']] } else { '' }

        if ($nemRx.IsMatch($line) -or ($uri.Length -ge 250 -and $uri -match '(.)\1{60,}')) {
            $nemHits.Add([pscustomobject]@{ TimeUTC = $ts; ClientIP = $ip; Status = $st; UriLen = $uri.Length; UA = $ua; Uri = $uri; Query = $q; Log = $f.FullName })
        }
        $isShort = $shortRx.IsMatch($uri)
        if ($isShort -or $st -eq '206') {
            if (-not $clients.ContainsKey($ip)) { $clients[$ip] = [pscustomobject]@{ ClientIP = $ip; ShortName404 = 0; WebConfigShort = 0; Partial206 = 0; First404 = $null; Last206 = $null; Sample = '' } }
            $c = $clients[$ip]
            if ($isShort -and $st -eq '404') { $c.ShortName404++; if (-not $c.First404) { $c.First404 = $ts } }
            if ($webconRx.IsMatch($uri)) { $c.WebConfigShort++; $c.Sample = $uri }
            if ($st -eq '206') { $c.Partial206++; $c.Last206 = $ts }
        }
    }
}

if ($nemHits.Count) {
    $nemHits | Export-Csv "$out\nemesiis_log_hits.csv" -NoTypeInformation
    $ok = @($nemHits | Where-Object { $_.Status -eq '200' }).Count
    Hit HIGH 'NemesIIS log' ("{0} suspicious requests from {1} IP(s), {2} returned 200 -> nemesiis_log_hits.csv" -f $nemHits.Count, @($nemHits.ClientIP | Select-Object -Unique).Count, $ok)
} else { Hit OK 'NemesIIS log' 'No NemesIIS request patterns in IIS logs' }

$cl = $clients.Values
$cl | Sort-Object Partial206 -Descending | Export-Csv "$out\shortname_206_by_client.csv" -NoTypeInformation
$bleed = $cl | Where-Object { ($_.ShortName404 -gt 0 -or $_.WebConfigShort -gt 0) -and $_.Partial206 -gt 0 -and $_.Last206 -gt $_.First404 }
$probe = $cl | Where-Object { $_.WebConfigShort -gt 0 -and $_.Partial206 -eq 0 }
foreach ($b in $bleed) { Hit HIGH 'IISBleed log' "$($b.ClientIP): $($b.ShortName404) short-name 404s / $($b.WebConfigShort) WEB~n.CON, then $($b.Partial206) x 206 (first404 $($b.First404) UTC, last206 $($b.Last206) UTC)" }
if ($probe) { Hit MED 'IISBleed log' ("WEB~n.CON probes without 206 follow-up from: " + ($probe.ClientIP -join ', ')) }
if (-not $bleed -and -not $probe) { Hit OK 'IISBleed log' 'No short-name -> 206 sequence found' }

# ---------------------------------------------------------------- 5. Crashes (failed IISBleed attempts bugcheck 0x3B in http.sys)
$bc = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $Since } | Where-Object { $_.Message -match '(?i)bugcheck|0x0000003b' }
$bc | Select-Object TimeCreated, Message | Export-Csv "$out\bugchecks.csv" -NoTypeInformation
$bc3b = $bc | Where-Object { $_.Message -match '(?i)0x0000003b' }
if ($bc3b) { Hit HIGH 'Crash' "$(@($bc3b).Count) bugcheck 0x3B since $($Since.ToShortDateString()) - possible failed IISBleed attempts (check MEMORY.DMP/minidumps for http.sys)" }
elseif ($bc) { Hit MED 'Crash' "$(@($bc).Count) other bugcheck(s) since $($Since.ToShortDateString()) - see bugchecks.csv" }
else { Hit OK 'Crash' 'No bugchecks' }

# ---------------------------------------------------------------- 6. w3wp.exe child processes (4688 + Sysmon 1 + live)
$sinceUtc = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
function Get-W3Children($log, $id, $field) {
    $par = "Data[@Name='$field']='C:\Windows\System32\inetsrv\w3wp.exe' or Data[@Name='$field']='C:\Windows\SysWOW64\inetsrv\w3wp.exe'"
    $xp  = "*[System[(EventID=$id) and TimeCreated[@SystemTime>='$sinceUtc']] and EventData[$par]]"
    Get-WinEvent -LogName $log -FilterXPath $xp | ForEach-Object {
        $d = [ordered]@{ Time = $_.TimeCreated; Source = "$log/$id" }
        ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        [pscustomobject]$d
    }
}
$auditOn = (auditpol /get /subcategory:"Process Creation") -match 'Success'
if (-not $auditOn) { Hit MED 'Visibility' 'Process Creation auditing (4688) is OFF - w3wp child history not available from Security log' }
$kids = @(Get-W3Children 'Security' 4688 'ParentProcessName' | Select-Object Time, Source, @{ n = 'Child'; e = { $_.NewProcessName } }, @{ n = 'Cmd'; e = { $_.CommandLine } }) +
        @(Get-W3Children 'Microsoft-Windows-Sysmon/Operational' 1 'ParentImage' | Select-Object Time, Source, @{ n = 'Child'; e = { $_.Image } }, @{ n = 'Cmd'; e = { $_.CommandLine } })
$live = Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'"
$kids += Get-CimInstance Win32_Process | Where-Object { $live.ProcessId -contains $_.ParentProcessId -and $_.Name -ne 'conhost.exe' } |
         Select-Object @{ n = 'Time'; e = { $_.CreationDate } }, @{ n = 'Source'; e = { 'LIVE' } }, @{ n = 'Child'; e = { $_.ExecutablePath } }, @{ n = 'Cmd'; e = { $_.CommandLine } }
$kids | Export-Csv "$out\w3wp_children.csv" -NoTypeInformation

$badRx = '(?i)\\(cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net1?|route|certutil|bitsadmin|curl|wget|wscript|cscript|mshta|rundll32|regsvr32|gp|svchost|nm-helper|xmrig|bash|sh|findstr|reg|schtasks|sc|quser|systeminfo|nltest)\.exe$'
$badKids = $kids | Where-Object { $_.Child -match $badRx -or $_.Cmd -match '(?i)NEMESIIS|o_[a-z0-9]{6}\.txt|set /a \d|GodPotato|--bypass|Invoke-ConPtyShell|IMDS|169\.254\.169\.254' }
$vbc     = $kids | Where-Object { $_.Child -match '(?i)\\vbc\.exe$' }
if ($badKids) { Hit HIGH 'w3wp child' "$(@($badKids).Count) shell/recon process(es) spawned by IIS - treat as compromised -> w3wp_children.csv" }
if ($vbc)     { Hit MED  'w3wp child' "$(@($vbc).Count) vbc.exe launches by w3wp (NemesIIS hallmark unless you host VB.NET pages) - check times against nemesiis_log_hits.csv" }
if (-not $badKids -and -not $vbc) { Hit OK 'w3wp child' "No suspicious w3wp children in available logs ($(@($kids).Count) total)" }

# ---------------------------------------------------------------- 7. Files on disk
# 7a. Known drop names in C:\Windows\Temp
$tmpIoc = Get-ChildItem "$env:windir\Temp" -File -Force | Where-Object { $_.Name -match '(?i)^(o_[a-z0-9]{6}\.txt|KB\d+\.tmp|gp\.exe|svchost\.exe|nm-helper\.exe|install\.ps1|GodPotato.*|xmrig.*)$' }
foreach ($t in $tmpIoc) { Hit HIGH 'Temp drop' "$($t.FullName) ($($t.LastWriteTime))" }
Get-ChildItem "$env:windir\Temp" -File -Force | Where-Object { $_.LastWriteTime -ge $Since -and $_.Extension -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|txt|tmp)$' } |
    Select-Object FullName, Length, CreationTime, LastWriteTime | Export-Csv "$out\windows_temp_recent.csv" -NoTypeInformation
if (-not $tmpIoc) { Hit OK 'Temp drop' 'No known NemesIIS drop names in C:\Windows\Temp' }

# 7b. Temporary ASP.NET Files - generated VB source containing the breakout (often auto-deleted, so absence is not proof)
$tmpAsp = 'Framework64\v4.0.30319', 'Framework\v4.0.30319', 'Framework64\v2.0.50727', 'Framework\v2.0.50727' |
          ForEach-Object { "$env:windir\Microsoft.NET\$_\Temporary ASP.NET Files" } | Where-Object { Test-Path $_ }
$genFiles = $tmpAsp | ForEach-Object { Get-ChildItem $_ -Recurse -File -Force } | Where-Object { $_.LastWriteTime -ge $Since }
$genFiles | Select-Object FullName, Length, LastWriteTime | Export-Csv "$out\temp_aspnet_recent.csv" -NoTypeInformation
$genBad = $genFiles | Where-Object { $_.Extension -in '.vb', '.cmdline', '.out' } | Select-String -Pattern '(?i)NEMESIIS|__NEM_|#Const\s+P\s*=\s*1|Sub R\(__ctrl\)|[\u201C\u201D\u2028]' -List
foreach ($g in $genBad) { Hit HIGH 'Temp ASP.NET' "Breakout content in $($g.Path)" }
Hit INFO 'Temp ASP.NET' "$(@($genFiles).Count) compile artifacts since $($Since.ToShortDateString()) (list in temp_aspnet_recent.csv)"

# 7c. Webroots - recently changed web files + webshell strings
$webFiles = $roots | ForEach-Object { Get-ChildItem $_ -Recurse -File -Force -Include *.aspx, *.ashx, *.asmx, *.asp, *.config, *.cshtml, *.vb, *.cs, *.dll, *.exe, *.ps1 } |
            Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since }
$webFiles | Select-Object FullName, Length, CreationTime, LastWriteTime | Export-Csv "$out\webroot_recent_changes.csv" -NoTypeInformation
if ($webFiles) { Hit MED 'Webroot' "$(@($webFiles).Count) web file(s) created/changed since $($Since.ToShortDateString()) - review webroot_recent_changes.csv" }
$shellRx = '(?i)Process\.Start|ProcessStartInfo|cmd\.exe|FromBase64String|Assembly\.Load|eval\s*\(|Request\.(Form|QueryString|Headers|Item)\[[^\]]+\]\s*\)\s*;?\s*$|NEMESIIS|__NEM_'
$shells = $webFiles | Where-Object { $_.Extension -match '(?i)\.(aspx|ashx|asmx|asp|cshtml)$' } | Select-String -Pattern $shellRx -List
foreach ($s in $shells) { Hit HIGH 'Webshell?' "$($s.Path) line $($s.LineNumber): $($s.Line.Trim().Substring(0, [Math]::Min(120, $s.Line.Trim().Length)))" }

# ---------------------------------------------------------------- 8. Running processes / network / DNS IOCs (Huntress, Dec 2026)
$rogue = Get-CimInstance Win32_Process | Where-Object {
    ($_.Name -eq 'svchost.exe' -and $_.ExecutablePath -and $_.ExecutablePath -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\svchost\.exe$') -or
    $_.Name -match '(?i)^(nm-helper|xmrig|gp|GodPotato.*)\.exe$' -or $_.CommandLine -match '(?i)--bypass|moneroocean|Invoke-ConPtyShell' }
foreach ($r in $rogue) { Hit HIGH 'Process' "$($r.Name) PID $($r.ProcessId): $($r.ExecutablePath) $($r.CommandLine)" }

$iocIP = '129.226.91.205', '38.102.85.181', '45.39.198.18'
$tcp = Get-NetTCPConnection | Where-Object { $_.State -in 'Established', 'SynSent' }
foreach ($t in ($tcp | Where-Object { $iocIP -contains $_.RemoteAddress })) { Hit HIGH 'Network' "Connection to IOC $($t.RemoteAddress):$($t.RemotePort) PID $($t.OwningProcess)" }
$privRx = '^(10\.|127\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1|fe80|0\.0\.0\.0)'
$w3net = $tcp | Where-Object { $live.ProcessId -contains $_.OwningProcess -and $_.RemoteAddress -notmatch $privRx }
foreach ($w in $w3net) { Hit MED 'Network' "w3wp PID $($w.OwningProcess) outbound to public $($w.RemoteAddress):$($w.RemotePort) - verify it is expected" }
$dns = Get-DnsClientCache | Where-Object { $_.Entry -match '(?i)sslip\.io|aliyuncs\.com|moneroocean|xmrig|ngrok|trycloudflare' }
foreach ($d in $dns) { Hit HIGH 'DNS' "Suspicious name in DNS cache: $($d.Entry) -> $($d.Data)" }

# ---------------------------------------------------------------- 9. Persistence since $Since
$svc = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $Since }
foreach ($e in $svc) { Hit MED 'Persistence' "New service $($e.TimeCreated): $(($e.Message -split "`n")[2..3] -join ' ')" }
$acct = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $Since }
foreach ($e in $acct) { Hit MED 'Persistence' "Event $($e.Id) at $($e.TimeCreated) (user created / added to group) - check Security log" }
$tasks = Get-ScheduledTask | Where-Object { $d = [datetime]::MinValue; [datetime]::TryParse($_.Date, [ref]$d) -and $d -ge $Since }
foreach ($t in $tasks) { Hit MED 'Persistence' "Scheduled task registered $($t.Date): $($t.TaskPath)$($t.TaskName) -> $(($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ')" }
$mods = Get-WebGlobalModule
$mods | Export-Csv "$out\iis_global_modules.csv" -NoTypeInformation
foreach ($m in ($mods | Where-Object { [Environment]::ExpandEnvironmentVariables($_.Image) -notmatch '(?i)\\(System32|SysWOW64)\\inetsrv\\|\\Microsoft\.NET\\Framework' })) {
    Hit MED 'IIS module' "Non-standard native module '$($m.Name)': $($m.Image) - verify it belongs to installed software"
}

# ---------------------------------------------------------------- Summary
$findings | Export-Csv "$out\findings.csv" -NoTypeInformation
$h = @($findings | Where-Object Severity -eq 'HIGH').Count
$m = @($findings | Where-Object Severity -eq 'MED').Count
Write-Host "`n=== Done: $h HIGH, $m MED. Output in $out ===" -ForegroundColor White
$execHit = $findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Area -in 'w3wp child', 'Temp drop', 'Temp ASP.NET', 'Webshell?', 'Process', 'Network', 'DNS' }
if ($execHit) {
    Write-Host "Execution evidence found: isolate before rebooting, preserve IIS logs + C:\Windows\Temp, rotate machineKeys/connection-string creds." -ForegroundColor Red
}

# ---------------------------------------------------------------- HTML report
$os = Get-CimInstance Win32_OperatingSystem
if ($execHit)                                                        { $verdict = 'COMPROMISE INDICATORS FOUND'; $vcls = 'HIGH'; $vtxt = 'Code ran through IIS, or attacker files or connections were found. Isolate the server before rebooting, preserve the IIS logs and C:\Windows\Temp, rotate machineKeys and connection-string credentials, and plan a rebuild.' }
elseif ($findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Area -match 'log|Crash' }) { $verdict = 'EXPLOIT ATTEMPTS SEEN'; $vcls = 'HIGH'; $vtxt = 'Exploit requests or crashes were found, but no sign that code ran. Confirm both December patches are installed, rotate any explicit machineKey, and review the evidence below.' }
elseif ($h)                                                          { $verdict = 'EXPOSED - NOT FULLY PATCHED'; $vcls = 'MED'; $vtxt = 'No attack activity was found, but the server is missing a fix or needs a reboot. Patch and restart.' }
else                                                                 { $verdict = 'NO INDICATORS FOUND'; $vcls = 'OK'; $vtxt = 'No exploitation indicators in the data that was available. Check the Visibility rows: if process auditing is off, past process activity could not be checked.' }

$order = @{ HIGH = 0; MED = 1; INFO = 2; OK = 3 }
function Frag($title, $rows, $note) {
    if (-not $rows) { return "<h2>$title</h2><p class='none'>None found.</p>" }
    "<h2>$title</h2>" + $(if ($note) { "<p class='note'>$note</p>" }) + ($rows | ConvertTo-Html -Fragment)
}
$sections = @(
    "<h2>Findings</h2>" + (($findings | Sort-Object { $order[$_.Severity] }, Area | ConvertTo-Html -Fragment) -replace '<td>(HIGH|MED|INFO|OK)</td>', '<td class="$1">$1</td>')
    Frag 'IISBleed: short-name probes followed by 206 responses' $bleed 'Times are UTC.'
    Frag 'NemesIIS: suspicious requests in IIS logs (first 50)' ($nemHits | Select-Object -First 50 TimeUTC, ClientIP, Status, UriLen, UA, @{ n = 'Uri'; e = { if ($_.Uri.Length -gt 160) { $_.Uri.Substring(0, 160) + '...' } else { $_.Uri } } }) "Total: $($nemHits.Count). Full list in nemesiis_log_hits.csv."
    Frag 'Processes started by IIS (w3wp.exe)' (@($badKids) + @($vbc) | Where-Object { $_ } | Select-Object Time, Source, Child, Cmd) 'Shell and recon tools, plus vbc.exe (the NemesIIS compiler step).'
    Frag 'Known attacker files in C:\Windows\Temp' ($tmpIoc | Select-Object FullName, Length, CreationTime, LastWriteTime) $null
    Frag 'Possible webshells' ($shells | Select-Object Path, LineNumber, @{ n = 'Line'; e = { $_.Line.Trim() } }) $null
    Frag 'Web files created or changed in the window (first 50)' ($webFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 50 FullName, CreationTime, LastWriteTime) "Total: $(@($webFiles).Count). Full list in webroot_recent_changes.csv."
)

$html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>IIS hunt - $env:COMPUTERNAME</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}
h1{margin:0 0 4px}h2{margin-top:28px;border-bottom:1px solid #ccc;padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin-top:6px}th,td{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f2f2f2}.meta td{border:none;padding:2px 12px 2px 0}
.HIGH{background:#f8d7da;font-weight:bold}.MED{background:#fff3cd}.INFO{background:#e7f1ff}.OK{background:#d4edda}
.banner{padding:12px 16px;margin:16px 0;border-radius:4px}.banner b{font-size:16px}.none{color:#666}.note{color:#555;margin:2px 0}
</style></head><body>
<h1>IISBleed / NemesIIS Hunt Report</h1>
<table class="meta">
<tr><td><b>Server</b></td><td>$env:COMPUTERNAME</td><td><b>OS</b></td><td>$($os.Caption) (build $($os.BuildNumber))</td></tr>
<tr><td><b>Run</b></td><td>$(Get-Date -Format 'yyyy-MM-dd HH:mm') by $env:USERDOMAIN\$env:USERNAME</td><td><b>Window</b></td><td>Since $($Since.ToString('yyyy-MM-dd'))</td></tr>
<tr><td><b>Last boot</b></td><td>$($os.LastBootUpTime)</td><td><b>IIS logs scanned</b></td><td>$(@($logs).Count) file(s)</td></tr>
</table>
<div class="banner $vcls"><b>$verdict</b> &nbsp; ($h HIGH, $m MED)<br>$vtxt</div>
<p class="note">Covers CVE-2026-145705 (IISBleed / iis2bleed, http.sys; fix: December 2026 Windows cumulative update) and CVE-2026-142748 (NemesIIS, ASP.NET on .NET Framework; fix: December 2026 .NET Framework update). The scan was read-only. Supporting CSVs are in $out.</p>
$($sections -join "`n")
</body></html>
"@
$html | Out-File "$out\report.html" -Encoding utf8
Write-Host "Report: $out\report.html" -ForegroundColor White
