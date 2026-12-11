<#
.SYNOPSIS
    Checks a Windows IIS server for signs of exploitation through NemesIIS (CVE-2026-142748)
    and CVE-2026-105519, and reports whether the fixes for both are installed.

.DESCRIPTION
    Read-only triage script. It changes nothing on the server.

    It finds every IIS site's web root and log folder from applicationHost.config, then checks:
      0. Patch status (December 10, 2026 out-of-band IIS update and December 8 .NET Framework update)
      1. IIS logs for NemesIIS exploit requests (and whether they returned 200)
      2. IIS logs for unauthenticated 200s on path-equivalence tricks (CVE-2026-105519 leads)
      3. New/changed .aspx/.ashx/.asmx/.asp/.config files and web-shell code in web roots
      4. Known attacker staging files and new executables/scripts in temp folders
      5. Microsoft Defender detections
      6. Shell/recon processes started by w3wp.exe (needs event 4688 auditing or Sysmon)
      7. Persistence: new scheduled tasks, new services, local Administrators

    Exit code: 0 = no red flags, 1 = red flags found, 2 = not run elevated.

.PARAMETER Since
    Start of the look-back window. Default: 2026-11-25. Exploitation of NemesIIS was widely
    reported from December 8, 2026; widen this if your logs go back further.

.PARAMETER OutputPath
    Folder for the text report. Default: C:\Temp

.PARAMETER LogPath
    Extra IIS log folder(s) to scan, in addition to the ones found automatically.

.PARAMETER WebRoot
    Extra web folder(s) to scan for web shells, in addition to the ones found automatically.

.EXAMPLE
    .\Check-IISCompromise.ps1

.EXAMPLE
    .\Check-IISCompromise.ps1 -Since 2026-12-01 -OutputPath D:\IR

.EXAMPLE
    Invoke-Command -ComputerName WEB01,WEB02 -FilePath .\Check-IISCompromise.ps1

.NOTES
    Leads are not proof, and a clean result is not proof of safety. Attackers have used payloads
    that write nothing to disk and pass commands in request headers, which IIS does not log.
    If anything is flagged, preserve logs and evidence before rebooting or deleting files.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-11-25',
    [string]$OutputPath = 'C:\Temp',
    [string[]]$LogPath = @(),
    [string[]]$WebRoot = @()
)

$ErrorActionPreference = 'Continue'
$ScriptVersion = '1.0.0'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Run this from an elevated (Run as administrator) PowerShell window.'; exit 2 }

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$Report   = Join-Path $OutputPath ("IIS-Compromise-Check-{0}-{1:yyyyMMdd-HHmm}.txt" -f $env:COMPUTERNAME, (Get-Date))
$Findings = New-Object System.Collections.Generic.List[string]

function Section($t) { "`n==== $t ====" | Tee-Object -FilePath $Report -Append }
function Out($x)     { if ($null -ne $x) { $x | Out-String -Width 400 | Tee-Object -FilePath $Report -Append } }
function Flag($msg)  { $Findings.Add($msg); Out "  [!] $msg" }

"Check-IISCompromise v$ScriptVersion on $env:COMPUTERNAME  -  $(Get-Date)  -  look-back from $($Since.ToString('yyyy-MM-dd'))" |
    Tee-Object -FilePath $Report

# ---------------------------------------------------------------------------
# Discover IIS sites, web roots and log folders from applicationHost.config
# ---------------------------------------------------------------------------
$appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$roots = New-Object System.Collections.Generic.List[string]
$logDirs = New-Object System.Collections.Generic.List[string]
$defaultLogDir = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'

if (Test-Path $appHost) {
    [xml]$cfg = Get-Content $appHost -Raw
    $siteDefaultsLog = $cfg.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
    if ($siteDefaultsLog) { $defaultLogDir = [Environment]::ExpandEnvironmentVariables($siteDefaultsLog) }
    foreach ($site in $cfg.configuration.'system.applicationHost'.sites.site) {
        foreach ($app in $site.application) {
            foreach ($vd in $app.virtualDirectory) {
                if ($vd.physicalPath) { $roots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath)) }
            }
        }
        $siteLog = $site.logFile.directory
        $dir = if ($siteLog) { [Environment]::ExpandEnvironmentVariables($siteLog) } else { $defaultLogDir }
        $logDirs.Add((Join-Path $dir ("W3SVC{0}" -f $site.id)))
    }
} else {
    Write-Warning "applicationHost.config not found - is IIS installed? Falling back to defaults."
    $roots.Add((Join-Path $env:SystemDrive 'inetpub\wwwroot'))
}
$logDirs.Add($defaultLogDir)
$LogPath | ForEach-Object { $logDirs.Add($_) }
$WebRoot | ForEach-Object { $roots.Add($_) }

# Collapse nested web roots (e.g. Exchange virtual directories) so files are scanned once
$roots = $roots | Where-Object { Test-Path $_ } | ForEach-Object { (Resolve-Path $_).Path.TrimEnd('\') } | Sort-Object -Unique
$roots = $roots | Where-Object { $r = $_; -not ($roots | Where-Object { $_ -ne $r -and $r.StartsWith($_ + '\', 'OrdinalIgnoreCase') }) }
$logDirs = $logDirs | Where-Object { Test-Path $_ } | Sort-Object -Unique

$isExchange = [bool]$env:ExchangeInstallPath
Section 'Environment'
Out ([pscustomobject]@{
    Computer   = $env:COMPUTERNAME
    OS         = (Get-CimInstance Win32_OperatingSystem).Caption
    Exchange   = if ($isExchange) { $env:ExchangeInstallPath } else { 'not detected' }
    WebRoots   = $roots -join '; '
    LogFolders = $logDirs -join '; '
} | Format-List)

# ---------------------------------------------------------------------------
Section '0. Patch status'
# ---------------------------------------------------------------------------
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int]$cv.CurrentBuild; $ubr = [int]$cv.UBR
# December 10, 2026 out-of-band IIS update (CVE-2026-105519) by OS
$oob = @{
    20348 = @{ Name='Windows Server 2022'; KB='KB5143584'; MinUBR=6019 }
    26100 = @{ Name='Windows Server 2025 / Windows 11 24H2'; KB='KB5143580 (Server 2025) / KB5143579 (Win11); hotpatch KB5143588 / KB5143587'; MinUBR=$null }
    17763 = @{ Name='Windows Server 2019'; KB='KB5143582'; MinUBR=$null }
    14393 = @{ Name='Windows Server 2016'; KB='KB5143581'; MinUBR=$null }
    19044 = @{ Name='Windows 10 21H2'; KB='KB5143583'; MinUBR=$null }
    19045 = @{ Name='Windows 10 22H2'; KB='KB5143583'; MinUBR=$null }
}
$entry = $oob[$build]
$hotfixes = Get-HotFix -ErrorAction SilentlyContinue
if ($entry) {
    $kbIds = [regex]::Matches($entry.KB, 'KB\d+') | ForEach-Object Value
    $kbFound = $hotfixes | Where-Object { $kbIds -contains $_.HotFixID }
    $buildOk = if ($entry.MinUBR) { $ubr -ge $entry.MinUBR } else { $null }
    Out "  OS build $build.$ubr ($($entry.Name)). CVE-2026-105519 fix: $($entry.KB)"
    if ($buildOk -eq $true -or $kbFound) { Out "  IIS out-of-band fix: INSTALLED" }
    elseif ($buildOk -eq $false) { Flag "CVE-2026-105519 fix NOT installed: build $build.$ubr is below $build.$($entry.MinUBR). Install $($entry.KB) and restart." }
    else { Out "  IIS out-of-band KB not listed by Get-HotFix. A later cumulative update may include it - confirm in Windows Update history." }
} else {
    Out "  OS build $build.$ubr is not in this script's table. Check Microsoft's CVE-2026-105519 guidance for your KB."
}
# December 8, 2026 .NET Framework update (CVE-2026-142748) - KBs known for Server 2022 only
$ndp = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
$net = if ($ndp -ge 533320) { '4.8.1' } elseif ($ndp -ge 528040) { '4.8' } else { "pre-4.8 ($ndp)" }
if ($build -eq 20348) {
    $needed = @{ '4.8.1'='KB5137284'; '4.8'='KB5137287' }[$net]
    $netKb = $null
    try {
        $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $netKb = $s.QueryHistory(0, $s.GetTotalHistoryCount()) | Where-Object { $_.Title -match $needed -and $_.ResultCode -eq 2 }
    } catch { }
    if ($needed -and (($hotfixes.HotFixID -contains $needed) -or $netKb)) { Out "  .NET Framework $net - NemesIIS fix $($needed): INSTALLED" }
    elseif ($needed) { Flag "NemesIIS .NET fix $needed (for .NET $net) not found. Install the December 8, 2026 .NET Framework cumulative update (KB5139776) and restart." }
} else {
    Out "  .NET Framework $net. Confirm the December 8, 2026 .NET Framework cumulative update (CVE-2026-142748) is installed for this OS."
}
$lastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
Out "  Last boot: $lastBoot   Reboot pending: $pending"
if ($pending) { Flag "A restart is pending - patches are not fully active until the server restarts." }

# ---------------------------------------------------------------------------
# IIS log parsing helpers (reads the #Fields header so any field layout works)
# ---------------------------------------------------------------------------
$logs = $logDirs | ForEach-Object { Get-ChildItem $_ -Recurse -Filter *.log -File -ErrorAction SilentlyContinue } |
        Where-Object LastWriteTime -ge $Since | Sort-Object FullName -Unique
$fieldCache = @{}
function Get-Fields($file) {
    if (-not $fieldCache.ContainsKey($file)) {
        $hdr = Get-Content $file -TotalCount 20 -ErrorAction SilentlyContinue | Where-Object { $_ -like '#Fields:*' } | Select-Object -First 1
        $fieldCache[$file] = if ($hdr) { ($hdr -replace '^#Fields:\s*', '') -split ' ' } else { $null }
    }
    $fieldCache[$file]
}
function ConvertFrom-IISLine($match) {
    $names = Get-Fields $match.Path
    if (-not $names) { return }
    $vals = $match.Line -split ' '
    if ($vals.Count -ne $names.Count) { return }
    $h = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $h[$names[$i]] = $vals[$i] }
    [pscustomobject]@{
        Time     = "$($h['date']) $($h['time'])"
        ClientIP = $h['c-ip']
        User     = $h['cs-username']
        Method   = $h['cs-method']
        Status   = $h['sc-status']
        Url      = $h['cs-uri-stem']
        Query    = $h['cs-uri-query']
        Log      = Split-Path $match.Path -Leaf
    }
}
function Short($s, $n = 140) { if ($s -and $s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }

# ---------------------------------------------------------------------------
Section '1. IIS logs: NemesIIS (CVE-2026-142748) exploit requests'
# ---------------------------------------------------------------------------
Out "  Scanning $($logs.Count) IIS log file(s) written since $($Since.ToString('yyyy-MM-dd'))"
# Exploit requests carry VB source in the URL (spaces logged as +), e.g. /:",1)...Shared+Sub+New
$nemesPattern = 'Shared\+Sub|HttpContext\.Current|Sub\+R\(|WScript\.Shell|/:%22|/:"|NEMES'
$nemes = $logs | Select-String -Pattern $nemesPattern -ErrorAction SilentlyContinue |
         Where-Object { $_.Line -notlike '#*' } | ForEach-Object { ConvertFrom-IISLine $_ }
if ($nemes) {
    Out ($nemes | Group-Object Status | Select-Object @{n='HTTPStatus';e={$_.Name}}, Count | Format-Table -AutoSize)
    Out ($nemes | Group-Object ClientIP | Sort-Object Count -Descending | Select-Object -First 15 Count, @{n='ClientIP';e={$_.Name}} | Format-Table -AutoSize)
    $ran = @($nemes | Where-Object Status -eq '200')
    if ($ran.Count) {
        Flag "$($ran.Count) NemesIIS exploit request(s) returned HTTP 200 - injected code likely RAN. First at $($ran[0].Time) from $($ran[0].ClientIP)"
        Out ($ran | Select-Object -First 25 Time, ClientIP, Status, @{n='Url';e={Short $_.Url}} | Format-Table -AutoSize)
    } else {
        Out "  Exploit attempts found, none returned 200. (404/400/30x = nothing ran; 500 = reached but failed)"
    }
} else { Out "  No NemesIIS exploit requests found." }

# ---------------------------------------------------------------------------
Section '2. IIS logs: CVE-2026-105519 path-equivalence leads'
# ---------------------------------------------------------------------------
# No public exploit request or IOCs exist for this flaw. These are behavioural leads:
# unauthenticated 200 responses on paths using ADS suffixes, encoded backslashes,
# 8.3 short names, doubled slashes or trailing dots. Some apps (Exchange included) make
# a few of these legitimately - review, don't panic.
$stemPattern = '::\$data|%5c|\\|~\d($|[./])|//|\.(/|$)'
$leads = $logs | Select-String -Pattern '::\$data|%5c|~\d| \S*//\S* |\./' -ErrorAction SilentlyContinue |
         Where-Object { $_.Line -notlike '#*' } | ForEach-Object { ConvertFrom-IISLine $_ } |
         Where-Object { $_.Status -eq '200' -and ($_.User -eq '-' -or -not $_.User) -and $_.Url -match $stemPattern }
if ($leads) {
    Out "  $(@($leads).Count) unauthenticated 200 response(s) on unusual paths:"
    Out ($leads | Group-Object ClientIP | Sort-Object Count -Descending | Select-Object -First 15 Count, @{n='ClientIP';e={$_.Name}} | Format-Table -AutoSize)
    Out ($leads | Select-Object -First 25 Time, ClientIP, Method, @{n='Url';e={Short $_.Url}} | Format-Table -AutoSize)
} else { Out "  None found." }

# ---------------------------------------------------------------------------
Section '3. Web roots: new/changed files and web-shell code'
# ---------------------------------------------------------------------------
$webFiles = foreach ($r in $roots) {
    Get-ChildItem $r -Recurse -Include *.aspx,*.ashx,*.asmx,*.asp,*.config -File -ErrorAction SilentlyContinue |
        Where-Object { ($_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since) -and $_.FullName -notmatch 'Temporary ASP\.NET Files' }
}
if ($webFiles) {
    Out "  Created/changed since $($Since.ToString('yyyy-MM-dd')) - compare with your deployments and update installs:"
    Out ($webFiles | Sort-Object LastWriteTime | Select-Object CreationTime, LastWriteTime, Length, FullName | Format-Table -AutoSize)
} else { Out "  No new or changed web files." }

$shellNames = foreach ($r in $roots) {
    Get-ChildItem $r -Filter 'w*.aspx' -File -ErrorAction SilentlyContinue | Where-Object Name -match '^w[0-9a-f]{8}\.aspx$'
}
if ($shellNames) { Flag "File name matching a NemesIIS web shell pattern (w + 8 hex + .aspx): $($shellNames.FullName -join ', ')" }

$shellCode = 'Request\.Headers\["X-Cmd"\]|Process\.Start|WScript\.Shell|eval\s*\(\s*Request|FromBase64String\s*\(\s*Request|Assembly\.Load\s*\('
$codeHits = $webFiles | Where-Object Extension -in '.aspx','.ashx','.asmx','.asp' |
            Select-String -Pattern $shellCode -List -ErrorAction SilentlyContinue
if ($codeHits) { Flag "Recently changed web file(s) with command-execution code: $(($codeHits.Path | Select-Object -Unique) -join ', ')" }

# ---------------------------------------------------------------------------
Section '4. Temp folders: attacker tools and staging'
# ---------------------------------------------------------------------------
$tempDirs = @((Join-Path $env:windir 'Temp'), $env:TEMP) | Where-Object { $_ } | Select-Object -Unique
foreach ($t in $tempDirs) {
    foreach ($n in 'gp.exe', 's.b64') {
        $p = Join-Path $t $n
        if (Test-Path $p) { Flag "Known NemesIIS post-exploitation file present: $p" }
    }
    foreach ($n in 'o', 'e') {
        $p = Join-Path $t $n
        if ((Test-Path $p -PathType Leaf) -and (Select-String -Path $p -Pattern 'NEMES|ENDNMSS' -Quiet -ErrorAction SilentlyContinue)) {
            Flag "NemesIIS command output marker file present: $p"
        }
    }
}
$tempNew = $tempDirs | ForEach-Object {
    Get-ChildItem $_ -File -Recurse -Depth 1 -Include *.exe,*.dll,*.bat,*.cmd,*.ps1,*.b64,*.vbs,*.js -ErrorAction SilentlyContinue
} | Where-Object CreationTime -ge (Get-Date '2026-12-07')
if ($tempNew) {
    Out "  Executables/scripts created in temp since 2026-12-07 (installers are normal; unknown names are not):"
    Out ($tempNew | Sort-Object CreationTime | Select-Object CreationTime, Length, FullName | Format-Table -AutoSize)
} else { Out "  Nothing new in temp folders." }

# ---------------------------------------------------------------------------
Section '5. Microsoft Defender detections'
# ---------------------------------------------------------------------------
try {
    $det = Get-MpThreatDetection -ErrorAction Stop | Where-Object InitialDetectionTime -ge $Since
    if ($det) {
        $threats = Get-MpThreat -ErrorAction SilentlyContinue
        $rows = foreach ($d in $det) {
            [pscustomobject]@{
                Time      = $d.InitialDetectionTime
                Threat    = ($threats | Where-Object ThreatID -eq $d.ThreatID | Select-Object -First 1).ThreatName
                Process   = $d.ProcessName
                Resources = Short ($d.Resources -join '; ') 160
            }
        }
        Out ($rows | Format-Table -AutoSize)
        $bad = $rows | Where-Object { $_.Threat -match 'IISNemes|IISMemLeak|WebShell|Webshell|Potato|CobaltStrike|SuspSharePoint|Exchange' -or $_.Process -match 'w3wp' }
        if ($bad) { Flag "Defender detected IIS / web-shell related threat(s): $(($bad.Threat | Where-Object { $_ } | Select-Object -Unique) -join ', ')" }
    } else { Out "  No Defender detections since $($Since.ToString('yyyy-MM-dd'))." }
} catch { Out "  Could not read Defender detections ($($_.Exception.Message)). If you use another AV/EDR, check its console." }

# ---------------------------------------------------------------------------
Section '6. Processes started by IIS (w3wp.exe)'
# ---------------------------------------------------------------------------
$lolbins = '\\(cmd|powershell|pwsh|whoami|net|net1|ipconfig|nltest|certutil|bitsadmin|rundll32|mshta|systeminfo|findstr|csc|vbc|curl|tasklist|quser)\.exe$'
$procs = @()
$have4688 = $false
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4688; StartTime=$Since } -ErrorAction Stop
    $have4688 = $true
    $procs += $ev | Where-Object { $_.Properties.Count -gt 13 -and $_.Properties[13].Value -match 'w3wp\.exe$' -and $_.Properties[5].Value -match $lolbins } |
        ForEach-Object { [pscustomobject]@{ Time=$_.TimeCreated; Source='4688'; Process=$_.Properties[5].Value; CommandLine=Short $_.Properties[8].Value 200 } }
} catch { }
$haveSysmon = $false
try {
    $sy = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$Since } -ErrorAction Stop
    $haveSysmon = $true
    $procs += $sy | Where-Object { $_.Message -match 'ParentImage:.*\\w3wp\.exe' } | ForEach-Object {
        $img = ($_.Message -split "`r?`n" | Where-Object { $_ -match '^Image:' }) -replace '^Image:\s*', ''
        if ($img -match $lolbins) {
            $cl = ($_.Message -split "`r?`n" | Where-Object { $_ -match '^CommandLine:' }) -replace '^CommandLine:\s*', ''
            [pscustomobject]@{ Time=$_.TimeCreated; Source='Sysmon'; Process=$img; CommandLine=Short $cl 200 }
        }
    }
} catch { }
if ($procs) {
    Flag "$($procs.Count) shell/recon process(es) started by w3wp.exe - code ran through IIS"
    Out ($procs | Sort-Object Time | Select-Object -First 40 | Format-Table -AutoSize -Wrap)
} elseif (-not $have4688 -and -not $haveSysmon) {
    Out "  No process-creation data (4688 auditing and Sysmon both off) - this check could not run."
} else {
    Out "  No shell/recon processes started by w3wp.exe."
}

# ---------------------------------------------------------------------------
Section '7. Persistence: scheduled tasks, services, local admins'
# ---------------------------------------------------------------------------
$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Date -and ([datetime]$_.Date) -ge $Since } catch { $false }
}
if ($tasks) {
    Out "  Scheduled tasks registered since $($Since.ToString('yyyy-MM-dd')):"
    Out ($tasks | Select-Object Date, TaskPath, TaskName, @{n='Action';e={ Short (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ') 160 }} | Format-Table -AutoSize -Wrap)
} else { Out "  No scheduled tasks registered since look-back." }
$svc = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$Since } -ErrorAction SilentlyContinue
if ($svc) {
    Out "  Services installed since look-back:"
    Out ($svc | Select-Object TimeCreated, @{n='Service';e={$_.Properties[0].Value}}, @{n='Path';e={Short $_.Properties[1].Value 160}} | Format-Table -AutoSize -Wrap)
} else { Out "  No new services installed." }
Out "  Local Administrators group:"
Out (Get-LocalGroupMember -Group Administrators -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize)

# ---------------------------------------------------------------------------
Section 'SUMMARY'
# ---------------------------------------------------------------------------
if ($Findings.Count) {
    Out "  $($Findings.Count) red flag(s):"
    $Findings | ForEach-Object { Out "   - $_" }
    Out "  If any red flag points to exploitation, treat the server as possibly compromised:"
    Out "  preserve IIS logs, web folders, event logs and this report BEFORE rebooting or deleting anything."
} else {
    Out "  No red flags. Still review sections 2-4 for anything you don't recognise."
}
Out "  Report saved to $Report"
if ($Findings.Count) { exit 1 } else { exit 0 }
