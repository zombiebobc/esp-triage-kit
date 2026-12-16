<#
.SYNOPSIS
    Read-only Autopilot / Enrollment Status Page (ESP) triage collector.

.DESCRIPTION
    Collects the data an L1/L2 tech needs to explain a failed or stuck ESP, flags
    known failure signatures, and bundles everything into one .zip.

    What it reads (all optional, missing sources are noted, never fatal):
      - Intune Management Extension (IME) logs
      - ESP, LOB MSI, Office CSP, Autopilot and enrollment registry state
      - MDM, Autopilot, AAD, AppLocker and Windows Installer event logs
      - Autopilot profile JSON files
      - MdmDiagnosticsTool.exe output (Microsoft's built-in diagnostic, writes only a .cab)
      - Get-AutopilotDiagnosticsCommunity output, only if it is already installed
        AND you pass -IncludeCommunityDiagnostics. It is never installed or bundled.

    What it writes: only the staging folder and the .zip under -OutputPath.
    It never changes registry values, services, policies, apps or enrollment state.

    Runs on Windows PowerShell 5.1 (OOBE Shift+F10) and PowerShell 7+.

.PARAMETER OutputPath
    Parent folder for the staging folder and the .zip. Default: C:\Temp.
    Point it at a USB stick (for example E:\) to carry the bundle off the device.

.PARAMETER EventLogDays
    How many days of event log history to export. Default 7.

.PARAMETER MaxEventsPerLog
    Maximum events exported per log. Default 2000.

.PARAMETER SkipMdmDiagnostics
    Do not run MdmDiagnosticsTool.exe (faster, smaller bundle).

.PARAMETER IncludeCommunityDiagnostics
    If Get-AutopilotDiagnosticsCommunity is already installed, run it (offline,
    no parameters) and save its output. Ignored if it is not installed.

.PARAMETER NoZip
    Leave the staging folder only, do not create a .zip.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File E:\esp-triage-kit\src\Invoke-ESPTriage.ps1 -OutputPath E:\
#>
[CmdletBinding()]
param(
    [string]$OutputPath,

    [ValidateRange(1, 90)]
    [int]$EventLogDays = 7,

    [ValidateRange(10, 50000)]
    [int]$MaxEventsPerLog = 2000,

    [switch]$SkipMdmDiagnostics,

    [switch]$IncludeCommunityDiagnostics,

    [switch]$NoZip
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ToolVersion = '0.1.0'

# ---------------------------------------------------------------- paths
function Get-EnvOrDefault {
    param([string]$Name, [string]$Default)
    $v = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrEmpty($v)) { return $Default }
    return $v
}
$ProgramDataDir = Get-EnvOrDefault 'ProgramData' 'C:\ProgramData'
$WinDir         = Get-EnvOrDefault 'windir' 'C:\Windows'
$SystemDrive    = Get-EnvOrDefault 'SystemDrive' 'C:'
$ComputerName   = Get-EnvOrDefault 'COMPUTERNAME' ([System.Net.Dns]::GetHostName())

function Join-WinPath {
    # Plain string join for Windows source paths. Unlike Join-Path it does not
    # require the drive to exist, so missing sources are reported, not fatal.
    param([string]$Parent, [string]$Child)
    return ($Parent.TrimEnd('\', '/') + '\' + $Child.TrimStart('\', '/'))
}

if ([string]::IsNullOrEmpty($OutputPath)) {
    $OutputPath = $SystemDrive + '\Temp'
}
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
$Staging = Join-Path $OutputPath ('ESPTriage-' + $Stamp)
New-Item -ItemType Directory -Path $Staging -Force | Out-Null
foreach ($sub in @('IME-Logs', 'registry', 'events', 'autopilot')) {
    New-Item -ItemType Directory -Path (Join-Path $Staging $sub) -Force | Out-Null
}
$RunLog = Join-Path $Staging 'collector-run.log'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Sources = New-Object System.Collections.Generic.List[object]

function Write-RunLog {
    param([string]$Message)
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    [System.IO.File]::AppendAllText($RunLog, $line + [Environment]::NewLine, $Utf8NoBom)
    Write-Host $line
}

function Add-Source {
    param([string]$Name, [string]$Type, [string]$Source, [string]$Status, [int]$Items = 0)
    $Sources.Add([pscustomobject][ordered]@{ name = $Name; type = $Type; source = $Source; status = $Status; items = $Items })
    Write-RunLog ('[{0}] {1}: {2} ({3} item(s))' -f $Type, $Name, $Status, $Items)
}

function Test-IsElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Copy-FileShared {
    # Copies a file that another process (for example the IME) holds open for writing.
    param([string]$Source, [string]$Destination)
    $in = $null
    $out = $null
    try {
        $in = New-Object System.IO.FileStream($Source, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $out = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $in.CopyTo($out)
    }
    finally {
        if ($null -ne $out) { $out.Dispose() }
        if ($null -ne $in) { $in.Dispose() }
    }
}

function Format-RegData {
    param([object]$Data, [string]$Kind)
    if ($null -eq $Data) { return '' }
    switch ($Kind) {
        'Binary'      { return ('<binary {0} bytes>' -f ([byte[]]$Data).Length) }
        'MultiString' { return ((@($Data) -join ' ; ') -replace '[\r\n]+', ' ') }
        default       { return ([string]$Data -replace '[\r\n]+', ' ') }
    }
}

function Export-RegistryFlat {
    # Writes every value under a key as:  HKLM\Path :: Name = Data (Kind)
    # Keys are opened read-only (Get-Item / OpenSubKey with no write flag).
    param([string]$Name, [string]$Path, [int]$MaxDepth = 8)
    $outFile = Join-Path (Join-Path $Staging 'registry') ($Name + '.txt')
    $exists = $false
    try { $exists = Test-Path -LiteralPath $Path } catch { $exists = $false }
    if (-not $exists) { Add-Source $Name 'registry' $Path 'not found'; return }
    $lines = New-Object System.Collections.Generic.List[string]
    $root = $null
    try {
        $root = Get-Item -LiteralPath $Path
        $stack = New-Object System.Collections.Generic.Stack[object]
        $stack.Push(@($root, 0))
        while ($stack.Count -gt 0) {
            $pair = $stack.Pop()
            $key = $pair[0]
            $depth = $pair[1]
            $keyName = $key.Name -replace '^HKEY_LOCAL_MACHINE', 'HKLM'
            foreach ($vn in ($key.GetValueNames() | Sort-Object)) {
                try {
                    $kind = $key.GetValueKind($vn).ToString()
                    $data = $key.GetValue($vn, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $label = $vn
                    if ([string]::IsNullOrEmpty($label)) { $label = '(default)' }
                    $lines.Add(('{0} :: {1} = {2} ({3})' -f $keyName, $label, (Format-RegData $data $kind), $kind))
                }
                catch { $lines.Add(('# unreadable value {0} :: {1}' -f $keyName, $vn)) }
            }
            if ($depth -ge $MaxDepth) { continue }
            $subNames = @($key.GetSubKeyNames() | Sort-Object -Descending)
            foreach ($sn in $subNames) {
                try {
                    $child = $key.OpenSubKey($sn)
                    if ($null -ne $child) { $stack.Push(@($child, ($depth + 1))) }
                }
                catch { $lines.Add(('# access denied {0}\{1}' -f $keyName, $sn)) }
            }
        }
        [System.IO.File]::WriteAllLines($outFile, $lines.ToArray(), $Utf8NoBom)
        Add-Source $Name 'registry' $Path 'collected' $lines.Count
    }
    catch { Add-Source $Name 'registry' $Path ('error: ' + $_.Exception.Message) $lines.Count }
}

function Export-EventLogText {
    param([string]$Name, [string]$LogName, [string]$ProviderName)
    $outFile = Join-Path (Join-Path $Staging 'events') ($Name + '.txt')
    if ($null -eq (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
        Add-Source $Name 'eventlog' $LogName 'not available on this OS'
        return
    }
    $filter = @{ LogName = $LogName; StartTime = (Get-Date).AddDays(-1 * $EventLogDays) }
    if (-not [string]::IsNullOrEmpty($ProviderName)) { $filter['ProviderName'] = $ProviderName }
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEventsPerLog -ErrorAction Stop | Sort-Object TimeCreated)
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($e in $events) {
            $msg = $null
            try { $msg = $e.FormatDescription() } catch { $msg = $null }
            if ([string]::IsNullOrEmpty($msg)) { $msg = $e.Message }
            if ([string]::IsNullOrEmpty($msg)) {
                $msg = '(no rendered message) ' + ((@($e.Properties | ForEach-Object { [string]$_.Value })) -join ', ')
            }
            $msg = $msg -replace '\s*[\r\n]+\s*', ' '
            $lvl = $e.LevelDisplayName
            if ([string]::IsNullOrEmpty($lvl)) { $lvl = 'Level' + $e.Level }
            $lines.Add(('{0} | {1} | {2} | {3} | {4}' -f $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $lvl, $e.Id, $e.ProviderName, $msg))
        }
        [System.IO.File]::WriteAllLines($outFile, $lines.ToArray(), $Utf8NoBom)
        Add-Source $Name 'eventlog' $LogName 'collected' $lines.Count
    }
    catch {
        $m = $_.Exception.Message
        if ($m -match 'No events were found') { Add-Source $Name 'eventlog' $LogName 'no events in window' }
        elseif ($m -match 'no event log|could not be found|not found') { Add-Source $Name 'eventlog' $LogName 'log not present' }
        else { Add-Source $Name 'eventlog' $LogName ('error: ' + $m) }
    }
}

# ---------------------------------------------------------------- start
$elevated = Test-IsElevated
Write-RunLog ('esp-triage-kit Invoke-ESPTriage {0} starting on {1}. PowerShell {2}. Elevated: {3}' -f $ToolVersion, $ComputerName, $PSVersionTable.PSVersion, $elevated)
Write-RunLog ('Staging folder: {0}' -f $Staging)
if (-not $elevated) {
    Write-RunLog 'WARNING: not running elevated. Some logs and registry keys may be unreadable. Results will be partial.'
}

# ---------------------------------------------------------------- device info
$deviceInfo = [ordered]@{
    computerName = $ComputerName
    manufacturer = $null
    model        = $null
    osCaption    = $null
    osBuild      = $null
    collectedAt  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
    isElevated   = $elevated
    userName     = (Get-EnvOrDefault 'USERNAME' '')
    likelyOobe   = ((Get-EnvOrDefault 'USERNAME' '') -like 'defaultuser*')
    psVersion    = $PSVersionTable.PSVersion.ToString()
    toolVersion  = $ToolVersion
    anonymized   = $false
}
if ($null -ne (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $deviceInfo.manufacturer = $cs.Manufacturer
        $deviceInfo.model = $cs.Model
    } catch { Write-RunLog ('Win32_ComputerSystem not readable: ' + $_.Exception.Message) }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $deviceInfo.osCaption = $os.Caption
    } catch { Write-RunLog ('Win32_OperatingSystem not readable: ' + $_.Exception.Message) }
}
try {
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if (Test-Path -LiteralPath $cv) {
        $cvp = Get-ItemProperty -LiteralPath $cv
        $ubr = $null
        if ($cvp.PSObject.Properties['UBR']) { $ubr = $cvp.UBR }
        $deviceInfo.osBuild = ('{0}.{1}' -f $cvp.CurrentBuild, $ubr)
        if ($cvp.PSObject.Properties['DisplayVersion']) { $deviceInfo.osDisplayVersion = $cvp.DisplayVersion }
    }
} catch { Write-RunLog ('OS build not readable: ' + $_.Exception.Message) }
[System.IO.File]::WriteAllText((Join-Path $Staging 'device-info.json'), (([pscustomobject]$deviceInfo) | ConvertTo-Json -Depth 3), $Utf8NoBom)
Add-Source 'device-info' 'device' 'CIM + CurrentVersion' 'collected' 1

# ---------------------------------------------------------------- IME logs
$imeLogDir = Join-WinPath $ProgramDataDir 'Microsoft\IntuneManagementExtension\Logs'
if (Test-Path -LiteralPath $imeLogDir) {
    $n = 0
    foreach ($f in @(Get-ChildItem -LiteralPath $imeLogDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.log' -or $_.Extension -eq '.lo_' })) {
        try {
            Copy-FileShared -Source $f.FullName -Destination (Join-Path (Join-Path $Staging 'IME-Logs') $f.Name)
            $n++
        } catch { Write-RunLog ('Could not copy {0}: {1}' -f $f.Name, $_.Exception.Message) }
    }
    Add-Source 'IME logs' 'file' $imeLogDir 'collected' $n
}
else {
    Add-Source 'IME logs' 'file' $imeLogDir 'not found (IME not installed yet, common in early Device ESP failures)'
}

# ---------------------------------------------------------------- registry
$regSources = @(
    @('EnrollmentStatusTracking',            'HKLM:\SOFTWARE\Microsoft\Windows\Autopilot\EnrollmentStatusTracking'),
    @('EnterpriseDesktopAppManagement',      'HKLM:\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement'),
    @('OfficeCSP',                           'HKLM:\SOFTWARE\Microsoft\OfficeCSP'),
    @('ProvisioningDiagnosticsAutopilot',    'HKLM:\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot'),
    @('IntuneManagementExtension-Win32Apps', 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension\Win32Apps'),
    @('Enrollments',                         'HKLM:\SOFTWARE\Microsoft\Enrollments')
)
foreach ($rs in $regSources) { Export-RegistryFlat -Name $rs[0] -Path $rs[1] }

# ---------------------------------------------------------------- event logs
$eventSources = @(
    @('DeviceManagement-Enterprise-Diagnostics-Provider-Admin',       'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin', $null),
    @('DeviceManagement-Enterprise-Diagnostics-Provider-Operational', 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational', $null),
    @('ModernDeployment-Diagnostics-Provider-Autopilot',              'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot', $null),
    @('ModernDeployment-Diagnostics-Provider-ManagementService',      'Microsoft-Windows-ModernDeployment-Diagnostics-Provider/ManagementService', $null),
    @('Provisioning-Diagnostics-Provider-Admin',                      'Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin', $null),
    @('AAD-Operational',                                              'Microsoft-Windows-AAD/Operational', $null),
    @('AppLocker-MSI-and-Script',                                     'Microsoft-Windows-AppLocker/MSI and Script', $null),
    @('Application-MsiInstaller',                                     'Application', 'MsiInstaller')
)
foreach ($es in $eventSources) { Export-EventLogText -Name $es[0] -LogName $es[1] -ProviderName $es[2] }

# ---------------------------------------------------------------- Autopilot profile files
$apFiles = @(
    (Join-WinPath $WinDir 'ServiceState\wmansvc\AutopilotDDSZTDFile.json'),
    (Join-WinPath $WinDir 'Provisioning\Autopilot\AutopilotConfigurationFile.json'),
    (Join-WinPath $WinDir 'Provisioning\Autopilot\AutopilotDDSZTDFile.json')
)
$apCount = 0
foreach ($ap in $apFiles) {
    if (Test-Path -LiteralPath $ap) {
        try {
            Copy-FileShared -Source $ap -Destination (Join-Path (Join-Path $Staging 'autopilot') (Split-Path $ap -Leaf))
            $apCount++
        } catch { Write-RunLog ('Could not copy {0}: {1}' -f $ap, $_.Exception.Message) }
    }
}
if ($apCount -gt 0) { Add-Source 'Autopilot profile files' 'file' 'windir\ServiceState, windir\Provisioning' 'collected' $apCount }
else { Add-Source 'Autopilot profile files' 'file' 'windir\ServiceState, windir\Provisioning' 'not found' }

# ---------------------------------------------------------------- MdmDiagnosticsTool
$mdmTool = Join-WinPath $WinDir 'System32\MdmDiagnosticsTool.exe'
if ($SkipMdmDiagnostics) {
    Add-Source 'MdmDiagnosticsTool' 'tool' $mdmTool 'skipped (-SkipMdmDiagnostics)'
}
elseif (Test-Path -LiteralPath $mdmTool) {
    $mdmDir = Join-Path $Staging 'mdmdiag'
    New-Item -ItemType Directory -Path $mdmDir -Force | Out-Null
    $cab = Join-Path $mdmDir 'MDMDiag.cab'
    try {
        $proc = Start-Process -FilePath $mdmTool -ArgumentList @('-area', '"Autopilot;DeviceEnrollment;DeviceProvisioning;TPM"', '-cab', ('"' + $cab + '"')) -NoNewWindow -PassThru
        if ($proc.WaitForExit(600000)) {
            if (Test-Path -LiteralPath $cab) { Add-Source 'MdmDiagnosticsTool' 'tool' $mdmTool ('collected (exit ' + $proc.ExitCode + ')') 1 }
            else { Add-Source 'MdmDiagnosticsTool' 'tool' $mdmTool ('no cab produced (exit ' + $proc.ExitCode + ')') }
        }
        else {
            Add-Source 'MdmDiagnosticsTool' 'tool' $mdmTool 'still running after 10 minutes, cab not included. Re-run with -SkipMdmDiagnostics if this repeats.'
        }
    }
    catch { Add-Source 'MdmDiagnosticsTool' 'tool' $mdmTool ('error: ' + $_.Exception.Message) }
}
else {
    Add-Source 'MdmDiagnosticsTool' 'tool' $mdmTool 'not available on this OS'
}

# ---------------------------------------------------------------- optional community diagnostics (detect only)
$community = Get-Command Get-AutopilotDiagnosticsCommunity -ErrorAction SilentlyContinue
if ($null -eq $community) {
    Add-Source 'Get-AutopilotDiagnosticsCommunity' 'optional' 'PowerShell Gallery (not bundled)' 'not installed (optional, never auto-installed)'
}
elseif (-not $IncludeCommunityDiagnostics) {
    Add-Source 'Get-AutopilotDiagnosticsCommunity' 'optional' $community.Source 'installed, not run (pass -IncludeCommunityDiagnostics to capture its output)'
}
else {
    $commDir = Join-Path $Staging 'community'
    New-Item -ItemType Directory -Path $commDir -Force | Out-Null
    try {
        $text = & $community.Name *>&1 | Out-String -Width 300
        [System.IO.File]::WriteAllText((Join-Path $commDir 'Get-AutopilotDiagnosticsCommunity.txt'), $text, $Utf8NoBom)
        Add-Source 'Get-AutopilotDiagnosticsCommunity' 'optional' $community.Source 'collected' 1
    }
    catch { Add-Source 'Get-AutopilotDiagnosticsCommunity' 'optional' $community.Source ('error: ' + $_.Exception.Message) }
}

# ---------------------------------------------------------------- manifest + analysis
$manifest = [pscustomobject][ordered]@{
    tool        = 'esp-triage-kit'
    toolVersion = $ToolVersion
    collectedAt = $deviceInfo.collectedAt
    computer    = $ComputerName
    readOnly    = $true
    sources     = $Sources.ToArray()
}
[System.IO.File]::WriteAllText((Join-Path $Staging 'collector-manifest.json'), ($manifest | ConvertTo-Json -Depth 4), $Utf8NoBom)

$analyzer = Join-Path $PSScriptRoot 'Test-ESPFailurePatterns.ps1'
$result = $null
if (Test-Path -LiteralPath $analyzer) {
    try {
        $result = & $analyzer -InputPath $Staging -OutputPath $Staging -Quiet -PassThru
        Write-RunLog ('Analysis: ' + $result.statusText)
    }
    catch { Write-RunLog ('Analysis failed: ' + $_.Exception.Message) }
}
else {
    Write-RunLog 'Test-ESPFailurePatterns.ps1 not found next to this script. Bundle collected without analysis.'
}

# ---------------------------------------------------------------- zip
$zipPath = $null
if (-not $NoZip) {
    $zipPath = Join-Path $OutputPath ('ESPTriage-' + $ComputerName + '-' + $Stamp + '.zip')
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory($Staging, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $true)
        Write-Host ('Bundle: {0}' -f $zipPath)
    }
    catch {
        Write-Host ('Could not create zip ({0}). The staging folder is complete: {1}' -f $_.Exception.Message, $Staging)
        $zipPath = $null
    }
}

Write-Host ''
if ($null -ne $result) {
    Write-Host ('Result:  {0}' -f $result.statusText)
    foreach ($fd in $result.findings) { Write-Host ('  {0} {1,-6} {2}' -f $fd.id, $fd.severity, $fd.title) }
    Write-Host ('Summary: {0}' -f (Join-Path $Staging 'triage-summary.txt'))
}
Write-Host ('Folder:  {0}' -f $Staging)

[pscustomobject][ordered]@{
    StagingPath = $Staging
    ZipPath     = $zipPath
    Status      = $(if ($null -ne $result) { $result.status } else { 'NotAnalyzed' })
    Findings    = $(if ($null -ne $result) { @($result.findings | ForEach-Object { $_.id }) } else { @() })
}
