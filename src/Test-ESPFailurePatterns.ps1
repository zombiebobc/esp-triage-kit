<#
.SYNOPSIS
    Offline analyzer for Autopilot Enrollment Status Page (ESP) triage bundles.

.DESCRIPTION
    Scans a folder (or a .zip) produced by Invoke-ESPTriage.ps1, or a folder of
    loose IME logs, for the known ESP failure signatures defined in patterns.json.
    Writes triage-summary.txt and triage-summary.json to -OutputPath.

    This script only reads the input. It never touches device state, and it is
    safe to run on a technician workstation, a build server or the device itself.

    Compatible with Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER InputPath
    Folder produced by Invoke-ESPTriage.ps1, an extracted bundle, a bundle .zip,
    or a folder of loose IME .log files.

.PARAMETER PatternsPath
    Path to patterns.json. Defaults to patterns.json next to this script.

.PARAMETER OutputPath
    Folder for triage-summary.txt and triage-summary.json. Defaults to InputPath
    (or to the folder the .zip was extracted into).

.PARAMETER MaxEvidencePerPattern
    Maximum evidence lines kept per matched pattern. Default 5.

.PARAMETER PassThru
    Return the result object to the pipeline.

.PARAMETER Quiet
    Do not print the text summary to the console.

.EXAMPLE
    .\Test-ESPFailurePatterns.ps1 -InputPath C:\Temp\ESPTriage-20261202-101500

.EXAMPLE
    .\Test-ESPFailurePatterns.ps1 -InputPath .\ESPTriage-PC01.zip -OutputPath .\out
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$InputPath,

    [string]$PatternsPath,

    [string]$OutputPath,

    [ValidateRange(1, 100)]
    [int]$MaxEvidencePerPattern = 5,

    [switch]$PassThru,

    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$ToolName    = 'esp-triage-kit'
$ToolVersion = '0.1.0'

# Files the analyzer writes or the collector writes about itself. Never scanned.
$SelfFiles = @('triage-summary.txt', 'triage-summary.json', 'collector-manifest.json', 'collector-run.log')
$TextExtensions = @('.log', '.txt', '.json', '.csv', '.xml', '.reg', '.lo_')
$MaxFileBytes = 64MB
$MaxLineChars = 32768
$RegexTimeout = [TimeSpan]::FromSeconds(2)
$script:RegexTimeouts = 0
$KnownSegments = @('IME-Logs', 'registry', 'events', 'autopilot', 'community', 'device')

function Get-SniffedEncoding {
    # Returns an encoding for BOM-less UTF-16 text (common in localized or wevtutil
    # exports), or $null to let StreamReader use the BOM or default to UTF-8.
    param([byte[]]$Sample, [int]$Count)
    if ($Count -ge 2 -and (($Sample[0] -eq 0xFF -and $Sample[1] -eq 0xFE) -or ($Sample[0] -eq 0xFE -and $Sample[1] -eq 0xFF))) { return $null }
    if ($Count -ge 3 -and $Sample[0] -eq 0xEF -and $Sample[1] -eq 0xBB -and $Sample[2] -eq 0xBF) { return $null }
    if ($Count -lt 8) { return $null }
    $pairs = [int][math]::Floor($Count / 2)
    $evenZero = 0
    $oddZero = 0
    for ($i = 0; $i -lt $pairs; $i++) {
        if ($Sample[2 * $i] -eq 0) { $evenZero++ }
        if ($Sample[(2 * $i) + 1] -eq 0) { $oddZero++ }
    }
    if ($oddZero -ge ($pairs * 0.4) -and $evenZero -le ($pairs * 0.05)) { return [System.Text.Encoding]::Unicode }
    if ($evenZero -ge ($pairs * 0.4) -and $oddZero -le ($pairs * 0.05)) { return [System.Text.Encoding]::BigEndianUnicode }
    return $null
}

function Read-TextLines {
    # Reads a text file even if another process holds it open for writing.
    # Hardened for damaged logs: strips NUL runs (left by power loss or a crashed
    # writer), decodes BOM-less UTF-16, and caps very long lines before matching.
    param([string]$Path)
    $lines = New-Object System.Collections.Generic.List[string]
    $fs = $null
    $sr = $null
    $nul = [string][char]0
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $sample = New-Object byte[] 4096
        $read = $fs.Read($sample, 0, $sample.Length)
        $null = $fs.Seek(0, [System.IO.SeekOrigin]::Begin)
        $enc = Get-SniffedEncoding -Sample $sample -Count $read
        if ($null -eq $enc) {
            $sr = New-Object System.IO.StreamReader($fs, (New-Object System.Text.UTF8Encoding($false)), $true)
        }
        else {
            $sr = New-Object System.IO.StreamReader($fs, $enc, $false)
        }
        while ($true) {
            $line = $sr.ReadLine()
            if ($null -eq $line) { break }
            if ($line.IndexOf($nul) -ge 0) { $line = $line.Replace($nul, '') }
            if ($line.Length -gt $MaxLineChars) { $line = $line.Substring(0, $MaxLineChars) }
            $lines.Add($line)
        }
    }
    finally {
        if ($null -ne $sr) { $sr.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
    return ,$lines
}

function Get-VirtualPath {
    # Maps a file to a stable logical path (IME-Logs/x.log, registry/x.txt, events/x.txt)
    # so patterns work on collector output, extracted zips with a parent folder, or loose logs.
    param([string]$RelativePath)
    $parts = $RelativePath -split '[\\/]'
    for ($i = 0; $i -lt $parts.Count; $i++) {
        foreach ($seg in $KnownSegments) {
            if ($parts[$i] -ieq $seg) {
                return (($parts[$i..($parts.Count - 1)]) -join '/')
            }
        }
    }
    $leaf = $parts[$parts.Count - 1]
    if ($leaf -like '*.log' -or $leaf -like '*.lo_') { return 'IME-Logs/' + $leaf }
    return $leaf
}

function Test-GlobMatch {
    param([string]$VirtualPath, [object[]]$Globs)
    foreach ($g in $Globs) {
        if ($VirtualPath -like $g) { return $true }
    }
    return $false
}

function ConvertTo-ValidTimestamp {
    # Returns 'yyyy-MM-dd HH:mm:ss' for a real date and time, or $null for malformed
    # values (for example month 13 or 25:61:99 in a damaged log line).
    param([string]$Value, [string[]]$Formats)
    $parsed = [datetime]::MinValue
    $ok = [datetime]::TryParseExact($Value, $Formats, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)
    if ($ok) { return $parsed.ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture) }
    return $null
}

function Test-SafeMatch {
    # Regex match that never throws: a pathological line counts as a timeout and no match.
    param([System.Text.RegularExpressions.Regex]$Regex, [string]$Text)
    try { return $Regex.IsMatch($Text) }
    catch { $script:RegexTimeouts++; return $false }
}

function Get-FileLines {
    # Reads a file once. An unreadable file (locked, access denied, vanished) is
    # recorded and treated as empty instead of stopping the whole analysis.
    param([object]$File)
    if ($null -ne $File.Lines) { return ,$File.Lines }
    try { $File.Lines = Read-TextLines -Path $File.FullName }
    catch {
        $File.Lines = New-Object System.Collections.Generic.List[string]
        $unreadable.Add(('{0} ({1})' -f $File.Relative, $_.Exception.Message))
    }
    return ,$File.Lines
}

function ConvertTo-EvidenceText {
    # Returns @{ Text; Timestamp; Component } from a raw log line. Understands CMTrace format.
    param([string]$Line)
    $text = $Line.Trim()
    $ts = $null
    $component = $null
    $m = [regex]::Match($Line, '<!\[LOG\[(?<msg>.*?)\]LOG\]!><time="(?<time>[0-9:.]+)[^"]*"\s+date="(?<date>[0-9-]+)"\s+component="(?<comp>[^"]*)"')
    if ($m.Success) {
        $text = $m.Groups['msg'].Value.Trim()
        $component = $m.Groups['comp'].Value
        $t = $m.Groups['time'].Value
        if ($t.Length -gt 8) { $t = $t.Substring(0, 8) }
        $d = $m.Groups['date'].Value
        $ts = ConvertTo-ValidTimestamp -Value ($d + ' ' + $t) -Formats @('M-d-yyyy HH:mm:ss', 'MM-dd-yyyy HH:mm:ss', 'M-d-yyyy H:mm:ss')
    }
    else {
        # Event export format written by Invoke-ESPTriage.ps1:
        #   yyyy-MM-dd HH:mm:ss | Level | EventId | Provider | Message
        $em = [regex]::Match($Line, '^(?<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s*\|\s*(?<lvl>[^|]+?)\s*\|\s*(?<id>\d+)\s*\|\s*(?<prov>[^|]+?)\s*\|\s*(?<msg>.*)$')
        if ($em.Success) {
            $ts = ConvertTo-ValidTimestamp -Value $em.Groups['ts'].Value.Replace('T', ' ') -Formats @('yyyy-MM-dd HH:mm:ss')
            $component = $em.Groups['prov'].Value
            $text = 'Event {0} ({1}): {2}' -f $em.Groups['id'].Value, $em.Groups['lvl'].Value, $em.Groups['msg'].Value.Trim()
        }
        else {
            $tm = [regex]::Match($Line, '^(?<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})')
            if ($tm.Success) { $ts = ConvertTo-ValidTimestamp -Value $tm.Groups['ts'].Value.Replace('T', ' ') -Formats @('yyyy-MM-dd HH:mm:ss') }
        }
    }
    # Drop control characters and mark undecodable bytes so text and JSON output stay clean.
    $text = [regex]::Replace($text, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '')
    $text = $text.Replace([string][char]0xFFFD, '?')
    if ($text.Length -gt 600) { $text = $text.Substring(0, 597) + '...' }
    return @{ Text = $text; Timestamp = $ts; Component = $component }
}

function Get-RegistryGroups {
    # Parses the flattened registry export format written by Invoke-ESPTriage.ps1:
    #   HKLM\Path\To\Key :: ValueName = Data (Kind)
    # Returns an ordered dictionary: key path -> list of @{ Line; LineNumber; Name; Data }
    param([System.Collections.Generic.List[string]]$Lines)
    $groups = [ordered]@{}
    $rx = [regex]'^(?<key>[^\r\n]+?) :: (?<name>[^=]*?) = (?<data>.*) \((?<kind>[A-Za-z]+)\)\s*$'
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        $m = $rx.Match($Lines[$i])
        if (-not $m.Success) { continue }
        $key = $m.Groups['key'].Value.Trim()
        if (-not $groups.Contains($key)) {
            $groups[$key] = New-Object System.Collections.Generic.List[object]
        }
        $groups[$key].Add(@{
            Line       = ('{0} = {1} ({2})' -f $m.Groups['name'].Value.Trim(), $m.Groups['data'].Value, $m.Groups['kind'].Value)
            LineNumber = $i + 1
            Name       = $m.Groups['name'].Value.Trim()
            Data       = $m.Groups['data'].Value
        })
    }
    return $groups
}

function New-Regex {
    param([string]$Pattern)
    $opts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    return New-Object System.Text.RegularExpressions.Regex($Pattern, $opts, $RegexTimeout)
}

function Get-OptionalProperty {
    param([object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# ---------------------------------------------------------------- resolve input
if (-not (Test-Path -LiteralPath $InputPath)) {
    throw "InputPath not found: $InputPath"
}
$inputItem = Get-Item -LiteralPath $InputPath
$scanRoot = $inputItem.FullName
$inputLabel = $inputItem.Name

if (-not $inputItem.PSIsContainer) {
    if ($inputItem.Extension -ine '.zip') {
        throw "InputPath must be a folder or a .zip bundle: $InputPath"
    }
    $extractTo = Join-Path ([System.IO.Path]::GetTempPath()) ('esp-triage-' + [System.IO.Path]::GetFileNameWithoutExtension($inputItem.Name) + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $extractTo -Force | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($inputItem.FullName, $extractTo)
    $scanRoot = $extractTo
}

if ([string]::IsNullOrEmpty($PatternsPath)) {
    $PatternsPath = Join-Path $PSScriptRoot 'patterns.json'
}
if (-not (Test-Path -LiteralPath $PatternsPath)) {
    throw "patterns.json not found: $PatternsPath"
}
if ([string]::IsNullOrEmpty($OutputPath)) {
    $OutputPath = $scanRoot
}
if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$catalogRaw = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $PatternsPath).ProviderPath)
$catalog = $catalogRaw | ConvertFrom-Json
$severityOrder = @($catalog.severityOrder)

# ---------------------------------------------------------------- inventory files
$scanRootFull = (Resolve-Path -LiteralPath $scanRoot).ProviderPath.TrimEnd('\', '/')
$allFiles = @(Get-ChildItem -LiteralPath $scanRootFull -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)
$files = New-Object System.Collections.Generic.List[object]
$skipped = New-Object System.Collections.Generic.List[string]
$unreadable = New-Object System.Collections.Generic.List[string]
$emptyFiles = 0
foreach ($f in $allFiles) {
    $rel = $f.FullName.Substring($scanRootFull.Length).TrimStart('\', '/')
    if ($SelfFiles -contains $f.Name.ToLowerInvariant()) { continue }
    if ($TextExtensions -notcontains $f.Extension.ToLowerInvariant()) { $skipped.Add($rel); continue }
    if ($f.Length -gt $MaxFileBytes) { $skipped.Add($rel); continue }
    if ($f.Length -eq 0) { $emptyFiles++ }
    $files.Add([pscustomobject]@{
        FullName    = $f.FullName
        Relative    = ($rel -replace '\\', '/')
        VirtualPath = (Get-VirtualPath -RelativePath $rel)
        Lines       = $null
        RegGroups   = $null
    })
}

# ---------------------------------------------------------------- match
$findings = New-Object System.Collections.Generic.List[object]

foreach ($pattern in $catalog.patterns) {
    $evidence = New-Object System.Collections.Generic.List[object]
    $rulesHit = New-Object System.Collections.Generic.List[string]
    $seen = @{}

    foreach ($rule in $pattern.rules) {
        $scope = Get-OptionalProperty $rule 'scope'
        if ([string]::IsNullOrEmpty($scope)) { $scope = 'line' }
        $rx = New-Regex $rule.regex
        $exPattern = Get-OptionalProperty $rule 'excludeRegex'
        $exRx = $null
        if (-not [string]::IsNullOrEmpty($exPattern)) { $exRx = New-Regex $exPattern }
        $keyPattern = Get-OptionalProperty $rule 'keyRegex'
        $keyRx = $null
        if (-not [string]::IsNullOrEmpty($keyPattern)) { $keyRx = New-Regex $keyPattern }
        $contextNames = @(Get-OptionalProperty $rule 'contextValues')
        $globs = @($rule.files)
        $ruleHit = $false

        foreach ($file in $files) {
            if (-not (Test-GlobMatch -VirtualPath $file.VirtualPath -Globs $globs)) { continue }
            $null = Get-FileLines -File $file

            if ($scope -eq 'registryKey') {
                if ($null -eq $file.RegGroups) { $file.RegGroups = Get-RegistryGroups -Lines $file.Lines }
                foreach ($key in $file.RegGroups.Keys) {
                    if ($null -ne $keyRx -and -not (Test-SafeMatch $keyRx $key)) { continue }
                    $entries = $file.RegGroups[$key]
                    if ($null -ne $exRx) {
                        $excluded = Test-SafeMatch $exRx $key
                        foreach ($e in $entries) { if (Test-SafeMatch $exRx $e.Line) { $excluded = $true } }
                        if ($excluded) { continue }
                    }
                    foreach ($e in $entries) {
                        if (-not (Test-SafeMatch $rx $e.Line)) { continue }
                        $ruleHit = $true
                        $ctx = New-Object System.Collections.Generic.List[string]
                        foreach ($cn in $contextNames) {
                            if ([string]::IsNullOrEmpty($cn)) { continue }
                            foreach ($e2 in $entries) { if ($e2.Name -ieq $cn) { $ctx.Add(('{0} = {1}' -f $e2.Name, $e2.Data)) } }
                        }
                        $text = $key + ' :: ' + $e.Line
                        if ($ctx.Count -gt 0) { $text = $text + ' [' + ($ctx -join '; ') + ']' }
                        $sig = $file.Relative + '|' + $e.LineNumber
                        if (-not $seen.ContainsKey($sig)) {
                            $seen[$sig] = $true
                            $evidence.Add([pscustomobject][ordered]@{
                                ruleId     = $rule.id
                                file       = $file.Relative
                                lineNumber = $e.LineNumber
                                timestamp  = $null
                                component  = 'registry'
                                text       = $text
                            })
                        }
                    }
                }
            }
            else {
                for ($i = 0; $i -lt $file.Lines.Count; $i++) {
                    $line = $file.Lines[$i]
                    if ([string]::IsNullOrEmpty($line)) { continue }
                    # Inline try (not a function call) keeps the hot loop fast on 100k-line logs.
                    $hit = $false
                    try { $hit = $rx.IsMatch($line) } catch { $script:RegexTimeouts++; $hit = $false }
                    if (-not $hit) { continue }
                    if ($null -ne $exRx) {
                        $ex = $false
                        try { $ex = $exRx.IsMatch($line) } catch { $script:RegexTimeouts++; $ex = $false }
                        if ($ex) { continue }
                    }
                    $ruleHit = $true
                    $sig = $file.Relative + '|' + ($i + 1)
                    if ($seen.ContainsKey($sig)) { continue }
                    $seen[$sig] = $true
                    $ev = ConvertTo-EvidenceText -Line $line
                    $evidence.Add([pscustomobject][ordered]@{
                        ruleId     = $rule.id
                        file       = $file.Relative
                        lineNumber = $i + 1
                        timestamp  = $ev.Timestamp
                        component  = $ev.Component
                        text       = $ev.Text
                    })
                }
            }
        }
        if ($ruleHit) { $rulesHit.Add($rule.id) }
    }

    if ($rulesHit.Count -gt 0) {
        $rank = [array]::IndexOf($severityOrder, [string]$pattern.severity)
        if ($rank -lt 0) { $rank = 99 }
        $kept = @($evidence | Select-Object -First $MaxEvidencePerPattern)
        $findings.Add([pscustomobject][ordered]@{
            id             = $pattern.id
            title          = $pattern.title
            severity       = $pattern.severity
            severityRank   = $rank
            category       = $pattern.category
            rulesMatched   = @($rulesHit)
            evidenceCount  = $evidence.Count
            evidence       = $kept
            fixSummary     = $pattern.fixSummary
            escalateWhen   = $pattern.escalateWhen
            docAnchor      = $pattern.docAnchor
        })
    }
}

$sorted = @($findings | Sort-Object -Property @{ Expression = 'severityRank' }, @{ Expression = 'id' })

# ---------------------------------------------------------------- context
$deviceInfo = $null
foreach ($file in $files) {
    if ($file.VirtualPath -ieq 'device-info.json' -or $file.VirtualPath -ieq 'device/device-info.json') {
        try { $deviceInfo = [System.IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json } catch { $deviceInfo = $null }
        break
    }
}
$collectorNotes = @()
$manifestPath = Join-Path $scanRootFull 'collector-manifest.json'
if (Test-Path -LiteralPath $manifestPath) {
    try {
        $manifest = [System.IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
        $collectorNotes = @($manifest.sources | Where-Object { $_.status -ne 'collected' } | ForEach-Object { '{0}: {1}' -f $_.name, $_.status })
    } catch { $collectorNotes = @('collector-manifest.json could not be read') }
}

$high = @($sorted | Where-Object { $_.severity -eq 'High' }).Count
$medium = @($sorted | Where-Object { $_.severity -eq 'Medium' }).Count
$low = @($sorted | Where-Object { $_.severity -eq 'Low' }).Count
$evidenceSources = @($files | Where-Object { $_.VirtualPath -like 'IME-Logs/*' -or $_.VirtualPath -like 'registry/*' -or $_.VirtualPath -like 'events/*' }).Count
if ($sorted.Count -eq 0 -and $evidenceSources -eq 0) {
    $status = 'INCONCLUSIVE / NO ESP LOGS, REGISTRY OR EVENT DATA FOUND'
    $statusCode = 'Inconclusive'
}
elseif ($sorted.Count -eq 0) {
    $status = 'HEALTHY / NO KNOWN SIGNATURES MATCHED'
    $statusCode = 'Healthy'
}
else {
    $status = 'ATTENTION / {0} KNOWN SIGNATURE(S) MATCHED (High: {1}, Medium: {2}, Low: {3})' -f $sorted.Count, $high, $medium, $low
    $statusCode = 'Attention'
}
$generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')

# ---------------------------------------------------------------- write text
$sb = New-Object System.Text.StringBuilder
$null = $sb.AppendLine('ESP TRIAGE SUMMARY')
$null = $sb.AppendLine('==================')
$null = $sb.AppendLine(('Tool:          {0} {1} (patterns {2}, schema {3})' -f $ToolName, $ToolVersion, $catalog.patternsVersion, $catalog.schemaVersion))
$null = $sb.AppendLine(('Generated:     {0}' -f $generated))
$null = $sb.AppendLine(('Input:         {0}' -f $inputLabel))
if ($null -ne $deviceInfo) {
    $null = $sb.AppendLine(('Device:        {0} | {1} | OS build {2}' -f (Get-OptionalProperty $deviceInfo 'computerName'), (Get-OptionalProperty $deviceInfo 'model'), (Get-OptionalProperty $deviceInfo 'osBuild')))
    $col = Get-OptionalProperty $deviceInfo 'collectedAt'
    if ($null -ne $col) { $null = $sb.AppendLine(('Collected:     {0}' -f $col)) }
}
$null = $sb.AppendLine(('Files scanned: {0} ({1} skipped: binary, cab or oversize; {2} empty)' -f $files.Count, $skipped.Count, $emptyFiles))
if ($unreadable.Count -gt 0) { $null = $sb.AppendLine(('Unreadable:    {0} file(s), treated as empty' -f $unreadable.Count)) }
if ($script:RegexTimeouts -gt 0) { $null = $sb.AppendLine(('Regex timeouts: {0} line check(s) skipped (pathological input)' -f $script:RegexTimeouts)) }
$null = $sb.AppendLine(('Status:        {0}' -f $status))
$null = $sb.AppendLine('')

if ($statusCode -eq 'Inconclusive') {
    $null = $sb.AppendLine('No IME logs, ESP registry exports or event log exports were found in the input.')
    $null = $sb.AppendLine('Run Invoke-ESPTriage.ps1 elevated on the device, or point -InputPath at an extracted bundle.')
}
elseif ($sorted.Count -eq 0) {
    $null = $sb.AppendLine('None of the known ESP failure signatures were found in the collected data.')
    $null = $sb.AppendLine('If the ESP still failed, check the ESP timeout, blocking app list and network, then')
    $null = $sb.AppendLine('follow docs/L1-DECISION-TREE.md section "No signature matched".')
}
else {
    $n = 0
    foreach ($fd in $sorted) {
        $n++
        $null = $sb.AppendLine(('[{0}] {1}  {2,-6}  {3}' -f $n, $fd.id, $fd.severity, $fd.title))
        $null = $sb.AppendLine(('    Matched rules: {0}   Evidence lines: {1}' -f ($fd.rulesMatched -join ', '), $fd.evidenceCount))
        foreach ($ev in $fd.evidence) {
            $where = '{0}:{1}' -f $ev.file, $ev.lineNumber
            if ($null -ne $ev.timestamp) { $where = $where + ' @ ' + $ev.timestamp }
            $null = $sb.AppendLine(('    - {0}' -f $where))
            $null = $sb.AppendLine(('      {0}' -f $ev.text))
        }
        $null = $sb.AppendLine(('    Likely fix:    {0}' -f $fd.fixSummary))
        $null = $sb.AppendLine(('    Escalate when: {0}' -f $fd.escalateWhen))
        $null = $sb.AppendLine(('    Runbook:       {0}' -f $fd.docAnchor))
        $null = $sb.AppendLine('')
    }
}
if ($collectorNotes.Count -gt 0) {
    $null = $sb.AppendLine('Collection notes (sources not collected):')
    foreach ($cn in $collectorNotes) { $null = $sb.AppendLine(('  - {0}' -f $cn)) }
    $null = $sb.AppendLine('')
}
$null = $sb.AppendLine('This summary flags known signatures only. Confirm each finding with the runbook before changing policy.')

$txtPath = Join-Path $OutputPath 'triage-summary.txt'
$jsonPath = Join-Path $OutputPath 'triage-summary.json'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($txtPath, $sb.ToString(), $utf8NoBom)

$result = [pscustomobject][ordered]@{
    tool            = $ToolName
    toolVersion     = $ToolVersion
    patternsVersion = $catalog.patternsVersion
    schemaVersion   = $catalog.schemaVersion
    generated       = $generated
    input           = $inputLabel
    status          = $statusCode
    statusText      = $status
    counts          = [pscustomobject][ordered]@{ total = $sorted.Count; high = $high; medium = $medium; low = $low }
    filesScanned    = $files.Count
    filesSkipped    = $skipped.Count
    filesEmpty      = $emptyFiles
    filesUnreadable = @($unreadable)
    regexTimeouts   = $script:RegexTimeouts
    evidenceSources = $evidenceSources
    device          = $deviceInfo
    collectorNotes  = @($collectorNotes)
    findings        = @($sorted | Select-Object id, title, severity, category, rulesMatched, evidenceCount, evidence, fixSummary, escalateWhen, docAnchor)
}
[System.IO.File]::WriteAllText($jsonPath, ($result | ConvertTo-Json -Depth 8), $utf8NoBom)

if (-not $Quiet) { Write-Host $sb.ToString() }
if ($PassThru) { return $result }
