<#
.SYNOPSIS
  Protect-ESPBundle.ps1 - local prototype. Makes a share-safe copy of an esp-triage-kit
  bundle (zip or folder) by replacing identifying values with consistent tokens.
.DESCRIPTION
  Read-only on the input. Writes a sanitized copy plus sanitize-report.txt to -OutputPath.
  The token map (which token replaced which original value) is written OUTSIDE the
  sanitized output, to -MapPath, and must never be shared with the bundle.

  Keeps diagnostic value on purpose: app, policy and product-code GUIDs, error codes,
  timestamps, file paths outside C:\Users, and Microsoft domains stay readable.
  Binary files (cab, evtx, etl, images) are NOT copied, because they cannot be
  sanitized reliably as text. They are listed in the report.

  Windows PowerShell 5.1 compatible. ASCII only. No network, no registry writes.
.EXAMPLE
  .\Protect-ESPBundle.ps1 -InputPath .\ESPTriage-PC01.zip -OutputPath .\share
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$InputPath,

    [string]$OutputPath = (Join-Path (Get-Location).Path 'sanitized'),

    [string]$MapPath,

    [string[]]$ExtraTerm = @(),

    [string]$AnalyzerPath,

    [switch]$NoZip
)

$ErrorActionPreference = 'Stop'
$ToolVersion = '0.0.1-prototype'

# ---------- encoding helpers (BOM kept on write) ----------
function Read-TextSmart {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $enc = $null
    $skip = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $enc = New-Object System.Text.UTF8Encoding($true); $skip = 3
    } elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $enc = New-Object System.Text.UnicodeEncoding($false, $true); $skip = 2
    } elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        $enc = New-Object System.Text.UnicodeEncoding($true, $true); $skip = 2
    } else {
        # BOM-less UTF-16 LE sniff: many zero bytes in odd positions
        $n = [Math]::Min($bytes.Length, 512)
        $zeros = 0; $pairs = 0
        for ($i = 1; $i -lt $n; $i += 2) { $pairs++; if ($bytes[$i] -eq 0) { $zeros++ } }
        if ($pairs -ge 4 -and $zeros -ge [int]($pairs * 0.6)) {
            $enc = New-Object System.Text.UnicodeEncoding($false, $false)
        } else {
            try {
                $strict = New-Object System.Text.UTF8Encoding($false, $true)
                [void]$strict.GetString($bytes)
                $enc = New-Object System.Text.UTF8Encoding($false)
            } catch {
                $enc = [System.Text.Encoding]::GetEncoding(28591)  # Latin-1 round trip
            }
        }
    }
    $text = $enc.GetString($bytes, $skip, $bytes.Length - $skip)
    return @{ Text = $text; Encoding = $enc }
}

function Test-IsBinary {
    param([string]$Path)
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    # Known text formats are always treated as text, even when corrupted with NUL bytes
    # (the triage kit strips NULs from damaged IME logs, so dropping them would lose findings).
    $textExt = @('.log', '.txt', '.json', '.xml', '.reg', '.csv', '.html', '.htm', '.md', '.ini', '.config')
    if ($textExt -contains $ext) { return $false }
    $binExt = @('.cab', '.evtx', '.evt', '.etl', '.zip', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.dll', '.exe', '.dat', '.bin', '.pfx', '.cer')
    if ($binExt -contains $ext) { return $true }
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $buf = New-Object byte[] 4096
        $read = $fs.Read($buf, 0, $buf.Length)
    } finally { $fs.Close() }
    if ($read -lt 2) { return $false }
    # UTF-16 text has NULs but is text
    $nuls = 0; $odd = 0
    for ($i = 0; $i -lt $read; $i++) { if ($buf[$i] -eq 0) { $nuls++; if ($i % 2 -eq 1) { $odd++ } } }
    if ($nuls -gt 0 -and ($odd -ge [int]($nuls * 0.8) -or ($nuls - $odd) -ge [int]($nuls * 0.8))) { return $false }
    return ($nuls -gt 0)
}

# ---------- token registry ----------
$script:Tokens = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:Counters = @{}
$script:Hits = @{}

function Get-Token {
    param([string]$Kind, [string]$Value)
    $key = $Kind + '|' + $Value
    if ($script:Tokens.ContainsKey($key)) { return $script:Tokens[$key] }
    if (-not $script:Counters.ContainsKey($Kind)) { $script:Counters[$Kind] = 0 }
    $script:Counters[$Kind] = $script:Counters[$Kind] + 1
    $t = '[' + $Kind + '-' + $script:Counters[$Kind] + ']'
    $script:Tokens[$key] = $t
    return $t
}

function Add-Hit {
    param([string]$Kind, [int]$Count)
    if ($Count -le 0) { return }
    if (-not $script:Hits.ContainsKey($Kind)) { $script:Hits[$Kind] = 0 }
    $script:Hits[$Kind] = $script:Hits[$Kind] + $Count
}

# Literals discovered from structured fields: value -> kind
$script:Literals = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)

function Add-Literal {
    param([string]$Value, [string]$Kind)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $v = $Value.Trim()
    if ($v.Length -lt 3) { return }
    $generic = @('Virtual Machine', 'Microsoft Corporation', 'System Manufacturer', 'System Product Name',
                 'To Be Filled By O.E.M.', 'Default string', 'Standard', 'Public', 'Default', 'Default User',
                 'All Users', 'Administrator', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE')
    if ($generic -contains $v) { return }
    if ($v -match '^(0|-|none|null|unknown|n/a)$') { return }
    if (-not $script:Literals.ContainsKey($v)) { $script:Literals[$v] = $Kind }
}

# ---------- resolve input ----------
$inFull = (Resolve-Path -LiteralPath $InputPath).Path
$work = $null
$isZip = $false
if ((Test-Path -LiteralPath $inFull -PathType Leaf) -and $inFull.ToLowerInvariant().EndsWith('.zip')) {
    $isZip = $true
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('espsan-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($inFull, $work)
    $root = $work
} elseif (Test-Path -LiteralPath $inFull -PathType Container) {
    $root = $inFull
} else {
    throw "InputPath must be a bundle folder or a .zip file: $InputPath"
}

# If the zip has a single top-level folder, keep it as the bundle root name
$bundleName = [System.IO.Path]::GetFileName($inFull.TrimEnd('\', '/'))
if ($isZip) { $bundleName = [System.IO.Path]::GetFileNameWithoutExtension($inFull) }

$outFull = [System.IO.Path]::GetFullPath($OutputPath)
if (-not (Test-Path -LiteralPath $outFull)) { New-Item -ItemType Directory -Path $outFull | Out-Null }
if (-not $MapPath) {
    $MapPath = Join-Path (Split-Path -Parent $outFull.TrimEnd('\', '/')) ('PRIVATE-token-map-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv')
}

$allFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)
$textFiles = @()
$skippedBinary = @()
foreach ($f in $allFiles) {
    if (Test-IsBinary -Path $f.FullName) { $skippedBinary += $f } else { $textFiles += $f }
}

$contents = @{}
foreach ($f in $textFiles) { $contents[$f.FullName] = Read-TextSmart -Path $f.FullName }
foreach ($f in $allFiles) {
    $relName = $f.FullName.Substring($root.Length)
    foreach ($m in [regex]::Matches($relName, '(?i)(?:^|[\\/])Users[\\/]([^\\/]+)')) { Add-Literal $m.Groups[1].Value 'USER' }
}

# ---------- pass 1: discover identifiers from structured fields ----------
foreach ($f in $textFiles) {
    $t = $contents[$f.FullName].Text
    $name = $f.Name.ToLowerInvariant()
    if ($name -eq 'device-info.json') {
        foreach ($m in [regex]::Matches($t, '"(?i)(computerName|serialNumber)"\s*:\s*"([^"]+)"')) {
            $kind = 'DEVICE'
            if ($m.Groups[1].Value -match 'serial') { $kind = 'SERIAL' }
            Add-Literal $m.Groups[2].Value $kind
        }
    }
    foreach ($m in [regex]::Matches($t, '(?im)(CloudAssignedTenantDomain|TenantDomain|TenantDomainName)(?:"?\s*[:=]\s*"?|\s*"|">\s*)([A-Za-z0-9][A-Za-z0-9.-]+\.[A-Za-z]{2,})')) {
        Add-Literal $m.Groups[2].Value 'TENANT'
    }
    foreach ($m in [regex]::Matches($t, '(?im)(CloudAssignedTenantId|TenantId|AadTenantId)(?:"?\s*[:=]\s*"?|\s*"|">\s*)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})')) {
        Add-Literal $m.Groups[2].Value 'TENANTID'
    }
    foreach ($m in [regex]::Matches($t, '(?im)(SerialNumber|DeviceSerialNumber)(?:"?\s*[:=]\s*"?|\s*"|">\s*)([A-Za-z0-9-]{4,})')) {
        Add-Literal $m.Groups[2].Value 'SERIAL'
    }
    # Device name fields other than device-info.json (.reg "CloudAssignedDeviceName"="X", event XML <Computer>X</Computer>)
    foreach ($m in [regex]::Matches($t, '(?i)(?:CloudAssignedDeviceName|DeviceName|<Computer>)(?:"?\s*[:=]\s*"?|>)\s*([A-Za-z0-9][A-Za-z0-9-]{1,62})')) {
        $dn = $m.Groups[1].Value
        if ($dn -notmatch '^(Device|System|User)$') { Add-Literal $dn 'DEVICE' }
    }
    # Entra ID user object IDs in IME lines ("for user = <guid>", "User Id = <guid>"); all-zero system ID kept
    foreach ($m in [regex]::Matches($t, '(?i)\b(?:for user|user ?id)\s*[:=]\s*\{?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})')) {
        if ($m.Groups[1].Value -ne '00000000-0000-0000-0000-000000000000') { Add-Literal $m.Groups[1].Value 'USERID' }
    }
    # Relative per-user folders (Users\<name>\...) as well as C:\Users\<name>
    foreach ($m in [regex]::Matches($t, '(?im)(?:^|[\\/])Users[\\/]([^\\/\r\n"<>|:]+)')) {
        Add-Literal $m.Groups[1].Value 'USER'
    }
    foreach ($m in [regex]::Matches($t, '(?i)[A-Z]:\\Users\\([^\\/\r\n"<>|:]+)')) {
        Add-Literal $m.Groups[1].Value 'USER'
    }
    foreach ($m in [regex]::Matches($t, 'context="([A-Za-z][A-Za-z0-9-]{1,14})\\[^"]+"')) {
        Add-Literal $m.Groups[1].Value 'DOMAIN'
    }
    foreach ($m in [regex]::Matches($t, '(?i)\bS-1-(5-21|12-1)-[0-9-]+\b')) {
        Add-Literal $m.Value 'SID'
    }
    foreach ($m in [regex]::Matches($t, '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b')) {
        Add-Literal $m.Value 'EMAIL'
    }
    # CMTrace-style context attribute sometimes carries the user or machine account
    foreach ($m in [regex]::Matches($t, 'context="([^"]+)"')) {
        $c = $m.Groups[1].Value
        # A bare CMTrace context is the machine account (COMPUTER$), not a user
        if ($c -match '\\') { Add-Literal (($c -split '\\')[-1]) 'USER' }
    }
}
foreach ($term in $ExtraTerm) { Add-Literal $term 'TERM' }

# Bundle folder/zip names often contain the computer name; handled by literal replacement below.
$literalList = @($script:Literals.Keys | Sort-Object { $_.Length } -Descending)

# ---------- pass 2: replace ----------
$rxEmail = New-Object System.Text.RegularExpressions.Regex('(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b')
$rxSid = New-Object System.Text.RegularExpressions.Regex('(?i)\bS-1-(5-21|12-1)-[0-9-]+\b')
$rxMac = New-Object System.Text.RegularExpressions.Regex('(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b')
$rxIp6 = New-Object System.Text.RegularExpressions.Regex('(?i)(?<![0-9a-z:.])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4})(?:%[0-9]+)?(?![0-9a-z:.])')
$rxMacBare = New-Object System.Text.RegularExpressions.Regex('(?i)\bMAC(?:\s*address)?\s*[:=]?\s*([0-9a-f]{12})\b')
# Wi-Fi network names: "SSID NorthwindCorp", "SSID: X", "SSID = X", <ssid>X</ssid>. Angle brackets end the name.
$rxSsid = New-Object System.Text.RegularExpressions.Regex('(?i)(\bSSID\b\s*[:=]?\s*"?|<ssid>)([^\s,;"<>\]]+)')
$rxIp = New-Object System.Text.RegularExpressions.Regex('\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b')

function Protect-Text {
    param([string]$Text)
    $out = $Text
    # literals first (longest first), whole-token match, case-insensitive
    foreach ($lit in $literalList) {
        $kind = $script:Literals[$lit]
        $pattern = [regex]::Escape($lit)
        # avoid matching inside longer words for short names
        $pattern = '(?<![A-Za-z0-9])' + $pattern + '(?![A-Za-z0-9])'
        $count = ([regex]::Matches($out, $pattern, 'IgnoreCase')).Count
        if ($count -gt 0) {
            $tok = Get-Token $kind $lit
            $out = [regex]::Replace($out, $pattern, $tok.Replace('$', '$$'), 'IgnoreCase')
            Add-Hit $kind $count
        }
    }
    # generic patterns for anything not discovered
    $out = $rxEmail.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m) Add-Hit 'EMAIL' 1; return (Get-Token 'EMAIL' $m.Value) })
    $out = $rxSid.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m) Add-Hit 'SID' 1; return (Get-Token 'SID' $m.Value) })
    $out = $rxMac.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m) Add-Hit 'MAC' 1; return (Get-Token 'MAC' $m.Value) })
    $out = $rxIp.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m)
        $v = $m.Value
        if ($v -eq '0.0.0.0' -or $v -eq '127.0.0.1' -or $v -eq '255.255.255.255' -or $v -like '255.*') { return $v }
        # skip version-looking values preceded by "version" is not attempted; report instead
        # four-part version numbers (e.g. IME 1.93.104.0) look like IPs; keep them
        $start = [Math]::Max(0, $m.Index - 40)
        $before = $out.Substring($start, $m.Index - $start)
        if ($before -match '(?i)version\s*[:=]?\s*$') { return $v }
        Add-Hit 'IP' 1; return (Get-Token 'IP' $v) })
    $out = $rxIp6.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m)
        $v = $m.Value
        if ($v -eq '::' -or $v -eq '::1') { return $v }
        Add-Hit 'IP' 1; return (Get-Token 'IP' $v) })
    $out = $rxSsid.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m)
        $v = $m.Groups[2].Value
        if ($v -match '^\[(SSID|TERM)-[0-9]+\]$') { return $m.Value }
        Add-Hit 'SSID' 1
        return ($m.Groups[1].Value + (Get-Token 'SSID' $v)) })
    $out = $rxMacBare.Replace($out, [System.Text.RegularExpressions.MatchEvaluator]{
        param($m)
        $v = $m.Groups[1].Value
        Add-Hit 'MAC' 1
        return ($m.Value.Substring(0, $m.Value.Length - $v.Length) + (Get-Token 'MAC' $v)) })
    return $out
}

$sanRoot = Join-Path $outFull 'bundle'
if (Test-Path -LiteralPath $sanRoot) { throw "Output folder already has a 'bundle' subfolder: $sanRoot (choose an empty -OutputPath)" }
New-Item -ItemType Directory -Path $sanRoot | Out-Null

$written = 0
foreach ($f in $textFiles) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
    $relSafe = Protect-Text $rel
    $dest = Join-Path $sanRoot $relSafe
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir | Out-Null }
    $c = $contents[$f.FullName]
    $newText = Protect-Text $c.Text
    [System.IO.File]::WriteAllText($dest, $newText, $c.Encoding)
    $written++
}

# ---------- pass 3: residual scan ----------
$residual = @()
foreach ($g in @(Get-ChildItem -LiteralPath $sanRoot -Recurse -File -Force)) {
    $t = (Read-TextSmart -Path $g.FullName).Text
    foreach ($lit in $literalList) {
        $pattern = '(?<![A-Za-z0-9])' + [regex]::Escape($lit) + '(?![A-Za-z0-9])'
        if ([regex]::IsMatch($t, $pattern, 'IgnoreCase') -or [regex]::IsMatch($g.Name, $pattern, 'IgnoreCase')) {
            $residual += ('{0}: a discovered {1} value is still present' -f $g.Name, $script:Literals[$lit])
        }
    }
    if ($rxEmail.IsMatch($t)) { $residual += ('{0}: an email-like value is still present' -f $g.Name) }
}

# ---------- optional: confirm the triage result survives ----------
$verify = 'not run (pass -AnalyzerPath <path to Test-ESPFailurePatterns.ps1>)'
if ($AnalyzerPath) {
    $an = (Resolve-Path -LiteralPath $AnalyzerPath).Path
    $vb = Join-Path ([System.IO.Path]::GetTempPath()) ('espver-' + [guid]::NewGuid().ToString('N'))
    $before = Join-Path $vb 'before'; $after = Join-Path $vb 'after'
    & $an -InputPath $root -OutputPath $before | Out-Null
    & $an -InputPath $sanRoot -OutputPath $after | Out-Null
    $jb = Get-Content -LiteralPath (Join-Path $before 'triage-summary.json') -Raw | ConvertFrom-Json
    $ja = Get-Content -LiteralPath (Join-Path $after 'triage-summary.json') -Raw | ConvertFrom-Json
    $ib = (@($jb.findings | ForEach-Object { $_.id }) | Sort-Object) -join ','
    $ia = (@($ja.findings | ForEach-Object { $_.id }) | Sort-Object) -join ','
    if ($jb.status -eq $ja.status -and $ib -eq $ia) {
        $verify = 'PASS: status ' + $ja.status + ', findings [' + $ia + '] unchanged'
    } else {
        $verify = 'FAIL: before ' + $jb.status + ' [' + $ib + '], after ' + $ja.status + ' [' + $ia + ']'
    }
    Remove-Item -LiteralPath $vb -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------- reports ----------
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('ESP BUNDLE SANITIZE REPORT (prototype ' + $ToolVersion + ')')
$lines.Add('Generated: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
$lines.Add('Text files written: ' + $written)
$lines.Add('Binary files NOT copied (cannot sanitize reliably): ' + $skippedBinary.Count)
foreach ($b in $skippedBinary) { $lines.Add('  - ' + (Protect-Text ($b.FullName.Substring($root.Length).TrimStart('\', '/')))) }
$lines.Add('Replacements by type:')
foreach ($k in ($script:Hits.Keys | Sort-Object)) { $lines.Add(('  {0,-9} {1}' -f $k, $script:Hits[$k])) }
if ($script:Hits.Count -eq 0) { $lines.Add('  (none)') }
$lines.Add('Residual scan: ' + $(if ($residual.Count -eq 0) { 'clean' } else { ($residual.Count.ToString() + ' warning(s)') }))
foreach ($r in $residual) { $lines.Add('  ! ' + $r) }
$lines.Add('Triage check: ' + $verify)
$lines.Add('Review the sanitized copy yourself before sharing. Pattern matching cannot find every name.')
[System.IO.File]::WriteAllLines((Join-Path $outFull 'sanitize-report.txt'), $lines, (New-Object System.Text.UTF8Encoding($false)))

$map = New-Object System.Collections.Generic.List[string]
$map.Add('token,type,original')
foreach ($kv in $script:Tokens.GetEnumerator()) {
    $parts = $kv.Key -split '\|', 2
    $map.Add(('"{0}","{1}","{2}"' -f $kv.Value, $parts[0], $parts[1].Replace('"', '""')))
}
[System.IO.File]::WriteAllLines($MapPath, $map, (New-Object System.Text.UTF8Encoding($false)))

$zipOut = $null
if (-not $NoZip) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipOut = Join-Path $outFull ((Protect-Text $bundleName) + '-sanitized.zip')
    if (Test-Path -LiteralPath $zipOut) { Remove-Item -LiteralPath $zipOut -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($sanRoot, $zipOut)
}

if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }

$lines | ForEach-Object { Write-Output $_ }
Write-Output ('Sanitized copy: ' + $sanRoot)
if ($zipOut) { Write-Output ('Sanitized zip:  ' + $zipOut) }
Write-Output ('Private map:    ' + $MapPath + '  (keep this, never share it)')
