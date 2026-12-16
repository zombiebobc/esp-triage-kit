# Pester 5 tests for Protect-ESPBundle.ps1 (Windows PowerShell 5.1 compatible, ASCII).
# Run: pwsh -NoProfile -c "Invoke-Pester ./tests/Protect-ESPBundle.Tests.ps1 -Output Detailed"
# Vendored copy: lives at companion/esp-bundle-sanitizer in the kit repo. Kit paths are
# resolved relative to this file. Set ESP_ANALYZER to override the kit analyzer path.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Tool = Join-Path $script:Root 'src/Protect-ESPBundle.ps1'
    $script:Shape = Join-Path $PSScriptRoot 'public-shape'
    $script:Planted = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'planted-identifiers.json') -Raw | ConvertFrom-Json
    $script:Analyzer = $env:ESP_ANALYZER
    $script:KitRoot = Split-Path -Parent (Split-Path -Parent $script:Root)
    if (-not $script:Analyzer) { $script:Analyzer = Join-Path (Join-Path $script:KitRoot 'src') 'Test-ESPFailurePatterns.ps1' }
    $script:HasAnalyzer = Test-Path -LiteralPath $script:Analyzer
    $script:Work = Join-Path ([System.IO.Path]::GetTempPath()) ('esp-san-tests-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Work | Out-Null
    $script:PwshExe = (Get-Process -Id $PID).Path

    function script:Read-AnyText {
        param([string]$Path)
        $b = [System.IO.File]::ReadAllBytes($Path)
        if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return [System.Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
        if ($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { return [System.Text.Encoding]::BigEndianUnicode.GetString($b, 2, $b.Length - 2) }
        return [System.Text.Encoding]::UTF8.GetString($b)
    }

    # All text of a folder: file contents (UTF-16 aware) plus relative paths
    function script:Get-FolderText {
        param([string]$Path)
        $sb = New-Object System.Text.StringBuilder
        foreach ($f in @(Get-ChildItem -LiteralPath $Path -Recurse -Force)) {
            [void]$sb.AppendLine($f.FullName.Substring($Path.Length))
            if (-not $f.PSIsContainer) { [void]$sb.AppendLine((Read-AnyText $f.FullName)) }
        }
        return $sb.ToString()
    }

    function script:Get-ZipText {
        param([string]$Zip)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $x = Join-Path $script:Work ('zip-' + [guid]::NewGuid().ToString('N'))
        [System.IO.Compression.ZipFile]::ExtractToDirectory($Zip, $x)
        return (Get-FolderText $x)
    }

    function script:Invoke-Sanitizer {
        param([string]$InputPath, [string]$Name)
        $out = Join-Path $script:Work $Name
        $map = Join-Path $script:Work ($Name + '-map.csv')
        $a = @('-NoProfile', '-File', $script:Tool, '-InputPath', $InputPath, '-OutputPath', $out, '-MapPath', $map)
        if ($script:HasAnalyzer) { $a += @('-AnalyzerPath', $script:Analyzer) }
        & $script:PwshExe @a *> (Join-Path $script:Work ($Name + '.log'))
        return @{ ExitCode = $LASTEXITCODE; Out = $out; Bundle = (Join-Path $out 'bundle'); Map = $map
                  Report = (Join-Path $out 'sanitize-report.txt'); Zip = @(Get-ChildItem -LiteralPath $out -Filter '*-sanitized.zip')[0].FullName }
    }

    function script:Get-DiagTokens {
        param([string]$Text)
        $ids = @('3f2a9c1e-7b4d-4e6f-8a90-1c2d3e4f5a6b', '5d6e7f80-91a2-4b3c-8d4e-5f60718293a4')
        $g = @([regex]::Matches($Text, '(?i)(?<![0-9a-f-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])') |
            ForEach-Object { $_.Value.ToLowerInvariant() } | Where-Object { $ids -notcontains $_ }) | Sort-Object
        $ev = @([regex]::Matches($Text, '(?m)^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| \w+ \| (\d+) \|') | ForEach-Object { $_.Groups[1].Value })
        $ev += @([regex]::Matches($Text, '<EventID>(\d+)</EventID>') | ForEach-Object { $_.Groups[1].Value })
        $hx = @([regex]::Matches($Text, '(?i)\b0x[0-9a-f]{4,8}\b') | ForEach-Object { $_.Value.ToLowerInvariant() }) | Sort-Object
        $ts = @([regex]::Matches($Text, 'time="[^"]+" date="[^"]+"|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d') | ForEach-Object { $_.Value }) | Sort-Object
        $codes = @([regex]::Matches($Text, '(?i)(Status|LastError|InstallationState|lpExitCode) =? ?\d+') | ForEach-Object { $_.Value }) | Sort-Object
        return @{ Guids = ($g -join ','); Events = (($ev | Sort-Object) -join ','); Hex = ($hx -join ','); Stamps = ($ts -join ','); Codes = ($codes -join ',')
                  ImeVersion = ([regex]::Matches($Text, 'version = \d+\.\d+\.\d+\.\d+').Count) }
    }

    $script:Runs = @{}
    foreach ($d in @(Get-ChildItem -LiteralPath $script:Shape -Directory | Sort-Object Name)) {
        $script:Runs[$d.Name] = Invoke-Sanitizer -InputPath $d.FullName -Name $d.Name
    }
}

AfterAll {
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Public-shape fixtures: planted identifiers removed' {
    It '<_>: sanitizer exits 0 and writes a report' -ForEach @('R1-lob-msi-1924', 'R2-m365-timeout', 'R3-managed-installer') {
        $r = $script:Runs[$_]
        $r.ExitCode | Should -Be 0
        Test-Path -LiteralPath $r.Report | Should -BeTrue
    }

    It '<_>: every planted identifier is gone from files, paths and the zip' -ForEach @('R1-lob-msi-1924', 'R2-m365-timeout', 'R3-managed-installer') {
        $r = $script:Runs[$_]
        $text = (Get-FolderText $r.Bundle) + [char]10 + (Get-ZipText $r.Zip) + [char]10 + (Read-AnyText $r.Report)
        $leaks = @()
        foreach ($v in $script:Planted.$_.mustRemove) {
            if ($text.IndexOf($v, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $leaks += $v }
        }
        ($leaks -join ', ') | Should -Be ''
    }

    It '<_>: planted identifiers really are in the original fixture' -ForEach @('R1-lob-msi-1924', 'R2-m365-timeout', 'R3-managed-installer') {
        $orig = Get-FolderText (Join-Path $script:Shape $_)
        $missing = @()
        foreach ($v in $script:Planted.$_.mustRemove) {
            if ($orig.IndexOf($v, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { $missing += $v }
        }
        ($missing -join ', ') | Should -Be ''
    }
}

Describe 'Public-shape fixtures: ESP-relevant content survives' {
    It '<_>: app/policy/product GUIDs, event IDs, error codes, timestamps and IME version are unchanged' -ForEach @('R1-lob-msi-1924', 'R2-m365-timeout', 'R3-managed-installer') {
        $a = Get-DiagTokens (Get-FolderText (Join-Path $script:Shape $_))
        $b = Get-DiagTokens (Get-FolderText $script:Runs[$_].Bundle)
        $b.Guids | Should -Be $a.Guids
        $b.Events | Should -Be $a.Events
        $b.Hex | Should -Be $a.Hex
        $b.Stamps | Should -Be $a.Stamps
        $b.Codes | Should -Be $a.Codes
        $b.ImeVersion | Should -Be $a.ImeVersion
        $a.Guids.Length | Should -BeGreaterThan 0
    }

    It 'R1 keeps the real event 1924 failure wording and product code' {
        $t = Get-FolderText $script:Runs['R1-lob-msi-1924'].Bundle
        $t | Should -Match 'An application install has failed\. Examine the MSI log'
        $t | Should -Match '\{6F2D1A4E-3B5C-4D7E-8F90-A1B2C3D4E5F6\}'
        $t | Should -Match 'User SID: \(\[SID-1\]\)'
    }

    It 'R3 keeps the managed installer wording and PolicyId' {
        $t = Get-FolderText $script:Runs['R3-managed-installer'].Bundle
        $t | Should -Match 'Managed installer opt-in is enabled, but the policy has not been set on this client'
        $t | Should -Match 'PolicyId: 503c19e8-32ca-40e3-995b-a330abc9534f'
    }

    It 'R2 keeps the UTF-16 LE .reg export as UTF-16 and keeps Office CSP status 1460' {
        $reg = @(Get-ChildItem -LiteralPath $script:Runs['R2-m365-timeout'].Bundle -Recurse -Filter '*.reg')[0]
        $b = [System.IO.File]::ReadAllBytes($reg.FullName)
        $b[0] | Should -Be 0xFF
        $b[1] | Should -Be 0xFE
        (Read-AnyText $reg.FullName) | Should -Match '"CloudAssignedTenantId"="\[TENANTID-1\]"'
        (Get-FolderText $script:Runs['R2-m365-timeout'].Bundle) | Should -Match 'Status = 1460'
    }
}

Describe 'Public-shape fixtures: triage verdict unchanged' {
    It '<_>: analyzer status and finding IDs are the same before and after' -ForEach @('R1-lob-msi-1924', 'R2-m365-timeout', 'R3-managed-installer') {
        if (-not $script:HasAnalyzer) { Set-ItResult -Skipped -Because 'kit analyzer not found'; return }
        $name = $_
        $before = Join-Path $script:Work ($name + '-before')
        & $script:PwshExe -NoProfile -File $script:Analyzer -InputPath (Join-Path $script:Shape $name) -OutputPath $before *> $null
        $jb = Get-Content -LiteralPath (Join-Path $before 'triage-summary.json') -Raw | ConvertFrom-Json
        $after = Join-Path $script:Work ($name + '-after')
        & $script:PwshExe -NoProfile -File $script:Analyzer -InputPath $script:Runs[$name].Bundle -OutputPath $after *> $null
        $ja = Get-Content -LiteralPath (Join-Path $after 'triage-summary.json') -Raw | ConvertFrom-Json
        $ja.status | Should -Be $jb.status
        ((@($ja.findings | ForEach-Object { $_.id }) | Sort-Object) -join ',') | Should -Be ((@($jb.findings | ForEach-Object { $_.id }) | Sort-Object) -join ',')
        @($jb.findings).Count | Should -BeGreaterThan 0
        (Read-AnyText $script:Runs[$name].Report) | Should -Match 'Triage check: PASS'
    }
}

Describe 'Regression: existing synthetic inputs still pass' {
    It 'pii-injected bundle: residual scan clean and triage check PASS' {
        $r = Invoke-Sanitizer -InputPath (Join-Path $PSScriptRoot 'pii-injected') -Name 'pii-injected'
        $r.ExitCode | Should -Be 0
        $rep = Read-AnyText $r.Report
        $rep | Should -Match 'Residual scan: clean'
        if ($script:HasAnalyzer) { $rep | Should -Match 'Triage check: PASS' }
        $t = Get-FolderText $r.Bundle
        foreach ($v in @('DESKTOP-JD7K2Q9', '5CG1234ABC', 'jsmith', '10.20.30.40')) { $t.IndexOf($v, [System.StringComparison]::OrdinalIgnoreCase) | Should -Be -1 }
    }

    It 'kit fixtures 01-11: residual scan clean and triage check PASS' {
        $fx = Join-Path (Join-Path $script:KitRoot 'tests') 'fixtures'
        if (-not (Test-Path -LiteralPath $fx)) { Set-ItResult -Skipped -Because 'kit fixtures not found'; return }
        $bad = @()
        foreach ($d in @(Get-ChildItem -LiteralPath $fx -Directory)) {
            $r = Invoke-Sanitizer -InputPath $d.FullName -Name ('kit-' + $d.Name)
            $rep = Read-AnyText $r.Report
            if ($rep -notmatch 'Residual scan: clean') { $bad += ($d.Name + ' residual') }
            if ($script:HasAnalyzer -and $rep -notmatch 'Triage check: PASS') { $bad += ($d.Name + ' triage') }
        }
        ($bad -join ', ') | Should -Be ''
    }
}

Describe 'Windows PowerShell 5.1 compatibility (static)' {
    It 'script is pure ASCII' {
        $bytes = [System.IO.File]::ReadAllBytes($script:Tool)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }

    It 'parses with no errors' {
        $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:Tool, [ref]$null, [ref]$e)
        $e.Count | Should -Be 0
    }

    It 'uses no PowerShell 7-only syntax (ternary, ??, ?., &&, ||, -Parallel, clean block)' {
        $tk = $null; $e = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Tool, [ref]$tk, [ref]$e)
        $ps7Kinds = @('QuestionMark', 'QuestionQuestion', 'QuestionDot', 'QuestionQuestionEquals', 'AndAnd', 'OrOr')
        @($tk | Where-Object { $ps7Kinds -contains $_.Kind.ToString() }).Count | Should -Be 0
        $tern = @($ast.FindAll({ param($n) $n.GetType().Name -eq 'TernaryExpressionAst' }, $true))
        $tern.Count | Should -Be 0
        $par = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.CommandParameterAst]) -and $n.ParameterName -eq 'Parallel' }, $true))
        $par.Count | Should -Be 0
        $clean = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.NamedBlockAst]) -and $n.BlockKind.ToString() -eq 'Clean' }, $true))
        $clean.Count | Should -Be 0
    }

    It 'passes PSScriptAnalyzer compatibility rules for Windows PowerShell 5.1' {
        $psa = Get-Module -ListAvailable PSScriptAnalyzer | Select-Object -First 1
        if (-not $psa) { Set-ItResult -Skipped -Because 'PSScriptAnalyzer not installed'; return }
        Import-Module $psa.Path
        $prof = 'win-48_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
        $rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1') } }
        $profDir = Join-Path (Split-Path -Parent $psa.Path) 'compatibility_profiles'
        if (Test-Path -LiteralPath (Join-Path $profDir ($prof + '.json'))) {
            $rules['PSUseCompatibleCommands'] = @{ Enable = $true; TargetProfiles = @($prof) }
            $rules['PSUseCompatibleTypes'] = @{ Enable = $true; TargetProfiles = @($prof) }
        }
        $found = @(Invoke-ScriptAnalyzer -Path $script:Tool -Settings @{ Rules = $rules })
        (($found | ForEach-Object { $_.RuleName + ':' + $_.Line }) -join ', ') | Should -Be ''
    }
}
