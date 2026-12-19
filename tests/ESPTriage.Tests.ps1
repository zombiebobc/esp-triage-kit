#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Pester v5 suite for esp-triage-kit.
    Run:  Invoke-Pester ./tests/ESPTriage.Tests.ps1 -Output Detailed
#>

BeforeDiscovery {
    $script:FailureCases = @(
        @{ Fixture = '01-lob-msi-in-esp';               Expected = 'ESP-001'; EvidenceLike = '*ContosoTimeClient-4.2.0.msi*' }
        @{ Fixture = '02-gpo-msi-1618-company-portal';  Expected = 'ESP-002'; EvidenceLike = '*1618*' }
        @{ Fixture = '03-win32-detection-0x87d1041c';   Expected = 'ESP-003'; EvidenceLike = '*0x87D1041C*' }
        @{ Fixture = '04-m365-apps-timeout';            Expected = 'ESP-004'; EvidenceLike = '*OfficeCSP*Status = 1460*' }
        @{ Fixture = '05-managed-installer-race';       Expected = 'ESP-005'; EvidenceLike = '*GRSManager*not expired*' }
        @{ Fixture = '06-cert-connector-failure';       Expected = 'ESP-006'; EvidenceLike = '*ClientCertificateInstall*0x80072ee2*' }
    )
    $repo = Split-Path -Parent $PSScriptRoot
    $script:ScriptFiles = @(Get-ChildItem -Path $repo -Recurse -Include '*.ps1', '*.psm1' -File | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

BeforeAll {
    $script:Repo       = Split-Path -Parent $PSScriptRoot
    $script:Src        = Join-Path $Repo 'src'
    $script:Analyzer   = Join-Path $Src 'Test-ESPFailurePatterns.ps1'
    $script:Collector  = Join-Path $Src 'Invoke-ESPTriage.ps1'
    $script:Patterns   = Join-Path $Src 'patterns.json'
    $script:Fixtures   = Join-Path (Join-Path $Repo 'tests') 'fixtures'
    $script:DecisionMd = Join-Path (Join-Path $Repo 'docs') 'L1-DECISION-TREE.md'
    $script:Catalog    = Get-Content -LiteralPath $Patterns -Raw | ConvertFrom-Json

    function Invoke-Analyzer {
        param([string]$Fixture)
        $out = Join-Path $TestDrive $Fixture
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        $r = & $script:Analyzer -InputPath (Join-Path $script:Fixtures $Fixture) -OutputPath $out -Quiet -PassThru
        return [pscustomobject]@{ Result = $r; Out = $out }
    }

    function ConvertTo-GitHubSlug {
        param([string]$Heading)
        $s = $Heading.Trim().ToLowerInvariant()
        $s = [regex]::Replace($s, '[^a-z0-9 \-]', '')
        return ($s -replace ' ', '-')
    }
}

Describe 'patterns.json catalog' {
    It 'parses as JSON with schema and version metadata' {
        $Catalog | Should -Not -BeNullOrEmpty
        $Catalog.schemaVersion | Should -Be 1
        $Catalog.patternsVersion | Should -Match '^\d{4}\.\d{1,2}\.\d+$'
        $Catalog.lastReviewed | Should -Match '^\d{4}-\d{2}-\d{2}$'
    }

    It 'defines exactly the 6 core signatures ESP-001 to ESP-006 with unique ids' {
        $ids = @($Catalog.patterns | ForEach-Object { $_.id })
        $ids.Count | Should -Be 6
        @($ids | Select-Object -Unique).Count | Should -Be 6
        ($ids -join ',') | Should -Be 'ESP-001,ESP-002,ESP-003,ESP-004,ESP-005,ESP-006'
    }

    It 'gives every pattern id, title, severity, rules, docAnchor, fixSummary and escalateWhen' {
        foreach ($p in $Catalog.patterns) {
            foreach ($field in 'id', 'title', 'severity', 'summary', 'docAnchor', 'fixSummary', 'escalateWhen') {
                [string]($p.$field) | Should -Not -BeNullOrEmpty -Because "$($p.id) needs $field"
            }
            @($p.rules).Count | Should -BeGreaterThan 0 -Because "$($p.id) needs match rules"
            $p.severity | Should -BeIn @($Catalog.severityOrder)
        }
    }

    It 'uses the agreed severities (ESP-005 Medium, all others High)' {
        foreach ($p in $Catalog.patterns) {
            if ($p.id -eq 'ESP-005') { $p.severity | Should -Be 'Medium' } else { $p.severity | Should -Be 'High' }
        }
    }

    It 'has rules with unique ids, valid scope, file globs and compilable regexes' {
        $ruleIds = @()
        foreach ($p in $Catalog.patterns) {
            foreach ($r in $p.rules) {
                $ruleIds += $r.id
                $r.id | Should -BeLike "$($p.id)-R*"
                @($r.files).Count | Should -BeGreaterThan 0
                $scope = 'line'
                if ($r.PSObject.Properties['scope']) { $scope = $r.scope }
                $scope | Should -BeIn @('line', 'registryKey')
                foreach ($prop in 'regex', 'excludeRegex', 'keyRegex') {
                    if ($r.PSObject.Properties[$prop]) {
                        { [regex]::new($r.$prop) } | Should -Not -Throw -Because "$($r.id).$prop must compile"
                    }
                }
            }
        }
        @($ruleIds | Select-Object -Unique).Count | Should -Be $ruleIds.Count
    }

    It 'points every docAnchor at a real heading in docs/L1-DECISION-TREE.md' {
        $slugs = @(Get-Content -LiteralPath $DecisionMd | Where-Object { $_ -match '^#{1,6} ' } | ForEach-Object { ConvertTo-GitHubSlug ($_ -replace '^#{1,6} ', '') })
        foreach ($p in $Catalog.patterns) {
            $p.docAnchor | Should -Match '^docs/L1-DECISION-TREE\.md#'
            $anchor = $p.docAnchor.Split('#')[1]
            $slugs | Should -Contain $anchor -Because "$($p.id) anchor must resolve"
        }
    }
}

Describe 'Analyzer: single-signature fixtures' {
    It '<Fixture> triggers exactly <Expected> with real evidence' -ForEach $FailureCases {
        $run = Invoke-Analyzer -Fixture $Fixture
        $ids = @($run.Result.findings | ForEach-Object { $_.id })
        $ids.Count | Should -Be 1 -Because "only $Expected should match (got: $($ids -join ', '))"
        $ids[0] | Should -Be $Expected
        $run.Result.status | Should -Be 'Attention'
        $f = $run.Result.findings[0]
        @($f.evidence).Count | Should -BeGreaterThan 0
        $allText = (@($f.evidence | ForEach-Object { $_.text }) -join "`n")
        $allText | Should -BeLike $EvidenceLike
        foreach ($ev in $f.evidence) {
            $ev.file | Should -Not -BeNullOrEmpty
            $ev.lineNumber | Should -BeGreaterThan 0
            $src = Join-Path (Join-Path $Fixtures $Fixture) $ev.file
            Test-Path -LiteralPath $src | Should -BeTrue
            $line = (Get-Content -LiteralPath $src)[$ev.lineNumber - 1]
            $line | Should -Not -BeNullOrEmpty -Because 'evidence must point at a real line'
        }
    }
}

Describe 'Analyzer: public-log wording for ESP-005-R2' {
    It 'matches the publicly posted AppWorkload managed-installer line' {
        $run = Invoke-Analyzer -Fixture '05-managed-installer-race'
        $f = $run.Result.findings | Where-Object { $_.id -eq 'ESP-005' }
        $f | Should -Not -BeNullOrEmpty
        $f.rulesMatched | Should -Contain 'ESP-005-R2'
        $allText = (@($f.evidence | ForEach-Object { $_.text }) -join "`n")
        $allText | Should -BeLike '*Managed installer opt-in is enabled, but the policy has not been set on this client*'
    }
}

Describe 'Analyzer: healthy fixture' {
    BeforeAll { $script:Healthy = Invoke-Analyzer -Fixture '07-healthy-clean-esp' }

    It 'reports zero findings' {
        @($Healthy.Result.findings).Count | Should -Be 0
        $Healthy.Result.counts.total | Should -Be 0
    }

    It 'reports Status: HEALTHY / NO KNOWN SIGNATURES MATCHED' {
        $Healthy.Result.status | Should -Be 'Healthy'
        $txt = Get-Content -LiteralPath (Join-Path $Healthy.Out 'triage-summary.txt') -Raw
        $txt | Should -Match 'Status:\s+HEALTHY / NO KNOWN SIGNATURES MATCHED'
    }

    It 'does not flag the IME agent MSI (IntuneWindowsAgent.msi) as an LOB app' {
        $edam = Get-Content -LiteralPath (Join-Path (Join-Path (Join-Path $Fixtures '07-healthy-clean-esp') 'registry') 'EnterpriseDesktopAppManagement.txt') -Raw
        $edam | Should -Match 'IntuneWindowsAgent\.msi'
        @($Healthy.Result.findings | Where-Object { $_.id -eq 'ESP-001' }).Count | Should -Be 0
    }
}

Describe 'Analyzer: multi-failure fixture' {
    BeforeAll { $script:Multi = Invoke-Analyzer -Fixture '08-multi-failure-esp' }

    It 'triggers the expected set of findings' {
        $ids = @($Multi.Result.findings | ForEach-Object { $_.id })
        $ids.Count | Should -Be 3
        ($ids | Sort-Object) -join ',' | Should -Be 'ESP-003,ESP-005,ESP-006'
    }

    It 'sorts findings by severity (High before Medium), then id' {
        $sev = @($Multi.Result.findings | ForEach-Object { $_.severity })
        ($sev -join ',') | Should -Be 'High,High,Medium'
        (@($Multi.Result.findings | ForEach-Object { $_.id }) -join ',') | Should -Be 'ESP-003,ESP-006,ESP-005'
    }

    It 'counts severities in the summary' {
        $Multi.Result.counts.high | Should -Be 2
        $Multi.Result.counts.medium | Should -Be 1
        $Multi.Result.statusText | Should -BeLike 'ATTENTION / 3 KNOWN SIGNATURE(S) MATCHED*'
    }
}

Describe 'Edge case: 09 corrupted and truncated IME logs' {
    BeforeAll {
        $script:F9 = Join-Path $Fixtures '09-corrupted-truncated-ime'
        $script:C = Invoke-Analyzer -Fixture '09-corrupted-truncated-ime'
    }

    It 'fixture really contains NUL runs, invalid UTF-8, a 100k-char line and malformed JSON' {
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path (Join-Path $F9 'IME-Logs') 'AppWorkload.log'))
        $bytes[0] | Should -Be 0
        $bytes.Length | Should -BeGreaterThan 100000
        (Get-Item (Join-Path (Join-Path $F9 'IME-Logs') 'AgentExecutor.log')).Length | Should -Be 0
        { Get-Content -LiteralPath (Join-Path $F9 'device-info.json') -Raw | ConvertFrom-Json } | Should -Throw
    }

    It 'does not crash and still finds exactly ESP-003' {
        $C.Result | Should -Not -BeNullOrEmpty
        @($C.Result.findings | ForEach-Object { $_.id }) | Should -Be @('ESP-003')
        $C.Result.findings[0].evidenceCount | Should -Be 2
    }

    It 'keeps a valid timestamp for the clean line and nulls the malformed one (no fake dates)' {
        $ts = @($C.Result.findings[0].evidence | ForEach-Object { $_.timestamp })
        $ts[0] | Should -Be '2026-11-30 14:04:56'
        $ts[1] | Should -BeNullOrEmpty
        foreach ($t in $ts) { if ($t) { $t | Should -Match '^\d{4}-(0[1-9]|1[0-2])-\d{2} ([01]\d|2[0-3]):[0-5]\d:[0-5]\d$' } }
    }

    It 'strips NUL and control characters from evidence and caps evidence length' {
        foreach ($ev in $C.Result.findings[0].evidence) {
            $ev.text | Should -Match '0x87D1041C'
            $ev.text | Should -Not -Match '[\x00-\x08\x0B\x0C\x0E-\x1F]'
            $ev.text.Length | Should -BeLessOrEqual 600
        }
    }

    It 'skips the malformed device-info.json and still writes valid outputs' {
        $txt = Get-Content -LiteralPath (Join-Path $C.Out 'triage-summary.txt') -Raw
        $txt | Should -Not -Match 'Device:'
        $j = Get-Content -LiteralPath (Join-Path $C.Out 'triage-summary.json') -Raw | ConvertFrom-Json
        $j.device | Should -BeNullOrEmpty
        $j.filesEmpty | Should -BeGreaterOrEqual 1
        $j.regexTimeouts | Should -Be 0
        @($j.filesUnreadable).Count | Should -Be 0
    }

    It 'ignores malformed registry lines without dropping valid ones' {
        @($C.Result.findings | Where-Object { $_.id -eq 'ESP-004' -or $_.id -eq 'ESP-001' }).Count | Should -Be 0
    }
}

Describe 'Edge case: 10 empty and localized event logs' {
    BeforeAll {
        $script:F10 = Join-Path $Fixtures '10-empty-localized-events'
        $script:L = Invoke-Analyzer -Fixture '10-empty-localized-events'
    }

    It 'fixture really has 0-byte logs, a BOM-only log and a BOM-less UTF-16LE export' {
        (Get-Item (Join-Path (Join-Path $F10 'events') 'DeviceManagement-Enterprise-Diagnostics-Provider-Admin.txt')).Length | Should -Be 0
        (Get-Item (Join-Path (Join-Path $F10 'events') 'ModernDeployment-Diagnostics-Provider-Autopilot.txt')).Length | Should -Be 3
        $b = [System.IO.File]::ReadAllBytes((Join-Path (Join-Path $F10 'events') 'Application-MsiInstaller.txt'))
        $b[0] | Should -Not -Be 0xFF
        $b[1] | Should -Be 0
    }

    It 'finds ESP-002 from the German MsiInstaller event via the locale-independent rule' {
        @($L.Result.findings | ForEach-Object { $_.id }) | Should -Be @('ESP-002')
        $L.Result.findings[0].rulesMatched | Should -Contain 'ESP-002-R3'
    }

    It 'decodes the UTF-16 text correctly in the evidence' {
        $ev = $L.Result.findings[0].evidence[0]
        $ev.text | Should -BeLike 'Event 1033 (Fehler):*Fehlerstatus der Installation: 1618.'
        $ev.timestamp | Should -Be '2026-11-30 14:02:13'
        $ev.file | Should -Be 'events/Application-MsiInstaller.txt'
    }

    It 'does not match 1618 inside a longer number (Client-Prozess-ID: 16184)' {
        @($L.Result.findings[0].evidence | Where-Object { $_.text -match '16184' }).Count | Should -Be 0
    }

    It 'raises no false positive from localized certificate success events' {
        @($L.Result.findings | Where-Object { $_.id -eq 'ESP-006' }).Count | Should -Be 0
    }

    It 'counts the empty files and does not mark them unreadable' {
        $L.Result.filesEmpty | Should -Be 2
        @($L.Result.filesUnreadable).Count | Should -Be 0
    }
}

Describe 'Edge case: 11 multi-user ESP tree' {
    BeforeAll {
        $script:U1 = 'S-1-12-1-1111111111-1111111111-1111111111-1111111111'
        $script:U2 = 'S-1-12-1-2222222222-2222222222-2222222222-2222222222'
        $script:M = Invoke-Analyzer -Fixture '11-multi-user-esp'
    }

    It 'finds exactly ESP-001 and ESP-004, sorted by id within High' {
        (@($M.Result.findings | ForEach-Object { $_.id }) -join ',') | Should -Be 'ESP-001,ESP-004'
    }

    It 'attributes both failures to the failing user SID only' {
        foreach ($fd in $M.Result.findings) {
            $fd.evidenceCount | Should -Be 1
            $fd.evidence[0].text | Should -BeLike ('*' + $U2 + '*')
            $fd.evidence[0].text | Should -Not -BeLike ('*' + $U1 + '*')
        }
    }

    It 'reads the LOB failure state and context values from the user SID key' {
        $lob = $M.Result.findings | Where-Object { $_.id -eq 'ESP-001' }
        $lob.evidence[0].text | Should -BeLike '*Status = 60 (DWord)*ContosoUserTools-2.0.msi*LastError = 1603*'
    }

    It 'does not flag completed Device or user 1 Office tracking (InstallationState 3)' {
        $off = $M.Result.findings | Where-Object { $_.id -eq 'ESP-004' }
        $off.evidence[0].text | Should -BeLike '*OfficeCSP*InstallationState = 4*'
        $off.rulesMatched | Should -Be @('ESP-004-R2')
    }

    It 'handles nested keys with spaces and (default) values without errors' {
        $reg = Get-Content -LiteralPath (Join-Path (Join-Path (Join-Path $Fixtures '11-multi-user-esp') 'registry') 'EnrollmentStatusTracking.txt') -Raw
        $reg | Should -Match 'Nested Key With Spaces'
        $reg | Should -Match ':: \(default\) = '
        $M.Result.regexTimeouts | Should -Be 0
    }
}

Describe 'Analyzer: outputs and input handling' {
    It 'writes triage-summary.txt and a valid triage-summary.json' {
        $run = Invoke-Analyzer -Fixture '03-win32-detection-0x87d1041c'
        $txt = Join-Path $run.Out 'triage-summary.txt'
        $json = Join-Path $run.Out 'triage-summary.json'
        Test-Path $txt | Should -BeTrue
        Test-Path $json | Should -BeTrue
        $t = Get-Content -LiteralPath $txt -Raw
        $t | Should -Match 'ESP TRIAGE SUMMARY'
        $t | Should -Match 'ESP-003'
        $t | Should -Match 'Runbook:\s+docs/L1-DECISION-TREE\.md#esp-003'
        $j = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
        $j.tool | Should -Be 'esp-triage-kit'
        $j.patternsVersion | Should -Be $Catalog.patternsVersion
        @($j.findings).Count | Should -Be 1
        $j.findings[0].id | Should -Be 'ESP-003'
        $j.findings[0].evidence[0].timestamp | Should -Be '2026-11-30 14:04:56'
    }

    It 'never scans its own previous output (no self-matching on re-run)' {
        $copy = Join-Path $TestDrive 'rerun'
        Copy-Item -LiteralPath (Join-Path $Fixtures '07-healthy-clean-esp') -Destination $copy -Recurse
        Set-Content -LiteralPath (Join-Path $copy 'triage-summary.txt') -Value 'old run: 0x87D1041C lpExitCode 1618 SCEP failed'
        $r = & $Analyzer -InputPath $copy -Quiet -PassThru
        @($r.findings).Count | Should -Be 0
    }

    It 'accepts a bundle .zip as input' {
        $zip = Join-Path $TestDrive 'bundle-06.zip'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $Fixtures '06-cert-connector-failure'), $zip, [System.IO.Compression.CompressionLevel]::Optimal, $true)
        $out = Join-Path $TestDrive 'zip-out'
        $r = & $Analyzer -InputPath $zip -OutputPath $out -Quiet -PassThru
        @($r.findings | ForEach-Object { $_.id }) | Should -Be @('ESP-006')
        Test-Path (Join-Path $out 'triage-summary.json') | Should -BeTrue
    }

    It 'accepts a folder of loose IME logs (no collector layout)' {
        $loose = Join-Path $TestDrive 'loose'
        New-Item -ItemType Directory -Path $loose | Out-Null
        Copy-Item -LiteralPath (Join-Path (Join-Path (Join-Path $Fixtures '03-win32-detection-0x87d1041c') 'IME-Logs') 'AppWorkload.log') -Destination $loose
        $r = & $Analyzer -InputPath $loose -OutputPath (Join-Path $TestDrive 'loose-out') -Quiet -PassThru
        @($r.findings | ForEach-Object { $_.id }) | Should -Be @('ESP-003')
    }

    It 'reports INCONCLUSIVE (not HEALTHY) when no ESP data is present' {
        $empty = Join-Path $TestDrive 'empty'
        New-Item -ItemType Directory -Path $empty | Out-Null
        Set-Content -LiteralPath (Join-Path $empty 'device-info.json') -Value '{"computerName":"PC-EMPTY"}'
        $r = & $Analyzer -InputPath $empty -Quiet -PassThru
        $r.status | Should -Be 'Inconclusive'
        $r.statusText | Should -BeLike 'INCONCLUSIVE*'
    }

    It 'throws a clear error for a missing input path' {
        { & $Analyzer -InputPath (Join-Path $TestDrive 'does-not-exist') -Quiet } | Should -Throw '*InputPath not found*'
    }
}

Describe 'Collector: graceful on a device with no ESP data' {
    It 'produces a bundle, manifest and INCONCLUSIVE summary without throwing' {
        $out = Join-Path $TestDrive 'collect'
        $r = & $Collector -OutputPath $out -SkipMdmDiagnostics 6>$null
        $r.ZipPath | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath $r.ZipPath | Should -BeTrue
        $m = Get-Content -LiteralPath (Join-Path $r.StagingPath 'collector-manifest.json') -Raw | ConvertFrom-Json
        $m.readOnly | Should -BeTrue
        @($m.sources).Count | Should -BeGreaterThan 10
        ($m.sources | Where-Object { $_.name -eq 'Get-AutopilotDiagnosticsCommunity' }).status | Should -BeLike 'not installed*'
        $onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
        if (-not $onWindows) {
            $r.Status | Should -Be 'Inconclusive'
            ($m.sources | Where-Object { $_.name -eq 'IME logs' }).status | Should -BeLike 'not found*'
        }
        Test-Path -LiteralPath (Join-Path $r.StagingPath 'triage-summary.txt') | Should -BeTrue
    }
}

Describe 'Static safety and Windows PowerShell 5.1 compatibility: <Name>' -ForEach $ScriptFiles {
    BeforeAll {
        $tokens = $null
        $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
        $script:Tokens = $tokens
        $script:Errors = $errors
        $script:Commands = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
    }

    It 'parses with zero errors' {
        @($Errors).Count | Should -Be 0
    }

    It 'has no ternary (?:) expressions' {
        @($Ast.FindAll({ param($n) $n.GetType().Name -eq 'TernaryExpressionAst' }, $true)).Count | Should -Be 0
    }

    It 'has no pipeline chains (&& / ||)' {
        @($Ast.FindAll({ param($n) $n.GetType().Name -eq 'PipelineChainAst' }, $true)).Count | Should -Be 0
    }

    It 'has no null-coalescing (??, ??=) or null-conditional (?. ?[) operators' {
        $bin = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and @('QuestionQuestion', 'AndAnd', 'OrOr') -contains $n.Operator.ToString() }, $true))
        $bin.Count | Should -Be 0
        $bad = @($Tokens | Where-Object { @('QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionLBracket', 'AndAnd', 'OrOr', 'QuestionMark') -contains $_.Kind.ToString() })
        $bad.Count | Should -Be 0 -Because ('PS7-only tokens found: ' + (($bad | ForEach-Object { $_.Text }) -join ' '))
    }

    It 'uses no PS6+/PS7-only cmdlet parameters' {
        foreach ($c in $Commands) {
            $name = $c.GetCommandName()
            $params = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
            if ($name -eq 'ConvertFrom-Json') { $params | Should -Not -Contain 'AsHashtable'; $params | Should -Not -Contain 'Depth'; $params | Should -Not -Contain 'NoEnumerate' }
            if ($name -eq 'ForEach-Object') { $params | Should -Not -Contain 'Parallel' }
            if ($name -eq 'Get-Content') { $params | Should -Not -Contain 'AsByteStream' }
            if ($name -eq 'Join-Path') {
                $params | Should -Not -Contain 'AdditionalChildPath'
                @($c.CommandElements).Count | Should -BeLessOrEqual 3 -Because 'Join-Path takes only 2 positional paths in 5.1'
            }
            $name | Should -Not -BeIn @('Test-Json', 'Get-Error', 'ConvertTo-CliXml')
        }
        $enc = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match '^utf8(NoBOM|BOM)$' }, $true))
        $enc.Count | Should -Be 0
    }

    It 'contains no em dash characters' {
        (Get-Content -LiteralPath $Path -Raw).Contains([string][char]0x2014) | Should -BeFalse
    }

    It 'is pure ASCII (Windows PowerShell 5.1 reads BOM-less scripts as ANSI)' {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
}

Describe 'Collector is read-only on the target device' {
    BeforeAll {
        $tokens = $null; $errors = $null
        $script:CAst = [System.Management.Automation.Language.Parser]::ParseFile($Collector, [ref]$tokens, [ref]$errors)
        $script:CNames = @($CAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        $script:Members = @($CAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
    }

    It 'calls no state-changing cmdlets' {
        $deny = @(
            'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Rename-ItemProperty', 'Clear-ItemProperty',
            'Set-Item', 'Remove-Item', 'Rename-Item', 'Move-Item', 'Clear-Item',
            'Restart-Service', 'Stop-Service', 'Start-Service', 'Set-Service', 'Suspend-Service',
            'Restart-Computer', 'Stop-Computer', 'Stop-Process',
            'Clear-EventLog', 'Limit-EventLog', 'Remove-EventLog', 'wevtutil', 'wevtutil.exe',
            'Install-Module', 'Install-Script', 'Install-PackageProvider', 'Set-ExecutionPolicy',
            'Register-ScheduledTask', 'Unregister-ScheduledTask', 'Start-ScheduledTask',
            'reg', 'reg.exe', 'sc', 'sc.exe', 'net', 'net.exe', 'msiexec', 'msiexec.exe', 'Invoke-WebRequest', 'Invoke-RestMethod'
        )
        foreach ($n in $CNames) { $n | Should -Not -BeIn $deny -Because "$n would change device state or reach the network" }
    }

    It 'calls no registry write methods and opens subkeys read-only' {
        foreach ($m in $Members) {
            $mn = $m.Member.ToString().Trim("'", '"')
            $mn | Should -Not -BeIn @('SetValue', 'DeleteValue', 'DeleteSubKey', 'DeleteSubKeyTree', 'CreateSubKey', 'SetAccessControl', 'Flush')
            if ($mn -eq 'OpenSubKey') { @($m.Arguments).Count | Should -Be 1 -Because 'OpenSubKey(name, $true) would open for write' }
        }
    }

    It 'only creates directories under the staging/output path' {
        $newItems = @($CAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Item' }, $true))
        foreach ($ni in $newItems) {
            $ni.Extent.Text | Should -Match '-ItemType Directory'
            $ni.Extent.Text | Should -Match '\$(OutputPath|Staging|mdmDir|commDir)|Join-Path \$Staging'
        }
    }

    It 'never installs or bundles Get-AutopilotDiagnosticsCommunity' {
        $raw = Get-Content -LiteralPath $Collector -Raw
        $raw | Should -Match 'Get-Command Get-AutopilotDiagnosticsCommunity -ErrorAction SilentlyContinue'
        $raw | Should -Not -Match 'Install-(Script|Module)\s+Get-AutopilotDiagnosticsCommunity'
        Test-Path (Join-Path $Repo 'src/Get-AutopilotDiagnosticsCommunity.ps1') | Should -BeFalse
    }
}

Describe 'Repository hygiene' {
    It 'has an MIT LICENSE with the right copyright line' {
        $lic = Get-Content -LiteralPath (Join-Path $Repo 'LICENSE') -Raw
        $lic | Should -Match 'MIT License'
        $lic | Should -Match 'Copyright \(c\) 2026 Bob Casarsa'
    }

    It 'contains no em dashes in any text file' {
        $files = @(Get-ChildItem -Path $Repo -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' -and $_.Extension -in '.ps1', '.md', '.json', '.txt', '.log', '.html', '' })
        foreach ($f in $files) {
            # ReadAllText returns '' (not $null) for 0-byte fixtures and honors UTF-16 BOMs.
            ([System.IO.File]::ReadAllText($f.FullName)).Contains([string][char]0x2014) | Should -BeFalse -Because "$($f.Name) must not contain em dashes"
        }
    }

    It 'keeps patterns.json, docs and README pure ASCII' {
        $targets = @((Join-Path $Repo 'src/patterns.json'), (Join-Path $Repo 'README.md'))
        $targets += @(Get-ChildItem -Path (Join-Path $Repo 'docs') -Recurse -File | ForEach-Object { $_.FullName })
        foreach ($t in $targets) {
            $bytes = [System.IO.File]::ReadAllBytes($t)
            @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0 -Because "$t must be ASCII"
        }
    }

    It 'links the three troubleshooting guides from README and they exist' {
        $readme = Get-Content -LiteralPath (Join-Path $Repo 'README.md') -Raw
        foreach ($g in '01-lob-msi-win32-conflict.md', '02-autopilot-profile-timeout.md', '03-office-csp-managed-installer-hang.md') {
            $readme | Should -Match ([regex]::Escape('docs/guides/' + $g))
            Test-Path (Join-Path (Join-Path (Join-Path $Repo 'docs') 'guides') $g) | Should -BeTrue
        }
    }

    It 'README points the waitlist at the live GitHub Discussion, not a hosted form' {
        $readme = Get-Content -LiteralPath (Join-Path $Repo 'README.md') -Raw
        $readme | Should -Match 'https://github\.com/zombiebobc/esp-triage-kit/discussions/1'
        $readme | Should -Not -Match 'GITHUB_DISCUSSION_URL_PLACEHOLDER'
        $readme | Should -Not -Match 'WAITLIST_URL_PLACEHOLDER'
        $readme | Should -Not -Match 'FORM_ENDPOINT_PLACEHOLDER'
    }

    It 'keeps launch drafts out of the repository' {
        Test-Path -LiteralPath (Join-Path $Repo 'launch') | Should -BeFalse
    }

    It 'docs and README make no AI claims' {
        $files = @(Get-ChildItem -Path (Join-Path $Repo 'docs') -Recurse -File) + @(Get-Item (Join-Path $Repo 'README.md'))
        foreach ($f in $files) {
            (Get-Content -LiteralPath $f.FullName -Raw) | Should -Not -Match '(?i)\bAI\b|artificial intelligence|machine learning|\bGPT|\bLLM|ChatGPT|Copilot' -Because $f.Name
        }
    }

    It 'ships samples generated from fixture 08' {
        $j = Get-Content -LiteralPath (Join-Path $Repo 'samples/sample-triage-summary.json') -Raw | ConvertFrom-Json
        $j.input | Should -Be '08-multi-failure-esp'
        (@($j.findings | ForEach-Object { $_.id }) -join ',') | Should -Be 'ESP-003,ESP-006,ESP-005'
        Test-Path (Join-Path $Repo 'samples/sample-triage-summary.txt') | Should -BeTrue
    }
}
