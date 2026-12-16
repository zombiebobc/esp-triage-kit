<#
.SYNOPSIS
    CI: runs Test-ESPFailurePatterns.ps1 (analyzer) on every fixture in tests/fixtures
    and compares status and finding IDs (in order) with tests/ci/expected-results.json.
    Also fails if a fixture folder has no expectation, or an expectation has no fixture.
.EXAMPLE
    .\tests\ci\Test-CIFixtures.ps1 -OutputPath .\ci-out\fixtures
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$ExpectedPath
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'CICommon.ps1')

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$analyzer = Join-Path (Join-Path $repo 'src') 'Test-ESPFailurePatterns.ps1'
$fixtures = Join-Path (Join-Path $repo 'tests') 'fixtures'
if ([string]::IsNullOrEmpty($ExpectedPath)) { $ExpectedPath = Join-Path $PSScriptRoot 'expected-results.json' }
$out = New-CIFolder -Path $OutputPath
Write-Host ('Host: ' + $PSVersionTable.PSEdition + ' ' + $PSVersionTable.PSVersion)

$expected = (Read-CIJson -Path $ExpectedPath).fixtures
$expectedNames = @($expected.PSObject.Properties | ForEach-Object { $_.Name })
$dirs = @(Get-ChildItem -LiteralPath $fixtures -Directory | Sort-Object Name)
$bad = @()
$rows = @()

foreach ($n in $expectedNames) {
    if (-not (Test-Path -LiteralPath (Join-Path $fixtures $n))) { $bad += ($n + ': expected fixture folder is missing') }
}

foreach ($d in $dirs) {
    $name = $d.Name
    $o = Join-Path $out $name
    New-Item -ItemType Directory -Path $o -Force | Out-Null
    $run = Invoke-CIChild -ScriptPath $analyzer -Arguments @('-InputPath', $d.FullName, '-OutputPath', $o, '-Quiet') -LogPath (Join-Path $o 'analyzer-console.txt')
    $problems = @()
    if ($run.ExitCode -ne 0) { $problems += ('exit code ' + $run.ExitCode) }
    if ($run.Errors.Count -gt 0) { $problems += ('{0} error record(s)' -f $run.Errors.Count) }
    $jp = Join-Path $o 'triage-summary.json'
    $status = ''
    $ids = @()
    if (-not (Test-Path -LiteralPath $jp)) { $problems += 'triage-summary.json missing' }
    else {
        $j = Read-CIJson -Path $jp
        $status = [string]$j.status
        $ids = @($j.findings | ForEach-Object { [string]$_.id })
    }
    if ($expectedNames -notcontains $name) { $problems += 'no expected result for this fixture' }
    elseif (Test-Path -LiteralPath $jp) {
        $e = $expected.$name
        $expIds = @($e.findings | ForEach-Object { [string]$_ })
        if ($status -ne [string]$e.status) { $problems += ('status {0}, expected {1}' -f $status, $e.status) }
        if (($ids -join ',') -ne ($expIds -join ',')) { $problems += ('findings [{0}], expected [{1}]' -f ($ids -join ','), ($expIds -join ',')) }
    }
    $verdict = 'PASS'
    if ($problems.Count -gt 0) { $verdict = 'FAIL'; $bad += ($name + ': ' + ($problems -join '; ')) }
    $line = '{0,-32} {1,-13} {2,-22} {3}' -f $name, $status, ($ids -join ','), $verdict
    Write-Host $line
    if ($problems.Count -gt 0) { Write-Host ('    ' + ($problems -join '; ')) }
    $rows += [pscustomobject]@{ fixture = $name; status = $status; findings = ($ids -join ','); result = $verdict }
}

$rows | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $out 'ci-fixture-results.json') -Encoding ASCII
Write-Host ('Fixtures checked: ' + $dirs.Count)
if ($dirs.Count -eq 0) { $bad += 'no fixtures found' }
if ($bad.Count -gt 0) { Write-Host ('FAIL: fixture check: ' + ($bad -join ' | ')); exit 1 }
Write-Host 'PASS: every fixture matched its expected status and signatures'
exit 0
