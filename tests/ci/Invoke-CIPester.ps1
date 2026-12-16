<#
.SYNOPSIS
    CI: runs one Pester 5 test file and fails (exit 1) if any test fails, is skipped
    when -FailOnSkipped is set, or if fewer than -MinimumTests tests ran.
.EXAMPLE
    .\tests\ci\Invoke-CIPester.ps1 -TestPath .\tests\ESPTriage.Tests.ps1 -ResultsPath .\ci-out\kit-pester.xml -MinimumTests 76
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TestPath,
    [Parameter(Mandatory = $true)][string]$ResultsPath,
    [int]$MinimumTests = 1,
    [switch]$FailOnSkipped
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host ('Host: ' + $PSVersionTable.PSEdition + ' ' + $PSVersionTable.PSVersion)
$pester = Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -eq 5 } | Sort-Object Version -Descending | Select-Object -First 1
if ($null -eq $pester) { Write-Host 'FAIL: Pester 5.x is not installed.'; exit 1 }
Import-Module -Name $pester.Path -Force
Write-Host ('Pester: ' + (Get-Module Pester).Version)

$TestPath = (Resolve-Path -LiteralPath $TestPath).ProviderPath
$resDir = Split-Path -Parent $ResultsPath
if ($resDir -and -not (Test-Path -LiteralPath $resDir)) { New-Item -ItemType Directory -Path $resDir -Force | Out-Null }

$cfg = New-PesterConfiguration
$cfg.Run.Path = $TestPath
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = 'Detailed'
$cfg.TestResult.Enabled = $true
$cfg.TestResult.OutputPath = $ResultsPath
$cfg.TestResult.OutputFormat = 'NUnitXml'

$r = Invoke-Pester -Configuration $cfg
Write-Host ('Tests: total={0} passed={1} failed={2} skipped={3} notRun={4}' -f $r.TotalCount, $r.PassedCount, $r.FailedCount, $r.SkippedCount, $r.NotRunCount)

$bad = @()
if ($r.FailedCount -gt 0) { $bad += ('{0} failed' -f $r.FailedCount) }
if ($r.FailedBlocksCount -gt 0) { $bad += ('{0} failed blocks' -f $r.FailedBlocksCount) }
if ($r.TotalCount -lt $MinimumTests) { $bad += ('only {0} tests ran, expected at least {1}' -f $r.TotalCount, $MinimumTests) }
if ($FailOnSkipped -and $r.SkippedCount -gt 0) { $bad += ('{0} skipped' -f $r.SkippedCount) }
if ($r.Result -ne 'Passed') { $bad += ('result ' + $r.Result) }
if ($bad.Count -gt 0) { Write-Host ('FAIL: ' + ($bad -join '; ')); exit 1 }
Write-Host 'PASS: Pester suite'
exit 0
