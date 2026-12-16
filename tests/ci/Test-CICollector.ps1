<#
.SYNOPSIS
    CI: runs Invoke-ESPTriage.ps1 (collector) on this machine in a child process of the
    same PowerShell edition and checks the result for a non-enrolled device.
    PASS: exit code 0, no error records, staging folder, zip and summaries exist,
          no source reports an error, verdict is Healthy or Inconclusive.
    FAIL: any error, missing output, or verdict Attention (or anything else).
.EXAMPLE
    .\tests\ci\Test-CICollector.ps1 -OutputPath .\ci-out\collector
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [switch]$SkipMdmDiagnostics
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'CICommon.ps1')

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$collector = Join-Path (Join-Path $repo 'src') 'Invoke-ESPTriage.ps1'
$out = New-CIFolder -Path $OutputPath
Write-Host ('Host: ' + $PSVersionTable.PSEdition + ' ' + $PSVersionTable.PSVersion + ' on ' + [System.Environment]::OSVersion.VersionString)

$args2 = @('-OutputPath', $out)
if ($SkipMdmDiagnostics) { $args2 += '-SkipMdmDiagnostics' }
$run = Invoke-CIChild -ScriptPath $collector -Arguments $args2 -LogPath (Join-Path $out 'collector-console.txt')

$bad = @()
if ($run.ExitCode -ne 0) { $bad += ('collector exit code ' + $run.ExitCode) }
if ($run.Errors.Count -gt 0) { $bad += ('{0} error record(s) in output' -f $run.Errors.Count) }
$errLines = @($run.Lines | Where-Object { $_ -match 'Analysis failed|Exception|CategoryInfo|FullyQualifiedErrorId|ParserError' })
if ($errLines.Count -gt 0) { $bad += ('error text in output: ' + ($errLines -join ' | ')) }

$staging = @(Get-ChildItem -LiteralPath $out -Directory | Where-Object { $_.Name -like 'ESPTriage-*' })
$zip = @(Get-ChildItem -LiteralPath $out -File | Where-Object { $_.Name -like 'ESPTriage-*.zip' })
if ($staging.Count -ne 1) { $bad += ('expected 1 staging folder, found ' + $staging.Count) }
if ($zip.Count -ne 1) { $bad += ('expected 1 zip bundle, found ' + $zip.Count) }
elseif ($zip[0].Length -le 0) { $bad += 'zip bundle is empty' }

$status = ''
$statusText = ''
if ($staging.Count -eq 1) {
    $s = $staging[0].FullName
    foreach ($f in 'collector-manifest.json', 'collector-run.log', 'triage-summary.json', 'triage-summary.txt') {
        if (-not (Test-Path -LiteralPath (Join-Path $s $f))) { $bad += ('missing ' + $f) }
    }
    $mp = Join-Path $s 'collector-manifest.json'
    if (Test-Path -LiteralPath $mp) {
        $m = Read-CIJson -Path $mp
        foreach ($src in @($m.sources)) {
            Write-Host ('  source: {0}: {1}' -f $src.name, $src.status)
            if ([string]$src.status -match '^(error|failed)' -or [string]$src.status -match 'still running') {
                $bad += ('source {0}: {1}' -f $src.name, $src.status)
            }
        }
    }
    $jp = Join-Path $s 'triage-summary.json'
    if (Test-Path -LiteralPath $jp) {
        $j = Read-CIJson -Path $jp
        $status = [string]$j.status
        $statusText = [string]$j.statusText
        $ids = (@($j.findings | ForEach-Object { $_.id }) -join ',')
        Write-Host ('Verdict: ' + $statusText + ' [' + $ids + ']')
        if (@('Healthy', 'Inconclusive') -notcontains $status) { $bad += ('verdict ' + $statusText + ' [' + $ids + '] is not Healthy or Inconclusive') }
    }
}

$summary = [ordered]@{
    host = ($PSVersionTable.PSEdition + ' ' + $PSVersionTable.PSVersion)
    exitCode = $run.ExitCode
    errorRecords = $run.Errors.Count
    status = $status
    statusText = $statusText
    failures = $bad
}
[System.IO.File]::WriteAllText((Join-Path $out 'ci-collector-check.json'), ($summary | ConvertTo-Json -Depth 3))

if ($bad.Count -gt 0) { Write-Host ('FAIL: collector check: ' + ($bad -join '; ')); exit 1 }
Write-Host ('PASS: collector check (' + $statusText + ')')
exit 0
