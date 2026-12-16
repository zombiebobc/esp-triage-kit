# CI helper used by .github/workflows/windows-test.yml. Windows PowerShell 5.1 compatible, ASCII.
Set-StrictMode -Version 2.0

function Get-CIHostExe {
    # Full path of the PowerShell process running this script (powershell.exe or pwsh).
    return (Get-Process -Id $PID).Path
}

function Invoke-CIChild {
    # Runs a script in a fresh child process of the same PowerShell edition.
    # Returns exit code, combined output lines and any error-stream records.
    param([string]$ScriptPath, [string[]]$Arguments = @(), [string]$LogPath)
    $exe = Get-CIHostExe
    $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + $Arguments
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $exe @a 2>&1 | ForEach-Object { $_ })
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $prev }
    $errors = @($lines | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
    $text = @($lines | ForEach-Object { [string]$_ })
    if ($LogPath) {
        [System.IO.File]::WriteAllLines($LogPath, [string[]]$text)
    }
    foreach ($l in $text) { Write-Host $l }
    return [pscustomobject]@{ ExitCode = $code; Lines = $text; Errors = $errors }
}

function Read-CIJson {
    param([string]$Path)
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}

function New-CIFolder {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    return (Resolve-Path -LiteralPath $Path).ProviderPath
}
