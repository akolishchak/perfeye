#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$TraceFile = 'trace.etl',
    [Parameter(Position = 1)][ValidateRange(1, 3600)][int]$Seconds = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this script in Windows PowerShell as Administrator.' }
$wpr = (Get-Command wpr.exe -ErrorAction Stop).Source
$captureProfile = Join-Path $PSScriptRoot 'platform/windows.wprp'
$TraceFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TraceFile)
if (Test-Path -LiteralPath $TraceFile) { throw "Output already exists; choose another filename: $TraceFile" }
$sessionName = 'perfeye-capture-' + [guid]::NewGuid().ToString('N')
$recording = $false

try {
    & $wpr -start "$captureProfile!Perfeye" -filemode -instancename $sessionName
    if ($LASTEXITCODE -ne 0) { throw 'WPR could not start capture.' }
    $recording = $true
    Write-Host "Capturing ${Seconds}s to $TraceFile; reproduce the activity now."
    Start-Sleep -Seconds $Seconds
    & $wpr -stop $TraceFile -skipPdbGen -instancename $sessionName
    if ($LASTEXITCODE -ne 0) { throw 'WPR could not save the trace.' }
    $recording = $false
    if (!(Test-Path -LiteralPath $TraceFile) -or (Get-Item -LiteralPath $TraceFile).Length -eq 0) {
        throw 'WPR did not produce a nonempty ETL file.'
    }
    Write-Host "Trace: $TraceFile"
} finally {
    # Only cancel the session started by this invocation.
    if ($recording) {
        & $wpr -cancel -instancename $sessionName
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not cancel capture. Run: wpr -cancel -instancename $sessionName" }
    }
}
