#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Position = 0)][ValidateRange(1, 60)][int]$Seconds = 4)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this script in Windows PowerShell as Administrator.' }
$repoDir = Split-Path $PSScriptRoot -Parent
$outputDir = Join-Path $repoDir 'lab-output/windows'
$null = New-Item -ItemType Directory -Force -Path $outputDir
$logFile = Join-Path $outputDir ("all-labs-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$failed = [System.Collections.Generic.List[string]]::new()

$null = Start-Transcript -Path $logFile
Push-Location $repoDir
try {
    & cargo build --release --target x86_64-pc-windows-msvc --target-dir (Join-Path $repoDir 'target') --bin perfscan --bin perfscan-lab
    if ($LASTEXITCODE -ne 0) { throw 'Windows lab build failed; no recordings started.' }
    $labExe = Join-Path $repoDir 'target/x86_64-pc-windows-msvc/release/perfscan-lab.exe'
    $listing = & $labExe list
    if ($LASTEXITCODE -ne 0) { throw 'Could not list lab scenarios.' }
    $scenarios = @($listing | ForEach-Object {
        if ($_ -match '^  ([a-z0-9-]+)$') { $Matches[1] }
    })
    if ($scenarios.Count -eq 0) { throw 'The lab did not list any scenarios.' }

    foreach ($scenario in $scenarios + @('mix')) {
        try {
            & (Join-Path $PSScriptRoot 'run-lab.ps1') $scenario $Seconds
            Write-Host "RECORDED AND ANALYZED: $scenario"
        } catch [System.Management.Automation.PipelineStoppedException] {
            throw
        } catch {
            $failed.Add($scenario)
            Write-Host "FAILED: $scenario - $_"
        }
    }
    Write-Host "Combined log: $logFile"
    if ($failed.Count) { throw "Failed scenarios: $($failed -join ', ')" }
    Write-Host "Recorded and analyzed all $($scenarios.Count + 1) runs. Reports still need scenario-by-scenario review."
} finally {
    Pop-Location
    $null = Stop-Transcript
}
