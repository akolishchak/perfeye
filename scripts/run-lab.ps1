#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidatePattern('^[a-z0-9-]+$')][string]$Preset = 'mix',
    [Parameter(Position = 1)][ValidateRange(1, 60)][int]$Seconds = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this script in Windows PowerShell as Administrator.' }
$repoDir = Split-Path $PSScriptRoot -Parent
$wpr = (Get-Command wpr.exe -ErrorAction Stop).Source
$null = Get-Command cargo -ErrorAction Stop
$target = 'x86_64-pc-windows-msvc'
$lab = $null
$analysis = $null
$recording = $false
# Each run owns its recording session and its executable directory. Never cancel
# another WPR recording or kill another independently running lab.
$runName = '{0}-{1}-{2}' -f $Preset, (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
$sessionName = "perfscan-$runName"
$runDir = Join-Path $repoDir "lab-output/windows/$runName"
$startFile = Join-Path $runDir '.start'
$labExe = Join-Path $runDir 'perfscan-lab.exe'
$labLog = Join-Path $runDir "$Preset.lab.txt"
$labErrors = Join-Path $runDir "$Preset.stderr.txt"
$recordLog = Join-Path $runDir "$Preset.record.txt"
$traceFile = Join-Path $runDir "$Preset.etl"
$reportFile = Join-Path $runDir "$Preset.report.txt"
$renderedReport = Join-Path $runDir ".$Preset.report.ansi.txt"
$analysisErrors = Join-Path $runDir "$Preset.analysis-errors.txt"
$previousStart = $env:PERFSCAN_LAB_START_FILE

function Invoke-Wpr([string[]]$WprArguments) {
    # Windows PowerShell 5.1 wraps redirected native stderr in ErrorRecords.
    # Decide success from the native exit code, not the presence of stderr.
    $ErrorActionPreference = 'Continue'
    $output = & $wpr @WprArguments -instancename $sessionName 2>&1
    $status = $LASTEXITCODE
    $output | Out-String | Add-Content -LiteralPath $recordLog -Encoding UTF8
    $output | ForEach-Object { Write-Host "$_" }
    if ($status -ne 0) { throw "wpr $($WprArguments -join ' ') failed (exit $status). See $recordLog" }
}

Push-Location $repoDir
try {
    Write-Host 'Building optimized Windows analyzer and lab with full PDB symbols...'
    & cargo build --release --target $target --target-dir (Join-Path $repoDir 'target') --bin perfscan --bin perfscan-lab
    if ($LASTEXITCODE -ne 0) { throw 'Build failed. Install Rust MSVC and Visual Studio C++ Build Tools with the Windows SDK.' }
    $buildDir = Join-Path $repoDir "target/$target/release"
    $builtLab = Join-Path $buildDir 'perfscan-lab.exe'
    $builtPdb = Join-Path $buildDir 'perfscan_lab.pdb'
    $analyzer = Join-Path $buildDir 'perfscan.exe'
    if (!(Test-Path -LiteralPath $builtPdb)) { throw "PDB symbols were not produced: $builtPdb" }
    $listing = & $builtLab list
    if ($LASTEXITCODE -ne 0) { throw 'Could not list lab scenarios.' }
    $names = (($listing -join ' ') -replace 'presets:|scenarios:', '') -split '\s+'
    if ($Preset -notin $names) { throw "Unknown preset '$Preset'. Available: $($names -join ' ')" }

    Write-Host 'Checking native pipe transport, work limiter and thread priority...'
    & cargo test --release --target $target --target-dir (Join-Path $repoDir 'target') --bin perfscan-lab
    if ($LASTEXITCODE -ne 0) { throw 'Windows lab self-tests failed; recording was not started.' }

    $null = New-Item -ItemType Directory -Path $runDir
    Copy-Item -LiteralPath $builtLab -Destination $labExe
    Copy-Item -LiteralPath $builtPdb -Destination (Join-Path $runDir 'perfscan_lab.pdb')
    $profile = Join-Path $runDir 'windows.wprp'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'platform/windows.wprp') -Destination $profile
    & rustc -Vv | Set-Content -LiteralPath (Join-Path $runDir 'build.txt') -Encoding UTF8
    Get-FileHash -Algorithm SHA256 -LiteralPath $labExe, (Join-Path $runDir 'perfscan_lab.pdb'), $analyzer |
        Select-Object Hash, Path | Format-List | Out-String |
        Add-Content -LiteralPath (Join-Path $runDir 'build.txt') -Encoding UTF8
    [Environment]::OSVersion.VersionString | Add-Content -LiteralPath (Join-Path $runDir 'build.txt') -Encoding UTF8

    Write-Host 'Starting the lab processes in a blocked state...'
    $env:PERFSCAN_LAB_START_FILE = $startFile
    $lab = Start-Process -FilePath $labExe -ArgumentList @($Preset, "$Seconds") -PassThru -NoNewWindow `
        -RedirectStandardOutput $labLog -RedirectStandardError $labErrors
    $null = $lab.Handle # Retain the handle so ExitCode stays available after exit.
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        if ($lab.HasExited) { throw "Lab exited before READY; see $labLog and $labErrors" }
        if ([DateTime]::UtcNow -gt $deadline) { throw "Timed out waiting for lab READY; see $labLog" }
        Start-Sleep -Milliseconds 50
        $lines = @(Get-Content -LiteralPath $labLog)
    } until ($lines -match '^PERFSCAN_LAB READY')

    $processIds = @($lines | ForEach-Object {
        if ($_ -match '(?:target_pid=|^  (?:helper|caller) pid=)(\d+)') { [int]$Matches[1] }
    } | Sort-Object -Unique)
    if ($lab.Id -notin $processIds) { throw 'Target PID was not found in the lab log.' }
    $processIds | Set-Content -LiteralPath (Join-Path $runDir "$Preset.pids.txt") -Encoding ASCII
    Write-Host "Recording $Preset for ${Seconds}s to $traceFile..."
    # Process/thread/image rundown describes the already initialized processes.
    # Requests stay blocked until WPR has enabled the scheduler providers.
    Invoke-Wpr -WprArguments @('-start', "$profile!Perfscan", '-filemode')
    $recording = $true
    $null = New-Item -ItemType File -Path $startFile
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds + 15)
    while (!$lab.HasExited -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (!$lab.HasExited) { throw "Lab did not finish within the timeout; see $labLog" }
    $lab.WaitForExit()
    # Preserve collector/loss diagnostics alongside the ETL, even if the lab fails.
    Invoke-Wpr -WprArguments @('-status', 'collectors', '-details')
    Invoke-Wpr -WprArguments @('-stop', $traceFile, "perfscan-lab $Preset $Seconds seconds", '-skipPdbGen')
    $recording = $false
    if (!(Test-Path -LiteralPath $traceFile) -or (Get-Item -LiteralPath $traceFile).Length -eq 0) {
        throw 'WPR did not produce a nonempty ETL file.'
    }
    Get-Content -LiteralPath $labLog | ForEach-Object { Write-Host $_ }
    Get-Content -LiteralPath $labErrors | ForEach-Object { Write-Host $_ }
    if ($lab.ExitCode -ne 0) { throw "Lab failed (exit $($lab.ExitCode)); the recording was saved for inspection." }
    Write-Host "Analyzing target pid $($lab.Id)..."
    $previousColor = $env:CLICOLOR_FORCE
    $env:CLICOLOR_FORCE = '1'
    try {
        $analysis = Start-Process -FilePath $analyzer -ArgumentList @('analyze', "`"$traceFile`"", '--pid', "$($lab.Id)") `
            -PassThru -NoNewWindow -RedirectStandardOutput $renderedReport -RedirectStandardError $analysisErrors
    } finally {
        $env:CLICOLOR_FORCE = $previousColor
    }
    $null = $analysis.Handle
    $analysis.WaitForExit()
    $analysisStatus = $analysis.ExitCode
    $analysis.Dispose()
    $analysis = $null
    $rendered = [string](Get-Content -LiteralPath $renderedReport -Raw -Encoding UTF8)
    Write-Host -NoNewline $rendered
    $ansi = ([regex]::Escape([string][char]27)) + '\[[0-9;]*m'
    [regex]::Replace($rendered, $ansi, '') |
        Set-Content -LiteralPath $reportFile -Encoding UTF8 -NoNewline
    Remove-Item -LiteralPath $renderedReport -Force
    Get-Content -LiteralPath $analysisErrors -Encoding UTF8 | ForEach-Object { Write-Host $_ }
    if ($analysisStatus -ne 0) { throw "Analysis failed (exit $analysisStatus); see $analysisErrors" }
    Write-Host "Capture saved: $runDir"
    Write-Host "Report: $reportFile"
    Write-Host 'Keep this whole folder, including EXE and matching PDB, for perfscan analysis.'
} finally {
    if ($null -ne $analysis) {
        if (!$analysis.HasExited) { $analysis.Kill() }
        $analysis.Dispose()
    }
    if ($recording) {
        try { Invoke-Wpr -WprArguments @('-cancel') }
        catch { Write-Warning "Could not cancel this capture. Run: wpr -cancel -instancename $sessionName" }
    }
    if ($null -ne $lab) {
        # The unique executable path identifies this run's descendants even if
        # the target has already exited. No process-name-wide termination.
        Get-CimInstance Win32_Process -Filter "Name = 'perfscan-lab.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -eq $labExe } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        $lab.Dispose()
    }
    if (Test-Path -LiteralPath $startFile) { Remove-Item -LiteralPath $startFile -Force }
    if (Test-Path -LiteralPath $renderedReport) { Remove-Item -LiteralPath $renderedReport -Force }
    $env:PERFSCAN_LAB_START_FILE = $previousStart
    Pop-Location
}
