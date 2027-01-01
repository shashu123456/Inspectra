param(
  [int]$MaxIterations = 10,
  [int]$MaxMinutes = 90,
  [int]$TimeoutMinutes = 15,
  [string]$Model = "",
  [switch]$NoAuto
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$tasksFile = Join-Path $root 'TASKS.md'
$progressFile = Join-Path $root 'PROGRESS.md'
$blockedFile = Join-Path $root 'BLOCKED.md'
$stopFile = Join-Path $root 'STOP'

if (-not (Test-Path -LiteralPath $tasksFile)) { Write-Output "TASKS.md not found in $root"; exit 1 }
$cmd = Get-Command 'opencode.cmd' -ErrorAction SilentlyContinue
if (-not $cmd) { Write-Output "opencode.cmd not found on PATH"; exit 1 }
$ocExe = $cmd.Source

$start = Get-Date
$noProgress = 0

for ($i = 1; $i -le $MaxIterations; $i++) {
  if (Test-Path -LiteralPath $stopFile) { Write-Output "STOP file present. Halting."; break }
  if (Test-Path -LiteralPath $blockedFile) { Write-Output ("BLOCKED.md present. Halting: " + ((Get-Content -LiteralPath $blockedFile -Raw) -replace "`r?`n", " ")); break }
  if (((Get-Date) - $start).TotalMinutes -ge $MaxMinutes) { Write-Output "Time budget reached. Halting."; break }

  $text = Get-Content -LiteralPath $tasksFile -Raw
  $pending = [regex]::Matches($text, '(?m)^\s*[-*] \[ \]\s+(.+?)\s*$')
  if ($pending.Count -eq 0) { Write-Output "No pending tasks. Done."; break }

  $task = $pending[0].Groups[1].Value
  $before = (Get-FileHash -LiteralPath $tasksFile -Algorithm SHA256).Hash
  Write-Output ("[{0}/{1}] {2}" -f $i, $MaxIterations, $task)

  $prompt = @"
Read AGENTS.md and TASKS.md in this folder. Do ONLY the first unchecked task in TASKS.md. Follow the task's verify step, then mark that checkbox [x] and append one line to PROGRESS.md. If it cannot be completed, write BLOCKED.md with the reason and stop. Keep your final reply under 5 lines.
"@

  $ocArgs = @('run', '--dir', $root)
  if (-not $NoAuto) { $ocArgs += '--auto' }
  if ($Model) { $ocArgs += @('-m', $Model) }
  $ocArgs += $prompt

  $job = Start-Job -ScriptBlock { param($exe, $a, $wd) Set-Location -LiteralPath $wd; & $exe @a } -ArgumentList $ocExe, $ocArgs, $root
  if (Wait-Job -Job $job -Timeout ($TimeoutMinutes * 60)) {
    Receive-Job -Job $job | ForEach-Object { Write-Output $_ }
  } else {
    Stop-Job -Job $job -ErrorAction SilentlyContinue
    Write-Output "Run timed out after $TimeoutMinutes min."
    $noProgress++
  }
  Remove-Job -Job $job -Force -ErrorAction SilentlyContinue

  $after = (Get-FileHash -LiteralPath $tasksFile -Algorithm SHA256).Hash
  if ($after -eq $before) { $noProgress++ } else { $noProgress = 0 }
  if ($noProgress -ge 2) { Write-Output "No progress for 2 runs - halting instead of spinning."; break }
}

Write-Output "Loop finished."
