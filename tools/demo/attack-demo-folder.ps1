<#
.SYNOPSIS
  Demo only: imitates ransomware on ONE folder of demo files, so the live demo can show
  detection and "Restore files changed during the attack" (docs/demo-script.md, step 12).

.DESCRIPTION
  Overwrites up to 50 files (each at most 10 MB) directly inside -Folder with random bytes and
  renames them to <name>.x7f2a. Subfolders are not touched. The files are NOT recoverable from
  this PC afterwards: only Secapper's cloud versions bring them back. Use it on demo files only,
  in a folder that has finished syncing. Asks you to type the folder name before it starts.

.EXAMPLE
  .\tools\demo\attack-demo-folder.ps1 -Folder "$env:USERPROFILE\Secapper Vault\Demo files"
#>
param(
  [Parameter(Mandatory = $true)][string]$Folder,
  [int]$DelayMs = 40
)

$ErrorActionPreference = 'Stop'
$target = (Resolve-Path -LiteralPath $Folder).Path
$root = [IO.Path]::GetPathRoot($target)
if ($target.TrimEnd('\') -eq $root.TrimEnd('\') -or $target -eq $env:USERPROFILE -or $target -like "$env:WINDIR*") {
  throw "Refusing to run on $target. Point it at a folder of demo files."
}

$files = Get-ChildItem -LiteralPath $target -File | Where-Object { $_.Length -le 10MB -and $_.Extension -ne '.x7f2a' } | Select-Object -First 50
if (-not $files) { throw "No files to use in $target." }

Write-Host "This scrambles $($files.Count) file(s) in:" -ForegroundColor Yellow
Write-Host "  $target" -ForegroundColor Yellow
Write-Host "They can only be brought back from Secapper's cloud versions." -ForegroundColor Yellow
$answer = Read-Host "Type the folder name ($(Split-Path $target -Leaf)) to continue"
if ($answer -ne (Split-Path $target -Leaf)) { Write-Host 'Stopped. Nothing was changed.'; exit 1 }

$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$n = 0
foreach ($f in $files) {
  try {
    $bytes = New-Object byte[] ([Math]::Max(4096, $f.Length))
    $rng.GetBytes($bytes)
    [IO.File]::WriteAllBytes($f.FullName, $bytes)
    Rename-Item -LiteralPath $f.FullName -NewName ($f.Name + '.x7f2a')
    $n++
  } catch {
    # Secapper locked the folder or the file: the detection worked.
    Write-Host "Stopped after $n file(s): $($_.Exception.Message)" -ForegroundColor Green
    break
  }
  Start-Sleep -Milliseconds $DelayMs
}
Write-Host "Done: $n file(s) scrambled. Open Secapper › Ransomware Protection to restore them."
