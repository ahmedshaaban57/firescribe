<#
  add-shortcut.ps1 - puts a FireScribe icon on the desktop. ADD_DESKTOP_ICON.bat runs it.

  The shortcut opens START_POLC.bat in this folder, so an update of the folder needs no new shortcut.
  Running it again replaces the shortcut (after moving the folder, for example). No admin rights needed.
  Works in Windows PowerShell 5.1.
#>
[CmdletBinding()]
param([string]$Folder = '')   # default: the desktop of the current user, also when OneDrive has moved it

$ErrorActionPreference = 'Stop'
try {
    $root  = Split-Path -Parent $PSScriptRoot
    $start = Join-Path $root 'START_POLC.bat'
    $icon  = Join-Path $PSScriptRoot 'firescribe.ico'
    foreach ($f in $start, $icon) { if (-not (Test-Path -LiteralPath $f)) { throw "Missing file: $f" } }
    if (-not $Folder) { $Folder = [Environment]::GetFolderPath('Desktop') }
    if (-not $Folder -or -not (Test-Path -LiteralPath $Folder)) { throw 'The desktop folder was not found.' }

    $path  = Join-Path $Folder 'FireScribe.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $link  = $shell.CreateShortcut($path)
    $link.TargetPath       = $start
    $link.WorkingDirectory = $root
    $link.IconLocation     = "$icon,0"
    $link.Description      = 'FireScribe: write and check firewall policies'
    $link.WindowStyle      = 1      # a normal window, so a message such as "Python was not found" is seen
    $link.Save()

    # Windows can garble a path with unusual letters without saying so. Read the shortcut back.
    $saved = $shell.CreateShortcut($path).TargetPath
    if ($saved -ne $start) { throw "Windows saved a wrong path in the shortcut: $saved" }
    Write-Host "Done. Double-click the FireScribe icon on the desktop: $path"
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    exit 1
}
