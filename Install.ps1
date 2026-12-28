# Per-user install. No administrator rights, no autostart, no firewall changes.
$ErrorActionPreference = "Stop"
$dest = Join-Path $env:LOCALAPPDATA "Programs\CrimsonNetworkManager"
$python = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } elseif (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { $null }
if (-not $python) { Write-Host "Install Python 3 from https://www.python.org/downloads/ then run this again."; exit 1 }
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item (Join-Path $PSScriptRoot "*.py"), (Join-Path $PSScriptRoot "requirements.txt"), (Join-Path $PSScriptRoot "README.md"), (Join-Path $PSScriptRoot "Uninstall.ps1") $dest -Force
& $python -c "import tkinter"
if ($LASTEXITCODE) { Write-Host "Python did not run or is missing Tcl/Tk. Install it from python.org with Tcl/Tk ticked."; exit 1 }
& $python -m venv (Join-Path $dest "venv")
if ($LASTEXITCODE) { Write-Host "Could not create the Python environment."; exit 1 }
$venv = Join-Path $dest "venv\Scripts"
& "$venv\python.exe" -m pip install -r (Join-Path $dest "requirements.txt")
if ($LASTEXITCODE) { Write-Host "Package download failed. Check your internet connection."; exit 1 }
& "$venv\python.exe" -c "import tkinter, PIL, psutil, cryptography"
if ($LASTEXITCODE) { Write-Host "Installation check failed."; exit 1 }
$shell = New-Object -ComObject WScript.Shell
foreach ($folder in [Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("Programs")) {
    foreach ($app in @{Name="Crimson Controller"; File="main.py"}, @{Name="Crimson Agent"; File="agent.py"}) {
        $link = $shell.CreateShortcut((Join-Path $folder "$($app.Name).lnk"))
        $link.TargetPath = "$venv\pythonw.exe"
        $link.Arguments = "`"$(Join-Path $dest $app.File)`""
        $link.WorkingDirectory = $dest
        $link.Save()
    }
}
Write-Host "Installed. Use the Crimson shortcuts on your Desktop."
