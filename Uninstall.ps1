# Removes the program and shortcuts. Keeps your keys and logs in %USERPROFILE%\.crimson.
$dest = Join-Path $env:LOCALAPPDATA "Programs\CrimsonNetworkManager"
foreach ($folder in [Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("Programs")) {
    foreach ($name in "Crimson Controller", "Crimson Agent") {
        Remove-Item (Join-Path $folder "$name.lnk") -ErrorAction SilentlyContinue
    }
}
Set-Location $env:TEMP
Remove-Item $dest -Recurse -Force
Write-Host "Uninstalled. Close this window."
