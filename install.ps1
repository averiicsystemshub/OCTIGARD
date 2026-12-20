# OCTIGARD V1 -- installer (Windows, PowerShell)
# By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
#
# Creates a virtual environment, installs the OCTIGARD package into
# it, provisions the installation (fresh per-install guard keys and a
# dashboard access token, generated from OS randomness and stored in
# the install file), and prints the launch command. The access token
# is printed once, by the provisioning step below -- store it.
#
#   .\install.ps1               install into .\.venv
#   $env:OCTIGARD_VENV="C:\path"   before running to change the venv path
#   $env:OCTIGARD_HOME="C:\path"   where the install file lives
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$Venv = if ($env:OCTIGARD_VENV) { $env:OCTIGARD_VENV } else { ".venv" }

Write-Host "OCTIGARD V1 installer"
Write-Host "  virtual environment: $Venv"

if (Get-Command py -ErrorAction SilentlyContinue) {
    py -3 -m venv $Venv
} else {
    python -m venv $Venv
}

& "$Venv\Scripts\pip.exe" install .

Write-Host ""
Write-Host "Provisioning this installation (keys + dashboard access token):"
& "$Venv\Scripts\octigard.exe" --provision

Write-Host ""
Write-Host "Install complete."
Write-Host "  Launch the dashboard:  $Venv\Scripts\octigard.exe"
Write-Host "  Run the test suite:    $Venv\Scripts\python.exe test_octigard.py   (from this directory)"
