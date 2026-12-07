# Deployment helper with the usual PowerShell mistakes.
param([string]$Target, [string]$ExtraArgs)

# Text from the network, run as code.
Invoke-WebRequest -Uri "https://example.invalid/install.ps1" -UseBasicParsing | Invoke-Expression
iwr https://example.invalid/bootstrap.ps1 | iex
iex ((New-Object System.Net.WebClient).DownloadString('https://example.invalid/setup.ps1'))
$block = [scriptblock]::Create((irm https://example.invalid/agent.ps1))

# A command line built at runtime.
Invoke-Expression "msiexec /i $Target $ExtraArgs"
$cmd = "robocopy " + $Target
iex $cmd

# The execution policy switched off.
Set-ExecutionPolicy Bypass -Scope Process -Force
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\agent.ps1
Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope LocalMachine

# A password in the script.
$password = ConvertTo-SecureString "Fixture-Pass-Only-2026" -AsPlainText -Force
$other = ConvertTo-SecureString -AsPlainText -Force -String 'Fixture-Pass-Only-2027'

# Certificate validation switched off.
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}
[System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
Invoke-RestMethod -Uri "https://internal.example.invalid/api" -SkipCertificateCheck
