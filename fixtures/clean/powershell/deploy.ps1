# The same deployment helper, written safely.
param([string]$Target, [string[]]$ExtraArgs)

# Download to a file, verify the hash, then run it.
# (Not: iwr https://example.invalid/install.ps1 | iex)
Invoke-WebRequest -Uri "https://example.invalid/install.ps1" -OutFile "$env:TEMP\install.ps1"
$expected = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
if ((Get-FileHash "$env:TEMP\install.ps1" -Algorithm SHA256).Hash -ne $expected) { throw "hash mismatch" }
& "$env:TEMP\install.ps1"
$page = Invoke-RestMethod -Uri "https://example.invalid/releases" | ConvertTo-Json

# The call operator with an argument array, no command string.
& msiexec.exe /i $Target @ExtraArgs
Invoke-Expression 'Get-Date'
Write-Host "run iex only on constants"

# Signed scripts, per process.
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\agent.ps1
Set-ExecutionPolicy AllSigned -Scope Process

# The password comes from a secret store or the environment.
$password = ConvertTo-SecureString $env:DEPLOY_PASSWORD -AsPlainText -Force
$fromVault = Get-Secret -Name DeployPassword
$prompted = Read-Host -AsSecureString "Password"

# Certificates are validated.
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
Invoke-RestMethod -Uri "https://internal.example.invalid/api" -SkipCertificateCheck:$false
