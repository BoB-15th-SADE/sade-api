# SADE on Windows (PowerShell): prepare .env and start everything with one command.
#   .\sade.ps1            build the images on this PC from this checkout and start (needs internet the first time)
#   .\sade.ps1 images     pull the images CI built instead ($env:SADE_IMAGE_TAG picks the tag, default main)
#   .\sade.ps1 load       in an unpacked offline bundle: load the images from images.tar.gz, then start (no internet)
#                        in a bundle folder, .\sade.ps1 alone starts the loaded images
#   .\sade.ps1 status     show the containers
#   .\sade.ps1 logs       follow the logs (Ctrl+C to leave)
#   .\sade.ps1 down       stop (the data is kept)
# If scripts are blocked, use sade.cmd instead (same commands, for example: .\sade.cmd load).
# Same steps and checks as sade.sh: keep the two in step.
param([string]$Command = 'up')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$envFile = Join-Path $PSScriptRoot '.env'

function Stop-WithError([string]$Message) { Write-Host "ERROR: $Message" -ForegroundColor Red; exit 1 }

# docker with its output dropped; true when it succeeded. Windows PowerShell 5.1 turns a native command's error
# output into a script error under 'Stop', so the preference is relaxed for this call only.
function Test-Docker {
    $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & docker @args *> $null; $ok = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $previous
    return $ok
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Stop-WithError 'docker was not found. Install Docker Desktop first.' }

# Docker Desktop installed but not running: start it and wait, instead of failing.
if (-not (Test-Docker info)) {
    $exe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (-not (Test-Path $exe)) { Stop-WithError 'Docker is not running. Start Docker Desktop and try again.' }
    Write-Host 'Docker is not running: starting Docker Desktop (up to 3 minutes)'
    Start-Process $exe
    $ready = $false
    for ($i = 0; $i -lt 90 -and -not $ready; $i++) { Start-Sleep -Seconds 2; $ready = Test-Docker info }
    if (-not $ready) { Stop-WithError 'Docker Desktop did not start within 3 minutes. Start it by hand and run this again.' }
}

# An unpacked offline bundle has a VERSION file and no source tree: it runs the bundled images and never builds.
$bundle = (Test-Path VERSION) -and -not (Test-Path apps)
$compose = @('compose')
if ($bundle) {
    $env:SADE_VERSION = (Get-Content VERSION -Raw).Trim()
    $compose = @('compose', '-f', 'compose.yaml', '-f', 'compose.bundle.yaml')
}

function New-RandomBytes([int]$Count) {
    $bytes = New-Object byte[] $Count
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return $bytes
}
function New-RandomToken { ([Convert]::ToBase64String((New-RandomBytes 18))) -replace '[+/=]', 'x' }
# url-safe base64 of 32 random bytes (the SADE_SECRET_KEY format)
function New-FernetKey { ([Convert]::ToBase64String((New-RandomBytes 32))).Replace('+', '-').Replace('/', '_') }

function Read-EnvLines { [System.IO.File]::ReadAllText($envFile) -split "\r?\n" }
# LF line endings and no byte order mark, like the file in git.
function Save-EnvLines($lines) { [System.IO.File]::WriteAllText($envFile, ($lines -join "`n"), (New-Object System.Text.UTF8Encoding $false)) }
function Get-EnvValue([string]$Name) {
    $line = Read-EnvLines | Where-Object { $_ -like "$Name=*" } | Select-Object -Last 1
    if ($line) { return $line.Substring($Name.Length + 1).Trim() } else { return '' }
}
function Set-EnvValue([string]$Name, [string]$Value) {  # replaces the line NAME=..., or adds it when .env has none
    $lines = @(Read-EnvLines)
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -like "$Name=*") { $lines[$i] = "$Name=$Value"; $found = $true } }
    if (-not $found) {
        if ($lines.Count -gt 0 -and $lines[-1] -eq '') { $lines[-1] = "$Name=$Value"; $lines += '' } else { $lines += "$Name=$Value" }
    }
    Save-EnvLines $lines
}
# The compose project: COMPOSE_PROJECT_NAME from the environment or .env, else the name in compose.yaml.
function Get-ProjectName {
    if ($env:COMPOSE_PROJECT_NAME) { return $env:COMPOSE_PROJECT_NAME }
    $name = Get-EnvValue 'COMPOSE_PROJECT_NAME'
    if ($name) { return $name } else { return 'sade' }
}

# Fill only what is still an example value, so an existing .env (and the data encrypted with its key) is kept.
# $script:newEnv is true when this run made the database passwords, so data an earlier install left cannot match them.
$script:newEnv = $false
$script:madePasswords = @()
function Initialize-Env {
    if (-not (Test-Path $envFile)) { Copy-Item .env.example $envFile; Write-Host '.env was created from .env.example.' }
    $lines = @(Read-EnvLines)
    $changed = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^(POSTGRES_PASSWORD|CLICKHOUSE_PASSWORD)=change-me$') {
            $lines[$i] = "$($Matches[1])=$(New-RandomToken)"; $changed = $true; $script:newEnv = $true
            $script:madePasswords += $Matches[1]
            Write-Host "$($Matches[1]): a new random value was set."
        } elseif ($lines[$i] -eq 'SADE_SECRET_KEY=') {
            $lines[$i] = "SADE_SECRET_KEY=$(New-FernetKey)"; $changed = $true
            Write-Host 'SADE_SECRET_KEY: a new key was set. Keep .env: saved tokens can only be read with this key.'
        }
    }
    if ($changed) { Save-EnvLines $lines }
}
function Get-DashboardUrl {
    $port = Get-EnvValue 'SADE_HTTPS_PORT'
    if (-not $port) { $port = '8443' }
    if ($port -eq '443') { return 'https://localhost/' } else { return "https://localhost:$port/" }
}

# Data an earlier install left under the same project name was made with other passwords: the database would refuse
# this .env and migrate would fail. Stop before starting and say how to go on; never delete the data here.
function Test-EarlierData {
    if (-not $script:newEnv) { return }
    $project = Get-ProjectName
    if (-not (Test-Docker volume inspect "${project}_postgres-data")) { return }
    $n = 2
    while (Test-Docker volume inspect "${project}-${n}_postgres-data") { $n++ }
    # Back to the example values, so running again without a choice stops here again instead of failing in migrate.
    foreach ($name in $script:madePasswords) { Set-EnvValue $name 'change-me' }
    Write-Host "ERROR: Data from an earlier SADE install (Docker volumes ${project}_*) is on this computer, but this .env is new," -ForegroundColor Red
    Write-Host 'so its database passwords do not match that data. Choose one and run this command again:'
    Write-Host '  - Keep using the earlier data: copy the .env of the earlier install folder over this folder''s .env.'
    Write-Host '  - Start fresh and leave the earlier data as it is:'
    Write-Host "      Add-Content .env `"COMPOSE_PROJECT_NAME=${project}-${n}`""
    Write-Host '  - Delete the earlier data for good (cannot be undone):'
    Write-Host "      docker compose -p $project down -v"
    exit 1
}

# A port another program holds makes compose fail halfway. On a new .env pick the next free port and say so; a port
# set by hand is the user's choice, so stop and say which one. Skipped while this install runs (it holds them itself).
function Test-PortBusy([string]$HostName, [int]$Port) {
    if ($HostName -eq '0.0.0.0') { $HostName = '127.0.0.1' }
    $client = New-Object System.Net.Sockets.TcpClient
    try { return ($client.ConnectAsync($HostName, $Port).Wait(700) -and $client.Connected) } catch { return $false } finally { $client.Close() }
}
function Test-Port([string]$Name, [string]$HostName, [int]$Default, [string]$Label) {
    $value = Get-EnvValue $Name
    $port = if ($value) { [int]$value } else { $Default }
    if (-not (Test-PortBusy $HostName $port)) { return }
    if (-not $script:newEnv) { Stop-WithError "Port $port ($Label) is used by another program. Stop that program, or set another port in .env ($Name=...), and run again." }
    $free = $port + 1
    while (Test-PortBusy $HostName $free) {
        $free++
        if ($free -ge $port + 50) { Stop-WithError "Port $port ($Label) is used by another program and no free port was found. Set $Name in .env." }
    }
    Set-EnvValue $Name $free
    Write-Host "Port $port ($Label) is used by another program: $Name=$free was set in .env."
}
function Test-Ports {
    $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $running = docker @compose ps -q --status running 2> $null
    $ErrorActionPreference = $previous
    if ($running) { return }
    $bind = Get-EnvValue 'SADE_HTTPS_BIND'; if (-not $bind) { $bind = '127.0.0.1' }
    $plain = Get-EnvValue 'SADE_SYSLOG_PLAIN_BIND'; if (-not $plain) { $plain = '127.0.0.1' }
    Test-Port 'SADE_HTTPS_PORT' $bind 8443 'dashboard'
    Test-Port 'SADE_SYSLOG_PORT' '127.0.0.1' 6514 'syslog over TLS'
    Test-Port 'SADE_SYSLOG_PLAIN_PORT' $plain 1514 'plain syslog'
}

function Show-MemoryWarning {
    $memory = 0
    try { $memory = [int64](docker info --format '{{.MemTotal}}') } catch { }
    if ($memory -gt 0 -and $memory -lt 6000000000) {
        Write-Host "WARNING: Docker has about $([math]::Floor($memory / 1000000000)) GB of memory. SADE needs 6 GB or more (Docker Desktop: Settings > Resources)." -ForegroundColor Yellow
    }
}

# Before starting: what would otherwise fail halfway.
function Invoke-Preflight { Initialize-Env; Test-EarlierData; Test-Ports; Show-MemoryWarning; $script:url = Get-DashboardUrl }

# Which services failed, their last log lines, and the usual cause.
function Show-Failure {
    $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $bad = @(docker @compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}}' 2> $null | ForEach-Object {
        $f = $_ -split ' '
        if (($f[1] -eq 'exited' -and $f[2] -ne '0') -or $f[1] -eq 'restarting') { $f[0] }
    })
    $text = ''
    foreach ($service in $bad) {
        Write-Host ''; Write-Host "--- ${service}: last lines of its log"
        $log = (docker @compose logs --no-log-prefix --tail 8 $service 2>&1 | Out-String)
        Write-Host $log; $text += $log
    }
    $ErrorActionPreference = $previous
    if ($text -match '(?i)password authentication failed|authentication failed|wrong password') {
        Write-Host 'The database refused the password in .env: its data was made by an earlier install with another .env.' -ForegroundColor Yellow
        Write-Host 'Copy that install''s .env here, or set COMPOSE_PROJECT_NAME to a new name in .env, and run again.' -ForegroundColor Yellow
    }
}
function Start-Services([string[]]$Arguments) {
    docker @compose up -d @Arguments
    if ($LASTEXITCODE -ne 0) { Show-Failure; Stop-WithError 'SADE did not start. See the lines above, or: .\sade.cmd logs' }
}

function Wait-Dashboard {
    Write-Host 'Waiting for the dashboard (the first start takes a few minutes)'
    for ($i = 0; $i -lt 100; $i++) {
        curl.exe -ksf -o NUL $script:url
        if ($LASTEXITCODE -eq 0) {
            docker @compose ps
            Write-Host ''; Write-Host "SADE is running: $($script:url)  (self-signed certificate: accept the browser warning)"
            return
        }
        Start-Sleep -Seconds 3
    }
    docker @compose ps
    Show-Failure
    Stop-WithError 'The dashboard did not answer within 5 minutes. Check: .\sade.cmd logs'
}

# Images already loaded (a second load, or a restart) are not loaded again: that takes minutes.
function Import-Images {
    $previous = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $images = @(docker @compose config --images 2> $null | Sort-Object -Unique)
    $ErrorActionPreference = $previous
    $missing = ($images.Count -eq 0)
    foreach ($image in $images) { if (-not (Test-Docker image inspect $image)) { $missing = $true } }
    if (-not $missing) { Write-Host 'The images are already loaded.'; return }
    if (-not (Test-Path images.tar.gz)) { Stop-WithError 'images.tar.gz is not in this folder.' }
    Write-Host 'Loading the images (this takes a few minutes)'
    docker load -i images.tar.gz
    if ($LASTEXITCODE -ne 0) { Stop-WithError 'Loading images.tar.gz failed. The download may be damaged or incomplete: compare its SHA-256 with SHA256.txt and download it again.' }
}

switch ($Command) {
    'up' {
        Invoke-Preflight
        if ($bundle) { Import-Images; Start-Services @('--no-build') } else { Start-Services @('--build') }
        Wait-Dashboard
    }
    'load' {
        if (-not $bundle) { Stop-WithError 'load runs in an unpacked bundle folder (made by ./sade.sh bundle).' }
        if (-not (Test-Path images.tar.gz)) { Stop-WithError 'images.tar.gz is not in this folder.' }
        Invoke-Preflight
        Import-Images
        Start-Services @('--no-build')
        Wait-Dashboard
    }
    'images' {
        if ($bundle) { Stop-WithError 'This is an offline bundle: use .\sade.cmd load or .\sade.cmd' }
        $compose = @('compose', '-f', 'compose.yaml', '-f', 'compose.images.yaml')
        Invoke-Preflight
        docker @compose pull; if ($LASTEXITCODE -ne 0) { exit 1 }
        Start-Services @()
        Wait-Dashboard
    }
    'status' { docker @compose ps }
    'logs'   { docker @compose logs -f --tail 100 }
    'down'   { docker @compose down }
    default  { Stop-WithError "Unknown command '$Command'. Use: up | load | images | status | logs | down" }
}
