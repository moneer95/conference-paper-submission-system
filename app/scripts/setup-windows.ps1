# Windows version of scripts/setup.sh for a local demo laptop.
# Finds a running PostgreSQL (installs 16 if none exists), recreates the conftrack database and
# the least-privilege role, writes secrets/local.properties, then runs init and seed.
# Running it again deletes the ConfTrack database and makes a new keystore and chair secret.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
Start-Transcript -Path (Join-Path $PSScriptRoot 'setup-windows.log') -Force | Out-Null

function New-Secret {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Find-Psql {
    $found = Get-ChildItem 'C:\Program Files\PostgreSQL\*\bin\psql.exe' -ErrorAction SilentlyContinue |
        Sort-Object { [int](($_.Directory.Parent.Name -split '\.')[0]) } -Descending | Select-Object -First 1
    if ($found) { return $found.FullName }
    return $null
}

$pgpassDir = Join-Path $env:APPDATA 'postgresql'
$pgpass = Join-Path $pgpassDir 'pgpass.conf'

function Set-PgPass([int]$Port, [string]$Password) {
    $escaped = $Password.Replace('\', '\\').Replace(':', '\:')
    New-Item -ItemType Directory -Force $pgpassDir | Out-Null
    $keep = @()
    if (Test-Path $pgpass) { $keep = @(Get-Content $pgpass | Where-Object { $_ -notmatch "^127\.0\.0\.1:${Port}:" }) }
    @("127.0.0.1:${Port}:*:postgres:$escaped") + $keep | Set-Content -Path $pgpass -Encoding ascii
}

function Read-Plain([string]$Prompt) {
    $secure = Read-Host $Prompt -AsSecureString
    return [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}

function Test-Port([int]$Port) {
    $ErrorActionPreference = 'Continue'
    $out = & $script:psql -h 127.0.0.1 -p $Port -U postgres -w -tAc 'show server_version' 2>&1 | Out-String
    return [pscustomobject]@{
        Port = $Port
        Ok = ($LASTEXITCODE -eq 0)
        Version = $out.Trim()
        NeedsPassword = ($LASTEXITCODE -ne 0 -and $out -match 'password')
    }
}

function Find-Server {
    $working = @()
    foreach ($p in 5432..5436) {
        $r = Test-Port $p
        if (-not $r.Ok -and $r.NeedsPassword) {
            Write-Host "A PostgreSQL server is running on port $p and needs its postgres password."
            for ($i = 0; $i -lt 3 -and -not $r.Ok; $i++) {
                Set-PgPass $p (Read-Plain "Password of the 'postgres' user for the server on port $p")
                $r = Test-Port $p
                if (-not $r.Ok) { Write-Host "That password was not accepted: $($r.Version)" }
            }
        }
        if ($r.Ok) { Write-Host "Found PostgreSQL $($r.Version) on port $p"; $working += $r }
    }
    $best = $working | Sort-Object { [int](($_.Version -split '\.')[0]) } -Descending | Select-Object -First 1
    return $best
}

function Invoke-Psql([string[]]$PsqlArgs) {
    & $script:psql -h 127.0.0.1 -p $script:port -U postgres -w -v ON_ERROR_STOP=1 @PsqlArgs | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "psql failed (exit $LASTEXITCODE)" }
}

function Invoke-Maven([string[]]$MvnArgs) {
    & mvn @MvnArgs | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "mvn $($MvnArgs -join ' ') failed (exit $LASTEXITCODE)" }
}

try {
    # 1. PostgreSQL itself
    $script:psql = Find-Psql
    if (-not $script:psql) {
        $super = New-Secret
        Write-Host 'PostgreSQL is not installed. Installing PostgreSQL 16 with winget. Click Yes on the Windows prompt.'
        winget install --id PostgreSQL.PostgreSQL.16 --exact --accept-package-agreements --accept-source-agreements --override "--mode unattended --unattendedmodeui minimal --superpassword $super --serverport 5432"
        $script:psql = Find-Psql
        if (-not $script:psql) { throw 'PostgreSQL did not install.' }
        Set-PgPass 5432 $super
    }
    Write-Host "Using $script:psql"

    # 2. A running server: use one that is already up; otherwise start the newest service (Windows asks for approval)
    $server = Find-Server
    if (-not $server) {
        $svc = Get-CimInstance Win32_Service -Filter "Name LIKE 'postgresql%'" |
            Sort-Object { if ($_.PathName -match '\\(\d+)\\bin') { [int]$Matches[1] } else { 0 } } -Descending |
            Select-Object -First 1
        if (-not $svc) { throw 'No PostgreSQL service found.' }
        Write-Host "No server is running. Starting service $($svc.Name); click Yes on the Windows prompt."
        Start-Process powershell -Verb RunAs -Wait -ArgumentList @('-NoProfile', '-Command', "Start-Service -Name '$($svc.Name)'")
        Start-Sleep -Seconds 4
        $server = Find-Server
        if (-not $server) { throw "Could not connect to PostgreSQL after starting $($svc.Name)." }
    }
    $script:port = $server.Port

    # 3. Database, least-privilege role and schema (same SQL as setup.sh)
    $dbPass = New-Secret
    $ksPass = New-Secret
    $tmp = Join-Path $env:TEMP 'conftrack-setup.sql'
    @"
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'conftrack' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS conftrack;
DROP ROLE IF EXISTS conftrack_app;
CREATE ROLE conftrack_app LOGIN PASSWORD '$dbPass';
CREATE DATABASE conftrack OWNER postgres;
"@ | Set-Content -Path $tmp -Encoding ascii
    try { Invoke-Psql @('-f', $tmp) } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
    Invoke-Psql @('-d', 'conftrack', '-f', 'sql/02-schema.sql')

    # 4. Config and a fresh keystore (an old keystore would not open with the new password)
    New-Item -ItemType Directory -Force secrets | Out-Null
    Remove-Item 'secrets/conftrack.p12', 'secrets/chair-totp.txt' -ErrorAction SilentlyContinue
    @"
db.url=jdbc:postgresql://127.0.0.1:$($script:port)/conftrack?sslmode=disable
db.user=conftrack_app
db.password=$dbPass
keystore.path=secrets/conftrack.p12
keystore.password=$ksPass
"@ | Set-Content -Path 'secrets/local.properties' -Encoding ascii

    # 5. Build, create the keystore, add the demo accounts
    Invoke-Maven @('-q', '-DskipTests', 'compile')
    Invoke-Maven @('-q', '-DskipTests', 'exec:java', '-Dexec.args=init')
    Invoke-Maven @('-q', '-DskipTests', 'exec:java', '-Dexec.args=seed')

    # 6. Let the database tests find psql.exe and the port (they use sudo on Linux)
    setx CONFTRACK_PSQL "$script:psql" | Out-Null
    setx CONFTRACK_PGPORT "$script:port" | Out-Null

    Write-Host ''
    Write-Host "SETUP OK: ConfTrack is ready on PostgreSQL $($server.Version), port $($script:port)."
    Write-Host 'Run the tests:      scripts\run-tests.cmd'
    Write-Host 'Start the app:      mvn -q -DskipTests exec:java'
    Write-Host 'Chair code:         mvn -q -DskipTests exec:java -Dexec.args=totp'
    Write-Host 'Phone setup key:    first line of secrets\chair-totp.txt (it changes every time this script runs)'
} catch {
    Write-Host "SETUP FAILED: $($_.Exception.Message)"
} finally {
    Stop-Transcript | Out-Null
}
