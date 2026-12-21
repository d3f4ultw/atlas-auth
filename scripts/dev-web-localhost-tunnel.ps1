[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$WebPort = 3101,
    [switch]$Background,
    [switch]$Child
)

$ErrorActionPreference = 'Stop'

function Test-WebPort {
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri ("http://127.0.0.1:{0}/" -f $WebPort) -TimeoutSec 2
        return $response.StatusCode -ge 200 -and $response.StatusCode -lt 400
    } catch {
        return $false
    }
}

if (Test-WebPort) {
    Write-Output ("Web ya está disponible en http://localhost:{0}" -f $WebPort)
    exit 0
}

if ($Background -and -not $Child) {
    $powershell = (Get-Process -Id $PID).Path
    $arguments = @(
        '-NoProfile'
        '-ExecutionPolicy'
        'Bypass'
        '-File'
        $PSCommandPath
        '-WebPort'
        $WebPort
        '-Child'
    )
    $process = Start-Process -FilePath $powershell -ArgumentList $arguments -WindowStyle Hidden -PassThru
    Write-Output ("Túnel iniciado en segundo plano (PID {0}). Usa http://localhost:{1}" -f $process.Id, $WebPort)
    exit 0
}

$connectionJson = podman system connection list --format json | Out-String
$connections = ConvertFrom-Json -InputObject $connectionJson
$connection = $null
foreach ($candidate in $connections) {
    if ($candidate.Default -eq $true) {
        $connection = $candidate
        break
    }
}

if (-not $connection) {
    throw 'No hay una conexión Podman predeterminada.'
}

$connectionUri = [Uri]($connection.URI)
$identity = $connection.Identity
$ssh = (Get-Command ssh.exe -ErrorAction Stop).Source
$forward = '127.0.0.1:{0}:127.0.0.1:{0}' -f $WebPort
$sshArguments = @(
    '-N'
    '-L'
    $forward
    '-L'
    ('[::1]:{0}:127.0.0.1:{0}' -f $WebPort)
    '-i'
    $identity
    '-p'
    $connectionUri.Port
    '-o'
    'BatchMode=yes'
    '-o'
    'ExitOnForwardFailure=yes'
    '-o'
    'ServerAliveInterval=30'
    '-o'
    'ServerAliveCountMax=3'
    '-o'
    'StrictHostKeyChecking=no'
    ("{0}@{1}" -f $connectionUri.UserInfo, $connectionUri.Host)
)

Write-Output ("Abriendo túnel Windows localhost:{0} hacia Podman {1}:{0}. Ctrl+C para detenerlo." -f $WebPort, $connectionUri.Host)

if ($Child) {
    while ($true) {
        & $ssh @sshArguments
        Start-Sleep -Seconds 2
    }
} else {
    & $ssh @sshArguments
    exit $LASTEXITCODE
}
