[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$WorkDir)

$ErrorActionPreference = 'Stop'
$directory = Get-Item -LiteralPath $WorkDir
if (!$directory.PSIsContainer -or $directory.PSProvider.Name -ne 'FileSystem') {
    throw 'Expected a private work directory.'
}
foreach ($name in 'ready.json', 'stop') {
    if (Test-Path -LiteralPath (Join-Path $directory.FullName $name)) { throw 'Stale peer files.' }
}
$client = Join-Path $directory.FullName 'client.sha256'
if (!(Test-Path -LiteralPath $client -PathType Leaf) -or (Get-Item -LiteralPath $client).Length -gt 162) {
    throw 'Missing or invalid client.sha256.'
}
# Avoid interpolating a caller-controlled path into gradlew.bat / cmd.exe.
$previous = $env:ORG_GRADLE_PROJECT_securePeerDir
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    $env:ORG_GRADLE_PROJECT_securePeerDir = $directory.FullName
    & .\gradlew.bat :app:testDebugUnitTest --tests com.usbanywhere.server.SecurePairingPeer --no-daemon --no-configuration-cache --console=plain
    if ($LASTEXITCODE -ne 0) { throw "Android test peer exited with code $LASTEXITCODE." }
} finally {
    $env:ORG_GRADLE_PROJECT_securePeerDir = $previous
    Pop-Location
}
