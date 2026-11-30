<#
.SYNOPSIS
  Install the pinned REA MCP provider and its project-local Node runtime.

.DESCRIPTION
  Everything goes into .rea-runtime in this folder; the system Node.js is not
  changed. If npm is not installed on this PC, the official Node.js 22.23.4
  zip is downloaded from nodejs.org, checked against its published SHA-256,
  and used only to run npm for this installation.

.EXAMPLE
  .\setup_rea.ps1 -DryRun    # show what would be downloaded
  .\setup_rea.ps1
#>
param([switch]$DryRun, [switch]$ForceBootstrapNode, [switch]$BootstrapOnly)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$NodeVersion = '22.23.4'
$ReaVersion = '6.8.0'
# From https://nodejs.org/dist/v22.23.4/SHASUMS256.txt
$NodeZipSha256 = 'cbc74b5e0982c9dbb41525fd8fb5dcd32fbee237863f7829072f4639a1ce5f20'
$runtimePath = Join-Path $PSScriptRoot '.rea-runtime'
$bootstrapPath = Join-Path $runtimePath 'bootstrap'

function Get-SystemNpm {
    $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
    if (-not $npm) { return $null }
    $cli = Join-Path (Split-Path -Parent $npm.Source) 'node_modules\npm\bin\npm-cli.js'
    $node = Get-Command node.exe -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $cli) -or -not $node) { return $null }
    return @{ node = $node.Source; cli = $cli; source = 'installed Node.js' }
}

function Get-BootstrapNpm {
    $name = "node-v$NodeVersion-win-x64"
    $folder = Join-Path $bootstrapPath $name
    $tool = @{ node = (Join-Path $folder 'node.exe'); cli = (Join-Path $folder 'node_modules\npm\bin\npm-cli.js'); source = "Node.js $NodeVersion downloaded from nodejs.org" }
    if ((Test-Path -LiteralPath $tool.node) -and (Test-Path -LiteralPath $tool.cli)) { return $tool }
    $url = "https://nodejs.org/dist/v$NodeVersion/$name.zip"
    Write-Host "npm is not installed on this PC; using the official Node.js $NodeVersion zip instead."
    Write-Host "  from $url (about 36 MB)"
    Write-Host "  expected SHA-256 $NodeZipSha256"
    if ($DryRun) { return $null }
    New-Item -ItemType Directory -Force -Path $bootstrapPath | Out-Null
    $zip = Join-Path $bootstrapPath "$name.zip"
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -Headers @{ 'User-Agent' = 'rea-setup' }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLower()
    if ($actual -ne $NodeZipSha256) {
        Remove-Item -LiteralPath $zip -Force
        throw "SHA-256 mismatch for $name.zip: expected $NodeZipSha256, got $actual. The download was deleted."
    }
    Write-Host '  checksum verified'
    Expand-Archive -LiteralPath $zip -DestinationPath $bootstrapPath -Force
    Remove-Item -LiteralPath $zip -Force
    if (-not (Test-Path -LiteralPath $tool.cli)) { throw 'Node.js was extracted, but npm was not found inside it.' }
    return $tool
}

$npm = if ($ForceBootstrapNode -or $BootstrapOnly) { $null } else { Get-SystemNpm }
if (-not $npm) { $npm = Get-BootstrapNpm }
if ($BootstrapOnly) {
    # Diagnostic: download and verify Node.js only, then report the npm it provides.
    if ($npm) { & $npm.node --version; & $npm.node $npm.cli --version }
    exit 0
}
if ($DryRun) {
    if ($npm) { Write-Output "Would use $($npm.source) to install node@$NodeVersion and rea-agents@$ReaVersion into $runtimePath (about 385 MB)." }
    else { Write-Output "Would then use that Node.js to install node@$NodeVersion and rea-agents@$ReaVersion into $runtimePath (about 385 MB)." }
    Write-Output 'Dry run complete. Nothing was downloaded or changed.'
    exit 0
}
Write-Output "Using $($npm.source) to run npm."

$nodePath = Join-Path $runtimePath 'node_modules\node\bin\node.exe'
$previousPath = $env:Path
try {
    $env:Path = (Split-Path -Parent $npm.node) + ';' + $env:Path
    & $npm.node $npm.cli install --prefix $runtimePath --save-exact --no-audit --no-fund "node@$NodeVersion"
    if ($LASTEXITCODE -ne 0) { throw 'Project-local Node installation failed.' }
    if (-not (Test-Path -LiteralPath $nodePath)) { throw 'Project-local Node executable was not installed.' }

    $env:Path = (Split-Path -Parent $nodePath) + ';' + $previousPath
    & $nodePath $npm.cli install --prefix $runtimePath --save-exact --no-audit --no-fund "rea-agents@$ReaVersion"
    if ($LASTEXITCODE -ne 0) { throw 'REA installation failed.' }
    & $nodePath (Join-Path $runtimePath 'node_modules\rea-agents\scripts\rea.mjs') --version
    if ($LASTEXITCODE -ne 0) { throw 'REA version check failed.' }
} finally {
    $env:Path = $previousPath
}
# The downloaded Node.js was only needed to run npm; the project-local runtime replaces it.
if (Test-Path -LiteralPath $bootstrapPath) { Remove-Item -LiteralPath $bootstrapPath -Recurse -Force -ErrorAction SilentlyContinue }
Write-Output 'REA installed locally. Verify with: .\.venv\Scripts\python.exe rea_backend.py --list-tools'
