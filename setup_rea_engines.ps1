<#
.SYNOPSIS
  Install analysis engines for REA into this project's .rea-engines folder.

.DESCRIPTION
  Ghidra 12.1.x (the line rea-agents 6.8.0 supports) comes from the official
  NationalSecurityAgency/ghidra GitHub release and is checked against the
  SHA-256 GitHub publishes for it. JADX (jadx-headless-mcp) is the exact JAR
  REA pins, checked against the SHA-256 recorded inside REA itself.

  Nothing is installed system-wide and no PATH or registry setting changes.
  Both engines need a full JDK 21+. If none is installed, a portable Eclipse
  Temurin JDK 21 is downloaded from Adoptium into .rea-engines (checked against
  Adoptium's published SHA-256; no admin rights, nothing system-wide).

  Engines inside .rea-engines are found automatically, so no machine-specific
  paths are saved and the folder keeps working after being copied to another
  PC. Only engines elsewhere are written to rea_engines.txt.

  IDA Pro is commercial and never downloaded. With an existing IDA Pro and
  ida-pro-mcp installation, -IdaCommand writes the bridge registration REA needs.

  The easiest way to run this is install_engines.cmd (double-click), or the
  Install button in the web UI (Available tools -> REA).

.EXAMPLE
  .\setup_rea_engines.ps1 -DryRun -Jadx    # show what would be downloaded
  .\setup_rea_engines.ps1 -Jadx            # install Ghidra and JADX
  .\setup_rea_engines.ps1 -SkipGhidra -Jadx
  .\setup_rea_engines.ps1 -SkipGhidra -IdaCommand 'C:\path\to\idalib-mcp.exe'
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipGhidra,
    [switch]$Jadx,
    [switch]$Rizin,
    [switch]$ForcePortableJdk,  # use a project-local JDK even if one is installed
    [string]$IdaCommand,
    [string[]]$IdaArgs = @(),
    [ValidateSet('headless', 'attached')][string]$IdaMode = 'headless',
    [ValidateSet('', 'ghidra', 'ida', 'rizin')][string]$PreferredEngine = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$GhidraSeries = '12.1'
$EnginesDir = Join-Path $PSScriptRoot '.rea-engines'
$Downloads = Join-Path $EnginesDir 'downloads'
$SettingsFile = Join-Path $PSScriptRoot 'rea_engines.txt'
$JadxReleaseFile = Join-Path $PSScriptRoot '.rea-runtime\node_modules\rea-agents\dist\android\JadxRelease.js'
$Headers = @{ 'User-Agent' = 'rea-engine-setup'; 'Accept' = 'application/vnd.github+json' }

function Step([string]$Text) { Write-Output "STEP $Text" }

function Set-EngineSetting([string]$Key, [string]$Value) {
    # Engines under .rea-engines are auto-detected; saving their absolute path would
    # break the folder on another PC, so remove any saved value instead.
    if ($Value -and $Value.StartsWith($EnginesDir, [StringComparison]::OrdinalIgnoreCase)) {
        if ($DryRun) { Write-Output "  $Key will be found automatically in .rea-engines"; return }
        $Value = ''
        $note = '(found automatically in .rea-engines)'
    } else { $note = '' }
    if ($DryRun) { Write-Output "  would set $Key=$Value"; return }
    $lines = @()
    if (Test-Path -LiteralPath $SettingsFile) {
        $lines = @(Get-Content -LiteralPath $SettingsFile | Where-Object { $_ -notmatch "^\s*$([regex]::Escape($Key))\s*=" })
    } else {
        $lines = @('# Analysis engines for REA. Written by setup_rea_engines.ps1 or the web UI.')
    }
    if ($Value) { $lines += "$Key=$Value" }
    Set-Content -LiteralPath $SettingsFile -Value $lines -Encoding UTF8
    if ($note) { Write-Output "  $Key $note" } else { Write-Output "  saved $Key" }
}

function Get-VerifiedFile([string]$Url, [string]$Name, [long]$Size, [string]$Sha256) {
    # Download once into .rea-engines\downloads, verify SHA-256, and return the path.
    $Sha256 = $Sha256.ToLower()
    Write-Host "  $Name ($([math]::Round($Size / 1MB)) MB)"
    Write-Host "  from $Url"
    Write-Host "  expected SHA-256 $Sha256"
    if ($DryRun) { Write-Host "  dry run: not downloading"; return $null }
    New-Item -ItemType Directory -Force -Path $Downloads | Out-Null
    $file = Join-Path $Downloads $Name
    if ((Test-Path -LiteralPath $file) -and (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLower() -eq $Sha256) {
        Write-Host "  already downloaded and verified"
        return $file
    }
    $partial = "$file.partial"
    $request = [Net.HttpWebRequest]::Create($Url)
    $request.UserAgent = 'rea-engine-setup'
    $response = $request.GetResponse()
    try {
        $total = $response.ContentLength
        $in = $response.GetResponseStream()
        $out = [IO.File]::Create($partial)
        try {
            $buffer = New-Object byte[] (1MB)
            $done = 0L
            $nextReport = 0L
            while (($read = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $out.Write($buffer, 0, $read)
                $done += $read
                if ($done -ge $nextReport) {
                    $percent = if ($total -gt 0) { [math]::Floor(100 * $done / $total) } else { 0 }
                    Write-Host "PROGRESS $percent $([math]::Round($done / 1MB)) $([math]::Round($total / 1MB)) $Name"
                    $nextReport = $done + 25MB
                }
            }
        } finally { $out.Close(); $in.Close() }
    } finally { $response.Close() }
    Write-Host "PROGRESS 100 $([math]::Round($Size / 1MB)) $([math]::Round($Size / 1MB)) $Name"
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $partial).Hash.ToLower()
    if ($actual -ne $Sha256) {
        Remove-Item -LiteralPath $partial -Force
        throw "SHA-256 mismatch for ${Name}: expected $Sha256, got $actual. The download was deleted."
    }
    Move-Item -LiteralPath $partial -Destination $file -Force
    Unblock-File -LiteralPath $file
    Write-Host "  checksum verified"
    return $file
}

function Get-GitHubDigest($Release, $Asset) {
    if ($Asset.digest -and $Asset.digest -match '^sha256:([0-9a-fA-F]{64})$') { return $Matches[1] }
    $pattern = '(?im)([0-9a-f]{64})[^\r\n]*' + [regex]::Escape($Asset.name) + '|' + [regex]::Escape($Asset.name) + '[^\r\n]*?([0-9a-f]{64})'
    $match = [regex]::Match([string]$Release.body, $pattern)
    if ($match.Success) { return $match.Groups[1].Value + $match.Groups[2].Value }
    throw "No published SHA-256 for $($Asset.name); refusing to install an unverified download."
}

function Test-ZipFitsPathLimit([string]$Zip, [string]$Destination) {
    # Windows PowerShell's Expand-Archive fails on paths over 260 characters unless
    # long paths are enabled; check before spending minutes extracting.
    $enabled = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled
    if ($enabled -eq 1) { return }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $max = 0
    $archive = [IO.Compression.ZipFile]::OpenRead($Zip)
    try { foreach ($entry in $archive.Entries) { if ($entry.FullName.Length -gt $max) { $max = $entry.FullName.Length } } } finally { $archive.Dispose() }
    $total = $Destination.TrimEnd('\').Length + 1 + $max
    if ($total -ge 260) {
        $allowed = 259 - 1 - $max - ('\.rea-engines'.Length)
        throw ("Extracting here would create paths of $total characters, over the Windows limit of 260. " +
               "Move this project to a shorter folder (its path must be at most $allowed characters, for example C:\audit-agent), " +
               "or enable long paths in Windows, then run the installer again.")
    }
}

function Get-JdkHome {
    if ($ForcePortableJdk) { $candidates = @() } else { $candidates = @($env:JAVA_HOME) }
    $candidates += @(Get-ChildItem -LiteralPath $EnginesDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^jdk-?21' } | Sort-Object Name -Descending | ForEach-Object FullName)
    if ($ForcePortableJdk) { $bases = @() } else { $bases = @('C:\Program Files\Microsoft', 'C:\Program Files\Eclipse Adoptium', 'C:\Program Files\Java', 'C:\Program Files\Zulu') }
    foreach ($base in $bases) {
        $candidates += @(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(jdk|zulu)' } | Sort-Object Name -Descending | ForEach-Object FullName)
    }
    foreach ($candidate in $candidates) {
        if (-not $candidate) { continue }
        $release = Join-Path $candidate 'release'
        if ((Test-Path -LiteralPath (Join-Path $candidate 'bin\javac.exe')) -and (Test-Path -LiteralPath $release)) {
            $line = Select-String -LiteralPath $release -Pattern '^JAVA_VERSION="?(\d+)' | Select-Object -First 1
            if ($line -and [int]$line.Matches[0].Groups[1].Value -ge 21) { return $candidate.TrimEnd('\') }
        }
    }
    return $null
}

function Get-JadxRelease {
    # REA records the exact audited JAR it supports; use REA's own pin.
    if (Test-Path -LiteralPath $JadxReleaseFile) {
        $text = Get-Content -LiteralPath $JadxReleaseFile -Raw
        $version = [regex]::Match($text, 'version:\s*"([^"]+)"').Groups[1].Value
        $sha = [regex]::Match($text, 'sha256:\s*"([0-9a-f]{64})"').Groups[1].Value
        $url = [regex]::Match($text, 'url:\s*"(https://github\.com/[^"]+\.jar)"').Groups[1].Value
        if ($version -and $sha -and $url) { return @{ version = $version; sha256 = $sha; url = $url } }
    }
    throw "Cannot read the JADX release pinned by REA ($JadxReleaseFile). Install REA first with setup_rea.ps1."
}

Write-Output "REA engine setup$(if ($DryRun) { ' (dry run: nothing is downloaded or changed)' })"
if (-not $DryRun) { New-Item -ItemType Directory -Force -Path $EnginesDir | Out-Null }

# ------------------------------------------------------------------- JDK
if (-not $SkipGhidra -or $Jadx) {
    Step 'Checking for a full JDK 21+'
    $jdk = Get-JdkHome
    if (-not $jdk) {
        Write-Output '  none found; using a portable Eclipse Temurin JDK 21 (project-local, no admin rights)'
        $api = 'https://api.adoptium.net/v3/assets/latest/21/hotspot?os=windows&architecture=x64&image_type=jdk&vendor=eclipse'
        $package = (Invoke-RestMethod -Uri $api -Headers @{ 'User-Agent' = 'rea-engine-setup' } |
            ForEach-Object { $_.binary.package } | Where-Object { $_.name -like '*.zip' } | Select-Object -First 1)
        if (-not $package -or $package.checksum -notmatch '^[0-9a-fA-F]{64}$') { throw 'Adoptium did not return a JDK 21 zip with a SHA-256 checksum.' }
        $zip = Get-VerifiedFile $package.link $package.name $package.size $package.checksum
        if ($zip) {
            Test-ZipFitsPathLimit $zip $EnginesDir
            Step 'Extracting the JDK'
            Expand-Archive -LiteralPath $zip -DestinationPath $EnginesDir -Force
            Remove-Item -LiteralPath $zip -Force
            $jdk = Get-JdkHome
            if (-not $jdk) { throw 'The JDK was extracted, but no jdk-21 folder with javac.exe was found in .rea-engines.' }
        } else {
            $jdk = Join-Path $EnginesDir 'jdk-21 (portable)'
        }
    }
    Write-Output "  JDK: $jdk"
    if ($jdk.StartsWith($EnginesDir, [StringComparison]::OrdinalIgnoreCase)) { Set-EngineSetting 'JAVA_HOME' $jdk }
    elseif (-not $env:JAVA_HOME -or $env:JAVA_HOME.TrimEnd('\') -ne $jdk) { Set-EngineSetting 'JAVA_HOME' $jdk }
}

# ----------------------------------------------------------------- Ghidra
if (-not $SkipGhidra) {
    Step "Ghidra $GhidraSeries.x"
    $releases = Invoke-RestMethod -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases?per_page=40' -Headers $Headers
    $release = $releases | Where-Object { -not $_.prerelease -and $_.tag_name -match "^Ghidra_$([regex]::Escape($GhidraSeries))(\.\d+)?_build$" } |
        Sort-Object { if ($_.tag_name -match '_\d+\.\d+\.(\d+)_') { [int]$Matches[1] } else { 0 } } -Descending | Select-Object -First 1
    if (-not $release) { throw "No Ghidra $GhidraSeries.x release found on GitHub." }
    $asset = $release.assets | Where-Object { $_.name -match "^ghidra_$([regex]::Escape($GhidraSeries)).*_PUBLIC_\d+\.zip$" } | Select-Object -First 1
    if (-not $asset) { throw "Release $($release.tag_name) has no ghidra_*_PUBLIC_*.zip asset." }
    Write-Output "  release: $($release.tag_name)"
    $folderName = $asset.name -replace '_\d+\.zip$', ''
    $target = Join-Path $EnginesDir $folderName
    if (-not $DryRun -and (Test-Path -LiteralPath (Join-Path $target 'Ghidra\application.properties'))) {
        Write-Output "  already installed at $target"
    } else {
        $zip = Get-VerifiedFile $asset.browser_download_url $asset.name $asset.size (Get-GitHubDigest $release $asset)
        if ($zip) {
            Test-ZipFitsPathLimit $zip $EnginesDir
            Step 'Extracting Ghidra (this takes a few minutes)'
            Expand-Archive -LiteralPath $zip -DestinationPath $EnginesDir -Force
            if (-not (Test-Path -LiteralPath (Join-Path $target 'Ghidra\application.properties'))) { throw "Ghidra was extracted, but $target was not found." }
            Remove-Item -LiteralPath $zip -Force
        }
    }
    Set-EngineSetting 'GHIDRA_INSTALL_DIR' $target
}

# ------------------------------------------------------------------- JADX
if ($Jadx) {
    Step 'JADX (jadx-headless-mcp, for Android APKs)'
    $pin = Get-JadxRelease
    Write-Output "  version: $($pin.version) (pinned by REA)"
    $name = [IO.Path]::GetFileName($pin.url)
    $folder = Join-Path $EnginesDir 'jadx'
    $jar = Join-Path $folder $name
    if (-not $DryRun -and (Test-Path -LiteralPath $jar) -and (Get-FileHash -Algorithm SHA256 -LiteralPath $jar).Hash.ToLower() -eq $pin.sha256) {
        Write-Output "  already installed at $jar"
    } else {
        $size = 0L
        try { $size = (Invoke-WebRequest -Uri $pin.url -Method Head -UseBasicParsing -Headers @{ 'User-Agent' = 'rea-engine-setup' }).Headers['Content-Length'] } catch { }
        $file = Get-VerifiedFile $pin.url $name ([long]$size) $pin.sha256
        if ($file) {
            New-Item -ItemType Directory -Force -Path $folder | Out-Null
            Move-Item -LiteralPath $file -Destination $jar -Force
        }
    }
    Set-EngineSetting 'REA_JADX_MCP_JAR' $jar
}

# ------------------------------------------------------------------ Rizin
if ($Rizin) {
    Step 'Rizin (disassembly, no decompiler)'
    $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/rizinorg/rizin/releases/latest' -Headers $Headers
    $asset = $release.assets | Where-Object { $_.name -match '(?i)^rizin.*(windows|win).*(x86_64|x64|amd64|64).*\.zip$' } | Select-Object -First 1
    if (-not $asset) { throw "Rizin release $($release.tag_name) has no 64-bit Windows zip." }
    Write-Output "  release: $($release.tag_name)"
    $destination = Join-Path $EnginesDir ('rizin-' + ($release.tag_name -replace '^v', ''))
    $zip = Get-VerifiedFile $asset.browser_download_url $asset.name $asset.size (Get-GitHubDigest $release $asset)
    if ($zip) {
        Expand-Archive -LiteralPath $zip -DestinationPath $destination -Force
        Remove-Item -LiteralPath $zip -Force
        $exe = Get-ChildItem -LiteralPath $destination -Recurse -Filter 'rizin.exe' | Select-Object -First 1
        if (-not $exe) { throw 'Rizin was extracted, but rizin.exe was not found.' }
        Set-EngineSetting 'REA_RIZIN_COMMAND' $exe.FullName
    }
}

# -------------------------------------------------------------------- IDA
if ($IdaCommand) {
    Step 'IDA Pro bridge registration (IDA itself is not downloaded)'
    if (-not (Test-Path -LiteralPath $IdaCommand)) { throw "IDA MCP command not found: $IdaCommand" }
    $registration = [ordered]@{ mcpServers = [ordered]@{ 'ida-pro-mcp' = [ordered]@{ command = (Resolve-Path -LiteralPath $IdaCommand).Path; args = @($IdaArgs); mode = $IdaMode } } }
    $configPath = Join-Path $EnginesDir 'ida-pro-mcp.json'
    if ($DryRun) { Write-Output "  would write $configPath" }
    else { $registration | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath -Encoding UTF8; Write-Output "  wrote $configPath" }
    Set-EngineSetting 'REA_IDA_MCP_CONFIG' $configPath
}

if ($PreferredEngine) { Set-EngineSetting 'REA_ANALYSIS_PROVIDER' $PreferredEngine }

Write-Output ''
if ($DryRun) {
    Write-Output 'DONE Dry run complete. Nothing was downloaded or changed.'
} else {
    if (Test-Path -LiteralPath $Downloads) { Remove-Item -LiteralPath $Downloads -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Output 'DONE Engines installed. Restart any running analysis so REA picks them up.'
}
