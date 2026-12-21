$ErrorActionPreference = "Stop"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.ServicePointManager]::SecurityProtocol

$Repo = "a209m/Tovmek"
$Version = if ($env:TOVMEK_VERSION) { $env:TOVMEK_VERSION } else { "latest" }
$InstallDir = if ($env:TOVMEK_INSTALL_DIR) { $env:TOVMEK_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\tovmek\bin" }
$NoModifyPath = $env:TOVMEK_NO_MODIFY_PATH -eq "1"

function Resolve-LatestTag {
    param([string]$RepoSlug)
    $url = "https://github.com/$RepoSlug/releases/latest"
    $req = [System.Net.HttpWebRequest]::Create($url)
    $req.Method = "HEAD"
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "tovmek-installer"
    $resp = $null
    try {
        $resp = $req.GetResponse()
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $resp = $_.Exception.Response
        } else {
            throw
        }
    }
    try {
        $loc = $resp.Headers["Location"]
    } finally {
        if ($resp) { $resp.Close() }
    }
    if (-not $loc -or $loc -notmatch '/tag/([^/?#]+)') {
        throw "Could not resolve latest release tag from $url"
    }
    return $Matches[1]
}

$Tag = if ($Version -eq "latest") { Resolve-LatestTag -RepoSlug $Repo } else { $Version }
if ($Tag -notmatch '^v[0-9A-Za-z._-]+$') {
    throw "Invalid release tag '$Tag' (expected 'latest' or a v* tag)"
}

$Archive = "tovmek-$Tag-x86_64-pc-windows-msvc.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tovmek-install-" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
    $ExtractDir = Join-Path $TmpDir "extract"

    Write-Host "Downloading $Archive..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    $ExpectedSha = $null
    foreach ($line in Get-Content -Path $SumsPath) {
        $parts = $line.Trim() -split '\s+'
        if ($parts.Length -ge 2 -and $parts[1].TrimStart('*') -eq $Archive) {
            $ExpectedSha = $parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $ExpectedSha) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt"
    }

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 mismatch for $Archive (expected $ExpectedSha, got $ActualSha)"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    $SourceExe = Join-Path $ExtractDir "tovmek.exe"
    if (-not (Test-Path $SourceExe)) {
        throw "Archive did not contain tovmek.exe"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DestExe = Join-Path $InstallDir "tovmek.exe"
    Copy-Item -Path $SourceExe -Destination $DestExe -Force

    if (-not $NoModifyPath) {
        $normTarget = $InstallDir.TrimEnd('\')
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($userPath) {
            $entries = $userPath -split ';' | Where-Object { $_ -ne "" }
        }
        $hasUserEntry = $false
        foreach ($entry in $entries) {
            if ($entry.TrimEnd('\') -ieq $normTarget) {
                $hasUserEntry = $true
                break
            }
        }
        if (-not $hasUserEntry) {
            $newUserPath = if ($entries.Count -gt 0) { ($entries + $InstallDir) -join ';' } else { $InstallDir }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
            Write-Host "Added $InstallDir to your user PATH (open a new terminal if needed)."
        }

        $procEntries = @()
        if ($env:PATH) {
            $procEntries = $env:PATH -split ';' | Where-Object { $_ -ne "" }
        }
        $hasProcEntry = $false
        foreach ($entry in $procEntries) {
            if ($entry.TrimEnd('\') -ieq $normTarget) {
                $hasProcEntry = $true
                break
            }
        }
        if (-not $hasProcEntry) {
            $env:PATH = "$InstallDir;$env:PATH"
        }
    }

    Write-Host "Installed to $DestExe"
    & $DestExe --version
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
    }
}
