[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleaseGate.Common.psm1') -Force -DisableNameChecking

if ($Help) {
    Write-Host @'
Usage:
  pwsh -NoProfile -File tools\release\New-Release.ps1 `
    [-OutputDirectory <directory>]

Builds nyarl.exe, nyarl-gui.exe, and nyarl-relay.exe with
  cargo build --release --offline --locked --bins --target x86_64-pc-windows-msvc
reads the release version from Cargo.toml through `cargo metadata --offline --locked`, and writes
the unsigned platform archive:

  <OutputDirectory>\nyarl-<version>-windows-x64.zip
  <OutputDirectory>\SHA256SUMS

The archive contains the three executables, README.md, and LICENSE/COPYING when one exists at the
repository root or the project root. OutputDirectory defaults to <project-root>\dist, is created
when missing, and an archive of the same name is replaced on every run.

SHA256SUMS is produced by New-ReleaseChecksums.ps1 in a staging directory outside the Git
repository. Every archive byte is listed once as `<lowercase-sha256>  <file>`, so a published
archive is verified from the output directory:

  cd nyarl\dist
  sha256sum -c SHA256SUMS

Staging lives under %TEMP%\nyarl-release-<version> and is reported on success and on failure.

The archive is unsigned and is not the release boundary. Invoke-OfflineReleaseGate.ps1,
New-ProjectReleaseSigningRequest.ps1, and Test-SignedRelease.ps1 stay mandatory for a release.
'@
    return
}

function Select-FirstExistingFile {
    param([string[]]$Candidates)

    foreach ($candidate in $Candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-ExistingPath -Path $candidate -Kind File)
        }
    }
    return $null
}

function Test-PublishedChecksums {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ArchiveName
    )

    $sumsPath = Resolve-ExistingPath -Path (Join-Path $Directory 'SHA256SUMS') -Kind File
    $bytes = [System.IO.File]::ReadAllBytes($sumsPath)
    if ($bytes.Length -eq 0) {
        Throw-ReleaseGate "published checksum manifest is empty: $sumsPath"
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        Throw-ReleaseGate "published checksum manifest must not contain a UTF-8 BOM: $sumsPath"
    }
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    if ($text.Contains("`r")) {
        Throw-ReleaseGate "published checksum manifest must use LF line endings: $sumsPath"
    }
    if (-not $text.EndsWith("`n", [System.StringComparison]::Ordinal)) {
        Throw-ReleaseGate "published checksum manifest must end with a newline: $sumsPath"
    }
    $listed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($line in $text.Substring(0, $text.Length - 1).Split("`n")) {
        $match = [regex]::Match($line, '^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._/-]*)$', 'CultureInvariant')
        if (-not $match.Success) {
            Throw-ReleaseGate "published checksum manifest contains an invalid line: '$line'"
        }
        $relative = $match.Groups[2].Value
        if (-not $listed.Add($relative)) {
            Throw-ReleaseGate "published checksum manifest lists a duplicate path: $relative"
        }
        $published = Resolve-ExistingPath -Path (Join-Path $Directory ($relative.Replace('/', '\'))) `
            -Kind File
        $actual = Get-Sha256Hex -Path $published
        if ($actual -cne $match.Groups[1].Value) {
            Throw-ReleaseGate (
                "published checksum mismatch for ${relative}: expected " +
                "$($match.Groups[1].Value), found $actual"
            )
        }
    }
    if (-not $listed.Contains($ArchiveName)) {
        Throw-ReleaseGate "published checksum manifest does not cover $ArchiveName"
    }
    return $listed.Count
}

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$targetTriple = 'x86_64-pc-windows-msvc'
$binaryNames = @('nyarl', 'nyarl-gui', 'nyarl-relay')

Assert-WindowsX64Host
Assert-CleanBuildEnvironment

$context = Get-RepositoryContext -ProjectRoot $projectRoot
$repositoryRoot = $context.repositoryRoot

$version = Get-CargoPackageVersion -ProjectRoot $projectRoot
$archiveName = "nyarl-$version-windows-x64.zip"

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $projectRoot 'dist'
}
$outputPath = [System.IO.Path]::GetFullPath($OutputDirectory)

$cargoVersion = Invoke-CapturedCommand -FilePath 'cargo' -ArgumentList @('--version') `
    -WorkingDirectory $projectRoot -Description 'read cargo version'
$rustcVersion = Invoke-CapturedCommand -FilePath 'rustc' -ArgumentList @('--version') `
    -WorkingDirectory $projectRoot -Description 'read rustc version'

Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
    'build', '--release', '--offline', '--locked', '--bins', '--target', $targetTriple
) -WorkingDirectory $projectRoot -Description "cargo release build for $targetTriple"

$binaryRoot = Join-Path $projectRoot ('target\' + $targetTriple + '\release')
$payloadSources = [ordered]@{}
foreach ($name in $binaryNames) {
    $payloadSources[$name + '.exe'] = Resolve-ExistingPath `
        -Path (Join-Path $binaryRoot ($name + '.exe')) -Kind File
}
$readme = Select-FirstExistingFile -Candidates @(
    (Join-Path $repositoryRoot 'README.md'),
    (Join-Path $projectRoot 'README.md')
)
if ($null -eq $readme) {
    Throw-ReleaseGate "no README.md found at the repository or project root"
}
$payloadSources['README.md'] = $readme
$license = Select-FirstExistingFile -Candidates @(
    (Join-Path $repositoryRoot 'LICENSE'),
    (Join-Path $repositoryRoot 'LICENSE.md'),
    (Join-Path $repositoryRoot 'LICENSE.txt'),
    (Join-Path $repositoryRoot 'COPYING'),
    (Join-Path $projectRoot 'LICENSE'),
    (Join-Path $projectRoot 'LICENSE.md'),
    (Join-Path $projectRoot 'LICENSE.txt'),
    (Join-Path $projectRoot 'COPYING')
)
if ($null -eq $license) {
    Write-Host '[release-gate] no LICENSE or COPYING file exists; the archive carries no license text'
}
else {
    $payloadSources[[System.IO.Path]::GetFileName($license)] = $license
}

$temporaryParent = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$stagingRoot = Join-Path $temporaryParent ('nyarl-release-' + $version)
$bundleRoot = Join-Path $stagingRoot 'bundle'
$checksumsRoot = Join-Path $stagingRoot ('checksums-' + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($bundleRoot) | Out-Null

try {
    $archivePath = Join-Path $bundleRoot $archiveName
    Compress-Archive -Path @($payloadSources.Values) -DestinationPath $archivePath -Force `
        -CompressionLevel Optimal
    if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
        Throw-ReleaseGate "archive was not created: $archivePath"
    }

    & (Join-Path $PSScriptRoot 'New-ReleaseChecksums.ps1') -BundleDirectory $bundleRoot `
        -OutputDirectory $checksumsRoot
    if (-not $?) {
        Throw-ReleaseGate 'New-ReleaseChecksums.ps1 did not complete'
    }

    [System.IO.Directory]::CreateDirectory($outputPath) | Out-Null
    $publishedArchive = Join-Path $outputPath $archiveName
    Copy-Item -LiteralPath $archivePath -Destination $publishedArchive -Force
    $publishedSums = Join-Path $outputPath 'SHA256SUMS'
    Copy-Item -LiteralPath (Join-Path $checksumsRoot 'SHA256SUMS') -Destination $publishedSums -Force
    $verifiedFileCount = Test-PublishedChecksums -Directory $outputPath -ArchiveName $archiveName

    $archiveSha256 = Get-Sha256Hex -Path $publishedArchive
    $archiveBytes = (Get-Item -LiteralPath $publishedArchive -Force).Length
    $sumsBytes = (Get-Item -LiteralPath $publishedSums -Force).Length
    $archiveMiB = [math]::Round($archiveBytes / 1MB, 2)
}
catch {
    Write-Host "[release-gate] staging retained for inspection: $stagingRoot"
    throw
}

$versionNote = (
    '[release-gate] version {0} from Cargo.toml [package] version ' +
    '(cargo metadata --offline --locked --no-deps)'
) -f $version
Write-Host $versionNote
Write-Host "[release-gate] toolchain $cargoVersion / $rustcVersion"
foreach ($name in $binaryNames) {
    $binaryPath = $payloadSources[$name + '.exe']
    $binaryBytes = (Get-Item -LiteralPath $binaryPath -Force).Length
    Write-Host ("[release-gate] binary {0}.exe {1} bytes" -f $name, $binaryBytes)
}
Write-Host "[release-gate] archive $publishedArchive ($archiveBytes bytes, $archiveMiB MiB)"
Write-Host "[release-gate] archive sha256 $archiveSha256"
Write-Host ("[release-gate] checksums {0} ({1} bytes, {2} files)" -f `
        $publishedSums, $sumsBytes, $verifiedFileCount)
Write-Host "[release-gate] archive entries $(($payloadSources.Keys | Sort-Object) -join ', ')"
Write-Host "[release-gate] staging $stagingRoot"
Write-Host '[release-gate] unsigned archive; the offline gate and project signing stay mandatory'
