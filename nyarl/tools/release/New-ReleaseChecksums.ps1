[CmdletBinding()]
param(
    [string]$BundleDirectory,
    [string]$OutputDirectory,
    [switch]$Sign,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleaseGate.Common.psm1') -Force -DisableNameChecking

if ($Help) {
    Write-Host @'
Usage:
  pwsh -NoProfile -File tools\release\New-ReleaseChecksums.ps1 `
    -BundleDirectory <distribution-directory> `
    -OutputDirectory <new-output-directory> `
    [-Sign]

Writes SHA256SUMS into OutputDirectory. Each bundle file is listed once as
<lowercase-sha256>  <forward-slash-relative-path>, sorted by ordinal path, with LF endings.
The written file is re-read and verified before the output directory is finalized.

-Sign signs SHA256SUMS after writing it: minisign is used when installed, otherwise gpg.
The new signature is verified before the output directory is finalized. A missing signing tool
or missing key fails the command.

Signing environment:
  NYARL_MINISIGN_SECRET_KEY   minisign secret key file
  NYARL_MINISIGN_PUBLIC_KEY   minisign public key file used to verify the new signature
  NYARL_GPG_KEY_FINGERPRINT   gpg key fingerprint, 40 or 64 hexadecimal characters

Without -Sign SHA256SUMS is written unsigned and the signing commands are printed.
'@
    return
}

function Get-ChecksumSigningTool {
    foreach ($name in @('minisign', 'gpg')) {
        if ($null -ne (Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue)) {
            return $name
        }
    }
    return $null
}

function Get-RequiredSigningValue {
    param([Parameter(Mandatory)][string]$Name)
    $value = [System.Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) {
        Throw-ReleaseGate "$Name must be set when -Sign is used"
    }
    return $value
}

function Get-RequiredSigningFile {
    param([Parameter(Mandatory)][string]$Name)
    return Resolve-ExistingPath -Path (Get-RequiredSigningValue -Name $Name) -Kind File
}

function Invoke-ChecksumSignature {
    param([Parameter(Mandatory)][string]$ChecksumsPath)

    $workingDirectory = Split-Path -Parent $ChecksumsPath
    $tool = Get-ChecksumSigningTool
    if ($null -eq $tool) {
        Throw-ReleaseGate @'
no checksum signing tool is installed; install minisign or gpg, or rerun without -Sign
minisign: minisign -S -m SHA256SUMS -s <minisign-secret-key-file>
minisign: minisign -V -m SHA256SUMS -p <minisign-public-key-file>
gpg: gpg --armor --detach-sign --local-user <fingerprint> --output SHA256SUMS.asc SHA256SUMS
gpg: gpg --verify SHA256SUMS.asc SHA256SUMS
'@
    }
    if ($tool -ceq 'minisign') {
        $secretKey = Get-RequiredSigningFile -Name 'NYARL_MINISIGN_SECRET_KEY'
        $publicKey = Get-RequiredSigningFile -Name 'NYARL_MINISIGN_PUBLIC_KEY'
        Invoke-CheckedCommand -FilePath 'minisign' -ArgumentList @(
            '-S', '-m', $ChecksumsPath, '-s', $secretKey
        ) -WorkingDirectory $workingDirectory -Description 'sign SHA256SUMS with minisign'
        Invoke-CheckedCommand -FilePath 'minisign' -ArgumentList @(
            '-V', '-m', $ChecksumsPath, '-p', $publicKey
        ) -WorkingDirectory $workingDirectory -Description 'verify SHA256SUMS minisign signature'
        $signaturePath = $ChecksumsPath + '.minisig'
    }
    else {
        $fingerprint = Get-RequiredSigningValue -Name 'NYARL_GPG_KEY_FINGERPRINT'
        if ($fingerprint -cnotmatch '^(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$') {
            Throw-ReleaseGate "NYARL_GPG_KEY_FINGERPRINT must be 40 or 64 hexadecimal characters"
        }
        $signaturePath = $ChecksumsPath + '.asc'
        Invoke-CheckedCommand -FilePath 'gpg' -ArgumentList @(
            '--batch', '--no-tty', '--detach-sign', '--armor',
            '--local-user', $fingerprint, '--output', $signaturePath, $ChecksumsPath
        ) -WorkingDirectory $workingDirectory -Description 'sign SHA256SUMS with gpg'
        Invoke-CheckedCommand -FilePath 'gpg' -ArgumentList @(
            '--batch', '--no-tty', '--verify', $signaturePath, $ChecksumsPath
        ) -WorkingDirectory $workingDirectory -Description 'verify SHA256SUMS gpg signature'
    }
    $signature = Resolve-ExistingPath -Path $signaturePath -Kind File
    if ((Get-Item -LiteralPath $signature -Force).Length -eq 0) {
        Throw-ReleaseGate "checksum signature is empty: $signature"
    }
    Write-Host "[release-gate] signed SHA256SUMS with ${tool}: $signature"
}

if ([string]::IsNullOrWhiteSpace($BundleDirectory) -or
    [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    Throw-ReleaseGate "BundleDirectory and OutputDirectory are required; run with -Help for usage"
}

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$context = Get-RepositoryContext -ProjectRoot $projectRoot
$repositoryRoot = $context.repositoryRoot
$bundleRoot = Resolve-ExistingPath -Path $BundleDirectory -Kind Directory
if (Test-PathWithin -Candidate $bundleRoot -Parent $repositoryRoot) {
    Throw-ReleaseGate "release bundle must remain outside the Git repository: $bundleRoot"
}
$outputPath = Assert-OutputOutsideRepository -OutputDirectory $OutputDirectory `
    -RepositoryRoot $repositoryRoot
if (Test-PathWithin -Candidate $outputPath -Parent $bundleRoot) {
    Throw-ReleaseGate "checksum output must be outside the release bundle: $outputPath"
}

$sumsText = Get-Sha256SumsText -BundleDirectory $bundleRoot
$outputParent = Split-Path -Parent $outputPath
[System.IO.Directory]::CreateDirectory($outputParent) | Out-Null
$temporaryRoot = Join-Path $outputParent (
    '.' + [System.IO.Path]::GetFileName($outputPath) + '.partial-' + [guid]::NewGuid().ToString('N')
)
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$completed = $false

try {
    $sumsPath = Join-Path $temporaryRoot 'SHA256SUMS'
    Write-Utf8NoBom -Path $sumsPath -Text $sumsText
    $fileCount = Test-Sha256SumsFile -BundleDirectory $bundleRoot -ChecksumsPath $sumsPath
    if ($Sign) {
        Invoke-ChecksumSignature -ChecksumsPath $sumsPath
    }
    $sumsSha256 = Get-Sha256Hex -Path $sumsPath
    Move-Item -LiteralPath $temporaryRoot -Destination $outputPath
    $completed = $true
    Write-Host "[release-gate] SHA256SUMS covers $fileCount files; sha256 $sumsSha256"
    if (-not $Sign) {
        Write-Host '[release-gate] SHA256SUMS is unsigned; rerun with -Sign on the signing boundary'
        Write-Host '[release-gate] minisign: minisign -S -m SHA256SUMS -s <minisign-secret-key-file>'
        Write-Host '[release-gate] minisign: minisign -V -m SHA256SUMS -p <minisign-public-key-file>'
        Write-Host '[release-gate] gpg: gpg --armor --detach-sign --local-user <fingerprint> --output SHA256SUMS.asc SHA256SUMS'
        Write-Host '[release-gate] gpg: gpg --verify SHA256SUMS.asc SHA256SUMS'
    }
}
finally {
    if (-not $completed -and (Test-Path -LiteralPath $temporaryRoot)) {
        $resolvedTemporary = [System.IO.Path]::GetFullPath($temporaryRoot)
        if (-not (Test-PathWithin -Candidate $resolvedTemporary -Parent $outputParent)) {
            Throw-ReleaseGate "refusing to remove unexpected temporary path $resolvedTemporary"
        }
        Remove-Item -LiteralPath $resolvedTemporary -Recurse -Force
    }
}
