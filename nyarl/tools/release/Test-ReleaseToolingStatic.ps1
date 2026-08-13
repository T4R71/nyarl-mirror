[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleaseGate.Common.psm1') -Force -DisableNameChecking

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$context = Get-RepositoryContext -ProjectRoot $projectRoot
$repositoryRoot = $context.repositoryRoot
$scripts = @(Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object {
        $_.Extension -in @('.ps1', '.psm1')
    })

foreach ($scriptFile in $scripts) {
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile(
        $scriptFile.FullName,
        [ref]$tokens,
        [ref]$errors
    ) | Out-Null
    if ($errors.Count -ne 0) {
        $details = $errors | ForEach-Object {
            "$($_.Message) at $($_.Extent.StartLineNumber):$($_.Extent.StartColumnNumber)"
        }
        Throw-ReleaseGate "PowerShell parser rejected $($scriptFile.Name): $($details -join '; ')"
    }
}

foreach ($json in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.example.json' -File) {
    Read-StrictJsonFile -Path $json.FullName | Out-Null
}
$approvedProfiles = Read-StrictJsonFile -Path (Join-Path $PSScriptRoot 'approved-production-profiles.json')
Assert-ExactProperties -Object $approvedProfiles -Required @('schemaVersion', 'protocolProfileIds') `
    -Context 'approved production profiles'
if ((Assert-UInt64Value -Value $approvedProfiles.schemaVersion `
        -Context 'approved production profiles schemaVersion') -ne 1) {
    Throw-ReleaseGate "approved production profile schemaVersion must be 1"
}
$approvedIds = @($approvedProfiles.protocolProfileIds)
$seenApprovedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($approvedId in $approvedIds) {
    $normalized = Assert-LowerHex -Value $approvedId -Length 64 -Context 'approved protocol profile ID'
    if (-not $seenApprovedIds.Add($normalized)) {
        Throw-ReleaseGate "approved production profile allowlist contains a duplicate"
    }
}

$entryPointParameters = [ordered]@{
    'Invoke-OfflineReleaseGate.ps1' = @('InputsFile', 'OutputDirectory')
    'New-ProjectReleaseSigningRequest.ps1' = @('CandidateDirectory', 'OutputDirectory')
    'Test-SignedRelease.ps1' = @(
        'PayloadDirectory',
        'ManifestPayload',
        'SignedManifest',
        'IndependentBuildEvidence',
        'AntiRollbackEvidence',
        'OutputReport'
    )
}
foreach ($entry in $entryPointParameters.GetEnumerator()) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $entry.Key),
        [ref]$tokens,
        [ref]$errors
    )
    $actual = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    if ($actual.Count -ne $entry.Value.Count) {
        Throw-ReleaseGate "$($entry.Key) parameter surface changed"
    }
    for ($index = 0; $index -lt $actual.Count; $index++) {
        if ($actual[$index] -cne $entry.Value[$index] -or
            $actual[$index] -match '(?i)skip|bypass|force|allow|ignore|online|private|secret|key') {
            Throw-ReleaseGate "$($entry.Key) contains an unregistered or bypass-like parameter"
        }
    }
}

$protocolSpec = Join-Path $repositoryRoot '.plan\20260728-private-secure-communication-protocol-spec.md'
$specText = [System.IO.File]::ReadAllText((Resolve-ExistingPath -Path $protocolSpec -Kind File))
$specValues = @([regex]::Matches(
        $specText,
        '(?m)^\| `0x00[0-4][0-9A-F]` \| `[^`]+` \| ([0-9]+) \|'
    ) | ForEach-Object { [UInt64]$_.Groups[1].Value })
if ($specValues.Count -ne 72) {
    Throw-ReleaseGate "frozen protocol specification no longer exposes exactly 72 limit rows"
}
$rustSource = [System.IO.File]::ReadAllText(
    (Resolve-ExistingPath -Path (Join-Path $PSScriptRoot 'release-tool\src\main.rs') -Kind File)
)
$limitBlock = [regex]::Match(
    $rustSource,
    'const LIMIT_VALUES: \[u64; LIMIT_COUNT\] = \[(.*?)\];',
    [System.Text.RegularExpressions.RegexOptions]::Singleline
)
if (-not $limitBlock.Success) {
    Throw-ReleaseGate "release verifier LimitSet registry is missing"
}
$toolValues = @([regex]::Matches($limitBlock.Groups[1].Value, '(?m)^\s*([0-9][0-9_]*)\s*,') |
    ForEach-Object { [UInt64]$_.Groups[1].Value.Replace('_', '') })
if ($toolValues.Count -ne 72) {
    Throw-ReleaseGate "release verifier does not contain exactly 72 LimitSet values"
}
for ($index = 0; $index -lt 72; $index++) {
    if ($toolValues[$index] -ne $specValues[$index]) {
        Throw-ReleaseGate "release verifier LimitSet value mismatch at code 0x$('{0:x4}' -f ($index + 1))"
    }
}
if ($rustSource -match 'Some\("sign(?:-|_|\")' -or
    $rustSource -match '(?m)^\s*fn\s+sign(?:_|\()') {
    Throw-ReleaseGate "release verifier must not expose a signing command"
}
$releaseToolAllows = @(Select-String -LiteralPath (Join-Path $PSScriptRoot 'release-tool\src\main.rs') `
    -Pattern '^\s*#\s*!?\s*\[\s*allow\s*\(' -CaseSensitive)
if ($releaseToolAllows.Count -ne 0) {
    Throw-ReleaseGate "release verifier contains a Rust lint exemption"
}

Assert-CleanBuildEnvironment
Assert-RustToolchain -ProjectRoot $projectRoot
$env:RUSTUP_TOOLCHAIN = Get-ExpectedRustToolchain
$env:CARGO_NET_OFFLINE = 'true'
$env:CARGO_INCREMENTAL = '0'
$targetDirectory = Join-Path ([System.IO.Path]::GetTempPath()) (
    'nyarl-release-tool-static-' + [guid]::NewGuid().ToString('N')
)
$helperManifest = Join-Path $PSScriptRoot 'release-tool\Cargo.toml'
try {
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'fmt', '--all', '--manifest-path', $helperManifest, '--', '--check'
    ) -WorkingDirectory $projectRoot -Description 'release tooling rustfmt check'
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'test', '--all-targets', '--offline', '--locked',
        '--target-dir', $targetDirectory, '--manifest-path', $helperManifest
    ) -WorkingDirectory $projectRoot -Description 'release tooling unit tests'
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'clippy', '--all-targets', '--offline', '--locked',
        '--target-dir', $targetDirectory, '--manifest-path', $helperManifest,
        '--', '-D', 'warnings'
    ) -WorkingDirectory $projectRoot -Description 'release tooling clippy -D warnings'
}
finally {
    if (Test-Path -LiteralPath $targetDirectory) {
        & cargo clean --manifest-path $helperManifest --target-dir $targetDirectory | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Throw-ReleaseGate "failed to clean the isolated static-test target directory"
        }
    }
}

Write-Host '[release-gate] PowerShell syntax, strict JSON, production-profile allowlist, fixed parameter surfaces, 72-value registry, Rust tests, and Clippy all passed.'
