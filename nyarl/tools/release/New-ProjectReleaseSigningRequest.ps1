[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CandidateDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleaseGate.Common.psm1') -Force -DisableNameChecking

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$context = Get-RepositoryContext -ProjectRoot $projectRoot
$repositoryRoot = $context.repositoryRoot
$candidateRoot = Resolve-ExistingPath -Path $CandidateDirectory -Kind Directory
if (Test-PathWithin -Candidate $candidateRoot -Parent $repositoryRoot) {
    Throw-ReleaseGate "release candidate must remain outside the Git repository"
}
$outputPath = Assert-OutputOutsideRepository -OutputDirectory $OutputDirectory `
    -RepositoryRoot $repositoryRoot

Assert-WindowsX64Host
Assert-CleanBuildEnvironment
$currentCommit = Assert-CleanRepository -RepositoryRoot $repositoryRoot
Assert-RustToolchain -ProjectRoot $projectRoot

$statePath = Resolve-ExistingPath -Path (Join-Path $candidateRoot 'candidate-state.json') -Kind File
$stateHashPath = Resolve-ExistingPath -Path (Join-Path $candidateRoot 'candidate-state.sha256') -Kind File
$stateHashLine = [System.IO.File]::ReadAllText($stateHashPath, [System.Text.Encoding]::UTF8).Trim()
$stateHashMatch = [regex]::Match($stateHashLine, '^([0-9a-f]{64})  candidate-state\.json$', 'CultureInvariant')
if (-not $stateHashMatch.Success) {
    Throw-ReleaseGate "candidate-state.sha256 has an invalid strict format"
}
if ((Get-Sha256Hex -Path $statePath) -cne $stateHashMatch.Groups[1].Value) {
    Throw-ReleaseGate "candidate-state.json hash does not match its sidecar"
}

$state = Read-StrictJsonFile -Path $statePath
Assert-ExactProperties -Object $state -Required @(
    'schemaVersion',
    'status',
    'releaseVersion',
    'releaseSequence',
    'minimumAcceptedReleaseSequence',
    'sourceCommit',
    'sourceCommitTimestamp',
    'rustToolchain',
    'target',
    'cargoAuditVersion',
    'advisoryDatabaseCommit',
    'inputConfigSha256',
    'cargoLockSha256',
    'driverCargoLockSha256',
    'releaseToolCargoLockSha256',
    'localBuildA',
    'localBuildB',
    'protocol',
    'fixedArtifacts',
    'requiredSignedArtifacts',
    'unsignedClient',
    'completedGates'
) -Context 'candidate state'

if ((Assert-UInt64Value -Value $state.schemaVersion -Context 'candidate schemaVersion') -ne 1 -or
    $state.status -cne 'awaiting-authenticode-and-installer') {
    Throw-ReleaseGate "candidate state is not an unsigned build-gate result"
}
$releaseVersion = Assert-SemVer -Value $state.releaseVersion -Context 'candidate releaseVersion'
$releaseSequence = Assert-UInt64Value -Value $state.releaseSequence -Context 'candidate releaseSequence'
$minimumSequence = Assert-UInt64Value -Value $state.minimumAcceptedReleaseSequence `
    -Context 'candidate minimumAcceptedReleaseSequence'
if ($minimumSequence -gt $releaseSequence) {
    Throw-ReleaseGate "candidate minimum accepted sequence exceeds its release sequence"
}
$sourceCommit = Assert-LowerHex -Value $state.sourceCommit -Length 40 -Context 'candidate sourceCommit'
if ($currentCommit -cne $sourceCommit) {
    Throw-ReleaseGate "current source commit $currentCommit differs from candidate commit $sourceCommit"
}
if ($state.rustToolchain -cne (Get-ExpectedRustToolchain) -or
    $state.target -cne (Get-ExpectedTarget) -or
    $state.cargoAuditVersion -cne (Get-ExpectedCargoAuditVersion)) {
    Throw-ReleaseGate "candidate toolchain metadata differs from the fixed release gate"
}
if ((Get-CargoPackageVersion -ProjectRoot $projectRoot) -cne $releaseVersion) {
    Throw-ReleaseGate "candidate version differs from current locked Cargo metadata"
}
Assert-UInt64Value -Value $state.sourceCommitTimestamp -Context 'sourceCommitTimestamp' | Out-Null
Assert-LowerHex -Value $state.advisoryDatabaseCommit -Length 40 -Context 'advisoryDatabaseCommit' | Out-Null
Assert-LowerHex -Value $state.inputConfigSha256 -Length 64 -Context 'inputConfigSha256' | Out-Null

Assert-ExactProperties -Object $state.protocol -Required @(
    'protocolProfileId', 'limitSetId', 'releaseRootSetHash', 'limitCount', 'releaseRootCount'
) -Context 'candidate protocol summary'
$stateProfileId = Assert-LowerHex -Value $state.protocol.protocolProfileId -Length 64 `
    -Context 'protocol.protocolProfileId'
$stateLimitId = Assert-LowerHex -Value $state.protocol.limitSetId -Length 64 `
    -Context 'protocol.limitSetId'
$stateRootHash = Assert-LowerHex -Value $state.protocol.releaseRootSetHash -Length 64 `
    -Context 'protocol.releaseRootSetHash'
if ((Assert-UInt64Value -Value $state.protocol.limitCount -Context 'protocol.limitCount') -ne 72) {
    Throw-ReleaseGate "candidate LimitSetCore count must be exactly 72"
}
$rootCount = Assert-UInt64Value -Value $state.protocol.releaseRootCount -Context 'protocol.releaseRootCount'
if ($rootCount -gt 16) {
    Throw-ReleaseGate "candidate ReleaseRootSetCore count must be in 1..16"
}

$expectedGateNames = @(
    'clean-worktree',
    'windows-11-x64',
    'rust-1.96.0',
    'locked-offline-fmt-check-clippy-test',
    'locked-offline-driver',
    'local-advisory-db-no-fetch-audit',
    'two-independent-target-directories-byte-equal',
    'pinned-runtime-license-sbom-and-protocol-cores'
)
$completedGateNames = @($state.completedGates)
if ($completedGateNames.Count -ne $expectedGateNames.Count) {
    Throw-ReleaseGate "candidate completed-gate set is incomplete"
}
for ($index = 0; $index -lt $expectedGateNames.Count; $index++) {
    if ($completedGateNames[$index] -cne $expectedGateNames[$index]) {
        Throw-ReleaseGate "candidate completed-gate set differs at index $index"
    }
}

$lockChecks = @(
    [ordered]@{ path = (Join-Path $projectRoot 'Cargo.lock'); hash = $state.cargoLockSha256; name = 'Cargo.lock' },
    [ordered]@{ path = (Join-Path $projectRoot 'tests\driver\Cargo.lock'); hash = $state.driverCargoLockSha256; name = 'driver Cargo.lock' },
    [ordered]@{ path = (Join-Path $PSScriptRoot 'release-tool\Cargo.lock'); hash = $state.releaseToolCargoLockSha256; name = 'release-tool Cargo.lock' }
)
foreach ($lock in $lockChecks) {
    $expected = Assert-LowerHex -Value $lock.hash -Length 64 -Context "$($lock.name) hash"
    if ((Get-Sha256Hex -Path $lock.path) -cne $expected) {
        Throw-ReleaseGate "$($lock.name) changed after the build gate"
    }
}

Assert-ExactProperties -Object $state.localBuildA -Required @('sha256', 'size', 'targetDirectory') `
    -Context 'localBuildA'
Assert-ExactProperties -Object $state.localBuildB -Required @('sha256', 'size', 'targetDirectory') `
    -Context 'localBuildB'
$unsignedHash = Assert-LowerHex -Value $state.localBuildA.sha256 -Length 64 -Context 'localBuildA.sha256'
if ($unsignedHash -cne (Assert-LowerHex -Value $state.localBuildB.sha256 -Length 64 `
        -Context 'localBuildB.sha256')) {
    Throw-ReleaseGate "candidate local build hashes differ"
}
if ((Assert-UInt64Value -Value $state.localBuildA.size -Context 'localBuildA.size') -ne
    (Assert-UInt64Value -Value $state.localBuildB.size -Context 'localBuildB.size')) {
    Throw-ReleaseGate "candidate local build sizes differ"
}
if ($state.localBuildA.targetDirectory -cne 'independent-a' -or
    $state.localBuildB.targetDirectory -cne 'independent-b') {
    Throw-ReleaseGate "candidate local builds did not use the two registered independent target directories"
}
Assert-ExactProperties -Object $state.unsignedClient -Required @('path', 'sha256', 'size') `
    -Context 'unsignedClient'
if ((Assert-LowerHex -Value $state.unsignedClient.sha256 -Length 64 `
        -Context 'unsignedClient.sha256') -cne $unsignedHash -or
    (Assert-UInt64Value -Value $state.unsignedClient.size -Context 'unsignedClient.size') -ne
        [UInt64]$state.localBuildA.size) {
    Throw-ReleaseGate "unsigned client evidence does not match the local builds"
}

$payloadRoot = Resolve-ExistingPath -Path (Join-Path $candidateRoot 'payload') -Kind Directory
$fixedArtifacts = @($state.fixedArtifacts)
$signedPolicies = @($state.requiredSignedArtifacts)
if ($fixedArtifacts.Count -eq 0 -or $signedPolicies.Count -ne 2) {
    Throw-ReleaseGate "candidate artifact inventory is incomplete"
}

$expectedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$manifestArtifacts = [System.Collections.Generic.List[object]]::new()
$corePaths = @{}

foreach ($artifact in $fixedArtifacts) {
    Assert-ExactProperties -Object $artifact -Required @(
        'path', 'role', 'component', 'version', 'size', 'sha256', 'authenticodeCertificateSha256'
    ) -Context 'fixed artifact'
    $relative = Assert-SafeRelativePath -Path $artifact.path
    if (-not $expectedPaths.Add($relative)) {
        Throw-ReleaseGate "duplicate fixed artifact path $relative"
    }
    $role = Assert-StringValue -Value $artifact.role -Context "$relative.role" -MaximumLength 64
    $component = Assert-StringValue -Value $artifact.component -Context "$relative.component" -MaximumLength 128
    $version = Assert-StringValue -Value $artifact.version -Context "$relative.version" -MaximumLength 128
    $size = Assert-UInt64Value -Value $artifact.size -Context "$relative.size"
    $hash = Assert-LowerHex -Value $artifact.sha256 -Length 64 -Context "$relative.sha256"
    $fullPath = Resolve-ExistingPath -Path (Join-Path $payloadRoot ($relative.Replace('/', '\'))) -Kind File
    Assert-PinnedFile -Path $fullPath -ExpectedSha256 $hash -ExpectedSize $size -Context $relative | Out-Null

    $cert = $null
    if ($null -ne $artifact.authenticodeCertificateSha256) {
        $cert = Assert-LowerHex -Value $artifact.authenticodeCertificateSha256 -Length 64 `
            -Context "$relative.authenticodeCertificateSha256"
        Assert-AuthenticodeSignature -Path $fullPath -ExpectedCertificateSha256 $cert -Context $relative | Out-Null
    }
    if ($role -in @('protocol-profile-core', 'limit-set-core', 'release-root-set-core')) {
        if ($corePaths.ContainsKey($role)) {
            Throw-ReleaseGate "duplicate protocol core role $role"
        }
        $corePaths[$role] = $fullPath
    }
    $manifestArtifacts.Add([ordered]@{
            path = $relative
            role = $role
            component = $component
            version = $version
            size = $size
            sha256 = $hash
            authenticodeCertificateSha256 = $cert
        })
}

foreach ($policy in $signedPolicies) {
    Assert-ExactProperties -Object $policy -Required @('role', 'path', 'authenticodeCertificateSha256') `
        -Context 'signed artifact policy'
    $role = Assert-StringValue -Value $policy.role -Context 'signed artifact role' -MaximumLength 32
    if ($role -notin @('client', 'installer')) {
        Throw-ReleaseGate "unexpected signed artifact role $role"
    }
    $relative = Assert-SafeRelativePath -Path $policy.path
    if (-not $expectedPaths.Add($relative)) {
        Throw-ReleaseGate "duplicate signed artifact path $relative"
    }
    $cert = Assert-LowerHex -Value $policy.authenticodeCertificateSha256 -Length 64 `
        -Context "$relative.authenticodeCertificateSha256"
    $fullPath = Resolve-ExistingPath -Path (Join-Path $payloadRoot ($relative.Replace('/', '\'))) -Kind File
    Assert-AuthenticodeSignature -Path $fullPath -ExpectedCertificateSha256 $cert -Context $relative | Out-Null
    $hash = Get-Sha256Hex -Path $fullPath
    $size = [UInt64](Get-Item -LiteralPath $fullPath).Length
    if ($role -eq 'client' -and $hash -ceq $unsignedHash) {
        Throw-ReleaseGate "client bytes did not change during Authenticode signing"
    }
    if ($role -eq 'installer' -and
        -not ([System.IO.Path]::GetFileName($relative).Contains($releaseVersion, [System.StringComparison]::Ordinal))) {
        Throw-ReleaseGate "installer filename must contain release version $releaseVersion"
    }
    $manifestArtifacts.Add([ordered]@{
            path = $relative
            role = $role
            component = 'nyarl'
            version = $releaseVersion
            size = $size
            sha256 = $hash
            authenticodeCertificateSha256 = $cert
        })
}

foreach ($requiredCoreRole in @('protocol-profile-core', 'limit-set-core', 'release-root-set-core')) {
    if (-not $corePaths.ContainsKey($requiredCoreRole)) {
        Throw-ReleaseGate "candidate is missing $requiredCoreRole"
    }
}

$actualFiles = @(Get-ChildItem -LiteralPath $payloadRoot -File -Recurse -Force | ForEach-Object {
        [System.IO.Path]::GetRelativePath($payloadRoot, $_.FullName).Replace('\', '/')
    })
if ($actualFiles.Count -ne $expectedPaths.Count) {
    Throw-ReleaseGate "payload contains missing or unregistered files"
}
foreach ($path in $actualFiles) {
    if (-not $expectedPaths.Contains($path)) {
        Throw-ReleaseGate "payload contains unregistered file $path"
    }
}

$outputParent = Split-Path -Parent $outputPath
[System.IO.Directory]::CreateDirectory($outputParent) | Out-Null
$temporaryRoot = Join-Path $outputParent ("." + [System.IO.Path]::GetFileName($outputPath) + '.partial-' + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$completed = $false

try {
    $workRoot = Join-Path $temporaryRoot '.work'
    [System.IO.Directory]::CreateDirectory($workRoot) | Out-Null
    $env:RUSTUP_TOOLCHAIN = Get-ExpectedRustToolchain
    $env:CARGO_NET_OFFLINE = 'true'
    $env:CARGO_INCREMENTAL = '0'
    $helperTarget = Join-Path $workRoot 'release-tool-target'
    $releaseTool = Get-ReleaseToolPath -ReleaseToolsRoot $PSScriptRoot `
        -TargetDirectory $helperTarget -WorkingDirectory $projectRoot

    $manifestInput = [ordered]@{
        schemaVersion = 1
        releaseVersion = $releaseVersion
        releaseSequence = $releaseSequence
        minimumAcceptedReleaseSequence = $minimumSequence
        sourceCommit = $sourceCommit
        sourceCommitTimestamp = [UInt64]$state.sourceCommitTimestamp
        rustToolchain = $state.rustToolchain
        target = $state.target
        cargoLockSha256 = $state.cargoLockSha256
        driverCargoLockSha256 = $state.driverCargoLockSha256
        releaseToolCargoLockSha256 = $state.releaseToolCargoLockSha256
        advisoryDatabaseCommit = $state.advisoryDatabaseCommit
        cargoAuditVersion = $state.cargoAuditVersion
        unsignedBuildSha256 = $unsignedHash
        unsignedBuildSize = [UInt64]$state.localBuildA.size
        localBuildASha256 = $state.localBuildA.sha256
        localBuildBSha256 = $state.localBuildB.sha256
        artifacts = @($manifestArtifacts | Sort-Object path)
        protocolProfileCorePath = $corePaths['protocol-profile-core']
        limitSetCorePath = $corePaths['limit-set-core']
        releaseRootSetCorePath = $corePaths['release-root-set-core']
    }
    $manifestInputPath = Join-Path $workRoot 'manifest-input.json'
    Write-OrderedJson -Path $manifestInputPath -Value $manifestInput
    $payloadPath = Join-Path $temporaryRoot 'release-manifest.payload.cbor'
    $summaryPath = Join-Path $temporaryRoot 'release-manifest.summary.json'
    Invoke-CheckedCommand -FilePath $releaseTool -ArgumentList @(
        'create-manifest', $manifestInputPath, $payloadPath, $summaryPath
    ) -WorkingDirectory $projectRoot -Description 'create deterministic unsigned release manifest'
    $summary = Read-StrictJsonFile -Path $summaryPath
    $payloadHash = Get-Sha256Hex -Path $payloadPath
    if ($payloadHash -cne $summary.manifestPayloadSha256) {
        Throw-ReleaseGate "release tool summary does not match manifest payload hash"
    }
    if ($summary.protocolProfileId -cne $stateProfileId -or
        $summary.limitSetId -cne $stateLimitId -or
        $summary.releaseRootSetHash -cne $stateRootHash) {
        Throw-ReleaseGate "revalidated protocol core identifiers differ from the build-gate state"
    }
    Write-Utf8NoBom -Path (Join-Path $temporaryRoot 'release-manifest.payload.sha256') `
        -Text ($payloadHash + "  release-manifest.payload.cbor`n")
    $signingRequest = [ordered]@{
        schemaVersion = 1
        status = 'awaiting-offline-project-signature'
        contentType = 'application/nyarl-release-manifest+cbor'
        coseProfile = 'COSE_Sign1/EdDSA/Ed25519/embedded-payload/empty-external-aad'
        releaseVersion = $releaseVersion
        releaseSequence = $releaseSequence
        sourceCommit = $sourceCommit
        manifestPayloadSha256 = $payloadHash
        releaseRootSetHash = $summary.releaseRootSetHash
        eligibleReleaseRootPublicKeys = @($summary.releaseRootPublicKeys)
        signerInput = 'release-manifest.payload.cbor'
        privateKeyAcceptedByThisTool = $false
    }
    Write-OrderedJson -Path (Join-Path $temporaryRoot 'project-signing-request.json') `
        -Value $signingRequest
    Remove-Item -LiteralPath $workRoot -Recurse -Force
    Move-Item -LiteralPath $temporaryRoot -Destination $outputPath
    $completed = $true
    Write-Host "[release-gate] signing request created: $outputPath"
    Write-Host '[release-gate] no project release private key was read; an offline signing device must produce canonical COSE_Sign1.'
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
