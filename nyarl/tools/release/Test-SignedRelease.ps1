[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string]$ManifestPayload,
    [Parameter(Mandatory)][string]$SignedManifest,
    [Parameter(Mandatory)][string]$IndependentBuildEvidence,
    [Parameter(Mandatory)][string]$AntiRollbackEvidence,
    [Parameter(Mandatory)][string]$OutputReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleaseGate.Common.psm1') -Force -DisableNameChecking

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$context = Get-RepositoryContext -ProjectRoot $projectRoot
$repositoryRoot = $context.repositoryRoot
$payloadRoot = Resolve-ExistingPath -Path $PayloadDirectory -Kind Directory
$manifestPayloadPath = Resolve-ExistingPath -Path $ManifestPayload -Kind File
$signedManifestPath = Resolve-ExistingPath -Path $SignedManifest -Kind File
$independentEvidencePath = Resolve-ExistingPath -Path $IndependentBuildEvidence -Kind File
$antiRollbackEvidencePath = Resolve-ExistingPath -Path $AntiRollbackEvidence -Kind File
$reportPath = [System.IO.Path]::GetFullPath($OutputReport)
if (Test-Path -LiteralPath $reportPath) {
    Throw-ReleaseGate "verification report must not already exist: $reportPath"
}
if (Test-PathWithin -Candidate $reportPath -Parent $repositoryRoot) {
    Throw-ReleaseGate "verification report must be written outside the Git repository"
}

function Assert-EvidenceFiles {
    param(
        [Parameter(Mandatory)]$Files,
        [Parameter(Mandatory)][string]$EvidenceBase,
        [Parameter(Mandatory)][string]$Context
    )

    $entries = @($Files)
    if ($entries.Count -eq 0) {
        Throw-ReleaseGate "$Context must reference at least one pinned report"
    }
    $paths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $entries) {
        Assert-ExactProperties -Object $entry -Required @('path', 'sha256', 'size') -Context "$Context entry"
        $relative = Assert-SafeRelativePath -Path $entry.path
        if (-not $paths.Add($relative)) {
            Throw-ReleaseGate "$Context contains duplicate report path $relative"
        }
        $hash = Assert-LowerHex -Value $entry.sha256 -Length 64 -Context "$Context.$relative.sha256"
        $size = Assert-UInt64Value -Value $entry.size -Context "$Context.$relative.size"
        $path = Join-Path $EvidenceBase ($relative.Replace('/', '\'))
        Assert-PinnedFile -Path $path -ExpectedSha256 $hash -ExpectedSize $size `
            -Context "$Context report $relative" | Out-Null
    }
}

Assert-WindowsX64Host
Assert-CleanBuildEnvironment
$sourceCommit = Assert-CleanRepository -RepositoryRoot $repositoryRoot
Assert-RustToolchain -ProjectRoot $projectRoot
$env:RUSTUP_TOOLCHAIN = Get-ExpectedRustToolchain
$env:CARGO_NET_OFFLINE = 'true'
$env:CARGO_INCREMENTAL = '0'
$env:HTTP_PROXY = 'http://127.0.0.1:9'
$env:HTTPS_PROXY = 'http://127.0.0.1:9'
$env:ALL_PROXY = 'http://127.0.0.1:9'
$env:NO_PROXY = '127.0.0.1,localhost,::1'

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('nyarl-release-verify-' + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
try {
    $helperTarget = Join-Path $temporaryRoot 'release-tool-target'
    $releaseTool = Get-ReleaseToolPath -ReleaseToolsRoot $PSScriptRoot `
        -TargetDirectory $helperTarget -WorkingDirectory $projectRoot
    $summaryPath = Join-Path $temporaryRoot 'verified-manifest-summary.json'
    Invoke-CheckedCommand -FilePath $releaseTool -ArgumentList @(
        'verify-cose', $signedManifestPath, $manifestPayloadPath, $summaryPath
    ) -WorkingDirectory $projectRoot -Description 'verify canonical project COSE release signature'
    $summary = Read-StrictJsonFile -Path $summaryPath

    if ($summary.projectSignatureValid -ne $true -or $null -eq $summary.projectSigningKid) {
        Throw-ReleaseGate "project release signature evidence is absent"
    }
    $manifestHash = Assert-LowerHex -Value $summary.manifestPayloadSha256 -Length 64 `
        -Context 'manifestPayloadSha256'
    if ((Get-Sha256Hex -Path $manifestPayloadPath) -cne $manifestHash) {
        Throw-ReleaseGate "reviewed manifest payload hash changed"
    }
    $releaseVersion = Assert-SemVer -Value $summary.releaseVersion -Context 'signed releaseVersion'
    $releaseSequence = Assert-UInt64Value -Value $summary.releaseSequence -Context 'signed releaseSequence'
    $minimumSequence = Assert-UInt64Value -Value $summary.minimumAcceptedReleaseSequence `
        -Context 'signed minimumAcceptedReleaseSequence'
    if ($minimumSequence -gt $releaseSequence) {
        Throw-ReleaseGate "signed minimum accepted sequence exceeds release sequence"
    }
    if ($summary.sourceCommit -cne $sourceCommit) {
        Throw-ReleaseGate "signed source commit differs from the clean checked-out source"
    }
    if ($summary.rustToolchain -cne (Get-ExpectedRustToolchain) -or
        $summary.target -cne (Get-ExpectedTarget) -or
        $summary.cargoAuditVersion -cne (Get-ExpectedCargoAuditVersion)) {
        Throw-ReleaseGate "signed toolchain metadata differs from the fixed release gate"
    }
    $approvedProfiles = Read-StrictJsonFile -Path (Join-Path $PSScriptRoot 'approved-production-profiles.json')
    Assert-ExactProperties -Object $approvedProfiles -Required @('schemaVersion', 'protocolProfileIds') `
        -Context 'approved production profiles'
    $approvedIds = @($approvedProfiles.protocolProfileIds)
    foreach ($approvedId in $approvedIds) {
        Assert-LowerHex -Value $approvedId -Length 64 -Context 'approved protocol profile ID' | Out-Null
    }
    if ((Assert-UInt64Value -Value $approvedProfiles.schemaVersion `
            -Context 'approved production profiles schemaVersion') -ne 1 -or
        -not ($approvedIds -ccontains $summary.protocolProfileId)) {
        Throw-ReleaseGate "signed ProtocolProfileCore is not in the reviewed production allowlist"
    }

    $manifestPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($artifact in @($summary.artifacts)) {
        Assert-ExactProperties -Object $artifact -Required @(
            'path', 'role', 'component', 'version', 'size', 'sha256', 'authenticodeCertificateSha256'
        ) -Context 'signed manifest artifact'
        $relative = Assert-SafeRelativePath -Path $artifact.path
        if (-not $manifestPaths.Add($relative)) {
            Throw-ReleaseGate "signed manifest contains duplicate artifact path $relative"
        }
        $size = Assert-UInt64Value -Value $artifact.size -Context "$relative.size"
        $hash = Assert-LowerHex -Value $artifact.sha256 -Length 64 -Context "$relative.sha256"
        $artifactPath = Join-Path $payloadRoot ($relative.Replace('/', '\'))
        Assert-PinnedFile -Path $artifactPath -ExpectedSha256 $hash -ExpectedSize $size `
            -Context "release artifact $relative" | Out-Null
        if ($artifact.version -cne $releaseVersion -and $artifact.component -ceq 'nyarl') {
            Throw-ReleaseGate "Nyarl artifact $relative has version '$($artifact.version)' instead of $releaseVersion"
        }
        if ($null -ne $artifact.authenticodeCertificateSha256) {
            $certificate = Assert-LowerHex -Value $artifact.authenticodeCertificateSha256 `
                -Length 64 -Context "$relative.authenticodeCertificateSha256"
            Assert-AuthenticodeSignature -Path $artifactPath `
                -ExpectedCertificateSha256 $certificate -Context $relative | Out-Null
        }
        elseif ($artifact.role -in @('client', 'installer')) {
            Throw-ReleaseGate "$relative is missing mandatory Authenticode signer evidence"
        }
    }
    $actualFiles = @(Get-ChildItem -LiteralPath $payloadRoot -File -Recurse -Force | ForEach-Object {
            [System.IO.Path]::GetRelativePath($payloadRoot, $_.FullName).Replace('\', '/')
        })
    if ($actualFiles.Count -ne $manifestPaths.Count) {
        Throw-ReleaseGate "release payload file count differs from the signed manifest"
    }
    foreach ($path in $actualFiles) {
        if (-not $manifestPaths.Contains($path)) {
            Throw-ReleaseGate "release payload contains unsigned file $path"
        }
    }

    $independent = Read-StrictJsonFile -Path $independentEvidencePath
    Assert-ExactProperties -Object $independent -Required @(
        'schemaVersion',
        'status',
        'releaseVersion',
        'sourceCommit',
        'rustToolchain',
        'target',
        'unsignedBinarySha256',
        'builders'
    ) -Context 'independent build evidence'
    if ((Assert-UInt64Value -Value $independent.schemaVersion -Context 'independent schemaVersion') -ne 1 -or
        $independent.status -cne 'passed' -or
        $independent.releaseVersion -cne $releaseVersion -or
        $independent.sourceCommit -cne $sourceCommit -or
        $independent.rustToolchain -cne (Get-ExpectedRustToolchain) -or
        $independent.target -cne (Get-ExpectedTarget)) {
        Throw-ReleaseGate "independent build evidence is missing, failed, or bound to another release"
    }
    $unsignedHash = Assert-LowerHex -Value $summary.unsignedBuildSha256 -Length 64 `
        -Context 'signed unsignedBuildSha256'
    $unsignedSize = Assert-UInt64Value -Value $summary.unsignedBuildSize -Context 'signed unsignedBuildSize'
    if ((Assert-LowerHex -Value $independent.unsignedBinarySha256 -Length 64 `
            -Context 'independent unsignedBinarySha256') -cne $unsignedHash) {
        Throw-ReleaseGate "independent build evidence has a different unsigned binary hash"
    }
    $builders = @($independent.builders)
    if ($builders.Count -lt 2) {
        Throw-ReleaseGate "at least two independent build-process reports are required"
    }
    $builderIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $environmentIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $processIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $independenceClasses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $independentEvidenceBase = Split-Path -Parent $independentEvidencePath
    foreach ($builder in $builders) {
        Assert-ExactProperties -Object $builder -Required @(
            'builderId',
            'independenceClass',
            'environmentFingerprintSha256',
            'processFingerprintSha256',
            'binarySha256',
            'binarySize',
            'reports'
        ) -Context 'builder evidence'
        $builderId = Assert-StringValue -Value $builder.builderId -Context 'builderId' -MaximumLength 128
        if (-not $builderIds.Add($builderId)) {
            Throw-ReleaseGate "duplicate builderId $builderId"
        }
        $class = Assert-StringValue -Value $builder.independenceClass `
            -Context "$builderId.independenceClass" -MaximumLength 64
        if ($class -notin @('primary-gate', 'independent-rebuild')) {
            Throw-ReleaseGate "builder $builderId uses an unknown independence class"
        }
        $independenceClasses.Add($class) | Out-Null
        $environment = Assert-LowerHex -Value $builder.environmentFingerprintSha256 -Length 64 `
            -Context "$builderId.environmentFingerprintSha256"
        $process = Assert-LowerHex -Value $builder.processFingerprintSha256 -Length 64 `
            -Context "$builderId.processFingerprintSha256"
        if ($environment -match '^0+$' -or $process -match '^0+$') {
            Throw-ReleaseGate "builder $builderId uses an all-zero environment/process fingerprint"
        }
        $environmentIds.Add($environment) | Out-Null
        $processIds.Add($process) | Out-Null
        if ((Assert-LowerHex -Value $builder.binarySha256 -Length 64 `
                -Context "$builderId.binarySha256") -cne $unsignedHash) {
            Throw-ReleaseGate "builder $builderId did not reproduce the unsigned binary"
        }
        if ((Assert-UInt64Value -Value $builder.binarySize -Context "$builderId.binarySize") -ne $unsignedSize) {
            Throw-ReleaseGate "builder $builderId reported a different unsigned binary size"
        }
        Assert-EvidenceFiles -Files $builder.reports -EvidenceBase $independentEvidenceBase `
            -Context "$builderId.reports"
    }
    if (-not $independenceClasses.Contains('primary-gate') -or
        -not $independenceClasses.Contains('independent-rebuild') -or
        $environmentIds.Count -lt 2 -or $processIds.Count -lt 2) {
        Throw-ReleaseGate "build evidence does not prove a distinct independent rebuild process"
    }

    $antiRollback = Read-StrictJsonFile -Path $antiRollbackEvidencePath
    Assert-ExactProperties -Object $antiRollback -Required @(
        'schemaVersion',
        'status',
        'releaseVersion',
        'releaseSequence',
        'minimumAcceptedReleaseSequence',
        'manifestPayloadSha256',
        'platform',
        'physicalTpm2',
        'nvExtendCandidateSpecific',
        'policyNvVerified',
        'secureBootVerified',
        'bitLockerGateVerified',
        'oldSnapshotRejected',
        'sameGenerationAlternateCandidateRejected',
        'powerLossMatrixPassed',
        'versionFloorBefore',
        'versionFloorAfter',
        'tpmNvName',
        'policyNvDigest',
        'anchorBefore',
        'candidateDigest',
        'anchorAfter',
        'reports'
    ) -Context 'anti-rollback evidence'
    $evidenceReleaseSequence = Assert-UInt64Value -Value $antiRollback.releaseSequence `
        -Context 'anti-rollback releaseSequence'
    $evidenceMinimumSequence = Assert-UInt64Value -Value $antiRollback.minimumAcceptedReleaseSequence `
        -Context 'anti-rollback minimumAcceptedReleaseSequence'
    if ((Assert-UInt64Value -Value $antiRollback.schemaVersion -Context 'anti-rollback schemaVersion') -ne 1 -or
        $antiRollback.status -cne 'passed' -or
        $antiRollback.releaseVersion -cne $releaseVersion -or
        $evidenceReleaseSequence -ne $releaseSequence -or
        $evidenceMinimumSequence -ne $minimumSequence -or
        $antiRollback.manifestPayloadSha256 -cne $manifestHash -or
        $antiRollback.platform -cne 'windows-11-x64-physical-tpm2') {
        Throw-ReleaseGate "anti-rollback evidence is missing, failed, or bound to another release"
    }
    foreach ($requiredTrue in @(
            'physicalTpm2',
            'nvExtendCandidateSpecific',
            'policyNvVerified',
            'secureBootVerified',
            'bitLockerGateVerified',
            'oldSnapshotRejected',
            'sameGenerationAlternateCandidateRejected',
            'powerLossMatrixPassed'
        )) {
        if ($antiRollback.$requiredTrue -isnot [bool] -or $antiRollback.$requiredTrue -ne $true) {
            Throw-ReleaseGate "anti-rollback evidence requires $requiredTrue=true"
        }
    }
    $floorBefore = Assert-UInt64Value -Value $antiRollback.versionFloorBefore `
        -Context 'versionFloorBefore' -AllowZero
    $floorAfter = Assert-UInt64Value -Value $antiRollback.versionFloorAfter `
        -Context 'versionFloorAfter'
    if ($floorBefore -gt $floorAfter -or $floorAfter -ne $releaseSequence) {
        Throw-ReleaseGate "version floor evidence does not advance or retain the signed release sequence"
    }
    $tpmNvName = Assert-LowerHex -Value $antiRollback.tpmNvName -Length 68 -Context 'tpmNvName'
    $policyNvDigest = Assert-LowerHex -Value $antiRollback.policyNvDigest -Length 64 -Context 'policyNvDigest'
    $anchorBefore = Assert-LowerHex -Value $antiRollback.anchorBefore -Length 64 -Context 'anchorBefore'
    $candidateDigest = Assert-LowerHex -Value $antiRollback.candidateDigest -Length 64 -Context 'candidateDigest'
    $anchorAfter = Assert-LowerHex -Value $antiRollback.anchorAfter -Length 64 -Context 'anchorAfter'
    if (-not $tpmNvName.StartsWith('000b', [System.StringComparison]::Ordinal) -or
        $tpmNvName.Substring(4) -match '^0+$' -or
        $policyNvDigest -match '^0+$' -or
        $candidateDigest -match '^0+$' -or
        $anchorAfter -match '^0+$' -or
        $anchorAfter -ceq $anchorBefore) {
        Throw-ReleaseGate "TPM Name, PolicyNV digest, candidate digest, and advanced anchor evidence are invalid"
    }
    Assert-EvidenceFiles -Files $antiRollback.reports `
        -EvidenceBase (Split-Path -Parent $antiRollbackEvidencePath) -Context 'antiRollback.reports'

    $report = [ordered]@{
        schemaVersion = 1
        status = 'passed'
        releaseVersion = $releaseVersion
        releaseSequence = $releaseSequence
        sourceCommit = $sourceCommit
        manifestPayloadSha256 = $manifestHash
        signedManifestSha256 = Get-Sha256Hex -Path $signedManifestPath
        projectSigningKid = $summary.projectSigningKid
        artifactCount = $manifestPaths.Count
        independentBuilderCount = $builders.Count
        independentEnvironmentCount = $environmentIds.Count
        antiRollbackPlatform = $antiRollback.platform
        verifiedGates = @(
            'project-cose-signature',
            'artifact-hashes-and-exact-file-set',
            'authenticode-signer-pins',
            'release-version-and-version-floor',
            'independent-rebuild-evidence',
            'physical-tpm-candidate-specific-anti-rollback-evidence'
        )
    }
    [System.IO.Directory]::CreateDirectory((Split-Path -Parent $reportPath)) | Out-Null
    Write-OrderedJson -Path $reportPath -Value $report
    Write-Host "[release-gate] signed release verification passed: $reportPath"
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        $resolvedTemporary = [System.IO.Path]::GetFullPath($temporaryRoot)
        $tempParent = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
        if (-not (Test-PathWithin -Candidate $resolvedTemporary -Parent $tempParent)) {
            Throw-ReleaseGate "refusing to remove unexpected verification path $resolvedTemporary"
        }
        Remove-Item -LiteralPath $resolvedTemporary -Recurse -Force
    }
}
