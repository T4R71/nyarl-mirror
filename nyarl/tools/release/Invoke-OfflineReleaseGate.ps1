[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputsFile,
    [Parameter(Mandatory)][string]$OutputDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleaseGate.Common.psm1') -Force -DisableNameChecking

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$context = Get-RepositoryContext -ProjectRoot $projectRoot
$repositoryRoot = $context.repositoryRoot
$inputPath = Resolve-ExistingPath -Path $InputsFile -Kind File
$inputBase = Split-Path -Parent $inputPath
$outputPath = Assert-OutputOutsideRepository -OutputDirectory $OutputDirectory -RepositoryRoot $repositoryRoot

function Read-FileInput {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$Context,
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)][string]$Component,
        [Parameter(Mandatory)][string]$Version,
        [switch]$AllowAuthenticode
    )

    Assert-ExactProperties -Object $Value -Required @('source', 'destination', 'sha256', 'size') `
        -Optional @('authenticodeCertificateSha256') -Context $Context
    $sourceText = Assert-StringValue -Value $Value.source -Context "$Context.source" -MaximumLength 1024
    $destination = Assert-SafeRelativePath -Path (
        Assert-StringValue -Value $Value.destination -Context "$Context.destination" -MaximumLength 240
    )
    $sha256 = Assert-LowerHex -Value $Value.sha256 -Length 64 -Context "$Context.sha256"
    $size = Assert-UInt64Value -Value $Value.size -Context "$Context.size"
    $source = if ([System.IO.Path]::IsPathFullyQualified($sourceText)) {
        $sourceText
    }
    else {
        Join-Path $inputBase $sourceText
    }
    $source = Assert-PinnedFile -Path $source -ExpectedSha256 $sha256 -ExpectedSize $size -Context $Context

    $authenticodeCertificateSha256 = $null
    if ($Value.PSObject.Properties.Name -ccontains 'authenticodeCertificateSha256') {
        if (-not $AllowAuthenticode) {
            Throw-ReleaseGate "$Context is not allowed to carry an Authenticode policy"
        }
        if ($null -ne $Value.authenticodeCertificateSha256) {
            $authenticodeCertificateSha256 = Assert-LowerHex `
                -Value $Value.authenticodeCertificateSha256 -Length 64 `
                -Context "$Context.authenticodeCertificateSha256"
            Assert-AuthenticodeSignature -Path $source `
                -ExpectedCertificateSha256 $authenticodeCertificateSha256 -Context $Context | Out-Null
        }
    }

    return [ordered]@{
        source = $source
        path = $destination
        role = $Role
        component = $Component
        version = $Version
        size = $size
        sha256 = $sha256
        authenticodeCertificateSha256 = $authenticodeCertificateSha256
    }
}

function Copy-FixedArtifact {
    param(
        [Parameter(Mandatory)]$Artifact,
        [Parameter(Mandatory)][string]$PayloadRoot
    )

    $destination = Join-Path $PayloadRoot ($Artifact.path.Replace('/', '\'))
    $parent = Split-Path -Parent $destination
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    Copy-Item -LiteralPath $Artifact.source -Destination $destination -ErrorAction Stop
    Assert-PinnedFile -Path $destination -ExpectedSha256 $Artifact.sha256 `
        -ExpectedSize $Artifact.size -Context "staged $($Artifact.path)" | Out-Null
}

Assert-WindowsX64Host
Assert-CleanBuildEnvironment
$sourceCommit = Assert-CleanRepository -RepositoryRoot $repositoryRoot
foreach ($trackedFile in @(
        [ordered]@{ path = (Join-Path $projectRoot 'Cargo.toml'); name = 'root Cargo manifest' },
        [ordered]@{ path = (Join-Path $projectRoot 'Cargo.lock'); name = 'root Cargo.lock' },
        [ordered]@{ path = (Join-Path $projectRoot 'tests\driver\Cargo.toml'); name = 'driver Cargo manifest' },
        [ordered]@{ path = (Join-Path $projectRoot 'tests\driver\Cargo.lock'); name = 'driver Cargo.lock' },
        [ordered]@{ path = (Join-Path $projectRoot 'rust-toolchain.toml'); name = 'Rust toolchain pin' },
        [ordered]@{ path = (Join-Path $projectRoot '.cargo\config.toml'); name = 'Windows target configuration' },
        [ordered]@{ path = (Join-Path $repositoryRoot '.plan\20260728-private-secure-communication-product-plan.md'); name = 'frozen product plan' },
        [ordered]@{ path = (Join-Path $repositoryRoot '.plan\20260728-private-secure-communication-protocol-spec.md'); name = 'frozen protocol specification' },
        [ordered]@{ path = (Join-Path $repositoryRoot '.plan\20260728-private-secure-communication-threat-model.md'); name = 'frozen threat model' },
        [ordered]@{ path = (Join-Path $PSScriptRoot 'release-tool\Cargo.lock'); name = 'release-tool Cargo.lock' },
        [ordered]@{ path = (Join-Path $PSScriptRoot 'approved-production-profiles.json'); name = 'production Profile allowlist' }
    )) {
    Assert-GitTrackedFile -RepositoryRoot $repositoryRoot -Path $trackedFile.path -Context $trackedFile.name
}
foreach ($releaseToolingFile in Get-ChildItem -LiteralPath $PSScriptRoot -File -Recurse) {
    Assert-GitTrackedFile -RepositoryRoot $repositoryRoot -Path $releaseToolingFile.FullName `
        -Context "release tooling file $($releaseToolingFile.Name)"
}
$vendorRoot = Resolve-ExistingPath -Path (Join-Path $projectRoot 'vendor') -Kind Directory
$vendorFiles = @(Get-ChildItem -LiteralPath $vendorRoot -File -Recurse)
if ($vendorFiles.Count -eq 0) {
    Throw-ReleaseGate "vendored patch directory is empty"
}
foreach ($vendorFile in $vendorFiles) {
    Assert-GitTrackedFile -RepositoryRoot $repositoryRoot -Path $vendorFile.FullName `
        -Context "vendored source $([System.IO.Path]::GetRelativePath($vendorRoot, $vendorFile.FullName))"
}
Assert-RustToolchain -ProjectRoot $projectRoot
Assert-CargoAudit -ProjectRoot $projectRoot
Assert-NoFirstPartyRustLintExemptions -ProjectRoot $projectRoot -ReleaseToolsRoot $PSScriptRoot

$inputs = Read-StrictJsonFile -Path $inputPath
Assert-ExactProperties -Object $inputs -Required @(
    'schemaVersion',
    'releaseVersion',
    'releaseSequence',
    'minimumAcceptedReleaseSequence',
    'advisoryDatabase',
    'projectAuthenticodeCertificateSha256',
    'protocolProfileCore',
    'limitSetCore',
    'releaseRootSetCore',
    'tor',
    'lyrebird',
    'licenses',
    'sbom',
    'requiredSignedArtifacts'
) -Context 'release inputs'

$schemaVersion = Assert-UInt64Value -Value $inputs.schemaVersion -Context 'schemaVersion'
if ($schemaVersion -ne 1) {
    Throw-ReleaseGate "release input schemaVersion must be 1"
}
$releaseVersion = Assert-SemVer -Value $inputs.releaseVersion -Context 'releaseVersion'
$releaseSequence = Assert-UInt64Value -Value $inputs.releaseSequence -Context 'releaseSequence'
$minimumSequence = Assert-UInt64Value -Value $inputs.minimumAcceptedReleaseSequence `
    -Context 'minimumAcceptedReleaseSequence'
if ($minimumSequence -gt $releaseSequence) {
    Throw-ReleaseGate "minimumAcceptedReleaseSequence cannot exceed releaseSequence"
}
$cargoVersion = Get-CargoPackageVersion -ProjectRoot $projectRoot
if ($cargoVersion -cne $releaseVersion) {
    Throw-ReleaseGate "releaseVersion $releaseVersion does not match Cargo package version $cargoVersion"
}
$projectCertificate = Assert-LowerHex -Value $inputs.projectAuthenticodeCertificateSha256 `
    -Length 64 -Context 'projectAuthenticodeCertificateSha256'

Assert-ExactProperties -Object $inputs.advisoryDatabase -Required @('path', 'commit') `
    -Context 'advisoryDatabase'
$advisoryPathText = Assert-StringValue -Value $inputs.advisoryDatabase.path `
    -Context 'advisoryDatabase.path' -MaximumLength 1024
$advisoryPath = if ([System.IO.Path]::IsPathFullyQualified($advisoryPathText)) {
    $advisoryPathText
}
else {
    Join-Path $inputBase $advisoryPathText
}
$advisoryCommit = Assert-LowerHex -Value $inputs.advisoryDatabase.commit -Length 40 `
    -Context 'advisoryDatabase.commit'
$advisoryPath = Assert-AdvisoryDatabase -Path $advisoryPath -ExpectedCommit $advisoryCommit

$artifacts = [System.Collections.Generic.List[object]]::new()

$profile = Read-FileInput -Value $inputs.protocolProfileCore -Context 'protocolProfileCore' `
    -Role 'protocol-profile-core' -Component 'nyarl' -Version $releaseVersion
$limits = Read-FileInput -Value $inputs.limitSetCore -Context 'limitSetCore' `
    -Role 'limit-set-core' -Component 'nyarl' -Version $releaseVersion
$roots = Read-FileInput -Value $inputs.releaseRootSetCore -Context 'releaseRootSetCore' `
    -Role 'release-root-set-core' -Component 'nyarl' -Version $releaseVersion
if ($profile.path -cne 'metadata/protocol-profile-core.bin' -or
    $limits.path -cne 'metadata/limit-set-core.bin' -or
    $roots.path -cne 'metadata/release-root-set-core.bin') {
    Throw-ReleaseGate "the three protocol core destinations are fixed under metadata/*.bin"
}
$artifacts.Add($profile)
$artifacts.Add($limits)
$artifacts.Add($roots)

foreach ($componentName in @('tor', 'lyrebird')) {
    $component = $inputs.$componentName
    Assert-ExactProperties -Object $component -Required @('version', 'files') -Context $componentName
    $componentVersion = Assert-StringValue -Value $component.version -Context "$componentName.version" `
        -MaximumLength 128
    $files = @($component.files)
    if ($files.Count -eq 0) {
        Throw-ReleaseGate "$componentName.files must contain at least one pinned file"
    }
    for ($index = 0; $index -lt $files.Count; $index++) {
        $artifact = Read-FileInput -Value $files[$index] -Context "$componentName.files[$index]" `
            -Role 'runtime' -Component $componentName -Version $componentVersion -AllowAuthenticode
        if (-not $artifact.path.StartsWith("runtime/$componentName/", [System.StringComparison]::Ordinal)) {
            Throw-ReleaseGate "$componentName file destinations must be below runtime/$componentName/"
        }
        $artifacts.Add($artifact)
    }
}

$licenseInputs = @($inputs.licenses)
if ($licenseInputs.Count -lt 4) {
    Throw-ReleaseGate "licenses must include explicit nyarl, rust-dependencies, tor, and lyrebird entries"
}
$licenseComponents = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
for ($index = 0; $index -lt $licenseInputs.Count; $index++) {
    $licenseInput = $licenseInputs[$index]
    Assert-ExactProperties -Object $licenseInput `
        -Required @('component', 'version', 'source', 'destination', 'sha256', 'size') `
        -Context "licenses[$index]"
    $component = Assert-StringValue -Value $licenseInput.component `
        -Context "licenses[$index].component" -MaximumLength 128
    $licenseVersion = Assert-StringValue -Value $licenseInput.version `
        -Context "licenses[$index].version" -MaximumLength 128
    $licenseComponents.Add($component) | Out-Null
    $licenseFileInput = [pscustomobject][ordered]@{
        source = $licenseInput.source
        destination = $licenseInput.destination
        sha256 = $licenseInput.sha256
        size = $licenseInput.size
    }
    $artifact = Read-FileInput -Value $licenseFileInput -Context "licenses[$index]" `
        -Role 'license' -Component $component -Version $licenseVersion
    if (-not $artifact.path.StartsWith('licenses/', [System.StringComparison]::Ordinal)) {
        Throw-ReleaseGate "license destinations must be below licenses/"
    }
    $artifacts.Add($artifact)
}
foreach ($requiredLicenseComponent in @('nyarl', 'rust-dependencies', 'tor', 'lyrebird')) {
    if (-not $licenseComponents.Contains($requiredLicenseComponent)) {
        Throw-ReleaseGate "licenses is missing component '$requiredLicenseComponent'"
    }
}

$sbom = Read-FileInput -Value $inputs.sbom -Context 'sbom' -Role 'sbom' `
    -Component 'nyarl' -Version $releaseVersion
if ($sbom.path -cne 'sbom/nyarl.cdx.json') {
    Throw-ReleaseGate "SBOM destination must be sbom/nyarl.cdx.json"
}
Assert-CycloneDxSbom -Path $sbom.source
$artifacts.Add($sbom)

$signedPolicy = @($inputs.requiredSignedArtifacts)
if ($signedPolicy.Count -ne 2) {
    Throw-ReleaseGate "requiredSignedArtifacts must contain exactly client and installer policies"
}
$normalizedPolicy = [System.Collections.Generic.List[object]]::new()
foreach ($policy in $signedPolicy) {
    Assert-ExactProperties -Object $policy `
        -Required @('role', 'path', 'authenticodeCertificateSha256') `
        -Context 'requiredSignedArtifacts entry'
    $role = Assert-StringValue -Value $policy.role -Context 'requiredSignedArtifacts.role' -MaximumLength 32
    if ($role -notin @('client', 'installer')) {
        Throw-ReleaseGate "requiredSignedArtifacts role must be client or installer"
    }
    $path = Assert-SafeRelativePath -Path (
        Assert-StringValue -Value $policy.path -Context "requiredSignedArtifacts.$role.path" -MaximumLength 240
    )
    $certificate = Assert-LowerHex -Value $policy.authenticodeCertificateSha256 -Length 64 `
        -Context "requiredSignedArtifacts.$role.authenticodeCertificateSha256"
    if ($certificate -cne $projectCertificate) {
        Throw-ReleaseGate "$role must use the pinned project Authenticode certificate"
    }
    if ($role -eq 'client' -and -not $path.EndsWith('/nyarl.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
        Throw-ReleaseGate "client artifact path must end with /nyarl.exe"
    }
    if ($role -eq 'installer' -and
        -not ($path.EndsWith('.msi', [System.StringComparison]::OrdinalIgnoreCase) -or
            $path.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase))) {
        Throw-ReleaseGate "installer artifact must be an .msi or .exe"
    }
    if ($role -eq 'installer' -and
        -not ([System.IO.Path]::GetFileName($path).Contains($releaseVersion, [System.StringComparison]::Ordinal))) {
        Throw-ReleaseGate "installer filename must contain release version $releaseVersion"
    }
    $normalizedPolicy.Add([ordered]@{
            role = $role
            path = $path
            authenticodeCertificateSha256 = $certificate
        })
}
foreach ($requiredRole in @('client', 'installer')) {
    if (@($normalizedPolicy | Where-Object role -CEQ $requiredRole).Count -ne 1) {
        Throw-ReleaseGate "requiredSignedArtifacts must contain one $requiredRole policy"
    }
}

$allPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($artifact in $artifacts) {
    if (-not $allPaths.Add($artifact.path)) {
        Throw-ReleaseGate "duplicate artifact destination: $($artifact.path)"
    }
}
foreach ($policy in $normalizedPolicy) {
    if (-not $allPaths.Add($policy.path)) {
        Throw-ReleaseGate "signed artifact path collides with a fixed input: $($policy.path)"
    }
}

$outputParent = Split-Path -Parent $outputPath
[System.IO.Directory]::CreateDirectory($outputParent) | Out-Null
$temporaryRoot = Join-Path $outputParent ("." + [System.IO.Path]::GetFileName($outputPath) + '.partial-' + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$completed = $false

try {
    $payloadRoot = Join-Path $temporaryRoot 'payload'
    $workRoot = Join-Path $temporaryRoot '.work'
    [System.IO.Directory]::CreateDirectory($payloadRoot) | Out-Null
    [System.IO.Directory]::CreateDirectory($workRoot) | Out-Null

    $env:RUSTUP_TOOLCHAIN = Get-ExpectedRustToolchain
    $env:CARGO_NET_OFFLINE = 'true'
    $env:CARGO_INCREMENTAL = '0'
    $env:SOURCE_DATE_EPOCH = Invoke-CapturedCommand -FilePath 'git' `
        -ArgumentList @('show', '-s', '--format=%ct', 'HEAD') -WorkingDirectory $repositoryRoot `
        -Description 'read deterministic source timestamp'
    $env:TZ = 'UTC'
    $env:HTTP_PROXY = 'http://127.0.0.1:9'
    $env:HTTPS_PROXY = 'http://127.0.0.1:9'
    $env:ALL_PROXY = 'http://127.0.0.1:9'
    $env:NO_PROXY = '127.0.0.1,localhost,::1'
    Remove-Item Env:\NYARL_DRIVER_GROUPS -ErrorAction SilentlyContinue
    Remove-Item Env:\NYARL_KEEP_DRIVER_TMP -ErrorAction SilentlyContinue

    $target = Get-ExpectedTarget
    $validationTarget = Join-Path $workRoot 'validation-target'
    $driverTarget = Join-Path $workRoot 'driver-target'
    $helperTarget = Join-Path $workRoot 'release-tool-target'
    $buildA = Join-Path $workRoot 'target-a'
    $buildB = Join-Path $workRoot 'target-b'
    $driverManifest = Join-Path $projectRoot 'tests\driver\Cargo.toml'
    $helperManifest = Join-Path $PSScriptRoot 'release-tool\Cargo.toml'

    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @('fmt', '--all', '--', '--check') `
        -WorkingDirectory $projectRoot -Description 'cargo fmt --check for Nyarl'
    Invoke-CheckedCommand -FilePath 'cargo' `
        -ArgumentList @('fmt', '--all', '--manifest-path', $driverManifest, '--', '--check') `
        -WorkingDirectory $projectRoot -Description 'cargo fmt --check for the driver'
    Invoke-CheckedCommand -FilePath 'cargo' `
        -ArgumentList @('fmt', '--all', '--manifest-path', $helperManifest, '--', '--check') `
        -WorkingDirectory $projectRoot -Description 'cargo fmt --check for release tooling'

    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'check', '--all-targets', '--offline', '--locked', '--target', $target,
        '--target-dir', $validationTarget
    ) -WorkingDirectory $projectRoot -Description 'offline cargo check for Nyarl'
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'clippy', '--all-targets', '--offline', '--locked', '--target', $target,
        '--target-dir', $validationTarget, '--', '-D', 'warnings'
    ) -WorkingDirectory $projectRoot -Description 'offline clippy -D warnings for Nyarl'
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'test', '--all-targets', '--offline', '--locked', '--target', $target,
        '--target-dir', $validationTarget
    ) -WorkingDirectory $projectRoot -Description 'offline cargo test for Nyarl'

    foreach ($standalone in @(
            [ordered]@{ name = 'driver'; manifest = $driverManifest; target = $driverTarget },
            [ordered]@{ name = 'release tooling'; manifest = $helperManifest; target = $helperTarget }
        )) {
        Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
            'check', '--all-targets', '--offline', '--locked', '--target', $target,
            '--target-dir', $standalone.target, '--manifest-path', $standalone.manifest
        ) -WorkingDirectory $projectRoot -Description "offline cargo check for $($standalone.name)"
        Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
            'clippy', '--all-targets', '--offline', '--locked', '--target', $target,
            '--target-dir', $standalone.target, '--manifest-path', $standalone.manifest,
            '--', '-D', 'warnings'
        ) -WorkingDirectory $projectRoot -Description "offline clippy -D warnings for $($standalone.name)"
        Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
            'test', '--all-targets', '--offline', '--locked', '--target', $target,
            '--target-dir', $standalone.target, '--manifest-path', $standalone.manifest
        ) -WorkingDirectory $projectRoot -Description "offline cargo test for $($standalone.name)"
    }

    foreach ($lockFile in @(
            (Join-Path $projectRoot 'Cargo.lock'),
            (Join-Path $projectRoot 'tests\driver\Cargo.lock'),
            (Join-Path $PSScriptRoot 'release-tool\Cargo.lock')
        )) {
        Resolve-ExistingPath -Path $lockFile -Kind File | Out-Null
        Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
            'audit', '--db', $advisoryPath, '--no-fetch', '--file', $lockFile,
            '--deny', 'warnings'
        ) -WorkingDirectory $projectRoot -Description "offline cargo audit for $lockFile"
    }

    $coreSummaryPath = Join-Path $workRoot 'core-summary.json'
    $releaseTool = Get-ReleaseToolPath -ReleaseToolsRoot $PSScriptRoot `
        -TargetDirectory $helperTarget -WorkingDirectory $projectRoot
    Invoke-CheckedCommand -FilePath $releaseTool -ArgumentList @(
        'inspect-cores', $profile.source, $limits.source, $roots.source, $coreSummaryPath
    ) -WorkingDirectory $projectRoot -Description 'validate frozen protocol core inputs'
    $coreSummary = Read-StrictJsonFile -Path $coreSummaryPath
    $approvedProfiles = Read-StrictJsonFile -Path (Join-Path $PSScriptRoot 'approved-production-profiles.json')
    Assert-ExactProperties -Object $approvedProfiles -Required @('schemaVersion', 'protocolProfileIds') `
        -Context 'approved production profiles'
    if ((Assert-UInt64Value -Value $approvedProfiles.schemaVersion `
            -Context 'approved production profiles schemaVersion') -ne 1) {
        Throw-ReleaseGate "approved production profile schemaVersion must be 1"
    }
    $approvedIds = @($approvedProfiles.protocolProfileIds)
    foreach ($approvedId in $approvedIds) {
        Assert-LowerHex -Value $approvedId -Length 64 -Context 'approved protocol profile ID' | Out-Null
    }
    if (-not ($approvedIds -ccontains $coreSummary.protocolProfileId)) {
        Throw-ReleaseGate "ProtocolProfileCore $($coreSummary.protocolProfileId) is not in the reviewed production allowlist"
    }

    foreach ($buildTarget in @($buildA, $buildB)) {
        Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
            'build', '--release', '--offline', '--locked', '--bin', 'nyarl',
            '--target', $target, '--target-dir', $buildTarget
        ) -WorkingDirectory $projectRoot -Description "offline release build in $buildTarget"
    }
    $binaryA = Resolve-ExistingPath -Path (Join-Path $buildA "$target\release\nyarl.exe") -Kind File
    $binaryB = Resolve-ExistingPath -Path (Join-Path $buildB "$target\release\nyarl.exe") -Kind File
    Assert-UnsignedAuthenticodeFile -Path $binaryA -Context 'first local release build'
    Assert-UnsignedAuthenticodeFile -Path $binaryB -Context 'second local release build'
    $hashA = Get-Sha256Hex -Path $binaryA
    $hashB = Get-Sha256Hex -Path $binaryB
    if ($hashA -cne $hashB) {
        Throw-ReleaseGate "independent target directory builds differ: $hashA versus $hashB"
    }
    $sizeA = [UInt64](Get-Item -LiteralPath $binaryA).Length
    if ($sizeA -ne [UInt64](Get-Item -LiteralPath $binaryB).Length) {
        Throw-ReleaseGate "independent target directory build sizes differ"
    }

    $driverRunRoot = Join-Path $workRoot 'driver-run'
    [System.IO.Directory]::CreateDirectory($driverRunRoot) | Out-Null
    $env:NYARL_BIN = $binaryA
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'run', '--offline', '--locked', '--target', $target,
        '--target-dir', $driverTarget, '--manifest-path', $driverManifest
    ) -WorkingDirectory $driverRunRoot -Description 'full offline Nyarl process driver'
    Remove-Item Env:\NYARL_BIN -ErrorAction SilentlyContinue

    foreach ($artifact in $artifacts) {
        Copy-FixedArtifact -Artifact $artifact -PayloadRoot $payloadRoot
    }
    $clientPolicy = @($normalizedPolicy | Where-Object role -CEQ 'client')[0]
    $clientDestination = Join-Path $payloadRoot ($clientPolicy.path.Replace('/', '\'))
    [System.IO.Directory]::CreateDirectory((Split-Path -Parent $clientDestination)) | Out-Null
    Copy-Item -LiteralPath $binaryA -Destination $clientDestination
    if ((Get-Sha256Hex -Path $clientDestination) -cne $hashA) {
        Throw-ReleaseGate "staged client hash changed during copy"
    }

    $fixedState = @($artifacts | Sort-Object path | ForEach-Object {
            [ordered]@{
                path = $_.path
                role = $_.role
                component = $_.component
                version = $_.version
                size = $_.size
                sha256 = $_.sha256
                authenticodeCertificateSha256 = $_.authenticodeCertificateSha256
            }
        })
    $policyState = @($normalizedPolicy | Sort-Object path | ForEach-Object {
            [ordered]@{
                role = $_.role
                path = $_.path
                authenticodeCertificateSha256 = $_.authenticodeCertificateSha256
            }
        })
    $sourceTimestamp = [UInt64]$env:SOURCE_DATE_EPOCH
    $candidateState = [ordered]@{
        schemaVersion = 1
        status = 'awaiting-authenticode-and-installer'
        releaseVersion = $releaseVersion
        releaseSequence = $releaseSequence
        minimumAcceptedReleaseSequence = $minimumSequence
        sourceCommit = $sourceCommit
        sourceCommitTimestamp = $sourceTimestamp
        rustToolchain = Get-ExpectedRustToolchain
        target = Get-ExpectedTarget
        cargoAuditVersion = Get-ExpectedCargoAuditVersion
        advisoryDatabaseCommit = $advisoryCommit
        inputConfigSha256 = Get-Sha256Hex -Path $inputPath
        cargoLockSha256 = Get-Sha256Hex -Path (Join-Path $projectRoot 'Cargo.lock')
        driverCargoLockSha256 = Get-Sha256Hex -Path (Join-Path $projectRoot 'tests\driver\Cargo.lock')
        releaseToolCargoLockSha256 = Get-Sha256Hex -Path (Join-Path $PSScriptRoot 'release-tool\Cargo.lock')
        localBuildA = [ordered]@{ sha256 = $hashA; size = $sizeA; targetDirectory = 'independent-a' }
        localBuildB = [ordered]@{ sha256 = $hashB; size = $sizeA; targetDirectory = 'independent-b' }
        protocol = [ordered]@{
            protocolProfileId = $coreSummary.protocolProfileId
            limitSetId = $coreSummary.limitSetId
            releaseRootSetHash = $coreSummary.releaseRootSetHash
            limitCount = $coreSummary.limitCount
            releaseRootCount = $coreSummary.releaseRootCount
        }
        fixedArtifacts = $fixedState
        requiredSignedArtifacts = $policyState
        unsignedClient = [ordered]@{
            path = $clientPolicy.path
            sha256 = $hashA
            size = $sizeA
        }
        completedGates = @(
            'clean-worktree',
            'windows-11-x64',
            'rust-1.96.0',
            'locked-offline-fmt-check-clippy-test',
            'locked-offline-driver',
            'local-advisory-db-no-fetch-audit',
            'two-independent-target-directories-byte-equal',
            'pinned-runtime-license-sbom-and-protocol-cores'
        )
    }
    $candidateStatePath = Join-Path $temporaryRoot 'candidate-state.json'
    Write-OrderedJson -Path $candidateStatePath -Value $candidateState
    Write-Utf8NoBom -Path (Join-Path $temporaryRoot 'candidate-state.sha256') `
        -Text ((Get-Sha256Hex -Path $candidateStatePath) + "  candidate-state.json`n")

    Remove-Item -LiteralPath $workRoot -Recurse -Force
    Move-Item -LiteralPath $temporaryRoot -Destination $outputPath
    $completed = $true
    Write-Host "[release-gate] candidate created: $outputPath"
    Write-Host '[release-gate] status: Authenticode signing, installer creation, project COSE signing, independent-build evidence, and TPM anti-rollback evidence remain mandatory.'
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
