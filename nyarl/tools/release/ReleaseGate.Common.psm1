Set-StrictMode -Version Latest

$script:ExpectedRustToolchain = "1.96.0-x86_64-pc-windows-msvc"
$script:ExpectedRustVersion = "1.96.0"
$script:ExpectedTarget = "x86_64-pc-windows-msvc"
$script:ExpectedCargoAuditVersion = "0.22.2"

function Throw-ReleaseGate {
    param([Parameter(Mandatory)][string]$Message)
    throw "Nyarl release gate: $Message"
}

function Test-PathWithin {
    param(
        [Parameter(Mandatory)][string]$Candidate,
        [Parameter(Mandatory)][string]$Parent
    )

    $candidateFull = [System.IO.Path]::GetFullPath($Candidate).TrimEnd('\', '/')
    $parentFull = [System.IO.Path]::GetFullPath($Parent).TrimEnd('\', '/')
    return $candidateFull.Equals($parentFull, [System.StringComparison]::OrdinalIgnoreCase) -or
        $candidateFull.StartsWith(
            $parentFull + [System.IO.Path]::DirectorySeparatorChar,
            [System.StringComparison]::OrdinalIgnoreCase
        )
}

function Resolve-ExistingPath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('File', 'Directory')][string]$Kind,
        [string]$BaseDirectory
    )

    $candidate = $Path
    if (-not [System.IO.Path]::IsPathFullyQualified($candidate)) {
        if ([string]::IsNullOrWhiteSpace($BaseDirectory)) {
            $BaseDirectory = (Get-Location).Path
        }
        $candidate = [System.IO.Path]::Combine($BaseDirectory, $candidate)
    }
    $full = [System.IO.Path]::GetFullPath($candidate)
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($Kind -eq 'File' -and -not ($item -is [System.IO.FileInfo])) {
        Throw-ReleaseGate "expected a file: $full"
    }
    if ($Kind -eq 'Directory' -and -not ($item -is [System.IO.DirectoryInfo])) {
        Throw-ReleaseGate "expected a directory: $full"
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Throw-ReleaseGate "reparse points are not accepted as release inputs: $full"
    }
    return $item.FullName
}

function Assert-SafeRelativePath {
    param([Parameter(Mandatory)][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -gt 240) {
        Throw-ReleaseGate "artifact path is empty or too long"
    }
    if ($Path.Contains('\') -or [System.IO.Path]::IsPathFullyQualified($Path)) {
        Throw-ReleaseGate "artifact path must be a forward-slash relative path: $Path"
    }
    if ($Path -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$') {
        Throw-ReleaseGate "artifact path contains an unregistered character: $Path"
    }
    $segments = $Path.Split('/')
    if ($segments.Count -eq 0 -or @($segments | Where-Object { $_ -in @('', '.', '..') }).Count -ne 0) {
        Throw-ReleaseGate "artifact path contains an empty or traversal segment: $Path"
    }
    return $Path
}

function Read-StrictJsonFile {
    param([Parameter(Mandatory)][string]$Path)

    $resolved = Resolve-ExistingPath -Path $Path -Kind File
    $bytes = [System.IO.File]::ReadAllBytes($resolved)
    if ($bytes.Length -eq 0) {
        Throw-ReleaseGate "JSON input is empty: $resolved"
    }

    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.AllowTrailingCommas = $false
    $options.CommentHandling = [System.Text.Json.JsonCommentHandling]::Disallow
    $options.MaxDepth = 64
    try {
        $memory = [System.ReadOnlyMemory[byte]]::new($bytes)
        $document = [System.Text.Json.JsonDocument]::Parse($memory, $options)
    }
    catch {
        Throw-ReleaseGate "invalid strict JSON in '$resolved': $($_.Exception.Message)"
    }

    function Assert-NoDuplicateJsonProperty {
        param(
            [System.Text.Json.JsonElement]$Element,
            [string]$JsonPath
        )

        if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
            $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($property in $Element.EnumerateObject()) {
                if (-not $names.Add($property.Name)) {
                    Throw-ReleaseGate "duplicate JSON property '$($property.Name)' at $JsonPath"
                }
                Assert-NoDuplicateJsonProperty -Element $property.Value -JsonPath "$JsonPath.$($property.Name)"
            }
        }
        elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
            $index = 0
            foreach ($value in $Element.EnumerateArray()) {
                Assert-NoDuplicateJsonProperty -Element $value -JsonPath "$JsonPath[$index]"
                $index++
            }
        }
    }

    try {
        Assert-NoDuplicateJsonProperty -Element $document.RootElement -JsonPath '$'
        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        return $text | ConvertFrom-Json -Depth 64 -ErrorAction Stop
    }
    finally {
        $document.Dispose()
    }
}

function Assert-ExactProperties {
    param(
        [Parameter(Mandatory)]$Object,
        [Parameter(Mandatory)][string[]]$Required,
        [string[]]$Optional = @(),
        [Parameter(Mandatory)][string]$Context
    )

    if ($null -eq $Object) {
        Throw-ReleaseGate "$Context must be an object"
    }
    $actual = @($Object.PSObject.Properties.Name)
    foreach ($name in $Required) {
        if (-not ($actual -ccontains $name)) {
            Throw-ReleaseGate "$Context is missing required property '$name'"
        }
    }
    foreach ($name in $actual) {
        if (-not ($Required -ccontains $name) -and -not ($Optional -ccontains $name)) {
            Throw-ReleaseGate "$Context contains unknown property '$name'"
        }
    }
}

function Assert-StringValue {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$Context,
        [int]$MaximumLength = 256
    )

    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value) -or
        $Value.Length -gt $MaximumLength -or $Value -match '[\x00-\x1f\x7f]') {
        Throw-ReleaseGate "$Context must be a non-empty bounded string without control characters"
    }
    return [string]$Value
}

function Assert-UInt64Value {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$Context,
        [switch]$AllowZero
    )

    $integerTypes = @(
        [sbyte], [byte], [int16], [uint16], [int32], [uint32], [int64], [uint64]
    )
    if ($null -eq $Value -or -not ($integerTypes -contains $Value.GetType())) {
        Throw-ReleaseGate "$Context must be an integer"
    }
    try {
        $number = [System.Convert]::ToUInt64($Value, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    catch {
        Throw-ReleaseGate "$Context must be a u64 integer"
    }
    if (-not $AllowZero -and $number -eq 0) {
        Throw-ReleaseGate "$Context must be greater than zero"
    }
    return $number
}

function Assert-SemVer {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$Context
    )

    $version = Assert-StringValue -Value $Value -Context $Context -MaximumLength 64
    if ($version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
        Throw-ReleaseGate "$Context must use canonical MAJOR.MINOR.PATCH syntax"
    }
    return $version
}

function Assert-LowerHex {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][int]$Length,
        [Parameter(Mandatory)][string]$Context
    )

    if ($Value -isnot [string] -or $Value -cnotmatch "^[0-9a-f]{$Length}$") {
        Throw-ReleaseGate "$Context must be exactly $Length lowercase hexadecimal characters"
    }
    return [string]$Value
}

function Get-Sha256Hex {
    param([Parameter(Mandatory)][string]$Path)
    $resolved = Resolve-ExistingPath -Path $Path -Kind File
    return (Get-FileHash -LiteralPath $resolved -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Assert-PinnedFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][UInt64]$ExpectedSize,
        [Parameter(Mandatory)][string]$Context
    )

    $resolved = Resolve-ExistingPath -Path $Path -Kind File
    $hash = Assert-LowerHex -Value $ExpectedSha256 -Length 64 -Context "$Context.sha256"
    $item = Get-Item -LiteralPath $resolved -Force
    if ([UInt64]$item.Length -ne $ExpectedSize) {
        Throw-ReleaseGate "$Context size mismatch: expected $ExpectedSize, found $($item.Length)"
    }
    $actual = Get-Sha256Hex -Path $resolved
    if ($actual -cne $hash) {
        Throw-ReleaseGate "$Context SHA-256 mismatch: expected $hash, found $actual"
    }
    return $resolved
}

function Get-BundleFilePaths {
    param([Parameter(Mandatory)][string]$BundleDirectory)

    $root = Resolve-ExistingPath -Path $BundleDirectory -Kind Directory
    $files = [System.Collections.Generic.List[string]]::new()
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($root)
    while ($pending.Count -ne 0) {
        $current = $pending.Pop()
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($current)) {
            $attributes = [System.IO.File]::GetAttributes($entry)
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Throw-ReleaseGate "release bundle must not contain reparse points: $entry"
            }
            if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                $pending.Push($entry)
            }
            else {
                $relative = [System.IO.Path]::GetRelativePath($root, $entry).Replace('\', '/')
                $files.Add((Assert-SafeRelativePath -Path $relative))
            }
        }
    }
    if ($files.Count -eq 0) {
        Throw-ReleaseGate "release bundle contains no files: $root"
    }
    $paths = $files.ToArray()
    [System.Array]::Sort($paths, [System.StringComparer]::Ordinal)
    return $paths
}

function Get-Sha256SumsText {
    param([Parameter(Mandatory)][string]$BundleDirectory)

    $root = Resolve-ExistingPath -Path $BundleDirectory -Kind Directory
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($relative in @(Get-BundleFilePaths -BundleDirectory $root)) {
        $path = Join-Path $root ($relative.Replace('/', '\'))
        $lines.Add((Get-Sha256Hex -Path $path) + '  ' + $relative)
    }
    return (($lines -join "`n") + "`n")
}

function Test-Sha256SumsFile {
    param(
        [Parameter(Mandatory)][string]$BundleDirectory,
        [Parameter(Mandatory)][string]$ChecksumsPath
    )

    $root = Resolve-ExistingPath -Path $BundleDirectory -Kind Directory
    $manifestPath = Resolve-ExistingPath -Path $ChecksumsPath -Kind File
    $bytes = [System.IO.File]::ReadAllBytes($manifestPath)
    if ($bytes.Length -eq 0) {
        Throw-ReleaseGate "checksum manifest is empty: $manifestPath"
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        Throw-ReleaseGate "checksum manifest must not contain a UTF-8 BOM: $manifestPath"
    }
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    if ($text.Contains("`r")) {
        Throw-ReleaseGate "checksum manifest must use LF line endings: $manifestPath"
    }
    if (-not $text.EndsWith("`n", [System.StringComparison]::Ordinal)) {
        Throw-ReleaseGate "checksum manifest must end with a newline: $manifestPath"
    }
    $paths = [System.Collections.Generic.List[string]]::new()
    $listed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($line in $text.Substring(0, $text.Length - 1).Split("`n")) {
        $match = [regex]::Match($line, '^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._/-]*)$', 'CultureInvariant')
        if (-not $match.Success) {
            Throw-ReleaseGate "checksum manifest contains an invalid line: '$line'"
        }
        $relative = Assert-SafeRelativePath -Path $match.Groups[2].Value
        if (-not $listed.Add($relative)) {
            Throw-ReleaseGate "checksum manifest contains a duplicate path: $relative"
        }
        $actual = Get-Sha256Hex -Path (Join-Path $root ($relative.Replace('/', '\')))
        if ($actual -cne $match.Groups[1].Value) {
            Throw-ReleaseGate "checksum mismatch for $($relative): expected $($match.Groups[1].Value), found $actual"
        }
        $paths.Add($relative)
    }
    $expected = @(Get-BundleFilePaths -BundleDirectory $root)
    if ($paths.Count -ne $expected.Count) {
        Throw-ReleaseGate "checksum manifest lists $($paths.Count) files but the bundle contains $($expected.Count)"
    }
    $sorted = $paths.ToArray()
    [System.Array]::Sort($sorted, [System.StringComparer]::Ordinal)
    for ($index = 0; $index -lt $sorted.Count; $index++) {
        if ($sorted[$index] -cne $paths[$index]) {
            Throw-ReleaseGate "checksum manifest is not sorted at $($paths[$index])"
        }
        if ($sorted[$index] -cne $expected[$index]) {
            Throw-ReleaseGate "checksum manifest does not match the bundle file set at $($expected[$index])"
        }
    }
    return $paths.Count
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Text
    )
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function Write-OrderedJson {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Value
    )
    $json = $Value | ConvertTo-Json -Depth 64 -Compress
    Write-Utf8NoBom -Path $Path -Text ($json + "`n")
}

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [Parameter(Mandatory)][string]$Description
    )

    Write-Host "[release-gate] $Description"
    Push-Location -LiteralPath $WorkingDirectory
    try {
        & $FilePath @ArgumentList
        $exitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($exitCode -ne 0) {
        Throw-ReleaseGate "$Description failed with exit code $exitCode"
    }
}

function Invoke-CapturedCommand {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [Parameter(Mandatory)][string]$WorkingDirectory,
        [Parameter(Mandatory)][string]$Description
    )

    Push-Location -LiteralPath $WorkingDirectory
    try {
        $output = & $FilePath @ArgumentList 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($exitCode -ne 0) {
        Throw-ReleaseGate "$Description failed with exit code $exitCode`: $($output -join [Environment]::NewLine)"
    }
    return ($output -join "`n").Trim()
}

function Assert-WindowsX64Host {
    if (-not $IsWindows) {
        Throw-ReleaseGate "release gates run only on Windows"
    }
    if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne
        [System.Runtime.InteropServices.Architecture]::X64 -or
        [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne
        [System.Runtime.InteropServices.Architecture]::X64) {
        Throw-ReleaseGate "both Windows and the PowerShell process must be native x64"
    }
    if ([System.Environment]::OSVersion.Version.Build -lt 22000) {
        Throw-ReleaseGate "Windows 11 build 22000 or newer is required"
    }
    if ($PSVersionTable.PSVersion.Major -lt 7) {
        Throw-ReleaseGate "PowerShell 7 or newer is required"
    }
}

function Assert-CleanBuildEnvironment {
    $forbiddenExact = @(
        'AR',
        'CC',
        'CL',
        'CXX',
        'INCLUDE',
        'LIB',
        'LINK',
        'RUSTC',
        'RUSTDOC',
        'RUSTC_WRAPPER',
        'RUSTC_WORKSPACE_WRAPPER',
        'RUSTFLAGS',
        'RUSTDOCFLAGS',
        'SOURCE_DATE_EPOCH',
        'CARGO_BUILD_TARGET',
        'CARGO_BUILD_RUSTC',
        'CARGO_BUILD_RUSTC_WRAPPER',
        'CARGO_BUILD_RUSTDOC',
        'CARGO_ENCODED_RUSTFLAGS',
        'CARGO_INCREMENTAL',
        'CARGO_TARGET_DIR'
    )
    $hits = @(Get-ChildItem Env: | Where-Object {
            $forbiddenExact -ccontains $_.Name -or
            $_.Name -cmatch '^CARGO_PROFILE_' -or
            $_.Name -cmatch '^CARGO_TARGET_.*_(LINKER|RUNNER|RUSTFLAGS)$' -or
            $_.Name -cmatch '^[A-Z0-9_]+_(AR|CC|CXX|LINKER)$' -or
            $_.Name -cmatch '^NYARL_(BIN|DRIVER_GROUPS|KEEP_DRIVER_TMP)$'
        } | Select-Object -ExpandProperty Name)
    if ($hits.Count -ne 0) {
        Throw-ReleaseGate "build-affecting environment variables must be unset: $($hits -join ', ')"
    }

    $cargoHome = if ([string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        Join-Path $env:USERPROFILE '.cargo'
    }
    else {
        [System.IO.Path]::GetFullPath($env:CARGO_HOME)
    }
    foreach ($name in @('config', 'config.toml')) {
        $userConfig = Join-Path $cargoHome $name
        if (Test-Path -LiteralPath $userConfig) {
            Throw-ReleaseGate "user Cargo configuration is forbidden during release: $userConfig"
        }
    }
}

function Get-RepositoryContext {
    param([Parameter(Mandatory)][string]$ProjectRoot)

    $project = Resolve-ExistingPath -Path $ProjectRoot -Kind Directory
    $repoRoot = Invoke-CapturedCommand -FilePath 'git' -ArgumentList @('rev-parse', '--show-toplevel') `
        -WorkingDirectory $project -Description 'locate Git repository'
    $repoRoot = [System.IO.Path]::GetFullPath($repoRoot)
    $prefix = Invoke-CapturedCommand -FilePath 'git' -ArgumentList @('rev-parse', '--show-prefix') `
        -WorkingDirectory $project -Description 'locate project prefix'
    return [ordered]@{
        projectRoot = $project
        repositoryRoot = $repoRoot
        projectPrefix = $prefix.TrimEnd('/')
    }
}

function Assert-CleanRepository {
    param([Parameter(Mandatory)][string]$RepositoryRoot)

    $status = Invoke-CapturedCommand -FilePath 'git' `
        -ArgumentList @('status', '--porcelain=v1', '--untracked-files=all', '--ignore-submodules=none') `
        -WorkingDirectory $RepositoryRoot -Description 'inspect Git worktree'
    if (-not [string]::IsNullOrEmpty($status)) {
        Throw-ReleaseGate "the complete Git repository must be clean before release; current changes:`n$status"
    }
    $head = Invoke-CapturedCommand -FilePath 'git' -ArgumentList @('rev-parse', '--verify', 'HEAD^{commit}') `
        -WorkingDirectory $RepositoryRoot -Description 'resolve source commit'
    return Assert-LowerHex -Value $head -Length 40 -Context 'source commit'
}

function Assert-GitTrackedFile {
    param(
        [Parameter(Mandatory)][string]$RepositoryRoot,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Context
    )

    $resolved = Resolve-ExistingPath -Path $Path -Kind File
    if (-not (Test-PathWithin -Candidate $resolved -Parent $RepositoryRoot)) {
        Throw-ReleaseGate "$Context is outside the source repository"
    }
    $relative = [System.IO.Path]::GetRelativePath($RepositoryRoot, $resolved).Replace('\', '/')
    $tracked = Invoke-CapturedCommand -FilePath 'git' `
        -ArgumentList @('-C', $RepositoryRoot, 'ls-files', '--error-unmatch', '--', $relative) `
        -WorkingDirectory $RepositoryRoot -Description "verify tracked $Context"
    if ($tracked -cne $relative) {
        Throw-ReleaseGate "$Context is not uniquely tracked at $relative"
    }
}

function Assert-OutputOutsideRepository {
    param(
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][string]$RepositoryRoot
    )

    $full = [System.IO.Path]::GetFullPath($OutputDirectory)
    if (Test-Path -LiteralPath $full) {
        Throw-ReleaseGate "output directory must not already exist: $full"
    }
    if (Test-PathWithin -Candidate $full -Parent $RepositoryRoot) {
        Throw-ReleaseGate "release output must be outside the Git repository: $full"
    }
    return $full
}

function Assert-RustToolchain {
    param([Parameter(Mandatory)][string]$ProjectRoot)

    $toolchainFile = Join-Path $ProjectRoot 'rust-toolchain.toml'
    $toolchainText = [System.IO.File]::ReadAllText((Resolve-ExistingPath -Path $toolchainFile -Kind File))
    if (($toolchainText | Select-String -Pattern '(?m)^channel\s*=\s*"1\.96\.0"\s*$' -AllMatches).Matches.Count -ne 1 -or
        ($toolchainText | Select-String -Pattern '(?m)^profile\s*=\s*"minimal"\s*$' -AllMatches).Matches.Count -ne 1 -or
        $toolchainText -notmatch 'components\s*=\s*\[[^\]]*"rustfmt"[^\]]*"clippy"[^\]]*\]') {
        Throw-ReleaseGate "rust-toolchain.toml must uniquely pin Rust 1.96.0, minimal profile, rustfmt, and clippy"
    }

    $installed = Invoke-CapturedCommand -FilePath 'rustup' -ArgumentList @('toolchain', 'list') `
        -WorkingDirectory $ProjectRoot -Description 'list installed Rust toolchains'
    if ($installed -notmatch '(?m)^1\.96\.0-x86_64-pc-windows-msvc(?:\s|$)') {
        Throw-ReleaseGate "the exact toolchain $script:ExpectedRustToolchain is not installed"
    }

    $env:RUSTUP_TOOLCHAIN = $script:ExpectedRustToolchain
    $cargoPath = Invoke-CapturedCommand -FilePath 'rustup' `
        -ArgumentList @('which', '--toolchain', $script:ExpectedRustToolchain, 'cargo') `
        -WorkingDirectory $ProjectRoot -Description 'resolve pinned cargo executable'
    $rustcPath = Invoke-CapturedCommand -FilePath 'rustup' `
        -ArgumentList @('which', '--toolchain', $script:ExpectedRustToolchain, 'rustc') `
        -WorkingDirectory $ProjectRoot -Description 'resolve pinned rustc executable'
    Resolve-ExistingPath -Path $cargoPath -Kind File | Out-Null
    Resolve-ExistingPath -Path $rustcPath -Kind File | Out-Null
    $toolchainBin = Split-Path -Parent $cargoPath
    $env:PATH = $toolchainBin + [System.IO.Path]::PathSeparator + $env:PATH
    $resolvedCargo = @(Get-Command cargo -CommandType Application -ErrorAction Stop)[0].Source
    $resolvedRustc = @(Get-Command rustc -CommandType Application -ErrorAction Stop)[0].Source
    if (-not [string]::Equals(
            [System.IO.Path]::GetFullPath($resolvedCargo),
            [System.IO.Path]::GetFullPath($cargoPath),
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
        -not [string]::Equals(
            [System.IO.Path]::GetFullPath($resolvedRustc),
            [System.IO.Path]::GetFullPath($rustcPath),
            [System.StringComparison]::OrdinalIgnoreCase
        )) {
        Throw-ReleaseGate "cargo and rustc did not resolve from the pinned Rust 1.96.0 toolchain"
    }
    $rustc = Invoke-CapturedCommand -FilePath 'rustc' -ArgumentList @('-Vv') `
        -WorkingDirectory $ProjectRoot -Description 'verify rustc version'
    if ($rustc -notmatch '(?m)^release: 1\.96\.0$' -or
        $rustc -notmatch '(?m)^host: x86_64-pc-windows-msvc$') {
        Throw-ReleaseGate "rustc must be exactly 1.96.0 for x86_64-pc-windows-msvc"
    }
    $cargo = Invoke-CapturedCommand -FilePath 'cargo' -ArgumentList @('--version') `
        -WorkingDirectory $ProjectRoot -Description 'verify cargo version'
    if ($cargo -notmatch '^cargo 1\.96\.0(?:\s|$)') {
        Throw-ReleaseGate "cargo must be exactly 1.96.0"
    }
    $clippy = Invoke-CapturedCommand -FilePath 'cargo' -ArgumentList @('clippy', '--version') `
        -WorkingDirectory $ProjectRoot -Description 'verify clippy version'
    if ($clippy -notmatch '^clippy 0\.1\.96(?:\s|$)') {
        Throw-ReleaseGate "clippy must come from Rust 1.96.0"
    }

    $targets = Invoke-CapturedCommand -FilePath 'rustup' `
        -ArgumentList @('target', 'list', '--installed', '--toolchain', $script:ExpectedRustToolchain) `
        -WorkingDirectory $ProjectRoot -Description 'verify installed Rust target'
    if (($targets -split "`n") -notcontains $script:ExpectedTarget) {
        Throw-ReleaseGate "target $script:ExpectedTarget is not installed for Rust 1.96.0"
    }
}

function Assert-CargoAudit {
    param([Parameter(Mandatory)][string]$ProjectRoot)

    $version = Invoke-CapturedCommand -FilePath 'cargo' -ArgumentList @('audit', '--version') `
        -WorkingDirectory $ProjectRoot -Description 'verify cargo-audit version'
    if ($version -notmatch "(?:^|\s)$([regex]::Escape($script:ExpectedCargoAuditVersion))(?:\s|$)") {
        Throw-ReleaseGate "cargo-audit must be exactly $script:ExpectedCargoAuditVersion; found '$version'"
    }
}

function Assert-NoFirstPartyRustLintExemptions {
    param(
        [Parameter(Mandatory)][string]$ProjectRoot,
        [Parameter(Mandatory)][string]$ReleaseToolsRoot
    )

    $roots = @(
        (Join-Path $ProjectRoot 'src'),
        (Join-Path $ProjectRoot 'tests'),
        (Join-Path $ReleaseToolsRoot 'release-tool\src')
    )
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($root in $roots) {
        $resolved = Resolve-ExistingPath -Path $root -Kind Directory
        foreach ($file in Get-ChildItem -LiteralPath $resolved -Filter '*.rs' -File -Recurse) {
            foreach ($match in Select-String -LiteralPath $file.FullName `
                    -Pattern '^\s*#\s*!?\s*\[\s*allow\s*\(' -CaseSensitive) {
                $relative = [System.IO.Path]::GetRelativePath($ProjectRoot, $file.FullName)
                $hits.Add("$relative`:$($match.LineNumber): $($match.Line.Trim())")
            }
        }
    }
    if ($hits.Count -ne 0) {
        Throw-ReleaseGate "first-party Rust lint exemptions are forbidden:`n$($hits -join "`n")"
    }
}

function Assert-AdvisoryDatabase {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedCommit
    )

    $database = Resolve-ExistingPath -Path $Path -Kind Directory
    $expected = Assert-LowerHex -Value $ExpectedCommit -Length 40 -Context 'advisoryDatabase.commit'
    $actual = Invoke-CapturedCommand -FilePath 'git' -ArgumentList @('-C', $database, 'rev-parse', '--verify', 'HEAD^{commit}') `
        -WorkingDirectory $database -Description 'resolve advisory database commit'
    if ($actual -cne $expected) {
        Throw-ReleaseGate "advisory database commit mismatch: expected $expected, found $actual"
    }
    $status = Invoke-CapturedCommand -FilePath 'git' `
        -ArgumentList @('-C', $database, 'status', '--porcelain=v1', '--untracked-files=all') `
        -WorkingDirectory $database -Description 'inspect advisory database worktree'
    if (-not [string]::IsNullOrEmpty($status)) {
        Throw-ReleaseGate "advisory database must be clean; current changes:`n$status"
    }
    return $database
}

function Get-CargoPackageVersion {
    param([Parameter(Mandatory)][string]$ProjectRoot)

    $metadataText = Invoke-CapturedCommand -FilePath 'cargo' `
        -ArgumentList @('metadata', '--offline', '--locked', '--no-deps', '--format-version', '1') `
        -WorkingDirectory $ProjectRoot -Description 'read locked Cargo metadata'
    $metadata = $metadataText | ConvertFrom-Json -Depth 32
    $manifest = [System.IO.Path]::GetFullPath((Join-Path $ProjectRoot 'Cargo.toml'))
    $package = @($metadata.packages | Where-Object {
            [System.IO.Path]::GetFullPath($_.manifest_path) -eq $manifest
        })
    if ($package.Count -ne 1) {
        Throw-ReleaseGate "Cargo metadata did not contain exactly one root package"
    }
    if ($package[0].rust_version -ne '1.96') {
        Throw-ReleaseGate "root package rust-version must remain exactly 1.96"
    }
    return Assert-SemVer -Value $package[0].version -Context 'Cargo package version'
}

function Assert-AuthenticodeSignature {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedCertificateSha256,
        [Parameter(Mandatory)][string]$Context
    )

    $resolved = Resolve-ExistingPath -Path $Path -Kind File
    $expected = Assert-LowerHex -Value $ExpectedCertificateSha256 -Length 64 `
        -Context "$Context.authenticodeCertificateSha256"
    $signature = Get-AuthenticodeSignature -LiteralPath $resolved -ErrorAction Stop
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate) {
        Throw-ReleaseGate "$Context must have a valid Authenticode signature; status is $($signature.Status)"
    }
    $actual = $signature.SignerCertificate.GetCertHashString(
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    ).ToLowerInvariant()
    if ($actual -cne $expected) {
        Throw-ReleaseGate "$Context Authenticode signer mismatch: expected $expected, found $actual"
    }
    return $actual
}

function Assert-UnsignedAuthenticodeFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Context
    )

    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::NotSigned) {
        Throw-ReleaseGate "$Context must be unsigned before it leaves the build gate; status is $($signature.Status)"
    }
}

function Get-ReleaseToolPath {
    param(
        [Parameter(Mandatory)][string]$ReleaseToolsRoot,
        [Parameter(Mandatory)][string]$TargetDirectory,
        [Parameter(Mandatory)][string]$WorkingDirectory
    )

    $manifest = Join-Path $ReleaseToolsRoot 'release-tool\Cargo.toml'
    Invoke-CheckedCommand -FilePath 'cargo' -ArgumentList @(
        'build', '--release', '--offline', '--locked',
        '--target', $script:ExpectedTarget,
        '--target-dir', $TargetDirectory,
        '--manifest-path', $manifest
    ) -WorkingDirectory $WorkingDirectory -Description 'build the offline release manifest verifier'
    $binary = Join-Path $TargetDirectory "$($script:ExpectedTarget)\release\nyarl-release-tool.exe"
    return Resolve-ExistingPath -Path $binary -Kind File
}

function Assert-CycloneDxSbom {
    param([Parameter(Mandatory)][string]$Path)

    $sbom = Read-StrictJsonFile -Path $Path
    Assert-ExactProperties -Object $sbom `
        -Required @('bomFormat', 'specVersion', 'version', 'components') `
        -Optional @('$schema', 'serialNumber', 'metadata', 'services', 'externalReferences', 'dependencies', 'compositions', 'vulnerabilities', 'annotations', 'formulation', 'declarations', 'definitions', 'properties', 'signature') `
        -Context 'SBOM'
    if ($sbom.bomFormat -cne 'CycloneDX' -or $sbom.specVersion -notin @('1.5', '1.6')) {
        Throw-ReleaseGate "SBOM must be CycloneDX JSON version 1.5 or 1.6"
    }
    $components = @($sbom.components)
    if ($components.Count -eq 0) {
        Throw-ReleaseGate "SBOM must contain at least one component"
    }
    $names = @($components | ForEach-Object { [string]$_.name })
    foreach ($requiredName in @('nyarl', 'tor', 'lyrebird')) {
        if (-not ($names | Where-Object { $_.Equals($requiredName, [System.StringComparison]::OrdinalIgnoreCase) })) {
            Throw-ReleaseGate "SBOM must include the '$requiredName' component"
        }
    }
}

function Get-ExpectedRustToolchain { return $script:ExpectedRustToolchain }
function Get-ExpectedRustVersion { return $script:ExpectedRustVersion }
function Get-ExpectedTarget { return $script:ExpectedTarget }
function Get-ExpectedCargoAuditVersion { return $script:ExpectedCargoAuditVersion }

Export-ModuleMember -Function @(
    'Throw-ReleaseGate',
    'Test-PathWithin',
    'Resolve-ExistingPath',
    'Assert-SafeRelativePath',
    'Read-StrictJsonFile',
    'Assert-ExactProperties',
    'Assert-StringValue',
    'Assert-UInt64Value',
    'Assert-SemVer',
    'Assert-LowerHex',
    'Get-Sha256Hex',
    'Assert-PinnedFile',
    'Get-BundleFilePaths',
    'Get-Sha256SumsText',
    'Test-Sha256SumsFile',
    'Write-Utf8NoBom',
    'Write-OrderedJson',
    'Invoke-CheckedCommand',
    'Invoke-CapturedCommand',
    'Assert-WindowsX64Host',
    'Assert-CleanBuildEnvironment',
    'Get-RepositoryContext',
    'Assert-CleanRepository',
    'Assert-GitTrackedFile',
    'Assert-OutputOutsideRepository',
    'Assert-RustToolchain',
    'Assert-CargoAudit',
    'Assert-NoFirstPartyRustLintExemptions',
    'Assert-AdvisoryDatabase',
    'Get-CargoPackageVersion',
    'Assert-AuthenticodeSignature',
    'Assert-UnsignedAuthenticodeFile',
    'Get-ReleaseToolPath',
    'Assert-CycloneDxSbom',
    'Get-ExpectedRustToolchain',
    'Get-ExpectedRustVersion',
    'Get-ExpectedTarget',
    'Get-ExpectedCargoAuditVersion'
)
