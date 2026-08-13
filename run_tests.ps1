<#
.SYNOPSIS
    Runs Nyarl's local quality gates with the pinned toolchain and lockfiles.
#>

param(
    [string]$Filter = "",
    [string]$DriverGroups = ""
)

$ErrorActionPreference = "Stop"
$project = Join-Path $PSScriptRoot "nyarl"
$manifest = Join-Path $project "Cargo.toml"
$driverManifest = Join-Path $project "tests\driver\Cargo.toml"

function Invoke-CargoStep {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )

    Write-Host "`n== $Name ==" -ForegroundColor Cyan
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Name failed with exit code $LASTEXITCODE"
    }
}

Push-Location $project
try {
    Invoke-CargoStep "Format" { cargo fmt --all -- --check }
    Invoke-CargoStep "Check" { cargo check --all-targets --all-features --locked }
    Invoke-CargoStep "Clippy" {
        cargo clippy --all-targets --all-features --locked -- -D warnings
    }

    if ($Filter) {
        Invoke-CargoStep "Tests ($Filter)" {
            cargo test --all-features --locked $Filter
        }
    }
    else {
        Invoke-CargoStep "Tests" {
            cargo test --all-targets --all-features --locked --no-fail-fast
        }
    }

    Invoke-CargoStep "Driver tests" {
        cargo test --manifest-path $driverManifest --locked
    }
    Invoke-CargoStep "Driver Clippy" {
        cargo clippy --manifest-path $driverManifest --all-targets --locked -- -D warnings
    }

    if ($DriverGroups) {
        $previousGroups = $env:NYARL_DRIVER_GROUPS
        try {
            $env:NYARL_DRIVER_GROUPS = $DriverGroups
            Push-Location (Split-Path $driverManifest)
            try {
                Invoke-CargoStep "Driver groups $DriverGroups" { cargo run --locked }
            }
            finally {
                Pop-Location
            }
        }
        finally {
            $env:NYARL_DRIVER_GROUPS = $previousGroups
        }
    }

    Invoke-CargoStep "Dependency audit" { cargo audit --file "Cargo.lock" }
    Invoke-CargoStep "Driver dependency audit" {
        cargo audit --file "tests\driver\Cargo.lock"
    }
}
finally {
    Pop-Location
}

Write-Host "`nAll requested checks passed." -ForegroundColor Green
