use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const RELEASE_CONTENT_TYPE: &str = "application/nyarl-release-manifest+cbor";
const PROFILE_DOMAIN: &[u8] = b"nyarl-v1/protocol-profile/v1";
const LIMIT_DOMAIN: &[u8] = b"nyarl-v1/protocol-limit-set/v1";
const ROOT_DOMAIN: &[u8] = b"nyarl-v1/release-root-set/v1";
const MANIFEST_SCHEMA: u64 = 1;
const LIMIT_COUNT: usize = 72;

const LIMIT_VALUES: [u64; LIMIT_COUNT] = [
    64,
    16,
    16,
    16_384,
    1_800_000,
    1_800_000,
    1_800_000,
    300_000,
    600_000,
    32,
    32,
    2_592_000_000,
    2_592_000_000,
    65_536,
    524_288,
    16_384,
    16_384,
    524_288,
    1_024,
    1_048_576,
    1_048_576,
    4_096,
    4_096,
    131_072,
    4_096,
    256,
    65_536,
    65_440,
    4_096,
    4_000,
    96,
    32,
    16,
    16,
    8,
    24,
    67_108_864,
    33_554_432,
    100_663_296,
    589_824,
    49_152,
    256,
    256,
    2_592_000_000,
    256,
    67_108_864,
    32,
    1_099_511_627_776,
    4_194_304,
    262_144,
    524_288,
    1_099_516_346_368,
    2_592_000_000,
    2_592_000_000,
    65_536,
    68_719_476_736,
    2_097_152,
    2_199_023_255_552,
    8_796_093_022_208,
    35_184_372_088_832,
    2_592_000_000,
    2_592_000_000,
    259_200_000,
    259_200_000,
    86_400_000,
    300_000,
    65_536,
    7_776_000_000,
    131_072,
    2_097_152,
    1_024,
    1_024,
];

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone)]
struct CoreSummary {
    profile_id: [u8; 32],
    limit_set_id: [u8; 32],
    release_root_set_hash: [u8; 32],
    root_keys: Vec<[u8; 32]>,
    mls_cipher_suite: u16,
    mls_required_extensions: Vec<u16>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CoreSummaryJson {
    protocol_profile_id: String,
    limit_set_id: String,
    release_root_set_hash: String,
    release_root_count: usize,
    release_root_public_keys: Vec<String>,
    limit_count: usize,
    mls_cipher_suite: u16,
    mls_required_extensions: Vec<u16>,
}

impl From<&CoreSummary> for CoreSummaryJson {
    fn from(value: &CoreSummary) -> Self {
        Self {
            protocol_profile_id: hex::encode(value.profile_id),
            limit_set_id: hex::encode(value.limit_set_id),
            release_root_set_hash: hex::encode(value.release_root_set_hash),
            release_root_count: value.root_keys.len(),
            release_root_public_keys: value.root_keys.iter().map(hex::encode).collect(),
            limit_count: LIMIT_COUNT,
            mls_cipher_suite: value.mls_cipher_suite,
            mls_required_extensions: value.mls_required_extensions.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ManifestInput {
    schema_version: u64,
    release_version: String,
    release_sequence: u64,
    minimum_accepted_release_sequence: u64,
    source_commit: String,
    source_commit_timestamp: u64,
    rust_toolchain: String,
    target: String,
    cargo_lock_sha256: String,
    driver_cargo_lock_sha256: String,
    release_tool_cargo_lock_sha256: String,
    advisory_database_commit: String,
    cargo_audit_version: String,
    unsigned_build_sha256: String,
    unsigned_build_size: u64,
    local_build_a_sha256: String,
    local_build_b_sha256: String,
    artifacts: Vec<ArtifactInput>,
    protocol_profile_core_path: PathBuf,
    limit_set_core_path: PathBuf,
    release_root_set_core_path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ArtifactInput {
    path: String,
    role: String,
    component: String,
    version: String,
    size: u64,
    sha256: String,
    authenticode_certificate_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    path: String,
    role: String,
    component: String,
    version: String,
    size: u64,
    sha256: String,
    authenticode_certificate_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct Manifest {
    schema_version: u64,
    release_version: String,
    release_sequence: u64,
    minimum_accepted_release_sequence: u64,
    source_commit: [u8; 20],
    source_commit_timestamp: u64,
    rust_toolchain: String,
    target: String,
    cargo_lock_sha256: [u8; 32],
    driver_cargo_lock_sha256: [u8; 32],
    release_tool_cargo_lock_sha256: [u8; 32],
    advisory_database_commit: [u8; 20],
    cargo_audit_version: String,
    unsigned_build_sha256: [u8; 32],
    unsigned_build_size: u64,
    local_build_a_sha256: [u8; 32],
    local_build_b_sha256: [u8; 32],
    artifacts: Vec<Artifact>,
    protocol_profile_core: Vec<u8>,
    limit_set_core: Vec<u8>,
    release_root_set_core: Vec<u8>,
    protocol_profile_id: [u8; 32],
    limit_set_id: [u8; 32],
    release_root_set_hash: [u8; 32],
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ManifestSummary {
    schema_version: u64,
    release_version: String,
    release_sequence: u64,
    minimum_accepted_release_sequence: u64,
    source_commit: String,
    source_commit_timestamp: u64,
    rust_toolchain: String,
    target: String,
    cargo_lock_sha256: String,
    driver_cargo_lock_sha256: String,
    release_tool_cargo_lock_sha256: String,
    advisory_database_commit: String,
    cargo_audit_version: String,
    unsigned_build_sha256: String,
    unsigned_build_size: u64,
    local_build_a_sha256: String,
    local_build_b_sha256: String,
    manifest_payload_sha256: String,
    protocol_profile_id: String,
    limit_set_id: String,
    release_root_set_hash: String,
    release_root_public_keys: Vec<String>,
    artifacts: Vec<Artifact>,
    project_signature_valid: bool,
    project_signing_kid: Option<String>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("nyarl-release-tool: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("inspect-cores") if args.len() == 6 => inspect_cores_command(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
            Path::new(&args[5]),
        ),
        Some("create-manifest") if args.len() == 5 => create_manifest_command(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        ),
        Some("verify-cose") if args.len() == 5 => verify_cose_command(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        ),
        _ => Err(
            "usage: inspect-cores <profile> <limits> <roots> <output-json> | \
             create-manifest <input-json> <output-cbor> <summary-json> | \
             verify-cose <signed-cose> <expected-payload-cbor> <summary-json>"
                .to_owned(),
        ),
    }
}

fn inspect_cores_command(
    profile_path: &Path,
    limits_path: &Path,
    roots_path: &Path,
    output_path: &Path,
) -> Result<()> {
    let profile = read_bounded(profile_path, 4096, "ProtocolProfileCore")?;
    let limits = read_bounded(limits_path, 1024, "LimitSetCore")?;
    let roots = read_bounded(roots_path, 1024, "ReleaseRootSetCore")?;
    let summary = validate_cores(&profile, &limits, &roots)?;
    write_json(output_path, &CoreSummaryJson::from(&summary))
}

fn create_manifest_command(
    input_path: &Path,
    output_path: &Path,
    summary_path: &Path,
) -> Result<()> {
    let input_bytes = read_bounded(input_path, 16 * 1024 * 1024, "manifest input JSON")?;
    let input: ManifestInput = serde_json::from_slice(&input_bytes)
        .map_err(|error| format!("parse manifest input JSON: {error}"))?;
    let manifest = Manifest::from_input(input)?;
    let payload = manifest.encode();
    let decoded = Manifest::decode(&payload)?;
    if decoded.encode() != payload {
        return Err("internal manifest canonicalization check failed".to_owned());
    }
    write_new_file(output_path, &payload)?;
    let summary = decoded.summary(&payload, false, None)?;
    write_json(summary_path, &summary)
}

fn verify_cose_command(cose_path: &Path, payload_path: &Path, summary_path: &Path) -> Result<()> {
    let cose = read_bounded(cose_path, 64 * 1024 * 1024, "COSE_Sign1 release manifest")?;
    let expected_payload = read_bounded(
        payload_path,
        64 * 1024 * 1024,
        "expected release manifest payload",
    )?;
    let manifest = Manifest::decode(&expected_payload)?;
    let kid = verify_cose_sign1(&cose, &expected_payload, &manifest.release_root_set_core)?;
    let summary = manifest.summary(&expected_payload, true, Some(kid))?;
    write_json(summary_path, &summary)
}

impl Manifest {
    fn from_input(input: ManifestInput) -> Result<Self> {
        if input.schema_version != MANIFEST_SCHEMA {
            return Err(format!(
                "manifest schema must be {MANIFEST_SCHEMA}, found {}",
                input.schema_version
            ));
        }
        validate_semver(&input.release_version)?;
        if input.release_sequence == 0
            || input.minimum_accepted_release_sequence == 0
            || input.minimum_accepted_release_sequence > input.release_sequence
        {
            return Err("release sequence and minimum accepted sequence are invalid".to_owned());
        }
        if input.rust_toolchain != "1.96.0-x86_64-pc-windows-msvc" {
            return Err("manifest Rust toolchain must be 1.96.0-x86_64-pc-windows-msvc".to_owned());
        }
        if input.target != "x86_64-pc-windows-msvc" {
            return Err("manifest target must be x86_64-pc-windows-msvc".to_owned());
        }
        if input.cargo_audit_version != "0.22.2" {
            return Err("manifest cargo-audit version must be 0.22.2".to_owned());
        }

        let protocol_profile_core = read_bounded(
            &input.protocol_profile_core_path,
            4096,
            "ProtocolProfileCore",
        )?;
        let limit_set_core = read_bounded(&input.limit_set_core_path, 1024, "LimitSetCore")?;
        let release_root_set_core = read_bounded(
            &input.release_root_set_core_path,
            1024,
            "ReleaseRootSetCore",
        )?;
        let cores = validate_cores(
            &protocol_profile_core,
            &limit_set_core,
            &release_root_set_core,
        )?;

        let mut artifacts = input
            .artifacts
            .into_iter()
            .map(Artifact::try_from)
            .collect::<Result<Vec<_>>>()?;
        artifacts.sort_by(|left, right| left.path.cmp(&right.path));
        validate_artifacts(&artifacts)?;

        let unsigned_build_sha256 =
            parse_hex_array::<32>(&input.unsigned_build_sha256, "unsignedBuildSha256")?;
        let local_build_a_sha256 =
            parse_hex_array::<32>(&input.local_build_a_sha256, "localBuildASha256")?;
        let local_build_b_sha256 =
            parse_hex_array::<32>(&input.local_build_b_sha256, "localBuildBSha256")?;
        if unsigned_build_sha256 != local_build_a_sha256
            || unsigned_build_sha256 != local_build_b_sha256
        {
            return Err("the two local independent-target builds do not match".to_owned());
        }
        if input.unsigned_build_size == 0 {
            return Err("unsigned build size must be greater than zero".to_owned());
        }

        verify_core_artifact(&artifacts, "protocol-profile-core", &protocol_profile_core)?;
        verify_core_artifact(&artifacts, "limit-set-core", &limit_set_core)?;
        verify_core_artifact(&artifacts, "release-root-set-core", &release_root_set_core)?;

        Ok(Self {
            schema_version: input.schema_version,
            release_version: input.release_version,
            release_sequence: input.release_sequence,
            minimum_accepted_release_sequence: input.minimum_accepted_release_sequence,
            source_commit: parse_hex_array::<20>(&input.source_commit, "sourceCommit")?,
            source_commit_timestamp: input.source_commit_timestamp,
            rust_toolchain: input.rust_toolchain,
            target: input.target,
            cargo_lock_sha256: parse_hex_array::<32>(&input.cargo_lock_sha256, "cargoLockSha256")?,
            driver_cargo_lock_sha256: parse_hex_array::<32>(
                &input.driver_cargo_lock_sha256,
                "driverCargoLockSha256",
            )?,
            release_tool_cargo_lock_sha256: parse_hex_array::<32>(
                &input.release_tool_cargo_lock_sha256,
                "releaseToolCargoLockSha256",
            )?,
            advisory_database_commit: parse_hex_array::<20>(
                &input.advisory_database_commit,
                "advisoryDatabaseCommit",
            )?,
            cargo_audit_version: input.cargo_audit_version,
            unsigned_build_sha256,
            unsigned_build_size: input.unsigned_build_size,
            local_build_a_sha256,
            local_build_b_sha256,
            artifacts,
            protocol_profile_core,
            limit_set_core,
            release_root_set_core,
            protocol_profile_id: cores.profile_id,
            limit_set_id: cores.limit_set_id,
            release_root_set_hash: cores.release_root_set_hash,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        cbor_map(&mut output, 24);
        for key in 0..=23 {
            cbor_uint(&mut output, key);
            match key {
                0 => cbor_uint(&mut output, self.schema_version),
                1 => cbor_text(&mut output, &self.release_version),
                2 => cbor_uint(&mut output, self.release_sequence),
                3 => cbor_uint(&mut output, self.minimum_accepted_release_sequence),
                4 => cbor_bytes(&mut output, &self.source_commit),
                5 => cbor_uint(&mut output, self.source_commit_timestamp),
                6 => cbor_text(&mut output, &self.rust_toolchain),
                7 => cbor_text(&mut output, &self.target),
                8 => cbor_bytes(&mut output, &self.cargo_lock_sha256),
                9 => cbor_bytes(&mut output, &self.driver_cargo_lock_sha256),
                10 => cbor_bytes(&mut output, &self.release_tool_cargo_lock_sha256),
                11 => cbor_bytes(&mut output, &self.advisory_database_commit),
                12 => cbor_text(&mut output, &self.cargo_audit_version),
                13 => cbor_bytes(&mut output, &self.unsigned_build_sha256),
                14 => cbor_bytes(&mut output, &self.local_build_a_sha256),
                15 => cbor_bytes(&mut output, &self.local_build_b_sha256),
                16 => {
                    cbor_array(&mut output, self.artifacts.len() as u64);
                    for artifact in &self.artifacts {
                        encode_artifact(&mut output, artifact);
                    }
                }
                17 => cbor_bytes(&mut output, &self.protocol_profile_core),
                18 => cbor_bytes(&mut output, &self.limit_set_core),
                19 => cbor_bytes(&mut output, &self.release_root_set_core),
                20 => cbor_bytes(&mut output, &self.protocol_profile_id),
                21 => cbor_bytes(&mut output, &self.limit_set_id),
                22 => cbor_bytes(&mut output, &self.release_root_set_hash),
                23 => cbor_uint(&mut output, self.unsigned_build_size),
                _ => unreachable!(),
            }
        }
        output
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = CborReader::new(bytes);
        if reader.map_len()? != 24 {
            return Err("release manifest must contain exactly 24 registered keys".to_owned());
        }
        let schema_version = read_key_uint(&mut reader, 0)?;
        let release_version = read_key_text(&mut reader, 1, 64)?;
        let release_sequence = read_key_uint(&mut reader, 2)?;
        let minimum_accepted_release_sequence = read_key_uint(&mut reader, 3)?;
        let source_commit = read_key_array::<20>(&mut reader, 4)?;
        let source_commit_timestamp = read_key_uint(&mut reader, 5)?;
        let rust_toolchain = read_key_text(&mut reader, 6, 128)?;
        let target = read_key_text(&mut reader, 7, 128)?;
        let cargo_lock_sha256 = read_key_array::<32>(&mut reader, 8)?;
        let driver_cargo_lock_sha256 = read_key_array::<32>(&mut reader, 9)?;
        let release_tool_cargo_lock_sha256 = read_key_array::<32>(&mut reader, 10)?;
        let advisory_database_commit = read_key_array::<20>(&mut reader, 11)?;
        let cargo_audit_version = read_key_text(&mut reader, 12, 64)?;
        let unsigned_build_sha256 = read_key_array::<32>(&mut reader, 13)?;
        let local_build_a_sha256 = read_key_array::<32>(&mut reader, 14)?;
        let local_build_b_sha256 = read_key_array::<32>(&mut reader, 15)?;

        expect_key(&mut reader, 16)?;
        let artifact_count = reader.array_len()? as usize;
        if artifact_count == 0 || artifact_count > 4096 {
            return Err("release manifest artifact count must be in 1..=4096".to_owned());
        }
        let mut artifacts = Vec::with_capacity(artifact_count);
        for _ in 0..artifact_count {
            artifacts.push(decode_artifact(&mut reader)?);
        }

        let protocol_profile_core = read_key_bytes(&mut reader, 17, 4096)?;
        let limit_set_core = read_key_bytes(&mut reader, 18, 1024)?;
        let release_root_set_core = read_key_bytes(&mut reader, 19, 1024)?;
        let protocol_profile_id = read_key_array::<32>(&mut reader, 20)?;
        let limit_set_id = read_key_array::<32>(&mut reader, 21)?;
        let release_root_set_hash = read_key_array::<32>(&mut reader, 22)?;
        let unsigned_build_size = read_key_uint(&mut reader, 23)?;
        reader.finish()?;

        let manifest = Self {
            schema_version,
            release_version,
            release_sequence,
            minimum_accepted_release_sequence,
            source_commit,
            source_commit_timestamp,
            rust_toolchain,
            target,
            cargo_lock_sha256,
            driver_cargo_lock_sha256,
            release_tool_cargo_lock_sha256,
            advisory_database_commit,
            cargo_audit_version,
            unsigned_build_sha256,
            unsigned_build_size,
            local_build_a_sha256,
            local_build_b_sha256,
            artifacts,
            protocol_profile_core,
            limit_set_core,
            release_root_set_core,
            protocol_profile_id,
            limit_set_id,
            release_root_set_hash,
        };
        manifest.validate_decoded(bytes)?;
        Ok(manifest)
    }

    fn validate_decoded(&self, original: &[u8]) -> Result<()> {
        if self.schema_version != MANIFEST_SCHEMA {
            return Err("unknown release manifest schema".to_owned());
        }
        validate_semver(&self.release_version)?;
        if self.release_sequence == 0
            || self.minimum_accepted_release_sequence == 0
            || self.minimum_accepted_release_sequence > self.release_sequence
        {
            return Err("invalid release version sequence policy".to_owned());
        }
        if self.rust_toolchain != "1.96.0-x86_64-pc-windows-msvc"
            || self.target != "x86_64-pc-windows-msvc"
            || self.cargo_audit_version != "0.22.2"
        {
            return Err("release toolchain metadata does not match the fixed gate".to_owned());
        }
        if self.unsigned_build_sha256 != self.local_build_a_sha256
            || self.unsigned_build_sha256 != self.local_build_b_sha256
        {
            return Err("local independent-target build hashes differ".to_owned());
        }
        if self.unsigned_build_size == 0 {
            return Err("unsigned build size must be greater than zero".to_owned());
        }
        validate_artifacts(&self.artifacts)?;
        let cores = validate_cores(
            &self.protocol_profile_core,
            &self.limit_set_core,
            &self.release_root_set_core,
        )?;
        if cores.profile_id != self.protocol_profile_id
            || cores.limit_set_id != self.limit_set_id
            || cores.release_root_set_hash != self.release_root_set_hash
        {
            return Err("manifest core identifiers do not match the embedded cores".to_owned());
        }
        verify_core_artifact(
            &self.artifacts,
            "protocol-profile-core",
            &self.protocol_profile_core,
        )?;
        verify_core_artifact(&self.artifacts, "limit-set-core", &self.limit_set_core)?;
        verify_core_artifact(
            &self.artifacts,
            "release-root-set-core",
            &self.release_root_set_core,
        )?;
        if self.encode() != original {
            return Err("release manifest is not deterministic canonical CBOR".to_owned());
        }
        Ok(())
    }

    fn summary(
        &self,
        payload: &[u8],
        project_signature_valid: bool,
        project_signing_kid: Option<[u8; 16]>,
    ) -> Result<ManifestSummary> {
        let roots = parse_release_roots(&self.release_root_set_core)?;
        Ok(ManifestSummary {
            schema_version: self.schema_version,
            release_version: self.release_version.clone(),
            release_sequence: self.release_sequence,
            minimum_accepted_release_sequence: self.minimum_accepted_release_sequence,
            source_commit: hex::encode(self.source_commit),
            source_commit_timestamp: self.source_commit_timestamp,
            rust_toolchain: self.rust_toolchain.clone(),
            target: self.target.clone(),
            cargo_lock_sha256: hex::encode(self.cargo_lock_sha256),
            driver_cargo_lock_sha256: hex::encode(self.driver_cargo_lock_sha256),
            release_tool_cargo_lock_sha256: hex::encode(self.release_tool_cargo_lock_sha256),
            advisory_database_commit: hex::encode(self.advisory_database_commit),
            cargo_audit_version: self.cargo_audit_version.clone(),
            unsigned_build_sha256: hex::encode(self.unsigned_build_sha256),
            unsigned_build_size: self.unsigned_build_size,
            local_build_a_sha256: hex::encode(self.local_build_a_sha256),
            local_build_b_sha256: hex::encode(self.local_build_b_sha256),
            manifest_payload_sha256: hex::encode(sha256(payload)),
            protocol_profile_id: hex::encode(self.protocol_profile_id),
            limit_set_id: hex::encode(self.limit_set_id),
            release_root_set_hash: hex::encode(self.release_root_set_hash),
            release_root_public_keys: roots.iter().map(hex::encode).collect(),
            artifacts: self.artifacts.clone(),
            project_signature_valid,
            project_signing_kid: project_signing_kid.map(hex::encode),
        })
    }
}

impl TryFrom<ArtifactInput> for Artifact {
    type Error = String;

    fn try_from(value: ArtifactInput) -> Result<Self> {
        validate_artifact_path(&value.path)?;
        validate_short_text(&value.role, "artifact role")?;
        validate_short_text(&value.component, "artifact component")?;
        validate_short_text(&value.version, "artifact version")?;
        if value.size == 0 {
            return Err(format!("artifact '{}' must not be empty", value.path));
        }
        let sha256 = hex::encode(parse_hex_array::<32>(&value.sha256, "artifact SHA-256")?);
        let authenticode_certificate_sha256 = value
            .authenticode_certificate_sha256
            .map(|hash| {
                parse_hex_array::<32>(&hash, "Authenticode certificate SHA-256").map(hex::encode)
            })
            .transpose()?;
        Ok(Self {
            path: value.path,
            role: value.role,
            component: value.component,
            version: value.version,
            size: value.size,
            sha256,
            authenticode_certificate_sha256,
        })
    }
}

fn validate_artifacts(artifacts: &[Artifact]) -> Result<()> {
    if artifacts.is_empty() || artifacts.len() > 4096 {
        return Err("artifact count must be in 1..=4096".to_owned());
    }
    let mut prior_path: Option<&str> = None;
    let mut roles = HashSet::new();
    let mut components = HashSet::new();
    for artifact in artifacts {
        validate_artifact_path(&artifact.path)?;
        validate_short_text(&artifact.role, "artifact role")?;
        validate_short_text(&artifact.component, "artifact component")?;
        validate_short_text(&artifact.version, "artifact version")?;
        parse_hex_array::<32>(&artifact.sha256, "artifact SHA-256")?;
        if let Some(cert) = &artifact.authenticode_certificate_sha256 {
            parse_hex_array::<32>(cert, "Authenticode certificate SHA-256")?;
        }
        if artifact.size == 0 {
            return Err(format!("artifact '{}' must not be empty", artifact.path));
        }
        if let Some(prior) = prior_path {
            if prior >= artifact.path.as_str() {
                return Err("artifact paths must be strictly sorted and unique".to_owned());
            }
        }
        prior_path = Some(&artifact.path);
        roles.insert(artifact.role.as_str());
        components.insert(artifact.component.as_str());
    }
    for required_role in [
        "client",
        "installer",
        "protocol-profile-core",
        "limit-set-core",
        "release-root-set-core",
        "license",
        "sbom",
    ] {
        if !roles.contains(required_role) {
            return Err(format!(
                "manifest is missing required artifact role '{required_role}'"
            ));
        }
    }
    for required_component in ["nyarl", "tor", "lyrebird"] {
        if !components.contains(required_component) {
            return Err(format!(
                "manifest is missing required component '{required_component}'"
            ));
        }
    }
    for role in ["client", "installer"] {
        let matching: Vec<_> = artifacts.iter().filter(|item| item.role == role).collect();
        if matching.len() != 1 || matching[0].authenticode_certificate_sha256.is_none() {
            return Err(format!(
                "manifest must contain exactly one Authenticode-pinned '{role}' artifact"
            ));
        }
    }
    Ok(())
}

fn verify_core_artifact(artifacts: &[Artifact], role: &str, bytes: &[u8]) -> Result<()> {
    let matching: Vec<_> = artifacts.iter().filter(|item| item.role == role).collect();
    if matching.len() != 1 {
        return Err(format!(
            "manifest must contain exactly one '{role}' artifact"
        ));
    }
    let artifact = matching[0];
    if artifact.size != bytes.len() as u64 || artifact.sha256 != hex::encode(sha256(bytes)) {
        return Err(format!("embedded {role} does not match its artifact entry"));
    }
    Ok(())
}

fn validate_cores(profile: &[u8], limits: &[u8], roots: &[u8]) -> Result<CoreSummary> {
    let limit_set_id = validate_limit_set(limits)?;
    let root_keys = parse_release_roots(roots)?;
    let release_root_set_hash = hash_domain(ROOT_DOMAIN, roots);
    let profile_fields = validate_profile(profile, &limit_set_id, &release_root_set_hash)?;
    Ok(CoreSummary {
        profile_id: hash_domain(PROFILE_DOMAIN, profile),
        limit_set_id,
        release_root_set_hash,
        root_keys,
        mls_cipher_suite: profile_fields.0,
        mls_required_extensions: profile_fields.1,
    })
}

fn validate_limit_set(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.len() != 2 + LIMIT_COUNT * 10 {
        return Err(format!(
            "LimitSetCore must be exactly {} bytes",
            2 + LIMIT_COUNT * 10
        ));
    }
    let count = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if count != LIMIT_COUNT {
        return Err(format!("LimitSetCore count must be {LIMIT_COUNT}"));
    }
    let mut offset = 2;
    for (index, expected_value) in LIMIT_VALUES.iter().enumerate() {
        let code = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let value = u64::from_be_bytes(
            bytes[offset + 2..offset + 10]
                .try_into()
                .map_err(|_| "invalid LimitSetCore entry".to_owned())?,
        );
        let expected_code = (index + 1) as u16;
        if code != expected_code || value != *expected_value {
            return Err(format!(
                "LimitSetCore entry 0x{expected_code:04x} mismatch: found code 0x{code:04x}, value {value}, expected {expected_value}"
            ));
        }
        offset += 10;
    }
    Ok(hash_domain(LIMIT_DOMAIN, bytes))
}

fn parse_release_roots(bytes: &[u8]) -> Result<Vec<[u8; 32]>> {
    if bytes.len() < 34 {
        return Err("ReleaseRootSetCore is too short".to_owned());
    }
    let count = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if !(1..=16).contains(&count) || bytes.len() != 2 + count * 32 {
        return Err("ReleaseRootSetCore must contain exactly 1..=16 roots".to_owned());
    }
    let mut roots = Vec::with_capacity(count);
    for chunk in bytes[2..].chunks_exact(32) {
        roots.push(
            chunk
                .try_into()
                .map_err(|_| "invalid release root".to_owned())?,
        );
    }
    for pair in roots.windows(2) {
        if pair[0] >= pair[1] {
            return Err("release roots must be strictly sorted and unique".to_owned());
        }
    }
    for root in &roots {
        let key = VerifyingKey::from_bytes(root)
            .map_err(|error| format!("invalid Ed25519 release root: {error}"))?;
        if key.is_weak() {
            return Err("weak/small-order Ed25519 release roots are forbidden".to_owned());
        }
    }
    Ok(roots)
}

fn validate_profile(
    bytes: &[u8],
    expected_limit_id: &[u8; 32],
    expected_root_hash: &[u8; 32],
) -> Result<(u16, Vec<u16>)> {
    let mut reader = TlsReader::new(bytes);
    if reader.u16()? != 1 || reader.u16()? != 1 || reader.u16()? != 1 {
        return Err("ProtocolProfileCore schema and MLS protocol version must be 1".to_owned());
    }
    let mls_cipher_suite = reader.u16()?;
    if mls_cipher_suite == 0 {
        return Err(
            "ProtocolProfileCore MLS cipher suite must be explicitly registered".to_owned(),
        );
    }
    if reader.u16()? != 1 {
        return Err("ProtocolProfileCore credential type must be BasicCredential=1".to_owned());
    }
    let extension_count = reader.u16()? as usize;
    if extension_count > 64 {
        return Err("ProtocolProfileCore has more than 64 MLS extensions".to_owned());
    }
    let mut extensions = Vec::with_capacity(extension_count);
    for _ in 0..extension_count {
        extensions.push(reader.u16()?);
    }
    for pair in extensions.windows(2) {
        if pair[0] >= pair[1] {
            return Err("ProtocolProfileCore MLS extensions must be strictly sorted".to_owned());
        }
    }
    if reader.u8()? != 1
        || reader.u16()? != 0x0020
        || reader.u16()? != 0x0001
        || reader.u16()? != 0x0003
        || reader.u16()? != 1
        || reader.u16()? != 1
        || reader.u16()? != 1
        || reader.u16()? != 0x0807
        || reader.u16()? != 0x0807
    {
        return Err("ProtocolProfileCore fixed algorithm profile mismatch".to_owned());
    }
    let limit_id = reader.array::<32>()?;
    let root_hash = reader.array::<32>()?;
    reader.finish()?;
    if &limit_id != expected_limit_id || &root_hash != expected_root_hash {
        return Err("ProtocolProfileCore does not bind the supplied limit/root cores".to_owned());
    }
    Ok((mls_cipher_suite, extensions))
}

fn verify_cose_sign1(cose: &[u8], expected_payload: &[u8], roots: &[u8]) -> Result<[u8; 16]> {
    let root_keys = parse_release_roots(roots)?;
    let mut reader = CborReader::new(cose);
    if reader.array_len()? != 4 {
        return Err("COSE_Sign1 must be an untagged four-item array".to_owned());
    }
    let protected = reader.bytes(4096)?;
    if reader.map_len()? != 0 {
        return Err("COSE_Sign1 unprotected header must be empty".to_owned());
    }
    let payload = reader.bytes(64 * 1024 * 1024)?;
    if payload != expected_payload {
        return Err("COSE_Sign1 embedded payload does not equal the reviewed manifest".to_owned());
    }
    let signature_bytes = reader.bytes(64)?;
    if signature_bytes.len() != 64 {
        return Err("COSE_Sign1 Ed25519 signature must be 64 bytes".to_owned());
    }
    reader.finish()?;

    let mut matching: Option<([u8; 16], [u8; 32])> = None;
    for root in root_keys {
        let kid = cose_key_kid(&root);
        if protected == encode_protected_header(&kid) && matching.replace((kid, root)).is_some() {
            return Err("COSE key ID is ambiguous across release roots".to_owned());
        }
    }
    let (kid, root) = matching.ok_or_else(|| {
        "COSE protected header is non-canonical or its key ID is not in ReleaseRootSetCore"
            .to_owned()
    })?;
    let sig_structure = encode_sig_structure(&protected, expected_payload);
    let verifying_key = VerifyingKey::from_bytes(&root)
        .map_err(|error| format!("invalid release root key: {error}"))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| format!("invalid Ed25519 signature encoding: {error}"))?;
    verifying_key
        .verify_strict(&sig_structure, &signature)
        .map_err(|_| "project release signature verification failed".to_owned())?;

    let canonical = encode_cose_sign1(&protected, expected_payload, &signature_bytes);
    if canonical != cose {
        return Err("COSE_Sign1 is not deterministic canonical CBOR".to_owned());
    }
    Ok(kid)
}

fn encode_protected_header(kid: &[u8; 16]) -> Vec<u8> {
    let mut output = Vec::new();
    cbor_map(&mut output, 3);
    cbor_uint(&mut output, 1);
    cbor_negative(&mut output, -8);
    cbor_uint(&mut output, 3);
    cbor_text(&mut output, RELEASE_CONTENT_TYPE);
    cbor_uint(&mut output, 4);
    cbor_bytes(&mut output, kid);
    output
}

fn encode_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    cbor_array(&mut output, 4);
    cbor_text(&mut output, "Signature1");
    cbor_bytes(&mut output, protected);
    cbor_bytes(&mut output, &[]);
    cbor_bytes(&mut output, payload);
    output
}

fn encode_cose_sign1(protected: &[u8], payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    cbor_array(&mut output, 4);
    cbor_bytes(&mut output, protected);
    cbor_map(&mut output, 0);
    cbor_bytes(&mut output, payload);
    cbor_bytes(&mut output, signature);
    output
}

fn cose_key_kid(root: &[u8; 32]) -> [u8; 16] {
    let mut cose_key = Vec::new();
    cbor_map(&mut cose_key, 4);
    cbor_uint(&mut cose_key, 1);
    cbor_uint(&mut cose_key, 1);
    cbor_uint(&mut cose_key, 3);
    cbor_negative(&mut cose_key, -8);
    cbor_negative(&mut cose_key, -1);
    cbor_uint(&mut cose_key, 6);
    cbor_negative(&mut cose_key, -2);
    cbor_bytes(&mut cose_key, root);
    let digest = sha256(&cose_key);
    digest[..16].try_into().expect("fixed SHA-256 prefix")
}

fn encode_artifact(output: &mut Vec<u8>, artifact: &Artifact) {
    cbor_map(output, 7);
    cbor_uint(output, 0);
    cbor_text(output, &artifact.path);
    cbor_uint(output, 1);
    cbor_text(output, &artifact.role);
    cbor_uint(output, 2);
    cbor_text(output, &artifact.component);
    cbor_uint(output, 3);
    cbor_text(output, &artifact.version);
    cbor_uint(output, 4);
    cbor_uint(output, artifact.size);
    cbor_uint(output, 5);
    cbor_bytes(
        output,
        &hex::decode(&artifact.sha256).expect("validated artifact digest"),
    );
    cbor_uint(output, 6);
    if let Some(cert) = &artifact.authenticode_certificate_sha256 {
        cbor_bytes(
            output,
            &hex::decode(cert).expect("validated certificate digest"),
        );
    } else {
        cbor_null(output);
    }
}

fn decode_artifact(reader: &mut CborReader<'_>) -> Result<Artifact> {
    if reader.map_len()? != 7 {
        return Err("artifact map must contain exactly seven keys".to_owned());
    }
    let path = read_key_text(reader, 0, 240)?;
    let role = read_key_text(reader, 1, 64)?;
    let component = read_key_text(reader, 2, 128)?;
    let version = read_key_text(reader, 3, 128)?;
    let size = read_key_uint(reader, 4)?;
    let sha256 = hex::encode(read_key_array::<32>(reader, 5)?);
    expect_key(reader, 6)?;
    let authenticode_certificate_sha256 = if reader.peek() == Some(0xf6) {
        reader.null()?;
        None
    } else {
        Some(hex::encode(reader.array::<32>()?))
    };
    Ok(Artifact {
        path,
        role,
        component,
        version,
        size,
        sha256,
        authenticode_certificate_sha256,
    })
}

fn read_key_uint(reader: &mut CborReader<'_>, key: u64) -> Result<u64> {
    expect_key(reader, key)?;
    reader.uint()
}

fn read_key_text(reader: &mut CborReader<'_>, key: u64, max: usize) -> Result<String> {
    expect_key(reader, key)?;
    reader.text(max)
}

fn read_key_bytes(reader: &mut CborReader<'_>, key: u64, max: usize) -> Result<Vec<u8>> {
    expect_key(reader, key)?;
    reader.bytes(max)
}

fn read_key_array<const N: usize>(reader: &mut CborReader<'_>, key: u64) -> Result<[u8; N]> {
    expect_key(reader, key)?;
    reader.array::<N>()
}

fn expect_key(reader: &mut CborReader<'_>, expected: u64) -> Result<()> {
    let actual = reader.uint()?;
    if actual != expected {
        return Err(format!(
            "unexpected CBOR map key {actual}; expected registered key {expected}"
        ));
    }
    Ok(())
}

struct TlsReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> TlsReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn u8(&mut self) -> Result<u8> {
        if self.offset >= self.data.len() {
            return Err("truncated ProtocolProfileCore".to_owned());
        }
        let value = self.data[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| "truncated ProtocolProfileCore array".to_owned())
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| "ProtocolProfileCore length overflow".to_owned())?;
        if end > self.data.len() {
            return Err("truncated ProtocolProfileCore".to_owned());
        }
        let value = &self.data[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn finish(self) -> Result<()> {
        if self.offset != self.data.len() {
            return Err("ProtocolProfileCore contains trailing bytes".to_owned());
        }
        Ok(())
    }
}

struct CborReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> CborReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.offset).copied()
    }

    fn uint(&mut self) -> Result<u64> {
        let (major, value) = self.head()?;
        if major != 0 {
            return Err("expected unsigned CBOR integer".to_owned());
        }
        Ok(value)
    }

    fn bytes(&mut self, maximum: usize) -> Result<Vec<u8>> {
        let (major, length) = self.head()?;
        if major != 2 || length > maximum as u64 {
            return Err("invalid or oversized CBOR byte string".to_owned());
        }
        Ok(self.take(length as usize)?.to_vec())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.bytes(N)?;
        if bytes.len() != N {
            return Err(format!("CBOR byte string must be exactly {N} bytes"));
        }
        bytes
            .try_into()
            .map_err(|_| "invalid fixed byte string".to_owned())
    }

    fn text(&mut self, maximum: usize) -> Result<String> {
        let (major, length) = self.head()?;
        if major != 3 || length > maximum as u64 {
            return Err("invalid or oversized CBOR text string".to_owned());
        }
        let bytes = self.take(length as usize)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "CBOR text string is not valid UTF-8".to_owned())?;
        validate_short_text(text, "CBOR text")?;
        Ok(text.to_owned())
    }

    fn array_len(&mut self) -> Result<u64> {
        let (major, length) = self.head()?;
        if major != 4 {
            return Err("expected CBOR array".to_owned());
        }
        Ok(length)
    }

    fn map_len(&mut self) -> Result<u64> {
        let (major, length) = self.head()?;
        if major != 5 {
            return Err("expected CBOR map".to_owned());
        }
        Ok(length)
    }

    fn null(&mut self) -> Result<()> {
        if self.take(1)? != [0xf6] {
            return Err("expected CBOR null".to_owned());
        }
        Ok(())
    }

    fn head(&mut self) -> Result<(u8, u64)> {
        let initial = *self
            .take(1)?
            .first()
            .ok_or_else(|| "truncated CBOR".to_owned())?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        let value = match additional {
            0..=23 => additional as u64,
            24 => {
                let value = self.take(1)?[0] as u64;
                if value < 24 {
                    return Err("non-canonical CBOR integer/length".to_owned());
                }
                value
            }
            25 => {
                let bytes = self.take(2)?;
                let value = u16::from_be_bytes([bytes[0], bytes[1]]) as u64;
                if value <= u8::MAX as u64 {
                    return Err("non-canonical CBOR integer/length".to_owned());
                }
                value
            }
            26 => {
                let bytes = self.take(4)?;
                let value = u32::from_be_bytes(bytes.try_into().expect("four bytes")) as u64;
                if value <= u16::MAX as u64 {
                    return Err("non-canonical CBOR integer/length".to_owned());
                }
                value
            }
            27 => {
                let bytes = self.take(8)?;
                let value = u64::from_be_bytes(bytes.try_into().expect("eight bytes"));
                if value <= u32::MAX as u64 {
                    return Err("non-canonical CBOR integer/length".to_owned());
                }
                value
            }
            _ => {
                return Err(
                    "indefinite, tagged, floating, or reserved CBOR is forbidden".to_owned(),
                )
            }
        };
        Ok((major, value))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| "CBOR length overflow".to_owned())?;
        if end > self.data.len() {
            return Err("truncated CBOR".to_owned());
        }
        let value = &self.data[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn finish(self) -> Result<()> {
        if self.offset != self.data.len() {
            return Err("trailing CBOR bytes are forbidden".to_owned());
        }
        Ok(())
    }
}

fn cbor_uint(output: &mut Vec<u8>, value: u64) {
    cbor_major(output, 0, value);
}

fn cbor_negative(output: &mut Vec<u8>, value: i64) {
    assert!(value < 0);
    cbor_major(output, 1, (-1 - value) as u64);
}

fn cbor_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    cbor_major(output, 2, bytes.len() as u64);
    output.extend_from_slice(bytes);
}

fn cbor_text(output: &mut Vec<u8>, text: &str) {
    cbor_major(output, 3, text.len() as u64);
    output.extend_from_slice(text.as_bytes());
}

fn cbor_array(output: &mut Vec<u8>, length: u64) {
    cbor_major(output, 4, length);
}

fn cbor_map(output: &mut Vec<u8>, length: u64) {
    cbor_major(output, 5, length);
}

fn cbor_null(output: &mut Vec<u8>) {
    output.push(0xf6);
}

fn cbor_major(output: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    match value {
        0..=23 => output.push(prefix | value as u8),
        24..=0xff => output.extend_from_slice(&[prefix | 24, value as u8]),
        0x100..=0xffff => {
            output.push(prefix | 25);
            output.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            output.push(prefix | 26);
            output.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            output.push(prefix | 27);
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn hash_domain(domain: &[u8], value: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(value);
    hasher.finalize().into()
}

fn sha256(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

fn parse_hex_array<const N: usize>(value: &str, context: &str) -> Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "{context} must be exactly {} lowercase hexadecimal characters",
            N * 2
        ));
    }
    hex::decode(value)
        .map_err(|error| format!("decode {context}: {error}"))?
        .try_into()
        .map_err(|_| format!("{context} has the wrong length"))
}

fn validate_semver(value: &str) -> Result<()> {
    let pieces: Vec<&str> = value.split('.').collect();
    if pieces.len() != 3
        || pieces.iter().any(|piece| {
            piece.is_empty()
                || (piece.len() > 1 && piece.starts_with('0'))
                || !piece.bytes().all(|byte| byte.is_ascii_digit())
                || piece.parse::<u64>().is_err()
        })
    {
        return Err("release version must be canonical MAJOR.MINOR.PATCH".to_owned());
    }
    Ok(())
}

fn validate_short_text(value: &str, context: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || value
            .chars()
            .any(|character| character.is_control() || character == '\u{7f}')
    {
        return Err(format!(
            "{context} is empty, too long, or contains control characters"
        ));
    }
    Ok(())
}

fn validate_artifact_path(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 240
        || value.starts_with('/')
        || value.contains('\\')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
        || value
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        return Err(format!("invalid artifact path '{value}'"));
    }
    Ok(())
}

fn read_bounded(path: &Path, maximum: u64, context: &str) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("read metadata for {context} '{}': {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("{context} must be a regular file"));
    }
    if metadata.len() == 0 || metadata.len() > maximum {
        return Err(format!("{context} length must be in 1..={maximum}"));
    }
    fs::read(path).map_err(|error| format!("read {context} '{}': {error}", path.display()))
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        return Err(format!(
            "refusing to overwrite '{}': already exists",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create output directory '{}': {error}", parent.display()))?;
    }
    fs::write(path, bytes).map_err(|error| format!("write '{}': {error}", path.display()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|error| format!("serialize JSON output: {error}"))?;
    bytes.push(b'\n');
    write_new_file(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn cbor_lengths_are_minimal() {
        let mut encoded = Vec::new();
        cbor_uint(&mut encoded, 23);
        cbor_uint(&mut encoded, 24);
        cbor_uint(&mut encoded, 256);
        assert_eq!(encoded, [0x17, 0x18, 0x18, 0x19, 0x01, 0x00]);
    }

    #[test]
    fn artifact_paths_reject_traversal_and_windows_separators() {
        assert!(validate_artifact_path("bin/nyarl.exe").is_ok());
        assert!(validate_artifact_path("../nyarl.exe").is_err());
        assert!(validate_artifact_path("bin\\nyarl.exe").is_err());
        assert!(validate_artifact_path("bin//nyarl.exe").is_err());
    }

    #[test]
    fn limit_registry_has_exact_first_release_shape() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(LIMIT_COUNT as u16).to_be_bytes());
        for (index, value) in LIMIT_VALUES.iter().enumerate() {
            bytes.extend_from_slice(&((index + 1) as u16).to_be_bytes());
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        assert_eq!(bytes.len(), 722);
        assert!(validate_limit_set(&bytes).is_ok());
        bytes[12] ^= 1;
        assert!(validate_limit_set(&bytes).is_err());
    }

    #[test]
    fn protected_header_is_canonical_and_complete() {
        let header = encode_protected_header(&[0x55; 16]);
        let mut reader = CborReader::new(&header);
        assert_eq!(reader.map_len().unwrap(), 3);
        assert_eq!(reader.uint().unwrap(), 1);
        let (major, value) = reader.head().unwrap();
        assert_eq!((major, value), (1, 7));
        assert_eq!(reader.uint().unwrap(), 3);
        assert_eq!(reader.text(128).unwrap(), RELEASE_CONTENT_TYPE);
        assert_eq!(reader.uint().unwrap(), 4);
        assert_eq!(reader.array::<16>().unwrap(), [0x55; 16]);
        reader.finish().unwrap();
    }

    #[test]
    fn cose_verification_accepts_only_the_embedded_release_root() {
        // RFC 8032 test vector 1. This key is test-only and is not a Nyarl release key.
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let signing_key = SigningKey::from_bytes(&seed.try_into().unwrap());
        let public_key = signing_key.verifying_key().to_bytes();
        let mut roots = Vec::new();
        roots.extend_from_slice(&1_u16.to_be_bytes());
        roots.extend_from_slice(&public_key);

        let payload = b"canonical release manifest payload";
        let kid = cose_key_kid(&public_key);
        let protected = encode_protected_header(&kid);
        let signature = signing_key.sign(&encode_sig_structure(&protected, payload));
        let cose = encode_cose_sign1(&protected, payload, &signature.to_bytes());
        assert_eq!(verify_cose_sign1(&cose, payload, &roots).unwrap(), kid);

        let mut tampered = cose;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(verify_cose_sign1(&tampered, payload, &roots).is_err());
    }
}
