    use super::*;

    /// 用例里的固定墙钟：时效判定全部相对同一个值，不再随真实墙钟和
    /// 进程级时钟观测状态变化。
    const FIXED_NOW_MS: u64 = 1_700_000_000_000;

    fn fixed_clock() -> test_clock::FixedClock {
        test_clock::FixedClock::set(FIXED_NOW_MS)
    }

    fn signed_genesis(policy: TransportPolicy) -> (SigningKey, SignedDevelopmentRoomGenesis) {
        let signer = SigningKey::from_bytes(&[0x31; 32]);
        let core = DevelopmentRoomGenesisCore::new(
            [0x41; 32],
            [0x51; 32],
            SigningKey::from_bytes(&[0x61; 32]).verifying_key().to_bytes(),
            policy,
            signer.verifying_key().to_bytes(),
        )
        .unwrap();
        let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer).unwrap();
        (signer, genesis)
    }

    #[test]
    fn transport_policy_wire_values_match_frozen_spec() {
        assert_eq!(TransportPolicy::TorRequired.to_wire(), 1);
        assert_eq!(TransportPolicy::DirectLocalOnly.to_wire(), 2);
        assert_eq!(
            TransportPolicy::from_wire(1).unwrap(),
            TransportPolicy::TorRequired
        );
        assert_eq!(
            TransportPolicy::from_wire(2).unwrap(),
            TransportPolicy::DirectLocalOnly
        );
        assert!(TransportPolicy::from_wire(0).is_err());
        assert!(TransportPolicy::from_wire(3).is_err());
    }

    #[test]
    fn signed_genesis_rejects_policy_or_signature_tampering() {
        let (_signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let mut wire = genesis.encode();
        let policy_offset = 2 + 32 + 32 + FINGERPRINT_SET_SLOT_LEN + 32;
        wire[policy_offset] = TransportPolicy::DirectLocalOnly.to_wire();
        assert!(SignedDevelopmentRoomGenesis::decode(&wire).is_err());

        let mut wire = genesis.encode();
        *wire.last_mut().unwrap() ^= 0x80;
        assert!(SignedDevelopmentRoomGenesis::decode(&wire).is_err());
    }

    #[test]
    fn create_capability_roundtrips_and_rejects_legacy() {
        let _fixed_clock = fixed_clock();
        let issued_at = now_ms().unwrap();
        assert_eq!(issued_at, FIXED_NOW_MS);
        let code = format_room_create_code(
            "127.0.0.1",
            9443,
            &[0x61; 32],
            &SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
            TransportPolicy::DirectLocalOnly,
            issued_at,
            &[0x71; 16],
        )
        .unwrap();
        let ParsedRoomCode::DevelopmentCreate(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development create capability");
        };
        assert_eq!(parsed.transport_policy, TransportPolicy::DirectLocalOnly);
        assert_eq!(parsed.issued_at_ms, issued_at);
        assert_eq!(
            parsed.expires_at_ms,
            issued_at + DEVELOPMENT_CREATE_CAPABILITY_TTL_MS
        );
        assert!(parse_room_invite("127.0.0.1:9443/token").is_err());
    }

    #[test]
    fn legacy_invite_without_relay_signing_key_is_rejected() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x82; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(code.strip_prefix(INVITE_CODE_PREFIX).unwrap())
            .unwrap();

        // 旧布局：[schema][genesis_len][genesis…]；旧 genesis 无 relay 签名公钥且 schema 为旧值。
        let genesis_offset = 2 + 2;
        assert_eq!(
            raw.get(genesis_offset..genesis_offset + 2).unwrap(),
            GENESIS_SCHEMA_V3.to_be_bytes()
        );
        let body_offset = genesis_offset + 2;
        let signing_offset = body_offset + 2 + 32 + 32 + FINGERPRINT_SET_SLOT_LEN;
        let mut legacy = Vec::with_capacity(raw.len() - 32);
        legacy.extend_from_slice(&raw[..genesis_offset]);
        legacy.extend_from_slice(&LEGACY_GENESIS_SCHEMA.to_be_bytes());
        legacy.extend_from_slice(&raw[body_offset..signing_offset]);
        legacy.extend_from_slice(&raw[signing_offset + 32..]);
        legacy[2..4].copy_from_slice(
            &u16::try_from(SIGNED_GENESIS_LEN - 32)
                .unwrap()
                .to_be_bytes(),
        );
        let legacy_code = format!(
            "{INVITE_CODE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(legacy)
        );

        let error = parse_room_invite(&legacy_code)
            .err()
            .expect("legacy invite must be rejected");
        assert!(
            error.contains("regenerate it with the current build"),
            "{error}"
        );
    }

    #[test]
    fn signed_invite_roundtrips_and_cross_field_tampering_fails() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x81; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert_eq!(parsed.core.transport_policy, TransportPolicy::TorRequired);

        let mut raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(code.strip_prefix(INVITE_CODE_PREFIX).unwrap())
            .unwrap();
        let invite_policy_offset = 2 + 2 + SIGNED_GENESIS_LEN_V3 + 2 + 2 + 32 + 32;
        raw[invite_policy_offset] = TransportPolicy::DirectLocalOnly.to_wire();
        let tampered = format!(
            "{INVITE_CODE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        );
        assert!(parse_room_invite(&tampered).is_err());
    }

    #[test]
    fn invite_code_carries_one_time_join_secret_suffix() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x81; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let plain = format_room_invite_code(&invite).unwrap();
        assert!(!plain.contains(INVITE_SECRET_SEPARATOR));

        let mut with_secret = invite.clone();
        with_secret.join_secret = Some([0x5a; 32]);
        let code = format_room_invite_code(&with_secret).unwrap();
        let (base, suffix) = code.split_once(INVITE_SECRET_SEPARATOR).unwrap();
        assert_eq!(base, plain);
        assert_eq!(
            suffix,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5a; 32])
        );

        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert_eq!(parsed.join_secret, Some([0x5a; 32]));
        assert_eq!(parsed.core, invite.core);

        let ParsedRoomCode::DevelopmentInvite(plain_parsed) = parse_room_invite(&plain).unwrap()
        else {
            panic!("expected development invite");
        };
        assert!(plain_parsed.join_secret.is_none());

        assert!(parse_room_invite(&format!("{plain}{INVITE_SECRET_SEPARATOR}AAAA")).is_err());
        assert!(parse_room_invite(&format!("{plain}{INVITE_SECRET_SEPARATOR}")).is_err());
        assert!(parse_room_invite(&format!("{plain}{INVITE_SECRET_SEPARATOR}!!!!")).is_err());
    }

    fn core_with_endpoints(
        endpoints: Vec<(String, [u8; 32])>,
        creator_pk: [u8; 32],
    ) -> (SigningKey, DevelopmentRoomInvite) {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x83; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap()
        .with_direct_endpoints(creator_pk, endpoints)
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        (signer, invite)
    }

    #[test]
    fn invite_v2_direct_endpoints_roundtrip_through_the_code() {
        let _fixed_clock = fixed_clock();
        let creator = SigningKey::from_bytes(&[0x61; 32]);
        let creator_pk = creator.verifying_key().to_bytes();
        let creator_peer_id = crate::crypto::kdf::peer_id_from_pk(&creator_pk);
        let stranger = crate::crypto::kdf::peer_id_from_pk(&[0x62; 32]);
        let endpoints = vec![
            ("192.168.1.20:9001".to_owned(), creator_peer_id),
            ("10.1.2.3:9002".to_owned(), stranger),
            (
                format!("{}.onion:9003", hex::encode(creator_peer_id)),
                creator_peer_id,
            ),
        ];
        let (_signer, invite) = core_with_endpoints(endpoints.clone(), creator_pk);
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        // v2 字段随签名一起往返
        assert_eq!(parsed.core.endpoints, endpoints);
        assert_eq!(parsed.core.creator_identity_pk, Some(creator_pk));
        // 只有 peer_id 等于创建者的条目进入候选集，其余被逐条拒绝
        assert_eq!(
            parsed.core.direct_endpoints(),
            vec![endpoints[0].clone(), endpoints[2].clone()]
        );
        assert_eq!(parsed.core.rejected_endpoint_count(), 1);
        assert_eq!(parsed.core.creator_peer_id(), Some(creator_peer_id));
    }

    #[test]
    fn invite_v1_without_endpoints_still_parses_but_has_no_direct_candidate() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x84; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        assert!(core.creator_identity_pk.is_none());
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert!(parsed.core.direct_endpoints().is_empty());
        assert!(parsed.core.creator_peer_id().is_none());
        assert_eq!(parsed.core.rejected_endpoint_count(), 0);
    }

    #[test]
    fn invite_v2_rejects_more_than_three_endpoints() {
        let _fixed_clock = fixed_clock();
        let creator = SigningKey::from_bytes(&[0x63; 32]);
        let creator_pk = creator.verifying_key().to_bytes();
        let creator_peer_id = crate::crypto::kdf::peer_id_from_pk(&creator_pk);
        let endpoints: Vec<(String, [u8; 32])> = (0..4)
            .map(|index| (format!("10.0.0.{}:9001", index + 1), creator_peer_id))
            .collect();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x85; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let error = core
            .with_direct_endpoints(creator_pk, endpoints)
            .expect_err("超过 3 条必须拒绝");
        assert!(error.contains('3'), "{error}");
        // 原 core 未被改动：拒绝的是这次调用，不是把邀请码整体作废
        let _ = signer;
    }

    #[test]
    fn development_profile_is_an_explicit_release_blocker() {
        assert!(!formal_release_eligible());
        assert!(!DEVELOPMENT_PROTOCOL_RELEASE_BLOCKER.is_empty());
    }

    fn legacy_v1_genesis_wire(signer: &SigningKey, fingerprint: [u8; 32]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&GENESIS_SCHEMA.to_be_bytes());
        body.extend_from_slice(&development_profile_id());
        body.extend_from_slice(&[0x41; 32]);
        body.extend_from_slice(&fingerprint);
        body.extend_from_slice(
            &SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
        );
        body.push(TransportPolicy::TorRequired.to_wire());
        body.extend_from_slice(&signer.verifying_key().to_bytes());
        let mut message = GENESIS_SIGN_DOMAIN.to_vec();
        message.extend_from_slice(&body);
        body.extend_from_slice(&signer.sign(&message).to_bytes());
        body
    }

    #[test]
    fn legacy_single_fingerprint_genesis_decodes_as_single_element_set() {
        let signer = SigningKey::from_bytes(&[0x31; 32]);
        let fingerprint = [0x51u8; 32];
        let wire = legacy_v1_genesis_wire(&signer, fingerprint);
        assert_eq!(wire.len(), SIGNED_GENESIS_LEN);
        let decoded = SignedDevelopmentRoomGenesis::decode(&wire).unwrap();
        assert_eq!(
            decoded.core.relay_tls_fingerprints,
            FingerprintSet::single(fingerprint)
        );
        assert_eq!(decoded.core.relay_tls_fingerprints.len(), 1);
        assert!(decoded.core.relay_tls_fingerprints.backup().is_none());
        // 旧码的签名与 hash 都按 v1 布局算，重新编码必须回到 v1。
        assert_eq!(decoded.encode(), wire);
        assert_eq!(decoded.core.schema(), GENESIS_SCHEMA);
    }

    #[test]
    fn backup_fingerprint_roundtrips_through_genesis_and_invite() {
        let _fixed_clock = fixed_clock();
        let signer = SigningKey::from_bytes(&[0x31; 32]);
        let primary = [0x51u8; 32];
        let backup = [0x52u8; 32];
        let set = FingerprintSet::new(primary, Some(backup)).unwrap();
        let core = DevelopmentRoomGenesisCore::new_with_fingerprints(
            [0x41; 32],
            set,
            SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
            TransportPolicy::TorRequired,
            signer.verifying_key().to_bytes(),
        )
        .unwrap();
        let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer).unwrap();
        let wire = genesis.encode();
        assert_eq!(wire.len(), SIGNED_GENESIS_LEN_V3);
        let decoded = SignedDevelopmentRoomGenesis::decode(&wire).unwrap();
        assert_eq!(decoded.core.relay_tls_fingerprints, set);
        assert_eq!(decoded.core.relay_tls_fingerprints.backup(), Some(backup));

        let issued_at = now_ms().unwrap();
        let invite_core = DevelopmentRoomInviteCore::new_with_fingerprints(
            &decoded,
            "relay.example".to_owned(),
            443,
            set,
            [0x86; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(decoded, invite_core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert_eq!(parsed.core.relay_tls_fingerprints, set);
        assert_eq!(parsed.genesis.core.relay_tls_fingerprints, set);
        assert_eq!(parsed.core.relay_tls_fingerprints.primary(), primary);
    }

    #[test]
    fn legacy_single_fingerprint_invite_core_decodes_as_single_element_set() {
        let _fixed_clock = fixed_clock();
        let fingerprint = [0x71u8; 32];
        let mut wire = Vec::new();
        wire.extend_from_slice(&INVITE_CORE_SCHEMA.to_be_bytes());
        wire.extend_from_slice(&[0x11; 32]);
        wire.extend_from_slice(&[0x12; 32]);
        wire.push(TransportPolicy::TorRequired.to_wire());
        wire.extend_from_slice(&fingerprint);
        wire.extend_from_slice(
            &SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
        );
        push_u16(&mut wire, "relay.example".len(), "relay host").unwrap();
        wire.extend_from_slice(b"relay.example");
        wire.extend_from_slice(&443u16.to_be_bytes());
        wire.extend_from_slice(&[0x87; 16]);
        let issued_at = now_ms().unwrap();
        wire.extend_from_slice(&issued_at.to_be_bytes());
        wire.extend_from_slice(&(issued_at + DEVELOPMENT_INVITE_TTL_MS).to_be_bytes());

        let parsed = DevelopmentRoomInviteCore::decode(&wire).unwrap();
        assert_eq!(
            parsed.relay_tls_fingerprints,
            FingerprintSet::single(fingerprint)
        );
        assert_eq!(parsed.relay_tls_fingerprints.len(), 1);
        assert!(parsed.creator_identity_pk.is_none());
    }

    #[test]
    fn legacy_single_fingerprint_create_code_decodes_as_single_element_set() {
        let _fixed_clock = fixed_clock();
        let fingerprint = [0x72u8; 32];
        let issued_at = now_ms().unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&CREATE_CODE_SCHEMA.to_be_bytes());
        wire.push(TransportPolicy::TorRequired.to_wire());
        wire.extend_from_slice(&fingerprint);
        wire.extend_from_slice(
            &SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
        );
        push_u16(&mut wire, 9, "relay host").unwrap();
        wire.extend_from_slice(b"127.0.0.1");
        wire.extend_from_slice(&9443u16.to_be_bytes());
        wire.extend_from_slice(&issued_at.to_be_bytes());
        wire.extend_from_slice(
            &(issued_at + DEVELOPMENT_CREATE_CAPABILITY_TTL_MS).to_be_bytes(),
        );
        wire.extend_from_slice(&[0x73; 16]);

        let parsed = DevelopmentRoomCreateCapability::decode(&wire).unwrap();
        assert_eq!(
            parsed.relay_tls_fingerprints,
            FingerprintSet::single(fingerprint)
        );
        assert_eq!(parsed.relay_tls_fingerprints.len(), 1);
    }
