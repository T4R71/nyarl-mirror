//! TPM 2.0 抽象层
//!
//! 用于将身份种子密封（seal）到本机 TPM 芯片。
//! 即使 fjall DB 与相关密封数据被窃取，没有原始 TPM 芯片也无法解密。
//!
//! ## 平台支持
//! - Windows: 使用 `NCrypt` (CNG) + Microsoft Platform Crypto Provider
//! - 其他: 回退到软件设备锁定（编译为空操作）
//!
//! ## 安全假设
//! TPM 仅用于密钥存储（seal/unseal），密钥永远无法从 TPM 导出。
//!
//! ## padding 为什么是 PKCS#1 而不是 OAEP
//!
//! Microsoft Platform Crypto Provider 的持久化 RSA 密钥**不支持 OAEP 加密**：
//! `NCryptEncrypt` 的大小查询会谎报成功（返回 256），真正的加密调用返回
//! `0x80090027`（`NTE_INVALID_PARAMETER`）。真机实测（见
//! `manual_real_tpm_seal_unseal_round_trip`）：同一把密钥用 PKCS#1 加密 + 解密
//! 往返稳定成功，OAEP 每次都 0x80090027；不给 padding flag 则是
//! `0x80090009`（`NTE_BAD_FLAGS`）。因此 seal 只写 PKCS#1，unseal 先试 PKCS#1，
//! 再试一次 OAEP 只为接住更早的 Windows/驱动版本可能留下的旧密文。
//!
//! ## 密钥命名与用途
//!
//! - `nyarl-tpm-key-v2`：唯一被写入新密文的密钥，创建时显式设
//!   `NCRYPT_KEY_USAGE_PROPERTY = decrypt | signing`、`Length = 2048`。
//! - `nyarl-tpm-key-v1`：更早的版本建出来的密钥，**不删除、不覆盖**，只在 v2
//!   打不开时用于解封旧数据。

use crate::error::PqcError;

/// TPM 是否可用
pub fn is_tpm_available() -> bool {
    #[cfg(target_os = "windows")]
    {
        // 尝试打开 TPM 提供程序，失败时返回 false
        win::tpm_probe().unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// 用 TPM 密封 32 字节敏感数据（如身份种子）
///
/// 返回不透明的密封 blob，只能在本机 TPM 上用 unseal 解开
///
/// # Errors
///
/// TPM 操作失败时返回 `PqcError`。
pub fn tpm_seal(plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    #[cfg(target_os = "windows")]
    {
        engine::seal(&win::Ncrypt, plaintext)
    }
    #[cfg(not(target_os = "windows"))]
    {
        _ = plaintext;
        Err(PqcError::Crypto("TPM 在当前平台不可用".into()))
    }
}

/// 用 TPM 解封密封 blob
///
/// # Errors
///
/// TPM 操作失败时返回 `PqcError`。
pub fn tpm_unseal(sealed: &[u8]) -> Result<[u8; 32], PqcError> {
    #[cfg(target_os = "windows")]
    {
        engine::unseal(&win::Ncrypt, sealed).map(|secret| *secret)
    }
    #[cfg(not(target_os = "windows"))]
    {
        _ = sealed;
        Err(PqcError::Crypto("TPM 在当前平台不可用".into()))
    }
}

/// seal / unseal 的策略层：不碰任何平台 API，只决定「用哪把密钥、什么 padding、
/// 失败顺序」。平台调用由 [`engine::Backend`] 提供，因此这一层能在没有 TPM 的
/// 机器上（包括 CI）用假后端跑通。
#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
mod engine {
    use crate::error::PqcError;
    use zeroize::Zeroizing;

    /// 写新密文用的密钥名。
    pub(super) const SEAL_KEY_NAME: &str = "nyarl-tpm-key-v2";
    /// 解封时按序尝试的密钥名：先 v2，再 v1（v1 只用于解开旧数据）。
    pub(super) const UNSEAL_KEY_NAMES: [&str; 2] = [SEAL_KEY_NAME, "nyarl-tpm-key-v1"];
    /// 密钥长度（位）。
    pub(super) const KEY_LENGTH: u32 = 2048;
    /// `NCRYPT_KEY_USAGE_PROPERTY` 的 `NCRYPT_ALLOW_DECRYPT_FLAG`。
    pub(super) const KEY_USAGE_DECRYPT: u32 = 1;
    /// `NCRYPT_KEY_USAGE_PROPERTY` 的 `NCRYPT_ALLOW_SIGNING_FLAG`。
    pub(super) const KEY_USAGE_SIGNING: u32 = 2;
    /// 创建密钥时显式要求的用途：能解密（＝能加密）与签名。
    pub(super) const KEY_USAGE: u32 = KEY_USAGE_DECRYPT | KEY_USAGE_SIGNING;

    /// RSA padding。seal 只用 [`Padding::Pkcs1`]。
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Padding {
        Pkcs1,
        Oaep,
    }

    impl Padding {
        pub(super) const fn code(self) -> &'static str {
            match self {
                Self::Pkcs1 => "PKCS1",
                Self::Oaep => "OAEP",
            }
        }
    }

    /// seal / unseal 需要的底层能力。句柄的生命周期由策略层显式开关，
    /// 实现方不必自己缓存。
    pub(super) trait Backend {
        type Provider: Copy;
        type Key: Copy;

        fn open_provider(&self) -> Result<Self::Provider, PqcError>;
        fn close_provider(&self, provider: Self::Provider);
        fn open_key(&self, provider: Self::Provider, name: &str) -> Result<Self::Key, PqcError>;
        fn create_key(
            &self,
            provider: Self::Provider,
            name: &str,
            length: u32,
            usage: u32,
        ) -> Result<Self::Key, PqcError>;
        fn close_key(&self, key: Self::Key);
        fn encrypt(
            &self,
            key: Self::Key,
            plaintext: &[u8; 32],
            padding: Padding,
        ) -> Result<Vec<u8>, PqcError>;
        fn decrypt(
            &self,
            key: Self::Key,
            sealed: &[u8],
            padding: Padding,
        ) -> Result<Zeroizing<[u8; 32]>, PqcError>;
    }

    /// 密封：优先复用 `nyarl-tpm-key-v2`，没有就按显式用途新建，再用 PKCS#1 加密。
    ///
    /// 旧密钥 `nyarl-tpm-key-v1` 不参与密封——它只可能是别的用途/别的 padding
    /// 建出来的，拿它写新密文等于把「以后能不能解开」压在历史行为上。
    pub(super) fn seal<B: Backend>(
        backend: &B,
        plaintext: &[u8; 32],
    ) -> Result<Vec<u8>, PqcError> {
        let provider = backend.open_provider()?;
        let result = seal_on(backend, provider, plaintext);
        backend.close_provider(provider);
        result
    }

    fn seal_on<B: Backend>(
        backend: &B,
        provider: B::Provider,
        plaintext: &[u8; 32],
    ) -> Result<Vec<u8>, PqcError> {
        let key = match backend.open_key(provider, SEAL_KEY_NAME) {
            Ok(key) => key,
            Err(open_error) => {
                match backend.create_key(provider, SEAL_KEY_NAME, KEY_LENGTH, KEY_USAGE) {
                    Ok(key) => key,
                    Err(create_error) => {
                        return Err(PqcError::Crypto(format!(
                            "TPM: 密封密钥 {SEAL_KEY_NAME} 打不开且新建失败（打开: {open_error}；新建: {create_error}）"
                        )));
                    }
                }
            }
        };
        let sealed = backend.encrypt(key, plaintext, Padding::Pkcs1);
        backend.close_key(key);
        sealed
    }

    /// 解封：按 [`UNSEAL_KEY_NAMES`] 顺序找密钥，每把密钥先 PKCS#1 再 OAEP。
    pub(super) fn unseal<B: Backend>(
        backend: &B,
        sealed: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let provider = backend.open_provider()?;
        let mut last_error: Option<PqcError> = None;
        for name in UNSEAL_KEY_NAMES {
            let Ok(key) = backend.open_key(provider, name) else {
                continue;
            };
            for padding in [Padding::Pkcs1, Padding::Oaep] {
                match backend.decrypt(key, sealed, padding) {
                    Ok(secret) => {
                        backend.close_key(key);
                        backend.close_provider(provider);
                        return Ok(secret);
                    }
                    Err(error) => last_error = Some(error),
                }
            }
            backend.close_key(key);
        }
        backend.close_provider(provider);
        Err(last_error.unwrap_or_else(|| {
            PqcError::Crypto(format!(
                "TPM: 没有可用的解封密钥（{}）",
                UNSEAL_KEY_NAMES.join(" / ")
            ))
        }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Mutex;

        /// 内存假后端：模拟 CNG 的持久化密钥表与 RSA 加密。
        ///
        /// 「加密」只是明文异或 + 名字前缀，够验往返；不是要模拟 RSA，而是要把
        /// 策略（用哪把密钥、哪个 padding、失败顺序）验出来。
        #[derive(Default)]
        struct FakeNcrypt {
            state: Mutex<FakeState>,
        }

        #[derive(Default)]
        struct FakeState {
            /// (名字, 长度, 用途)
            keys: Vec<(String, u32, u32)>,
            /// 每次 create_key 的入参
            created: Vec<(String, u32, u32)>,
            /// 每次 encrypt 的 (密钥名, padding)
            encryptions: Vec<(String, Padding)>,
            /// 让这些 padding 的加密失败（模拟真机拒绝 OAEP）
            reject: Vec<Padding>,
        }

        impl FakeNcrypt {
            fn with_keys(names: &[&str]) -> Self {
                let mut state = FakeState::default();
                for name in names {
                    state.keys.push(((*name).to_owned(), KEY_LENGTH, KEY_USAGE));
                }
                Self {
                    state: Mutex::new(state),
                }
            }

            fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
                self.state.lock().unwrap()
            }
        }

        fn scramble(plaintext: &[u8; 32], padding: Padding) -> Vec<u8> {
            let tag = u8::from(padding == Padding::Oaep);
            (0..=32u8)
                .map(|index| match index {
                    0 => tag,
                    _ => plaintext[usize::from(index - 1)] ^ 0x5A,
                })
                .collect()
        }

        impl Backend for FakeNcrypt {
            type Provider = u8;
            type Key = usize;

            fn open_provider(&self) -> Result<Self::Provider, PqcError> {
                Ok(0)
            }

            fn close_provider(&self, _provider: Self::Provider) {}

            fn open_key(&self, _provider: Self::Provider, name: &str) -> Result<Self::Key, PqcError> {
                self.state()
                    .keys
                    .iter()
                    .position(|(key_name, _, _)| key_name == name)
                    .ok_or_else(|| PqcError::Crypto(format!("TPM: 打不开密钥 {name}")))
            }

            fn create_key(
                &self,
                _provider: Self::Provider,
                name: &str,
                length: u32,
                usage: u32,
            ) -> Result<Self::Key, PqcError> {
                let mut state = self.state();
                state.keys.push((name.to_owned(), length, usage));
                state.created.push((name.to_owned(), length, usage));
                Ok(state.keys.len() - 1)
            }

            fn close_key(&self, _key: Self::Key) {}

            fn encrypt(
                &self,
                key: Self::Key,
                plaintext: &[u8; 32],
                padding: Padding,
            ) -> Result<Vec<u8>, PqcError> {
                let mut state = self.state();
                let Some((name, _, wanted_usage)) = state.keys.get(key).cloned() else {
                    return Err(PqcError::Crypto("TPM: 密钥句柄无效".into()));
                };
                if wanted_usage & KEY_USAGE_DECRYPT == 0 {
                    return Err(PqcError::Crypto(
                        "TPM: NCryptEncrypt 失败: 0x80090027".into(),
                    ));
                }
                state.encryptions.push((name, padding));
                if state.reject.contains(&padding) {
                    return Err(PqcError::Crypto(
                        "TPM: NCryptEncrypt 失败: 0x80090027".into(),
                    ));
                }
                Ok(scramble(plaintext, padding))
            }

            fn decrypt(
                &self,
                key: Self::Key,
                sealed: &[u8],
                padding: Padding,
            ) -> Result<Zeroizing<[u8; 32]>, PqcError> {
                let state = self.state();
                let Some((name, _, _)) = state.keys.get(key) else {
                    return Err(PqcError::Crypto("TPM: 密钥句柄无效".into()));
                };
                if sealed.len() != 33 || sealed[0] != u8::from(padding == Padding::Oaep) {
                    return Err(PqcError::Crypto(format!(
                        "TPM: NCryptDecrypt 失败({}) 于 {name}",
                        padding.code()
                    )));
                }
                let mut secret = [0u8; 32];
                for (index, byte) in sealed[1..].iter().enumerate() {
                    secret[index] = byte ^ 0x5A;
                }
                Ok(Zeroizing::new(secret))
            }
        }

        #[test]
        fn seal_creates_decryptable_v2_key_with_pkcs1_and_round_trips() {
            let backend = FakeNcrypt::default();
            let secret = [0x42u8; 32];

            let sealed = seal(&backend, &secret).expect("密封要成功");

            let state = backend.state();
            assert_eq!(
                state.created,
                vec![(SEAL_KEY_NAME.to_owned(), 2048, KEY_USAGE)],
                "第一次密封必须新建 v2 密钥，长度 2048、用途显式给出"
            );
            assert_ne!(
                state.created[0].2 & KEY_USAGE_DECRYPT,
                0,
                "新建的密钥必须允许解密（否则 NCryptEncrypt 会拒绝）"
            );
            assert_eq!(
                state.encryptions,
                vec![(SEAL_KEY_NAME.to_owned(), Padding::Pkcs1)],
                "密封必须用 v2 与 PKCS#1 padding"
            );
            drop(state);

            // 再密封一次：复用 v2，不再建第二把密钥
            let again = seal(&backend, &secret).expect("第二次密封要成功");
            assert_eq!(
                backend.state().created.len(),
                1,
                "已有 v2 时不得再建新密钥"
            );
            assert_eq!(*unseal(&backend, &sealed).expect("解封要成功"), secret);
            assert_eq!(*unseal(&backend, &again).expect("解封要成功"), secret);
        }

        #[test]
        fn seal_never_writes_with_legacy_v1_key() {
            let backend = FakeNcrypt::with_keys(&["nyarl-tpm-key-v1"]);
            seal(&backend, &[0x11u8; 32]).expect("有 v1 也要密封成功");

            let state = backend.state();
            assert_eq!(
                state.created,
                vec![(SEAL_KEY_NAME.to_owned(), 2048, KEY_USAGE)],
                "只有 v1 时必须新建 v2"
            );
            assert_eq!(
                state.encryptions,
                vec![(SEAL_KEY_NAME.to_owned(), Padding::Pkcs1)],
                "v1 仅供解封旧数据，不参与密封"
            );
        }

        #[test]
        fn unseal_falls_back_to_legacy_v1() {
            let backend = FakeNcrypt::with_keys(&["nyarl-tpm-key-v1"]);
            let secret = [0x7Fu8; 32];
            // 旧数据：假设它就是用 v1 + PKCS1 封的
            let sealed = scramble(&secret, Padding::Pkcs1);

            assert_eq!(
                *unseal(&backend, &sealed).expect("v1 的旧密文要能解开"),
                secret
            );
        }

        #[test]
        fn unseal_reports_failure_when_no_key_opens() {
            let backend = FakeNcrypt::default();
            let error = unseal(&backend, &[0u8; 33]).expect_err("没有密钥时必须报错");
            assert!(
                error.to_string().contains("没有可用的解封密钥"),
                "错误要说清是没有密钥: {error}"
            );
        }

        #[test]
        fn seal_surfaces_tpm_refusal_instead_of_faking_success() {
            let mut state = FakeState::default();
            state.reject = vec![Padding::Pkcs1];
            let backend = FakeNcrypt {
                state: Mutex::new(state),
            };

            let error = seal(&backend, &[0x01u8; 32]).expect_err("TPM 拒绝时必须报错");
            assert!(
                error.to_string().contains("0x80090027"),
                "底层错误要原样上报: {error}"
            );
        }
    }
}

// --- Windows 实现 ---
#[cfg(target_os = "windows")]
mod win {
    use super::engine::{Backend, Padding};
    use super::*;
    use std::mem;
    use windows_sys::Win32::Security::Cryptography::*;
    use zeroize::Zeroizing;

    /// `Key Usage` 的位值与 windows-sys 的常量必须一致，否则写下去的模板就错了。
    const _: () = assert!(super::engine::KEY_USAGE_DECRYPT == NCRYPT_ALLOW_DECRYPT_FLAG);
    const _: () = assert!(super::engine::KEY_USAGE_SIGNING == NCRYPT_ALLOW_SIGNING_FLAG);

    /// 提供程序名：TPM 的 CNG 存储提供程序。
    const PROVIDER: windows_sys::core::PCWSTR = windows_sys::core::w!("Microsoft Platform Crypto Provider");

    fn padding_flag(padding: Padding) -> NCRYPT_FLAGS {
        match padding {
            Padding::Pkcs1 => NCRYPT_PAD_PKCS1_FLAG,
            Padding::Oaep => NCRYPT_PAD_OAEP_FLAG,
        }
    }

    /// 真后端：句柄就是 CNG 的 `NCRYPT_HANDLE`（`usize`）。
    pub(super) struct Ncrypt;

    impl Backend for Ncrypt {
        type Provider = usize;
        type Key = usize;

        fn open_provider(&self) -> Result<Self::Provider, PqcError> {
            let mut handle: usize = 0;
            let status = unsafe { NCryptOpenStorageProvider(&mut handle, PROVIDER, 0) };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: 无法打开 Platform Crypto Provider: 0x{status:X}"
                )));
            }
            Ok(handle)
        }

        fn close_provider(&self, provider: Self::Provider) {
            unsafe { NCryptFreeObject(provider) };
        }

        fn open_key(&self, provider: Self::Provider, name: &str) -> Result<Self::Key, PqcError> {
            let mut key_handle: usize = 0;
            let wide = wide_name(name);
            let status = unsafe {
                NCryptOpenKey(provider, &mut key_handle, wide.as_ptr(), 0, NCRYPT_SILENT_FLAG)
            };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: 打不开密钥 {name}: 0x{status:X}"
                )));
            }
            Ok(key_handle)
        }

        fn create_key(
            &self,
            provider: Self::Provider,
            name: &str,
            length: u32,
            usage: u32,
        ) -> Result<Self::Key, PqcError> {
            let wide = wide_name(name);
            let mut key_handle: usize = 0;
            // 不带 NCRYPT_OVERWRITE_KEY_FLAG：同名密钥已存在时宁可失败，也不能覆盖
            // 掉一把可能已经有旧密文的密钥。
            let status = unsafe {
                NCryptCreatePersistedKey(
                    provider,
                    &mut key_handle,
                    windows_sys::core::w!("RSA"),
                    wide.as_ptr(),
                    0,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: NCryptCreatePersistedKey({name}) 失败: 0x{status:X}"
                )));
            }

            let size = u32::try_from(mem::size_of::<u32>()).unwrap_or(4);
            let status = unsafe {
                NCryptSetProperty(
                    key_handle,
                    windows_sys::core::w!("Length"),
                    std::ptr::from_ref(&length).cast::<u8>(),
                    size,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != 0 {
                unsafe { NCryptFreeObject(key_handle) };
                return Err(PqcError::Crypto(format!(
                    "TPM: 设置密钥长度失败: 0x{status:X}"
                )));
            }

            // 用途必须在 FinalizeKey 之前写进去，否则 TPM 按 provider 默认模板建，
            // 预置用途与实际能力对不上。
            let status = unsafe {
                NCryptSetProperty(
                    key_handle,
                    NCRYPT_KEY_USAGE_PROPERTY,
                    std::ptr::from_ref(&usage).cast::<u8>(),
                    size,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != 0 {
                unsafe { NCryptFreeObject(key_handle) };
                return Err(PqcError::Crypto(format!(
                    "TPM: 设置密钥用途失败: 0x{status:X}"
                )));
            }

            let status = unsafe { NCryptFinalizeKey(key_handle, NCRYPT_SILENT_FLAG) };
            if status != 0 {
                unsafe { NCryptFreeObject(key_handle) };
                return Err(PqcError::Crypto(format!(
                    "TPM: NCryptFinalizeKey 失败: 0x{status:X}"
                )));
            }
            Ok(key_handle)
        }

        fn close_key(&self, key: Self::Key) {
            unsafe { NCryptFreeObject(key) };
        }

        fn encrypt(
            &self,
            key: Self::Key,
            plaintext: &[u8; 32],
            padding: Padding,
        ) -> Result<Vec<u8>, PqcError> {
            let flags = NCRYPT_SILENT_FLAG | padding_flag(padding);
            let plain_len = u32::try_from(plaintext.len()).unwrap_or(u32::MAX);

            // 大小查询对某些 padding 会「成功」但真正的加密仍失败，因此查询只用来
            // 取缓冲区长度，成败一律以真实调用为准。
            let mut output_size: u32 = 0;
            let status = unsafe {
                NCryptEncrypt(
                    key,
                    plaintext.as_ptr(),
                    plain_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    &mut output_size,
                    flags,
                )
            };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: NCryptEncrypt 查询大小失败({}): 0x{status:X}",
                    padding.code()
                )));
            }

            let mut output = Zeroizing::new(vec![0u8; usize::try_from(output_size).unwrap_or(0)]);
            let status = unsafe {
                NCryptEncrypt(
                    key,
                    plaintext.as_ptr(),
                    plain_len,
                    std::ptr::null_mut(),
                    output.as_mut_ptr(),
                    output_size,
                    &mut output_size,
                    flags,
                )
            };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: NCryptEncrypt 失败({}): 0x{status:X}",
                    padding.code()
                )));
            }
            output.truncate(usize::try_from(output_size).unwrap_or(0));
            Ok(output.to_vec())
        }

        fn decrypt(
            &self,
            key: Self::Key,
            sealed: &[u8],
            padding: Padding,
        ) -> Result<Zeroizing<[u8; 32]>, PqcError> {
            let flags = NCRYPT_SILENT_FLAG | padding_flag(padding);
            let sealed_len = u32::try_from(sealed.len()).unwrap_or(u32::MAX);

            let mut output_size: u32 = 0;
            let status = unsafe {
                NCryptDecrypt(
                    key,
                    sealed.as_ptr(),
                    sealed_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    &mut output_size,
                    flags,
                )
            };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: NCryptDecrypt 查询大小失败({}): 0x{status:X}",
                    padding.code()
                )));
            }

            let mut output = Zeroizing::new(vec![0u8; usize::try_from(output_size).unwrap_or(0)]);
            let status = unsafe {
                NCryptDecrypt(
                    key,
                    sealed.as_ptr(),
                    sealed_len,
                    std::ptr::null_mut(),
                    output.as_mut_ptr(),
                    output_size,
                    &mut output_size,
                    flags,
                )
            };
            if status != 0 {
                return Err(PqcError::Crypto(format!(
                    "TPM: NCryptDecrypt 失败({}): 0x{status:X}",
                    padding.code()
                )));
            }
            output.truncate(usize::try_from(output_size).unwrap_or(0));
            if output.len() != 32 {
                return Err(PqcError::Crypto(format!(
                    "TPM: 解封数据长度错误 (期望 32, 实际 {})",
                    output.len()
                )));
            }
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(output.as_slice());
            Ok(secret)
        }
    }

    /// 密钥名转成 CNG 要的 NUL 结尾宽字符串（名字是编译期常量集，长度固定）。
    fn wide_name(name: &str) -> Vec<u16> {
        name.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 探测 TPM 是否可用
    pub fn tpm_probe() -> Result<bool, ()> {
        let mut handle: usize = 0;
        let status = unsafe { NCryptOpenStorageProvider(&mut handle, PROVIDER, 0) };
        if status != 0 {
            return Ok(false);
        }
        unsafe { NCryptFreeObject(handle) };
        Ok(true)
    }
}

#[cfg(all(test, target_os = "windows"))]
mod manual {
    //! 真机用例：默认 `#[ignore]`，只在有 TPM 的 Windows 上手动跑
    //! （`cargo test --lib -- --ignored manual_real_tpm`）。它会用到本机的持久化
    //! 密封密钥，CI 上不该跑。

    #[test]
    #[ignore = "手动：需要真机 TPM，会创建/使用本机持久化密钥 nyarl-tpm-key-v2"]
    fn manual_real_tpm_seal_unseal_round_trip() {
        println!("tpm available: {}", super::is_tpm_available());
        assert!(super::is_tpm_available(), "本机没有可用的 TPM 提供程序");

        let secret = [0x5Au8; 32];
        let sealed = super::tpm_seal(&secret).expect("真机密封要成功");
        println!("sealed {} bytes", sealed.len());
        assert!(
            sealed.len() <= crate::store::container::SEALED_DEVICE_LEN,
            "密封块要放得进容器头部：{} 字节",
            sealed.len()
        );

        let opened = super::tpm_unseal(&sealed).expect("真机解封要成功");
        assert_eq!(opened, secret, "同一台机器上必须解回同样的 32 字节");
    }
}
