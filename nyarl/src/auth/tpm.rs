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

use crate::error::PqcError;

/// TPM 是否可用
pub fn is_tpm_available() -> bool {
    #[cfg(target_os = "windows")]
    {
        // 尝试打开 TPM 提供程序，失败时返回 false
        inner::tpm_probe().unwrap_or(false)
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
        inner::tpm_seal_impl(plaintext)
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
        inner::tpm_unseal_impl(sealed)
    }
    #[cfg(not(target_os = "windows"))]
    {
        _ = sealed;
        Err(PqcError::Crypto("TPM 在当前平台不可用".into()))
    }
}

// --- Windows 实现 ---
#[cfg(target_os = "windows")]
mod inner {
    use super::*;
    use std::mem;
    use windows_sys::Win32::Security::Cryptography::*;
    use zeroize::Zeroizing;

    /// 探测 TPM 是否可用
    pub fn tpm_probe() -> Result<bool, ()> {
        let mut handle: usize = 0;
        let status = unsafe {
            NCryptOpenStorageProvider(
                &mut handle,
                windows_sys::core::w!("Microsoft Platform Crypto Provider"),
                0,
            )
        };
        if status != 0 {
            return Ok(false);
        }
        unsafe { NCryptFreeObject(handle) };
        Ok(true)
    }

    /// Open the existing persistent TPM RSA key without creating a replacement.
    fn open_existing_key(provider: usize) -> Result<usize, PqcError> {
        let mut key_handle: usize = 0;
        let status = unsafe {
            NCryptOpenKey(
                provider,
                &mut key_handle,
                windows_sys::core::w!("nyarl-tpm-key-v1"),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };

        if status == 0 {
            return Ok(key_handle);
        }
        Err(PqcError::Crypto(format!(
            "TPM: existing sealing key is unavailable: 0x{status:X}"
        )))
    }

    /// 打开或创建持久化的 TPM RSA 密钥
    fn open_or_create_key(provider: usize) -> Result<usize, PqcError> {
        if let Ok(key_handle) = open_existing_key(provider) {
            return Ok(key_handle);
        }

        // 密钥不存在，创建一个 RSA-2048 存储密钥
        let mut key_handle: usize = 0;
        let status = unsafe {
            NCryptCreatePersistedKey(
                provider,
                &mut key_handle,
                windows_sys::core::w!("RSA"),
                windows_sys::core::w!("nyarl-tpm-key-v1"),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != 0 {
            return Err(PqcError::Crypto(format!(
                "TPM: NCryptCreatePersistedKey 失败: 0x{status:X}"
            )));
        }

        // 设置密钥长度
        let len: u32 = 2048;
        let sz: u32 = u32::try_from(mem::size_of::<u32>()).unwrap_or(4);
        let status = unsafe {
            NCryptSetProperty(
                key_handle,
                windows_sys::core::w!("Length"),
                std::ptr::from_ref(&len).cast::<u8>(),
                sz,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != 0 {
            unsafe { NCryptFreeObject(key_handle) };
            return Err(PqcError::Crypto(format!(
                "TPM: 设置密钥长度失败: 0x{status:X}"
            )));
        }

        // 最终确定密钥
        let status = unsafe { NCryptFinalizeKey(key_handle, NCRYPT_SILENT_FLAG) };
        if status != 0 {
            unsafe { NCryptFreeObject(key_handle) };
            return Err(PqcError::Crypto(format!(
                "TPM: NCryptFinalizeKey 失败: 0x{status:X}"
            )));
        }

        Ok(key_handle)
    }

    /// 获取 `NCrypt` 提供程序句柄
    fn open_provider() -> Result<usize, PqcError> {
        let mut handle: usize = 0;
        let status = unsafe {
            NCryptOpenStorageProvider(
                &mut handle,
                windows_sys::core::w!("Microsoft Platform Crypto Provider"),
                0,
            )
        };
        if status != 0 {
            return Err(PqcError::Crypto(format!(
                "TPM: 无法打开 Platform Crypto Provider: 0x{status:X}"
            )));
        }
        Ok(handle)
    }

    /// TPM seal: 用 RSA-2048 OAEP 加密 32 字节
    pub fn tpm_seal_impl(plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
        let provider = open_provider()?;
        let key = match open_or_create_key(provider) {
            Ok(key) => key,
            Err(error) => {
                unsafe { NCryptFreeObject(provider) };
                return Err(error);
            }
        };

        let plain_len = u32::try_from(plaintext.len()).unwrap_or(u32::MAX);

        // 计算 OAEP 加密所需输出大小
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
                NCRYPT_SILENT_FLAG | NCRYPT_PAD_OAEP_FLAG,
            )
        };
        if status != 0 {
            unsafe { NCryptFreeObject(key) };
            unsafe { NCryptFreeObject(provider) };
            return Err(PqcError::Crypto(format!(
                "TPM: NCryptEncrypt 查询大小失败: 0x{status:X}"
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
                NCRYPT_SILENT_FLAG | NCRYPT_PAD_OAEP_FLAG,
            )
        };
        if status != 0 {
            unsafe { NCryptFreeObject(key) };
            unsafe { NCryptFreeObject(provider) };
            return Err(PqcError::Crypto(format!(
                "TPM: NCryptEncrypt 失败: 0x{status:X}"
            )));
        }

        output.truncate(usize::try_from(output_size).unwrap_or(0));
        unsafe { NCryptFreeObject(key) };
        unsafe { NCryptFreeObject(provider) };
        Ok(output.to_vec())
    }

    /// TPM unseal: 用 RSA-2048 OAEP 解密
    pub fn tpm_unseal_impl(sealed: &[u8]) -> Result<[u8; 32], PqcError> {
        let provider = open_provider()?;
        let key = match open_existing_key(provider) {
            Ok(key) => key,
            Err(error) => {
                unsafe { NCryptFreeObject(provider) };
                return Err(error);
            }
        };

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
                NCRYPT_SILENT_FLAG | NCRYPT_PAD_OAEP_FLAG,
            )
        };
        if status != 0 {
            unsafe { NCryptFreeObject(key) };
            unsafe { NCryptFreeObject(provider) };
            return Err(PqcError::Crypto(format!(
                "TPM: NCryptDecrypt 查询大小失败: 0x{status:X}"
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
                NCRYPT_SILENT_FLAG | NCRYPT_PAD_OAEP_FLAG,
            )
        };
        if status != 0 {
            unsafe { NCryptFreeObject(key) };
            unsafe { NCryptFreeObject(provider) };
            return Err(PqcError::Crypto(format!(
                "TPM: NCryptDecrypt 失败: 0x{status:X}"
            )));
        }

        output.truncate(usize::try_from(output_size).unwrap_or(0));
        unsafe { NCryptFreeObject(key) };
        unsafe { NCryptFreeObject(provider) };

        // 验证输出长度为 32
        if output.len() != 32 {
            return Err(PqcError::Crypto(format!(
                "TPM: 解封数据长度错误 (期望 32, 实际 {})",
                output.len()
            )));
        }

        let mut result = [0u8; 32];
        result.copy_from_slice(output.as_slice());
        Ok(result)
    }
}

/// 非 Windows 平台（空模块）
#[cfg(not(target_os = "windows"))]
mod inner {
    // 所有函数已在外层处理
}
