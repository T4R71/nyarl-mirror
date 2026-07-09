//! `文件完整性工具：root_hash` 计算、.pending 原子写入标记、孤儿清理
//!
//! 原子写入流程：
//!   1. `begin_write` → 创建 .pending 标记文件（含期望的 chunk 总数）
//!   2. 逐 chunk 写入
//!   3. `commit_write` → 写入 meta，删除 .pending
//!
//! 启动恢复：
//!   `scan_orphans` → 发现 .pending 文件 → 检查实际 chunk 数 → 不一致则删除

use crate::error::PqcError;
use blake2::{Blake2b512, Digest as _};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// 计算文件明文的 BLAKE2b-512 根哈希（截断至 32 字节）
pub fn compute_root_hash(plaintext: &[u8]) -> [u8; 32] {
    let digest = Blake2b512::digest(plaintext);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(digest.get(..32).unwrap_or(&[0u8; 32]));
    hash
}

/// .pending 标记文件的内容
#[derive(Serialize, Deserialize)]
struct PendingContent {
    total_chunks: u32,
    root_hash: String, // hex
}

/// 原子写入的 pending token 文件名
const PENDING_FILE: &str = ".pending";

fn read_pending_content(file_dir: &Path) -> Result<PendingContent, PqcError> {
    let pending_path = file_dir.join(PENDING_FILE);
    let json = std::fs::read_to_string(&pending_path).map_err(PqcError::Io)?;
    serde_json::from_str::<PendingContent>(&json)
        .map_err(|e| PqcError::Format(format!("解析 pending: {e}")))
}

/// 开始原子写入：在 `file_dir` 下创建 .pending 标记
///
/// # Errors
///
/// 当文件创建或序列化失败时返回 `PqcError`。
pub fn begin_write(
    file_dir: &Path,
    total_chunks: u32,
    root_hash: &[u8; 32],
) -> Result<(), PqcError> {
    std::fs::create_dir_all(file_dir).map_err(PqcError::Io)?;
    let content = PendingContent {
        total_chunks,
        root_hash: hex::encode(root_hash),
    };
    let json = serde_json::to_string(&content)
        .map_err(|e| PqcError::Format(format!("序列化 pending: {e}")))?;
    let pending_path = file_dir.join(PENDING_FILE);
    std::fs::write(&pending_path, json.as_bytes()).map_err(PqcError::Io)?;
    Ok(())
}

/// 提交原子写入：删除 .pending 标记
///
/// # Errors
///
/// 当文件删除失败时返回 `PqcError`。
pub fn commit_write(file_dir: &Path) -> Result<(), PqcError> {
    let content = read_pending_content(file_dir)?;
    let actual_chunks = count_chunks(file_dir);
    if actual_chunks != content.total_chunks {
        return Err(PqcError::Crypto(format!(
            "chunk 数不完整: expected={}, actual={actual_chunks}",
            content.total_chunks
        )));
    }
    let pending_path = file_dir.join(PENDING_FILE);
    if pending_path.exists() {
        std::fs::remove_file(&pending_path).map_err(PqcError::Io)?;
    }
    Ok(())
}

/// 中止原子写入：删除整个文件目录（包括所有已写的 chunk 和 .pending）
///
/// # Errors
///
/// 当目录删除失败时返回 `PqcError`。
pub fn abort_write(file_dir: &Path) -> Result<(), PqcError> {
    if file_dir.exists() {
        std::fs::remove_dir_all(file_dir).map_err(PqcError::Io)?;
    }
    Ok(())
}

/// 扫描并清理孤儿文件：发现有 .pending 标记但 chunk 数不完整的，删除
/// 返回清理掉的文件数
///
/// # Errors
///
/// 当文件读取或解析失败时返回 `PqcError`。
pub fn scan_orphans(root_dir: &Path) -> Result<u32, PqcError> {
    let mut cleaned = 0u32;
    if !root_dir.exists() {
        return Ok(0);
    }
    for entry in std::fs::read_dir(root_dir).map_err(PqcError::Io)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let pending_path = path.join(PENDING_FILE);
        if !pending_path.exists() {
            continue;
        }
        // 有 .pending，读取内容
        let Ok(content_str) = std::fs::read_to_string(&pending_path) else {
            _ = std::fs::remove_dir_all(&path);
            cleaned = cleaned
                .checked_add(1)
                .ok_or_else(|| PqcError::Crypto("orphan count overflow".into()))?;
            continue;
        };
        let Ok(content) = serde_json::from_str::<PendingContent>(&content_str) else {
            _ = std::fs::remove_dir_all(&path);
            cleaned = cleaned
                .checked_add(1)
                .ok_or_else(|| PqcError::Crypto("orphan count overflow".into()))?;
            continue;
        };
        // 统计实际 chunk 数
        let actual_chunks = count_chunks(&path);
        if actual_chunks == content.total_chunks {
            // chunk 数匹配 → 验证 root_hash
            let mut combined = Vec::new();
            let mut chunks_ok = true;
            for i in 0..content.total_chunks {
                let chunk_path = path.join(format!("chunk_{i:04}"));
                let Ok(data) = std::fs::read(&chunk_path) else {
                    chunks_ok = false;
                    break;
                };
                combined.extend_from_slice(&data);
            }
            if chunks_ok {
                let actual_hash = compute_root_hash(&combined);
                match hex::decode(&content.root_hash) {
                    Ok(expected_vec) if expected_vec.len() == 32 => {
                        let mut expected_hash = [0u8; 32];
                        expected_hash.copy_from_slice(&expected_vec);
                        if actual_hash == expected_hash {
                            _ = std::fs::remove_file(&pending_path);
                        } else {
                            _ = std::fs::remove_dir_all(&path);
                            cleaned = cleaned
                                .checked_add(1)
                                .ok_or_else(|| PqcError::Crypto("orphan count overflow".into()))?;
                        }
                    }
                    _ => {
                        _ = std::fs::remove_dir_all(&path);
                        cleaned = cleaned
                            .checked_add(1)
                            .ok_or_else(|| PqcError::Crypto("orphan count overflow".into()))?;
                    }
                }
            } else {
                _ = std::fs::remove_dir_all(&path);
                cleaned = cleaned
                    .checked_add(1)
                    .ok_or_else(|| PqcError::Crypto("orphan count overflow".into()))?;
            }
        } else {
            // chunk 数不匹配 → 文件不完整 → 删除
            _ = std::fs::remove_dir_all(&path);
            cleaned = cleaned
                .checked_add(1)
                .ok_or_else(|| PqcError::Crypto("orphan count overflow".into()))?;
        }
    }
    Ok(cleaned)
}

/// 统计目录中的 chunk 文件数
fn count_chunks(dir: &Path) -> u32 {
    let mut count = 0u32;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("chunk_") {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    use blake2::Digest as _;
    let h = blake2::Blake2b512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.get(..32).unwrap_or(&[0u8; 32]));
    out
}

// ── Merkle tree helpers (移自 network::node) ──

pub const FILE_CHUNK_SIZE: u32 = 65536; // 64KB per chunk

/// 计算单个 chunk 的 `BLAKE2b` 叶子哈希
/// 从 chunk 数据构建 Merkle 树，返回 (`leaf_hashes`, root)
///
/// # Panics
///
/// 当内部哈希计算失败时 panic（实际上不会发生）。
pub fn build_merkle_tree(chunks: &[Vec<u8>]) -> (Vec<[u8; 32]>, [u8; 32]) {
    use blake2::Digest as _;
    let leaves: Vec<[u8; 32]> = chunks.iter().map(|c| leaf_hash(c)).collect();
    if leaves.is_empty() {
        return (Vec::new(), [0u8; 32]);
    }
    let mut level = leaves.clone();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = blake2::Blake2b512::new();
            hasher.update(pair.first().expect("chunks always >= 1"));
            if pair.len() > 1 {
                hasher.update(pair.get(1).unwrap_or_else(|| pair.first().unwrap()));
            } else {
                hasher.update(pair.first().expect("chunks always >= 1"));
            }
            let hash = hasher.finalize();
            let mut node = [0u8; 32];
            node.copy_from_slice(hash.get(..32).unwrap_or(&[0u8; 32]));
            next.push(node);
        }
        level = next;
    }
    (leaves, *level.first().unwrap_or(&[0u8; 32]))
}

/// 获取指定叶子索引的 Merkle 证明（兄弟路径）
///
/// # Panics
///
/// 当 leaf index 越界时 panic。
pub fn merkle_proof(leaves: &[[u8; 32]], idx: usize) -> Vec<[u8; 32]> {
    use blake2::Digest as _;
    let mut proof = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut i = idx;
    while level.len() > 1 {
        let _is_odd = level.len() % 2 == 1;
        let sibling = if i & 1 == 0 {
            if i.checked_add(1).is_some_and(|j| j < level.len()) {
                *level
                    .get(i.checked_add(1).unwrap_or(0))
                    .unwrap_or_else(|| level.get(i).unwrap_or(&[0u8; 32]))
            } else {
                *level.get(i).unwrap_or(&[0u8; 32])
            }
        } else {
            *level.get(i.saturating_sub(1)).unwrap_or(&[0u8; 32])
        };
        proof.push(sibling);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = blake2::Blake2b512::new();
            hasher.update(pair.first().unwrap_or(&[0u8; 32]));
            if pair.len() > 1 {
                hasher.update(pair.get(1).unwrap_or(pair.first().unwrap_or(&[0u8; 32])));
            } else {
                hasher.update(pair.first().unwrap_or(&[0u8; 32]));
            }
            let hash = hasher.finalize();
            let mut node = [0u8; 32];
            node.copy_from_slice(hash.get(..32).unwrap_or(&[0u8; 32]));
            next.push(node);
        }
        i /= 2;
        level = next;
    }
    proof
}

/// 使用叶子哈希 + 证明路径验证 chunk 与 Merkle root 的匹配
///
/// # Panics
///
/// 当 proof path 中索引越界时 panic。
pub fn verify_merkle_chunk(leaf: &[u8; 32], proof: &[[u8; 32]], idx: u32, root: &[u8; 32]) -> bool {
    use blake2::Digest as _;
    // Reject empty proof + zero root to prevent bypass attacks
    if proof.is_empty() && root == &[0u8; 32] {
        return false;
    }
    let mut hash = *leaf;
    let mut i = idx;
    for sibling in proof {
        let mut hasher = blake2::Blake2b512::new();
        if i.is_multiple_of(2) {
            hasher.update(hash);
            hasher.update(sibling);
        } else {
            hasher.update(sibling);
            hasher.update(hash);
        }
        let h = hasher.finalize();
        let mut node = [0u8; 32];
        node.copy_from_slice(h.get(..32).unwrap_or(&[0u8; 32]));
        hash = node;
        i /= 2;
    }
    hash == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_root_hash() {
        let data = b"hello world";
        let hash = compute_root_hash(data);
        assert_eq!(hash.len(), 32);
        // BLAKE2b-512("hello world") 截断至 32 字节
        let expected = blake2::Blake2b512::digest(data);
        assert_eq!(hash, expected.get(..32).expect("BLAKE2b512 >= 32 bytes"));
    }

    #[test]
    fn test_pending_flow() {
        let test_root = std::env::temp_dir().join("nyarl_test_pending_root");
        let dir = test_root.join("files");
        _ = std::fs::remove_dir_all(&test_root);

        let test_data = b"test data";
        let root_hash = compute_root_hash(test_data);
        begin_write(&dir, 1, &root_hash).unwrap();
        assert!(dir.join(PENDING_FILE).exists());

        // 写入实际匹配 root_hash 的数据
        std::fs::write(dir.join("chunk_0000"), test_data).unwrap();

        // 清理后应该只删 .pending 但保留目录
        let _cleaned = scan_orphans(&test_root).unwrap();
        assert!(!dir.join(PENDING_FILE).exists());
        assert!(dir.exists()); // hash 校验通过，应该保留

        _ = std::fs::remove_dir_all(&test_root);
    }

    #[test]
    fn test_orphan_cleanup() {
        let test_root = std::env::temp_dir().join("nyarl_test_orphan_root");
        let dir = test_root.join("files");
        _ = std::fs::remove_dir_all(&test_root);

        let root_hash = compute_root_hash(b"orphan data");
        begin_write(&dir, 5, &root_hash).unwrap();
        // 只写 2 个 chunk（少于 5），模拟崩溃
        for i in 0..2 {
            std::fs::write(dir.join(format!("chunk_{i:04}")), [0u8; 16]).unwrap();
        }

        // 扫描父目录应该发现并删除
        let cleaned = scan_orphans(&test_root).unwrap();
        assert_eq!(cleaned, 1);
        assert!(!dir.exists()); // 整个目录被删除

        _ = std::fs::remove_dir_all(&test_root);
    }
}
