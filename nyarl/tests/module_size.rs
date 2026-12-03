//! 模块行数门禁：`src/` 与 `tests/` 下任何单个 `.rs` 文件不得超过 1000 行。
//!
//! 行数与 `wc -l` 同口径：数 `\n` 的个数，末尾无换行的最后一行也算一行。
//! 仓库根由 `CARGO_MANIFEST_DIR` 定位，与测试的当前工作目录无关。

use std::fs;
use std::path::{Path, PathBuf};

/// 单文件行数上限。
const MAX_LINES: usize = 1000;

/// 门禁扫描的子树（相对仓库根）。
const SCANNED_DIRS: [&str; 2] = ["src", "tests"];

/// 按 `\n` 计数，与 `wc -l` 一致：末尾的 `\n` 不额外算出一行，空文件算 0 行。
fn line_count(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let count = bytes.split(|byte| *byte == b'\n').count();
    if bytes.last() == Some(&b'\n') {
        count - 1
    } else {
        count
    }
}

/// 构建产物与临时目录里没有模块，跳过。
fn is_skipped_dir(name: &str) -> bool {
    name == "target" || name == "vendor" || name.starts_with("tmp_")
}

/// 递归收集 `dir` 下的 `.rs` 文件；目录读不了就直接失败，避免跳过文件后放行。
fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|error| panic!("读取目录失败 {}：{error}", dir.display()));
    for entry in entries {
        let entry =
            entry.unwrap_or_else(|error| panic!("读取目录项失败 {}：{error}", dir.display()));
        let path = entry.path();
        let metadata = entry
            .file_type()
            .unwrap_or_else(|error| panic!("读取文件类型失败 {}：{error}", path.display()));
        if metadata.is_dir() {
            let skipped = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_skipped_dir);
            if !skipped {
                collect_rs_files(&path, out);
            }
        } else if metadata.is_file() && path.extension().is_some_and(|extension| extension == "rs")
        {
            out.push(path);
        }
    }
}

#[test]
fn no_rust_module_exceeds_the_line_limit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in SCANNED_DIRS {
        collect_rs_files(&root.join(dir), &mut files);
    }
    assert!(
        !files.is_empty(),
        "没有扫描到任何 .rs 文件：{}",
        root.display()
    );

    let mut offenders: Vec<String> = Vec::new();
    for path in &files {
        let bytes = fs::read(path)
            .unwrap_or_else(|error| panic!("读取文件失败 {}：{error}", path.display()));
        let lines = line_count(&bytes);
        if lines > MAX_LINES {
            let relative = path.strip_prefix(root).unwrap_or(path);
            offenders.push(format!("{}: {lines}", relative.display()));
        }
    }

    if !offenders.is_empty() {
        offenders.sort();
        panic!(
            "模块超过 {MAX_LINES} 行：请按职责拆分（参见 BOARD.md 的模块拆分约定）\n{}",
            offenders.join("\n")
        );
    }

    println!(
        "扫描 {} 个 .rs 文件，上限 {MAX_LINES} 行，全部合规",
        files.len()
    );
}
