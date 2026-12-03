pub(crate) fn sanitize_download_basename(name: &str) -> Result<String, String> {
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if name.is_empty() {
        return Err("文件名为空".into());
    }
    let path = std::path::Path::new(name);
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return Err("文件名无效".into());
    };
    if base != name
        || path.is_absolute()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        // ':' 会在 NTFS 上把名字拆成“主文件流:替代流”，写到下载目录之外的保护属性里
        || name.contains(':')
        || name.chars().any(char::is_control)
        // bidi 覆盖/方向标记不是 Cc，is_control 放得过去：“report\u{202E}gpj.exe” 会显示成 reportexe.jpg，
        // 诱使用户双击一个 .exe。只列这几段码位，不拒全部 Cf——U+200D 等 ZWJ 在 emoji 文件名里是合法的。
        || name.chars().any(is_bidi_control)
    {
        return Err("文件名包含非法路径".into());
    }
    let trimmed = base.trim().trim_end_matches('.').trim_end_matches(' ');
    if trimmed.is_empty() {
        return Err("文件名为空".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or_default();
    if RESERVED.contains(&stem) {
        return Err("文件名为 Windows 保留名".into());
    }
    Ok(trimmed.to_owned())
}

// 归一化（NFKC）本次不做：仓内没有 unicode-normalization 一类依赖（Cargo.toml 无直接依赖，unicode-width 仅经 codespan-reporting 传递引入），
// 引入新依赖需改 Cargo.toml/Cargo.lock，超出本片范围；且 NFKC 会把全角/兼容字符改写成另一个文件名，
// 与本函数“清洗即校验、输出等于输入”（durable/cipher.rs:351、relay/file.rs:301 等调用点）的约定冲突。
// 本条只拦方向欺骗这个实际攻击面。
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::sanitize_download_basename;

    #[test]
    fn rejects_bidi_controls() {
        assert!(sanitize_download_basename("report\u{202E}gpj.exe").is_err());
        assert!(sanitize_download_basename("\u{2066}invoice.txt").is_err());
        assert!(sanitize_download_basename("a\u{200F}b.txt").is_err());
    }

    #[test]
    fn keeps_zwj_and_plain_names() {
        for name in ["家族\u{200D}合体.txt", "普通文件.txt", "notes.txt"] {
            assert_eq!(sanitize_download_basename(name).unwrap(), name);
        }
    }
}
