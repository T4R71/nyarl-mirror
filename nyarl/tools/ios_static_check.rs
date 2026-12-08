/// iOS 静态检查：本机与 Linux/Windows runner 都能跑。
///
/// 为什么需要它：iOS 的编译与运行验证只有 macOS runner 能做，而 macOS 分钟按 10 倍计费、
/// 还会因额度或容量排队。这个脚本把「不需要 macOS 就能发现的那部分错」提前拦住：
///
/// 1. `ios/project.yml` 里声明的相对路径真的存在（XcodeGen 找不到文件只会在 macOS 上炸）
/// 2. 每个 Swift 文件的源文件都被 sources 目录覆盖（漏收文件会导致链接期才报错）
/// 3. 事件标签在 `src/ios.rs` 与 `BoardEventReducer.swift` 之间一一对应：
///    Rust 送出的每个标签，Swift 必须认得；反之 Swift 认得的标签不能是凭空写的
/// 4. 钥匙串 entitlement 与 bundle id 一致（缺了它 Keychain 返回 -34018，界面卡在首页）
/// 5. `nyarl_send` 的 kind 与 `NyarlBridge.swift` 里用到的一致（隐藏的漏分支）
///
/// 用法（在 crate 根 nyarl/ 下）：`rustc --edition 2021 -o /tmp/ios_static_check tools/ios_static_check.rs` 后运行，
/// 或 `cargo test` 之外直接 `rustc` 编一次即可——它不依赖 crate 里的任何代码。
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn main() {
    // 从 crate 根运行（README 与 CI 都这么调）；不依赖 cargo 的编译期环境变量，
    // 这样 rustc 直接编也能跑。
    let root = std::env::current_dir().expect("取不到当前目录");
    let mut problems: Vec<String> = Vec::new();

    check_project_paths(&root, &mut problems);
    check_swift_sources_listed(&root, &mut problems);
    check_event_tags(&root, &mut problems);
    check_entitlements(&root, &mut problems);
    check_send_kinds(&root, &mut problems);

    if problems.is_empty() {
        println!("iOS 静态检查通过");
        return;
    }
    for p in &problems {
        println!("- {p}");
    }
    eprintln!("iOS 静态检查失败：{} 条", problems.len());
    std::process::exit(1);
}

fn read(root: &Path, rel: &str) -> Option<String> {
    fs::read_to_string(root.join(rel)).ok()
}

/// `project.yml` 里以 `path`/`framework` 声明的相对路径都必须存在。
fn check_project_paths(root: &Path, problems: &mut Vec<String>) {
    let Some(yml) = read(root, "ios/project.yml") else {
        problems.push("读不到 ios/project.yml".into());
        return;
    };
    for (lineno, line) in yml.lines().enumerate() {
        let trimmed = line.trim_start();
        for key in ["- path:", "- framework:"] {
            let Some(rest) = trimmed.strip_prefix(key) else {
                continue;
            };
            let value = rest.trim();
            if value.is_empty() || value.starts_with('$') {
                continue;
            }
            // 指向 target/ 的是构建产物（build-xcframework.sh 才生成），不要求预先存在。
            if value.contains("target/") {
                continue;
            }
            let rel = format!("ios/{value}");
            if !root.join(&rel).exists() {
                problems.push(format!(
                    "ios/project.yml:{} 指向的 {rel} 不存在",
                    lineno + 1
                ));
            }
        }
    }
}

/// 目录里每个 Swift 文件都必须能被 XcodeGen 的 sources 收到：sources 里至少要有 `- path: NyarlApp`。
fn check_swift_sources_listed(root: &Path, problems: &mut Vec<String>) {
    let Some(yml) = read(root, "ios/project.yml") else {
        return;
    };
    if !yml.contains("path: NyarlApp") {
        problems.push("ios/project.yml 的 sources 里没有 `path: NyarlApp`".into());
        return;
    }
    let dir = root.join("ios/NyarlApp");
    let Ok(entries) = fs::read_dir(&dir) else {
        problems.push("读不到 ios/NyarlApp 目录".into());
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("swift") {
            continue;
        }
        // sources 收了整个目录，文件在目录里就够；这条检查留作目录结构变动时的提醒。
        if path.parent() != Some(dir.as_path()) {
            problems.push(format!("{} 不在 ios/NyarlApp 顶层，需要确认 sources 收得到", path.display()));
        }
    }
}

/// `src/ios.rs` 送出的标签集合，从 `json!(["tag", ...` 里抽。
fn rust_event_tags(root: &Path, problems: &mut Vec<String>) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    let Some(src) = read(root, "src/ios.rs") else {
        problems.push("读不到 src/ios.rs".into());
        return tags;
    };
    // 标签可能写在 json!([ 同一行，也可能折到下一行（见 Pending 分支），
    // 所以把整个文件当成一个字符流，找 "json!([" 之后的第一处字符串字面量。
    let mut rest = src.as_str();
    while let Some(pos) = rest.find("json!([") {
        rest = &rest[pos + "json!([".len()..];
        let trimmed = rest.trim_start();
        let Some(body) = trimmed.strip_prefix('"') else {
            continue;
        };
        let Some(end) = body.find('"') else {
            break;
        };
        let tag = &body[..end];
        if !tag.is_empty()
            && tag
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit())
        {
            tags.insert(tag.to_string());
        }
    }
    tags
}

/// Swift 侧 `BoardEventReducer` 认得的标签，从 `case "tag":` 里抽。
fn swift_event_tags(root: &Path, problems: &mut Vec<String>) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    let Some(src) = read(root, "ios/NyarlApp/BoardEventReducer.swift") else {
        problems.push("读不到 ios/NyarlApp/BoardEventReducer.swift".into());
        return tags;
    };
    for line in src.lines() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix("case \"") else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        tags.insert(rest[..end].to_string());
    }
    tags
}

fn check_event_tags(root: &Path, problems: &mut Vec<String>) {
    let rust = rust_event_tags(root, problems);
    let swift = swift_event_tags(root, problems);
    if rust.is_empty() || swift.is_empty() {
        return;
    }
    for tag in &rust {
        if !swift.contains(tag) {
            problems.push(format!("src/ios.rs 送出标签 `{tag}`，Swift 侧没有对应分支"));
        }
    }
    for tag in &swift {
        if !rust.contains(tag) {
            problems.push(format!("Swift 侧认识标签 `{tag}`，Rust 侧从不送出"));
        }
    }
}

/// entitlement 里的访问组必须等于 bundle id（ad-hoc 时 `$(AppIdentifierPrefix)` 展开为空）。
fn check_entitlements(root: &Path, problems: &mut Vec<String>) {
    let Some(ent) = read(root, "ios/NyarlApp/NyarlRoom.entitlements") else {
        problems.push("读不到 ios/NyarlApp/NyarlRoom.entitlements（缺它 Keychain 返回 -34018）".into());
        return;
    };
    let Some(yml) = read(root, "ios/project.yml") else {
        return;
    };
    if !ent.contains("keychain-access-groups") {
        problems.push("entitlements 里没有 keychain-access-groups".into());
    }
    if !yml.contains("CODE_SIGN_ENTITLEMENTS") {
        problems.push("ios/project.yml 没有把 entitlements 挂到 target 上".into());
    }
    let Some(bundle) = yml
        .lines()
        .find_map(|l| l.trim().strip_prefix("PRODUCT_BUNDLE_IDENTIFIER:"))
        .map(|v| v.trim().to_string())
    else {
        problems.push("ios/project.yml 里找不到 PRODUCT_BUNDLE_IDENTIFIER".into());
        return;
    };
    if !ent.contains(&bundle) {
        problems.push(format!(
            "entitlements 里的访问组与 bundle id `{bundle}` 不一致"
        ));
    }
}

/// `NyarlBridge.swift` 里用到的 send kind 必须在 `src/ios.rs` 的 `nyarl_send` 分派里存在。
fn check_send_kinds(root: &Path, problems: &mut Vec<String>) {
    let Some(rust) = read(root, "src/ios.rs") else {
        return;
    };
    let Some(swift) = read(root, "ios/NyarlApp/NyarlBridge.swift") else {
        return;
    };
    // Rust 侧：nyarl_send 里 match kind 的分支，形如 `9 =>`。
    let mut rust_kinds = BTreeSet::new();
    let mut in_send = false;
    for line in rust.lines() {
        if line.contains("pub extern \"C\" fn nyarl_send") {
            in_send = true;
            continue;
        }
        if in_send && line.starts_with('}') {
            break;
        }
        if !in_send {
            continue;
        }
        let t = line.trim_start();
        if let Some(pos) = t.find("=>") {
            // 分支可能带守卫（`0 if !text.is_empty() =>`）：只取守卫前的那个序号。
            let head = t[..pos].trim();
            let number = head.split_whitespace().next().unwrap_or("");
            if let Ok(n) = number.parse::<i32>() {
                rust_kinds.insert(n);
            }
        }
    }
    // Swift 侧：send(kind: N) 与 send(kind: kind) 里的字面量。
    let mut swift_kinds = BTreeSet::new();
    for line in swift.lines() {
        let mut s = line;
        while let Some(pos) = s.find("kind:") {
            let after = s[pos + "kind:".len()..].trim_start();
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<i32>() {
                swift_kinds.insert(n);
            }
            s = &s[pos + "kind:".len()..];
        }
    }
    if rust_kinds.is_empty() {
        problems.push("从 nyarl_send 里没抽到任何 kind 分支（解析失败，需人工复核）".into());
        return;
    }
    for k in &swift_kinds {
        if !rust_kinds.contains(k) {
            problems.push(format!("NyarlBridge.swift 用了 kind {k}，nyarl_send 没有这个分支"));
        }
    }
}
