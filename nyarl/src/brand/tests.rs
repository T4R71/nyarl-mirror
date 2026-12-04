use super::*;

fn write(path: &Path, body: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
}

/// 最初一代布局：`nyarl-data-<端口>` 里放 `vault.dat` 与 `daemon.json`。
fn first_generation_layout(root: &Path, port: u16) {
    let dir = root.join(original_data_dir_name_for_port(port));
    write(&dir.join(ORIGINAL_CONTAINER_FILE_NAME), b"container-body");
    write(&dir.join(ORIGINAL_STATE_FILE_NAME), b"state-body");
}

/// 上一代布局：`archive-data-<端口>` 里放 `archive.dat` 与 `session.json`。
fn second_generation_layout(root: &Path, port: u16) {
    let dir = root.join(legacy_data_dir_name_for_port(port));
    write(&dir.join(LEGACY_CONTAINER_FILE_NAME), b"container-body");
    write(&dir.join(LEGACY_STATE_FILE_NAME), b"state-body");
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
fn external_names_are_functional() {
    assert_eq!(WINDOW_TITLE, "", "窗口标题不显示任何名字");
    assert_eq!(DATA_DIR_PREFIX, "data");
    assert_eq!(CONTAINER_FILE_NAME, "store.dat");
    assert_eq!(STATE_FILE_NAME, "state.json");
    assert_eq!(LOG_FILE_NAME, "app.log");
    assert_eq!(TEMP_PREFIX, "tmp-");
    assert_eq!(ONBOARDING_TITLE_ZH, "欢迎");
    assert_eq!(ONBOARDING_TITLE_EN, "Welcome");
    assert_eq!(ONBOARDING_FINISH_ZH, "开始");
    assert_eq!(ONBOARDING_FINISH_EN, "Start");
    assert_eq!(data_dir_name_for_port(9000), "data-9000");
    // 两代旧名各就各位：迁移链靠它们找回旧数据。
    assert_eq!(legacy_data_dir_name_for_port(9000), "archive-data-9000");
    assert_eq!(original_data_dir_name_for_port(9000), "nyarl-data-9000");
    assert_eq!(LEGACY_CONTAINER_FILE_NAME, "archive.dat");
    assert_eq!(ORIGINAL_CONTAINER_FILE_NAME, "vault.dat");
    assert_eq!(LEGACY_STATE_FILE_NAME, "session.json");
    assert_eq!(ORIGINAL_STATE_FILE_NAME, "daemon.json");
    assert_eq!(LEGACY_LOG_FILE_NAME, "archive.log");
    assert_eq!(ORIGINAL_LOG_FILE_NAME, "nyarl.log");
}

#[test]
fn migration_from_first_generation_layout() {
    let temp = tempfile::tempdir().unwrap();
    first_generation_layout(temp.path(), 9000);

    let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
    assert_eq!(report.migrated, 3, "目录 + 容器 + 状态文件各一次");
    assert_eq!(report.skipped, 0);

    let data_dir = temp.path().join(data_dir_name_for_port(9000));
    assert!(
        !temp
            .path()
            .join(original_data_dir_name_for_port(9000))
            .exists(),
        "最初一代的目录搬走后不该留下"
    );
    assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
    assert_eq!(read(&data_dir.join(STATE_FILE_NAME)), b"state-body");

    // 第二次启动：当前名都在，什么都不搬。
    let again = migrate_legacy_layout(temp.path(), 9000).unwrap();
    assert_eq!(
        (again.migrated, again.skipped),
        (0, 0),
        "重复启动只迁移一次"
    );
    assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
}

#[test]
fn migration_from_second_generation_layout() {
    let temp = tempfile::tempdir().unwrap();
    second_generation_layout(temp.path(), 9000);

    let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
    assert_eq!(report.migrated, 3, "目录 + 容器 + 状态文件各一次");
    assert_eq!(report.skipped, 0);

    let data_dir = temp.path().join(data_dir_name_for_port(9000));
    assert!(!temp
        .path()
        .join(legacy_data_dir_name_for_port(9000))
        .exists());
    assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
    assert_eq!(read(&data_dir.join(STATE_FILE_NAME)), b"state-body");
}

#[test]
fn migration_from_both_generations_prefers_the_newer() {
    let temp = tempfile::tempdir().unwrap();
    first_generation_layout(temp.path(), 9000);
    second_generation_layout(temp.path(), 9000);

    let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
    assert_eq!(report.migrated, 3, "上一代目录连同里面两个文件各一次");
    assert_eq!(report.skipped, 1, "最初一代的目录原样留着");

    let data_dir = temp.path().join(data_dir_name_for_port(9000));
    assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
    let oldest = temp.path().join(original_data_dir_name_for_port(9000));
    assert_eq!(
        read(&oldest.join(ORIGINAL_CONTAINER_FILE_NAME)),
        b"container-body",
        "两代都在时以较新的旧名为准，最初一代不覆盖"
    );
}

#[test]
fn migration_skips_when_current_names_already_exist() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join(data_dir_name_for_port(9000));
    write(&data_dir.join(CONTAINER_FILE_NAME), b"already-migrated");
    write(&data_dir.join(STATE_FILE_NAME), b"already-state");
    write(&data_dir.join(LEGACY_CONTAINER_FILE_NAME), b"left-over");
    write(&data_dir.join(LEGACY_STATE_FILE_NAME), b"left-over-state");

    let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
    assert_eq!(report.migrated, 0);
    assert_eq!(report.skipped, 2, "当前名已存在就跳过，不覆盖");
    assert_eq!(
        read(&data_dir.join(CONTAINER_FILE_NAME)),
        b"already-migrated"
    );
    assert_eq!(
        read(&data_dir.join(LEGACY_CONTAINER_FILE_NAME)),
        b"left-over",
        "旧名原样留着"
    );
}

#[test]
fn failed_migration_keeps_legacy_data() {
    let temp = tempfile::tempdir().unwrap();
    first_generation_layout(temp.path(), 9000);
    // 目标被占成普通文件：旧的整目录不能就地改名。
    write(&temp.path().join(data_dir_name_for_port(9000)), b"occupied");

    let error = migrate_legacy_layout(temp.path(), 9000).unwrap_err();
    assert!(error.contains("not a directory"), "报错说明目标不是目录");

    let legacy_dir = temp.path().join(original_data_dir_name_for_port(9000));
    assert_eq!(
        read(&legacy_dir.join(ORIGINAL_CONTAINER_FILE_NAME)),
        b"container-body",
        "失败时旧数据原地保留"
    );
    assert_eq!(
        read(&legacy_dir.join(ORIGINAL_STATE_FILE_NAME)),
        b"state-body"
    );
}

#[test]
fn log_migration_from_first_generation_name() {
    let temp = tempfile::tempdir().unwrap();
    write(&temp.path().join(ORIGINAL_LOG_FILE_NAME), b"log-body");

    migrate_legacy_log(temp.path()).unwrap();
    assert_eq!(read(&temp.path().join(LOG_FILE_NAME)), b"log-body");
    assert!(!temp.path().join(ORIGINAL_LOG_FILE_NAME).exists());
}

#[test]
fn log_migration_from_second_generation_name() {
    let temp = tempfile::tempdir().unwrap();
    write(&temp.path().join(LEGACY_LOG_FILE_NAME), b"log-body");

    migrate_legacy_log(temp.path()).unwrap();
    assert_eq!(read(&temp.path().join(LOG_FILE_NAME)), b"log-body");
    assert!(!temp.path().join(LEGACY_LOG_FILE_NAME).exists());
}

#[test]
fn log_migration_keeps_current_log_when_old_one_also_exists() {
    let temp = tempfile::tempdir().unwrap();
    write(&temp.path().join(LOG_FILE_NAME), b"current-log");
    write(&temp.path().join(LEGACY_LOG_FILE_NAME), b"old-log");

    migrate_legacy_log(temp.path()).unwrap();
    assert_eq!(
        read(&temp.path().join(LOG_FILE_NAME)),
        b"current-log",
        "新旧都在时以新为准"
    );
    assert_eq!(
        read(&temp.path().join(LEGACY_LOG_FILE_NAME)),
        b"old-log",
        "旧文件不删、不覆盖"
    );
}

#[test]
fn copy_fallback_moves_file_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source-file");
    let target = temp.path().join("target-file");
    write(&source, b"copy-body");

    move_file_by_copy(&source, &target).unwrap();
    assert!(!source.exists(), "校验一致后才删旧");
    assert_eq!(read(&target), b"copy-body");

    let leftovers: Vec<String> = std::fs::read_dir(temp.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(TEMP_PREFIX))
        .collect();
    assert!(leftovers.is_empty(), "中转文件要清掉: {leftovers:?}");
}

#[test]
fn external_names_carry_no_legacy_name() {
    // 「archive」「nyarl」只该出现在迁移用的旧名常量里。
    for name in [
        DATA_DIR_PREFIX,
        CONTAINER_FILE_NAME,
        STATE_FILE_NAME,
        LOG_FILE_NAME,
        TEMP_PREFIX,
        DISPLAY_NAME,
        WINDOW_TITLE,
        SOFTWARE_ANCHOR_FILE_NAME,
        ONBOARDING_TITLE_ZH,
        ONBOARDING_TITLE_EN,
        ONBOARDING_FINISH_ZH,
        ONBOARDING_FINISH_EN,
    ] {
        let lower = name.to_ascii_lowercase();
        for banned in ["archive", "nyarl"] {
            assert!(!lower.contains(banned), "{name} 不该带旧名 {banned}");
        }
    }
    // 用固定探针根，不跟进程级数据根走：这条断言要管的是目录名本身，而全局
    // 数据根可能被其他测试改成临时目录（临时目录也可能是别处带这个名字的路径）。
    let data_dir = data_dir_for_port_at(Path::new("/probe-root"), 9000);
    assert!(
        !data_dir
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("nyarl"),
        "数据目录路径不含旧名: {}",
        data_dir.display()
    );
    assert!(DISPLAY_NAME.is_empty(), "对外名称必须是空串，句子按整句写");
    assert!(!temp_path_at(Path::new("/probe-root"), "probe")
        .to_string_lossy()
        .to_ascii_lowercase()
        .contains("nyarl"));
}

#[test]
fn data_root_arg_accepts_both_spellings() {
    let split = vec!["--data-root".to_owned(), "/tmp/root-a".to_owned()];
    assert_eq!(
        data_root_from_args(split),
        Some(PathBuf::from("/tmp/root-a"))
    );

    let joined = vec!["--data-root=/tmp/root-b".to_owned()];
    assert_eq!(
        data_root_from_args(joined),
        Some(PathBuf::from("/tmp/root-b"))
    );

    assert_eq!(data_root_from_args(vec!["--port".to_owned()]), None);
    assert_eq!(data_root_from_args(vec!["--data-root".to_owned()]), None);
    assert_eq!(data_root_from_args(Vec::new()), None);
}

#[test]
fn explicit_data_root_wins_over_everything() {
    let explicit = PathBuf::from("/tmp/explicit-root");
    assert_eq!(resolve_data_root(Some(explicit.clone())), explicit);
}

/// 优先级：显式参数 → 环境变量 → 平台默认 → 当前工作目录。
#[test]
fn data_root_priority_is_arg_then_env_then_platform() {
    let arg = PathBuf::from("/tmp/arg-root");
    let env = OsString::from("/tmp/env-root");
    let platform = PathBuf::from("/tmp/platform-root");
    assert_eq!(
        resolve_data_root_from(Some(arg.clone()), Some(env.clone()), Some(platform.clone())),
        arg,
        "--data-root 压过环境变量与平台默认"
    );
    assert_eq!(
        resolve_data_root_from(None, Some(env), Some(platform.clone())),
        PathBuf::from("/tmp/env-root"),
        "环境变量压过平台默认"
    );
    assert_eq!(
        resolve_data_root_from(None, Some(OsString::new()), Some(platform.clone())),
        platform,
        "空环境变量当没设"
    );
    assert_eq!(
        resolve_data_root_from(None, None, None),
        std::env::current_dir().unwrap(),
        "哪一级都没有时才用当前工作目录"
    );
}

/// Linux：`$XDG_DATA_HOME/nyarl`，未设置或不是绝对路径时退回
/// `~/.local/share/nyarl`。
#[test]
fn linux_data_root_follows_xdg_data_home() {
    let home = OsString::from("/home/probe");
    // 绝对路径的判定跟着平台走（Windows 上没盘符的 `/srv/data` 不算绝对），
    // 所以探针取本平台自己的绝对路径。
    let xdg = if cfg!(windows) {
        PathBuf::from("C:/srv/data")
    } else {
        PathBuf::from("/srv/data")
    };
    assert_eq!(
        xdg_data_root(Some(xdg.clone().into_os_string()), Some(home.clone())),
        Some(xdg.join("nyarl"))
    );
    let fallback = PathBuf::from("/home/probe")
        .join(".local")
        .join("share")
        .join("nyarl");
    assert_eq!(
        xdg_data_root(None, Some(home.clone())),
        Some(fallback.clone())
    );
    assert_eq!(
        xdg_data_root(Some(OsString::from("relative/dir")), Some(home.clone())),
        Some(fallback.clone()),
        "相对路径的 XDG_DATA_HOME 按规范忽略"
    );
    assert_eq!(
        xdg_data_root(Some(OsString::new()), Some(home)),
        Some(fallback),
        "空的 XDG_DATA_HOME 当没设"
    );
    assert_eq!(xdg_data_root(None, None), None, "没有 HOME 就不猜路径");
}

/// macOS：`~/Library/Application Support/nyarl`。
#[test]
fn macos_data_root_lives_under_application_support() {
    let expected = PathBuf::from("/Users/probe")
        .join("Library")
        .join("Application Support")
        .join("nyarl");
    assert_eq!(
        macos_data_root(Some(OsString::from("/Users/probe"))),
        Some(expected)
    );
    assert_eq!(macos_data_root(Some(OsString::new())), None);
    assert_eq!(macos_data_root(None), None, "没有 HOME 就不猜路径");
}

/// Windows 与 Android 保持现状：没有平台默认目录，默认仍是当前工作目录。
#[cfg(any(windows, target_os = "android"))]
#[test]
fn windows_and_android_keep_the_working_directory_default() {
    assert_eq!(platform_default_data_root(), None);
    assert_eq!(
        resolve_data_root_from(None, None, platform_default_data_root()),
        std::env::current_dir().unwrap()
    );
}

#[test]
fn every_path_hangs_under_the_given_root() {
    let root = PathBuf::from("/tmp/root-probe");
    for path in [
        data_dir_for_port_at(&root, 9000),
        log_path_at(&root),
        temp_path_at(&root, "probe"),
        root.join(data_dir_name_for_port(9000))
            .join(SOFTWARE_ANCHOR_FILE_NAME),
    ] {
        assert!(
            path.starts_with(&root),
            "{} 应位于数据根 {} 下",
            path.display(),
            root.display()
        );
    }
    assert_eq!(
        log_path_at(&root),
        root.join(LOG_FILE_NAME),
        "日志文件名仍只在本文件定义"
    );
}

#[test]
fn installed_data_root_drives_the_path_helpers() {
    // 全局数据根只在本进程装一次：测试用独立前缀，并确认它真的生效。
    let root = std::env::temp_dir().join(format!("data-root-probe-{}", std::process::id()));
    set_data_root(&root);
    assert_eq!(data_root(), root);
    assert_eq!(
        data_dir_for_port(9000),
        root.join(data_dir_name_for_port(9000))
    );
    assert!(
        temp_path("probe").starts_with(&root),
        "临时产物也该落在数据根下"
    );
    assert!(data_root_from_args(Vec::<String>::new()).is_none());
}

/// 启动迁移：最初一代的布局被搬到当前名，搬了什么要报出来。
#[test]
fn startup_migration_moves_the_legacy_layout() {
    let temp = tempfile::tempdir().unwrap();
    first_generation_layout(temp.path(), 9000);
    write(&temp.path().join(ORIGINAL_LOG_FILE_NAME), b"log-body");

    let outcome = migrate_on_startup(temp.path());
    assert!(
        outcome.failures.is_empty(),
        "不该有失败: {:?}",
        outcome.failures
    );
    assert_eq!(
        outcome.moved,
        ["app.log", "data-9000", "store.dat", "state.json"],
        "日志先搬，随后是数据目录、容器名与状态文件名"
    );

    let data_dir = temp.path().join(data_dir_name_for_port(9000));
    assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
    assert_eq!(read(&data_dir.join(STATE_FILE_NAME)), b"state-body");
    assert_eq!(read(&temp.path().join(LOG_FILE_NAME)), b"log-body");
    assert!(
        !temp
            .path()
            .join(original_data_dir_name_for_port(9000))
            .exists(),
        "旧目录搬走后不该留下"
    );

    // 第二次启动：新旧名都已就位，什么都不搬、也不报失败。
    let again = migrate_on_startup(temp.path());
    assert!(again.moved.is_empty(), "{:?}", again.moved);
    assert!(again.failures.is_empty(), "{:?}", again.failures);
}

/// 新根里已经有当前名的数据目录时整次不动：旧目录原样留着，当前数据不被动。
#[test]
fn startup_migration_leaves_a_root_that_already_has_data_alone() {
    let temp = tempfile::tempdir().unwrap();
    second_generation_layout(temp.path(), 9000);
    let data_dir = temp.path().join(data_dir_name_for_port(9000));
    write(&data_dir.join(CONTAINER_FILE_NAME), b"already-migrated");

    let outcome = migrate_on_startup(temp.path());
    assert!(outcome.moved.is_empty(), "{:?}", outcome.moved);
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    assert_eq!(
        read(&data_dir.join(CONTAINER_FILE_NAME)),
        b"already-migrated",
        "新根已有数据时不动它"
    );
    let legacy_dir = temp.path().join(legacy_data_dir_name_for_port(9000));
    assert_eq!(
        read(&legacy_dir.join(LEGACY_CONTAINER_FILE_NAME)),
        b"container-body",
        "整次不动：旧目录连里面的文件都原样留着"
    );
}

/// 数据根是空的、也没有旧布局：启动迁移什么都不做。
#[test]
fn startup_migration_on_an_empty_root_does_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let outcome = migrate_on_startup(temp.path());
    assert!(outcome.moved.is_empty(), "{:?}", outcome.moved);
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
}

/// 迁移失败只记一条失败、不 panic：调用方照常拿当前根启动，旧数据原地保留。
#[test]
fn startup_migration_failure_does_not_block_startup() {
    let temp = tempfile::tempdir().unwrap();
    first_generation_layout(temp.path(), 9000);
    // 目标被占成普通文件：旧目录不能就地改名。
    write(&temp.path().join(data_dir_name_for_port(9000)), b"occupied");

    let outcome = migrate_on_startup(temp.path());
    assert!(outcome.moved.is_empty(), "{:?}", outcome.moved);
    assert!(
        outcome
            .failures
            .iter()
            .any(|failure| failure.contains("not a directory")),
        "失败原因要说明目标不是目录: {:?}",
        outcome.failures
    );

    let legacy_dir = temp.path().join(original_data_dir_name_for_port(9000));
    assert_eq!(
        read(&legacy_dir.join(ORIGINAL_CONTAINER_FILE_NAME)),
        b"container-body",
        "失败时旧数据原地保留"
    );
    assert_eq!(
        read(&temp.path().join(data_dir_name_for_port(9000))),
        b"occupied",
        "占位文件不被覆盖"
    );
}
