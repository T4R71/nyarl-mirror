//! 终端入口。群会话在本进程运行，直接交给 `nyarl::network::board::run_client`。

fn client_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--data-root" {
            if iter.next().is_none_or(|p| p.is_empty()) {
                return Err("--data-root 需要目录".into());
            }
        } else if arg == "--data-root=" {
            return Err("--data-root 需要目录".into());
        } else if !arg.starts_with("--data-root=") {
            result.push(arg.clone());
        }
    }
    Ok(result)
}

fn prompt(label: &str) -> Result<String, String> {
    use std::io::Write as _;
    print!("{label} ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = zeroize::Zeroizing::new(String::new());
    if std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?
        == 0
    {
        return Err("输入已结束".into());
    }
    Ok(line.trim().to_owned())
}

fn select_client() -> Result<Option<Vec<String>>, String> {
    let mode = match prompt("1 建群   2 加入无历史群")?.as_str() {
        "1" => "create",
        "2" => "join",
        _ => return Err("请选择 1 或 2".into()),
    };
    if mode == "join" {
        return Ok(Some(vec![
            "join-code".into(),
            prompt("粘贴群主发来的邀请码")?,
        ]));
    }
    let mut args = vec![
        mode.to_owned(),
        prompt("中继 IP 或域名与端口")?,
        prompt("中继 TLS 指纹")?,
    ];
    if nyarl::network::board::RelayEndpoint::parse(&args[1])?.via_tor() {
        let bridge = prompt("网桥配置文件路径（可留空）")?;
        if !bridge.is_empty() {
            args.extend(["--bridge-file".into(), bridge]);
        }
    }
    Ok(Some(args))
}

const USAGE: &str = concat!(
    "用法：nyarl 或 nyarl group create|join ...",
    "\n  --data-root PATH  指定数据根目录",
    "\n  --version         打印版本并退出",
    "\n  --help            打印本说明并退出\n",
);

fn print_version_or_help(args: &[String]) -> bool {
    for arg in args.iter().skip(1) {
        match arg.as_str() {
            "--version" => {
                println!("nyarl {}", env!("CARGO_PKG_VERSION"));
                return true;
            }
            "--help" => {
                print!("{USAGE}");
                return true;
            }
            _ => {}
        }
    }
    false
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if print_version_or_help(&args) {
        return;
    }
    nyarl::network::secure::secure_init();
    // 数据根：--data-root → NYARL_DATA_ROOT → 平台默认目录（macOS/Linux 的用户数据
    // 目录；Windows 与 Android 仍是当前目录）。日志、状态文件、聊天窗口子进程都要看
    // 同一个根，所以先装好再开日志，并把结果写回环境给子进程继承。
    let explicit_root = nyarl::brand::data_root_from_args(args.iter().skip(1).cloned());
    let root = nyarl::brand::resolve_data_root(explicit_root);
    nyarl::brand::set_data_root(&root);
    std::env::set_var(nyarl::brand::DATA_ROOT_ENV, &root);
    // 旧布局搬一次再往下走：失败只打警告，照常启动。
    nyarl::brand::migrate_on_startup(&root);

    if client_args(&args).is_ok_and(|a| a == ["group", "list"]) {
        for id in nyarl::network::board::saved_rooms() {
            println!("{id}");
        }
        return;
    }
    let group = client_args(&args).and_then(|args| match args.as_slice() {
        [] => select_client(),
        [mode, join, options @ ..]
            if mode == "group" && matches!(join.as_str(), "join-code" | "join-live-code") =>
        {
            if !options.is_empty() && !matches!(options, [flag, _] if flag == "--bridge-file") {
                return Err("请运行 nyarl group join-code，然后在提示处粘贴邀请码。".into());
            }
            let mut params = vec![join.clone(), prompt("邀请码")?];
            params.extend_from_slice(options);
            Ok(Some(params))
        }
        [mode, rest @ ..] if mode == "group" => Ok(Some(rest.to_vec())),
        _ => Err("用法：nyarl 或 nyarl group create|join ...".into()),
    });
    match group {
        Ok(Some(params)) => {
            let result = tokio::runtime::Runtime::new()
                .map_err(|e| e.to_string())
                .and_then(|rt| rt.block_on(nyarl::network::board::run_client(params)));
            if let Err(e) = result {
                eprintln!("{e}");
                std::process::exit(1);
            }
            return;
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
        Ok(None) => {}
    }
}
