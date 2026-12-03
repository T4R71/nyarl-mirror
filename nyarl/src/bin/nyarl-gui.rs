//! `nyarl-gui`：egui 前端。入口只做一件事——把 [`nyarl::ui::gui::run`] 跑起来，
//! 失败时把错误写进 stderr 并以非零码退出（`main` 返回 `ExitCode` 时进程退出码
//! 就是它，不需要 `std::process::exit`）。

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::io::Write as _;

const USAGE: &str = concat!(
    "usage: nyarl-gui [--version]",
    "\n  --version  print version and exit",
    "\n  --help     print this help and exit\n",
);

fn main() -> std::process::ExitCode {
    // 版本与帮助只写标准输出，不启动界面；GUI 子系统下没有控制台，写失败就算了。
    for arg in std::env::args().skip(1) {
        if arg.as_str() == "--version" {
            let _ = writeln!(std::io::stdout(), "nyarl {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        if arg.as_str() == "--help" {
            let _ = write!(std::io::stdout(), "{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
    }
    nyarl::network::secure::secure_init();
    match nyarl::ui::gui::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("启动界面失败: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
