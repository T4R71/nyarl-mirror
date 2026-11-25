//! `nyarl-gui`：egui 前端。入口只做一件事——把 [`nyarl::ui::gui::run`] 跑起来，
//! 失败时把错误写进 stderr 并以非零码退出（`main` 返回 `ExitCode` 时进程退出码
//! 就是它，不需要 `std::process::exit`）。

fn main() -> std::process::ExitCode {
    match nyarl::ui::gui::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("启动界面失败: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
