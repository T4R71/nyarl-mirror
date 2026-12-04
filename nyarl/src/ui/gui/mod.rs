//! egui 前端（`nyarl-gui`）：入口与运行时装配。
//!
//! 数据根：`--data-root PATH` / `--data-root=PATH` 优先，其次 `NYARL_DATA_ROOT`，
//! 再其次平台默认目录（见 [`crate::brand::platform_default_data_root`]），都没有才用
//! 当前工作目录（与 `nyarl` 前端同一套解析）。
//!
//! 字体：按平台的系统字体候选表找中文字体（Windows `msyh.ttc` → `simhei.ttf` →
//! `simsun.ttc`；macOS `PingFang.ttc` → `Hiragino Sans GB.ttc`；Linux 的 Noto Sans CJK SC /
//! 思源黑体），都找不到就回退 egui 自带字体（中文会显示成方块）。内嵌子集化字体留到
//! 打包阶段。

mod board;

use std::sync::Arc;

use crate::brand;

/// 窗口初始尺寸。
const WINDOW_SIZE: [f32; 2] = [980.0, 640.0];

/// 起界面。所有失败（窗口创建、渲染后端初始化）都从这里冒出去。
///
/// # Errors
///
/// 窗口/图形后端起不来时返回 [`eframe::Error`]。
pub fn run() -> eframe::Result<()> {
    // 数据根先装好：状态文件路径都按它算
    let args: Vec<String> = std::env::args().skip(1).collect();
    let create_room = args.iter().any(|s| s == "--create-room");
    let join_room = args.iter().any(|s| s == "--join-room");
    let root = brand::resolve_data_root(brand::data_root_from_args(args));
    brand::set_data_root(&root);
    std::env::set_var(brand::DATA_ROOT_ENV, &root);
    // 旧布局搬一次再开窗口：失败只打警告，照常启动。
    brand::migrate_on_startup(&root);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(WINDOW_SIZE)
            .with_min_inner_size([340., 300.]),
        ..Default::default()
    };
    eframe::run_native(
        brand::WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            install_cjk_font(&cc.egui_ctx);
            let view = board::BoardWindow::launch(cc.egui_ctx.clone(), create_room, join_room);
            Ok(Box::new(view) as Box<dyn eframe::App>)
        }),
    )
}

/// Windows 的中文候选：微软雅黑 → 黑体 → 宋体。
#[cfg(any(test, target_os = "windows"))]
const WINDOWS_CJK_FONTS: &[&str] = &[
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/simhei.ttf",
    "C:/Windows/Fonts/simsun.ttc",
];

/// macOS 的中文候选：苹方 → 冬青黑体简体中文。
#[cfg(any(test, target_os = "macos"))]
const MACOS_CJK_FONTS: &[&str] = &[
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
];

/// Linux 的中文候选：Noto Sans CJK SC 与思源黑体在各大发行版里的常见落点
///（Debian 的 `fonts-noto-cjk`、Arch 的 `noto-cjk`、Fedora 的 `google-noto-cjk`），
/// 最后接一个文泉驿正黑兜底。
#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "android")))))]
const LINUX_CJK_FONTS: &[&str] = &[
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/adobe-source-han-sans/SourceHanSansSC-Regular.otf",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
];

/// 本平台实际用的候选表（按顺序找，第一个能读到的就用）。
#[cfg(target_os = "windows")]
const CJK_FONT_CANDIDATES: &[&str] = WINDOWS_CJK_FONTS;
#[cfg(target_os = "macos")]
const CJK_FONT_CANDIDATES: &[&str] = MACOS_CJK_FONTS;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "android"))))]
const CJK_FONT_CANDIDATES: &[&str] = LINUX_CJK_FONTS;
/// 没有系统字体约定的平台：交给 egui 自带字体（Android 的界面不走 egui）。
#[cfg(any(target_os = "android", all(not(unix), not(target_os = "windows"))))]
const CJK_FONT_CANDIDATES: &[&str] = &[];

/// 装一个中文字体进 egui（比例字体与等宽字体都放在最前）。
///
/// 返回 `false` 表示本平台候选都读不到，界面回退 egui 自带字体（中文会显示成方块）。
fn install_cjk_font(ctx: &egui::Context) -> bool {
    install_fonts_from(ctx, CJK_FONT_CANDIDATES)
}

/// 从 `candidates` 里装第一个读得到的中文字体；都读不到就不动字体集。
fn install_fonts_from(ctx: &egui::Context, candidates: &[&str]) -> bool {
    for &path in candidates {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            "cjk".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, "cjk".to_owned());
        }
        ctx.set_fonts(fonts);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个桌面平台的候选表都要有内容：空表等于直接放弃中文显示。
    #[test]
    fn every_desktop_platform_has_font_candidates() {
        for (platform, candidates) in [
            ("windows", WINDOWS_CJK_FONTS),
            ("macos", MACOS_CJK_FONTS),
            ("linux", LINUX_CJK_FONTS),
        ] {
            assert!(!candidates.is_empty(), "{platform} 的候选表不能为空");
        }
    }

    /// Windows 的候选表与改造前逐字节相同（Windows 行为不变）。
    #[test]
    fn windows_candidates_are_unchanged() {
        assert_eq!(
            WINDOWS_CJK_FONTS,
            &[
                "C:/Windows/Fonts/msyh.ttc",
                "C:/Windows/Fonts/simhei.ttf",
                "C:/Windows/Fonts/simsun.ttc",
            ]
        );
    }

    /// 候选路径落在各自平台的系统字体目录里。
    #[test]
    fn platform_candidates_point_at_system_fonts() {
        assert!(WINDOWS_CJK_FONTS
            .iter()
            .all(|path| path.starts_with("C:/Windows/Fonts/")));
        assert!(MACOS_CJK_FONTS
            .iter()
            .all(|path| path.starts_with("/System/Library/Fonts/")));
        assert!(LINUX_CJK_FONTS
            .iter()
            .all(|path| path.starts_with("/usr/share/fonts/")));
    }

    /// Windows 上用的就是 Windows 那张表。
    #[cfg(windows)]
    #[test]
    fn current_platform_selects_its_own_table() {
        assert_eq!(CJK_FONT_CANDIDATES, WINDOWS_CJK_FONTS);
    }

    /// 候选全都读不到时返回 `false`：不 panic，也不往 `ctx` 里塞空字体。
    #[test]
    fn missing_candidates_fall_back_without_panicking() {
        let ctx = egui::Context::default();
        assert!(!install_fonts_from(&ctx, &[]));
        assert!(!install_fonts_from(
            &ctx,
            &["/nonexistent/nyarl-font-probe.ttc"]
        ));
    }
}
