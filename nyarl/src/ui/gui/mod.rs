//! egui 前端（`nyarl-gui`）：入口与运行时装配。
//!
//! 数据根：`--data-root PATH` / `--data-root=PATH` 优先，其次 `NYARL_DATA_ROOT`，
//! 都没有就用当前工作目录（与 `nyarl` 前端同一套解析）。
//!
//! 字体：按 msyh.ttc → simhei.ttf → simsun.ttc 顺序找系统字体，都找不到就回退 egui
//! 自带字体（中文会显示成方块）。内嵌子集化字体留到打包阶段。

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

/// 系统中文候选（按顺序找，第一个能读到的就用）。
const CJK_FONT_CANDIDATES: [&str; 3] = [
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/simhei.ttf",
    "C:/Windows/Fonts/simsun.ttc",
];

/// 装一个中文字体进 egui（比例字体与等宽字体都放在最前）。
///
/// 返回 `false` 表示三个候选都读不到，界面回退 egui 自带字体（中文会显示成方块）。
fn install_cjk_font(ctx: &egui::Context) -> bool {
    for path in CJK_FONT_CANDIDATES {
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
