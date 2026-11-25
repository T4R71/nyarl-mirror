//! egui 前端（`nyarl-gui`）：入口与运行时装配。
//!
//! - [`app`]：界面状态与事件归并，后端事件都先落到这里；
//! - [`views`]：只管画，操作折成 [`views::FrameOut`] 回到 `app`；
//! - [`client`]：语义通道客户端（`IpcBackend` 连真 daemon；`FakeBackend` 只给测试用）。
//!
//! 数据根：`--data-root PATH` / `--data-root=PATH` 优先，其次 `NYARL_DATA_ROOT`，
//! 都没有就用当前工作目录（与 `nyarl` 前端同一套解析）。daemon 没在跑时由
//! [`client::IpcBackend`] 按 `daemon::client` 的拉起逻辑带上这个根自行拉起。
//!
//! 字体：按 msyh.ttc → simhei.ttf → simsun.ttc 顺序找系统字体，都找不到就回退 egui
//! 自带字体，并在状态栏挂一行「缺少中文字体」。内嵌子集化字体留到打包阶段。
//!
//! 调试截图：`NYARL_SHOT=1` 起来后第 10 帧截一张，落到 `I:\K\scratch\gui-shot.png`
//! （`NYARL_SHOT=create|join|settings` 会先打开对应弹窗；`NYARL_SHOT_OUT` 改路径）。

mod app;
pub mod client;
mod views;

use std::path::Path;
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
    // 数据根先装好：daemon 拉起与状态文件路径都按它算
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = brand::resolve_data_root(brand::data_root_from_args(args));
    brand::set_data_root(&root);
    std::env::set_var(brand::DATA_ROOT_ENV, &root);
    let port = gui_port();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size(WINDOW_SIZE),
        ..Default::default()
    };
    eframe::run_native(
        brand::WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            let font_loaded = install_cjk_font(&cc.egui_ctx);
            let mut app = app::GuiApp::new(Box::new(client::IpcBackend::start(port)));
            app.set_font_missing(!font_loaded);
            app.set_shot(app::ShotPlan::from_env());
            Ok(Box::new(app))
        }),
    )
}

/// 要连的网络端口：`NYARL_PORT` 优先，其次配置文件（与 daemon 的取值顺序一致）。
fn gui_port() -> u16 {
    std::env::var("NYARL_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or_else(|| crate::store::config::AppConfig::load().port)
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

// ── 截图落盘 ──
//
// 不引入 `image` 依赖（这个二进制只加 eframe/egui），所以自己写一个最小 PNG 编码：
// 8 位 RGBA、无滤波，deflate 只用 stored 块。截图是一次性产物，体积无所谓。

fn write_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, encode_png(width, height, rgba))
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);

    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    // 位深 8、颜色类型 6（RGBA）、压缩 0、滤波 0、不隔行
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut out, b"IHDR", &header);

    let stride = usize::try_from(width).unwrap_or(0) * 4;
    if stride > 0 {
        let mut rows = Vec::with_capacity((stride + 1) * usize::try_from(height).unwrap_or(0));
        for row in rgba.chunks_exact(stride) {
            rows.push(0); // 每行一个滤波字节：0 = 不滤波
            rows.extend_from_slice(row);
        }
        push_chunk(&mut out, b"IDAT", &zlib_stored(&rows));
    }

    push_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

/// 装进 zlib 流：只用 stored（不压缩）块，解码端仍然是标准 zlib。
fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01]; // CMF/FLG：deflate、32K 窗口、最快档
    let mut chunks = raw.chunks(0xffff).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        out.push(u8::from(last));
        let len = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut low, mut high) = (1u32, 0u32);
    for byte in data {
        low = (low + u32::from(*byte)) % 65521;
        high = (high + low) % 65521;
    }
    (high << 16) | low
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: egui::Vec2 = egui::vec2(980.0, 640.0);

    fn raw(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, SCREEN)),
            events,
            ..Default::default()
        }
    }

    fn click_at(pos: egui::Pos2) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::default(),
            },
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::default(),
            },
        ]
    }

    fn enter_key() -> egui::Event {
        egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::default(),
        }
    }

    fn new_app() -> app::GuiApp {
        app::GuiApp::new(Box::new(client::FakeBackend::new()))
    }

    /// 无窗口跑一帧。没有图集可更新，所以把纹理增量丢掉。
    fn drive(ctx: &egui::Context, events: Vec<egui::Event>, mut body: impl FnMut(&mut egui::Ui)) {
        let mut output = ctx.run_ui(raw(events), &mut body);
        output.textures_delta.clear();
    }

    /// 与 `eframe::App::ui` 里做的事一致：`views::render` 加 `app.route`。
    fn run_frame(ctx: &egui::Context, app: &mut app::GuiApp, events: Vec<egui::Event>) {
        drive(ctx, events, |ui| {
            let out = views::render(app, ui);
            app.route(out);
        });
    }

    #[test]
    fn clicking_the_create_button_opens_the_create_dialog() {
        let ctx = egui::Context::default();
        let mut app = new_app();

        // 第一帧只量一下按钮位置（下一个帧才是可点的「上一帧位置」）
        let mut button = egui::Rect::NOTHING;
        drive(&ctx, vec![], |ui| {
            button = views::render(&mut app, ui).create_room.rect;
        });
        assert!(button.width() > 1.0, "创建房间按钮没有画出来: {button:?}");

        run_frame(&ctx, &mut app, click_at(button.center()));
        assert_eq!(
            app.dialog,
            Some(app::Dialog::CreateRoom),
            "点了创建房间按钮但没有打开弹窗"
        );
    }

    #[test]
    fn clicking_the_settings_button_opens_the_settings_dialog() {
        let ctx = egui::Context::default();
        let mut app = new_app();

        let mut button = egui::Rect::NOTHING;
        drive(&ctx, vec![], |ui| {
            button = views::render(&mut app, ui).settings.rect;
        });
        run_frame(&ctx, &mut app, click_at(button.center()));
        assert_eq!(app.dialog, Some(app::Dialog::Settings));
    }

    #[test]
    fn typing_chinese_and_pressing_enter_sends_the_message() {
        let ctx = egui::Context::default();
        let mut app = new_app();

        let mut input = egui::Rect::NOTHING;
        drive(&ctx, vec![], |ui| {
            input = views::render(&mut app, ui).input.rect;
        });
        assert!(input.width() > 1.0, "输入框没有画出来: {input:?}");

        // 点进输入框拿到焦点
        run_frame(&ctx, &mut app, click_at(input.center()));
        // 中文文本事件（winit 的 IME 提交最终也是 Event::Text）
        run_frame(&ctx, &mut app, vec![egui::Event::Text("你好".to_owned())]);
        assert_eq!(app.input, "你好", "输入框没有收到中文");

        // 回车发送
        run_frame(&ctx, &mut app, vec![enter_key()]);
        assert_eq!(app.input, "", "回车后输入框应清空");
        assert!(
            app.current_transcript()
                .iter()
                .any(|line| matches!(line, app::ChatLine::Mine { text, .. } if text == "你好")),
            "回车后消息没有进列表: {:?}",
            app.current_transcript()
        );
    }

    #[test]
    fn png_chunks_carry_the_right_header_and_crc() {
        let png = encode_png(2, 1, &[255, 0, 0, 255, 0, 255, 0, 255]);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..20], &2u32.to_be_bytes(), "宽应为 2");
        assert_eq!(&png[20..24], &1u32.to_be_bytes(), "高应为 1");
        // IHDR 的 CRC 应等于「类型 + 数据」重算的值
        let stored = u32::from_be_bytes([png[29], png[30], png[31], png[32]]);
        assert_eq!(stored, crc32(&png[12..29]), "IHDR 的 CRC 不对");
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }

    #[test]
    fn adler32_matches_the_reference_value() {
        // "Wikipedia" 的 adler32 是 0x11E60398
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }
}
