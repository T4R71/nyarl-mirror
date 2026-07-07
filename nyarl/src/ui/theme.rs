use ratatui::style::Color;

// ── 配色方案（简约黑白） ──
pub const BG_BLACK: Color = Color::Rgb(16, 16, 20);
pub const BG_SURFACE: Color = Color::Rgb(28, 28, 32);
pub const BG_ELEVATED: Color = Color::Rgb(40, 40, 44);
pub const BG_HOVER: Color = Color::Rgb(52, 52, 56);
pub const BG_INPUT: Color = Color::Rgb(20, 20, 24);

pub const ACCENT_PRIMARY: Color = Color::Rgb(80, 80, 86);
pub const ACCENT_HOVER: Color = Color::Rgb(100, 100, 108);
pub const ACCENT_GLOW: Color = Color::Rgb(160, 160, 170);
pub const ACCENT_DIM: Color = Color::Rgb(55, 55, 60);

pub const TEXT_PRIMARY: Color = Color::Rgb(228, 228, 236);
pub const TEXT_SECONDARY: Color = Color::Rgb(170, 170, 180);
pub const TEXT_MUTED: Color = Color::Rgb(110, 110, 120);

pub const BORDER_SUBTLE: Color = Color::Rgb(50, 50, 56);
pub const BORDER_GLOW: Color = Color::Rgb(90, 90, 100);

pub const GREEN_ACCENT: Color = Color::Rgb(0, 204, 102);
pub const WARNING_RED: Color = Color::Rgb(255, 68, 68);

pub const MSG_SENT_BG: Color = Color::Rgb(60, 60, 68);
pub const MSG_RECEIVED_BG: Color = Color::Rgb(36, 36, 40);
pub const MSG_SYSTEM: Color = Color::Rgb(100, 100, 110);

/// 模糊占位字符（反 OCR）
pub const OBFUSCATION_CHAR: char = '▓';

/// 返回等长模糊占位字符串
pub fn obfuscate_message(text: &str) -> String {
    let width = unicode_width::UnicodeWidthStr::width(text);
    std::iter::repeat_n(OBFUSCATION_CHAR, width).collect()
}

/// 简单哈希（用于消息 ID 稳定排序）
pub fn simple_hash(s: &str) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}
