use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use crate::ui::theme;

/// 通用可点击列表组件
/// - 渲染：每项一行，选中项 REVERSED 白底黑字高亮
/// - 点击：根据坐标精确匹配选项索引
pub struct ClickableList;

impl ClickableList {
    /// 渲染可点击列表
    /// - `f`: Frame
    /// - `inner`: block.inner(area) 后的内容区域
    /// - `items`: 选项文本列表
    /// - `selected`: 当前选中索引
    /// - `focused`: 是否有焦点（无焦点时不高亮）
    pub fn render(f: &mut Frame, inner: Rect, items: &[String], selected: usize, focused: bool) {
        let hl = Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let normal = Style::default().fg(theme::TEXT_PRIMARY);

        let lines: Vec<Line> = items.iter().enumerate().map(|(i, text)| {
            let style = if focused && i == selected { hl } else { normal };
            Line::from(Span::styled(format!("  {text}"), style))
        }).collect();

        let p = Paragraph::new(lines);
        f.render_widget(p, inner);
    }

    /// 渲染带前缀的列表（如 "▶ 中文"）
    /// - `prefix`: 每个选项的前缀（如 "▶ "）
    pub fn render_with_prefix(f: &mut Frame, inner: Rect, items: &[String], selected: usize, focused: bool, prefix: &str) {
        let hl = Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let normal = Style::default().fg(theme::TEXT_PRIMARY);

        let lines: Vec<Line> = items.iter().enumerate().map(|(i, text)| {
            let style = if focused && i == selected { hl } else { normal };
            Line::from(Span::styled(format!("{prefix}{text}"), style))
        }).collect();

        let p = Paragraph::new(lines);
        f.render_widget(p, inner);
    }

    /// 精确匹配点击
    /// - `column`, `row`: 鼠标坐标
    /// - `inner`: block.inner(area) 后的内容区域
    /// - `items`: 选项文本列表
    /// - 返回: 命中的选项索引，未命中返回 None
    pub fn hit_test(column: u16, row: u16, inner: Rect, items: &[String]) -> Option<usize> {
        if column < inner.x {
            return None;
        }
        let row_isize = isize::try_from(row).unwrap_or(0);
        let y_isize = isize::try_from(inner.y).unwrap_or(0);
        let rel_row = row_isize.checked_sub(y_isize).expect("row >= y");
        if rel_row < 0 || rel_row >= isize::try_from(items.len()).unwrap_or(0) {
            return None;
        }
        let idx = usize::try_from(rel_row).unwrap_or(0);
        // 检查列范围：文字宽度 + 前缀 "  " (2列)
        let text_width = u16::try_from(items.get(idx).expect("idx < len").len()).unwrap_or(u16::MAX).saturating_add(2);
        if column < inner.x.saturating_add(text_width) {
            Some(idx)
        } else {
            None
        }
    }

    /// 精确匹配点击（带前缀版本）
    pub fn hit_test_with_prefix(column: u16, row: u16, inner: Rect, items: &[String], prefix: &str) -> Option<usize> {
        if column < inner.x {
            return None;
        }
        let row_isize = isize::try_from(row).unwrap_or(0);
        let y_isize = isize::try_from(inner.y).unwrap_or(0);
        let rel_row = row_isize.checked_sub(y_isize).expect("row >= y");
        if rel_row < 0 || rel_row >= isize::try_from(items.len()).unwrap_or(0) {
            return None;
        }
        let idx = usize::try_from(rel_row).unwrap_or(0);
        let text_width = u16::try_from(prefix.len()).unwrap_or(u16::MAX).saturating_add(u16::try_from(items.get(idx).expect("idx < len").len()).unwrap_or(u16::MAX));
        if column < inner.x.saturating_add(text_width) {
            Some(idx)
        } else {
            None
        }
    }

    /// 渲染列表，跳过空字符串项（空字符串渲染为空行但不可选中）
    /// 返回实际可选项数量
    pub fn render_skip_empty(f: &mut Frame, inner: Rect, items: &[String], selected: usize, focused: bool) -> usize {
        let hl = Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let normal = Style::default().fg(theme::TEXT_PRIMARY);

        let mut visible_idx = 0usize;
        let lines: Vec<Line> = items.iter().map(|text| {
            if text.is_empty() {
                Line::from(Span::raw(""))
            } else {
                let is_selected = focused && visible_idx == selected;
                visible_idx = visible_idx.saturating_add(1);
                let style = if is_selected { hl } else { normal };
                Line::from(Span::styled(format!("  {text}"), style))
            }
        }).collect();

        let p = Paragraph::new(lines);
        f.render_widget(p, inner);
        visible_idx // 返回可选项总数
    }

    /// 精确匹配点击（跳过空字符串）
    pub fn hit_test_skip_empty(column: u16, row: u16, inner: Rect, items: &[String]) -> Option<usize> {
        if column < inner.x {
            return None;
        }
        let row_isize = isize::try_from(row).unwrap_or(0);
        let y_isize = isize::try_from(inner.y).unwrap_or(0);
        let rel_row = row_isize.checked_sub(y_isize).expect("row >= y");
        if rel_row < 0 || rel_row >= isize::try_from(items.len()).unwrap_or(0) {
            return None;
        }
        // 计算该行之前有多少非空项
        let mut visible_idx = 0usize;
        let rel_row_u = usize::try_from(rel_row).unwrap_or(0);
        for i in 0..=rel_row_u {
            if i < items.len() && !items.get(i).expect("i < len").is_empty() {
                if i == rel_row_u {
                    let text_width = u16::try_from(items.get(i).expect("i < len").len()).unwrap_or(u16::MAX).saturating_add(2);
                    if column < inner.x.saturating_add(text_width) {
                        return Some(visible_idx);
                    }
                }
                visible_idx = visible_idx.saturating_add(1);
            }
        }
        None
    }
}
