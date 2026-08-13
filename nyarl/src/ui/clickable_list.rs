use crate::ui::theme;
use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use unicode_width::UnicodeWidthStr as _;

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

        let lines: Vec<Line> = items
            .iter()
            .enumerate()
            .map(|(i, text)| {
                let style = if focused && i == selected { hl } else { normal };
                Line::from(Span::styled(format!("  {text}"), style))
            })
            .collect();

        let p = Paragraph::new(lines);
        f.render_widget(p, inner);
    }

    /// 渲染带前缀的列表（如 "▶ 中文"）
    /// - `prefix`: 每个选项的前缀（如 "▶ "）
    pub fn render_with_prefix(
        f: &mut Frame,
        inner: Rect,
        items: &[String],
        selected: usize,
        focused: bool,
        prefix: &str,
    ) {
        let hl = Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let normal = Style::default().fg(theme::TEXT_PRIMARY);

        let lines: Vec<Line> = items
            .iter()
            .enumerate()
            .map(|(i, text)| {
                let style = if focused && i == selected { hl } else { normal };
                Line::from(Span::styled(format!("{prefix}{text}"), style))
            })
            .collect();

        let p = Paragraph::new(lines);
        f.render_widget(p, inner);
    }

    /// 精确匹配点击
    /// - `column`, `row`: 鼠标坐标
    /// - `inner`: block.inner(area) 后的内容区域
    /// - `items`: 选项文本列表
    /// - 返回: 命中的选项索引，未命中返回 None
    pub fn hit_test(column: u16, row: u16, inner: Rect, items: &[String]) -> Option<usize> {
        let idx = hit_row(column, row, inner, items.len())?;
        // 检查列范围：文字宽度 + 前缀 "  " (2列)
        let text_width = display_width("  ").saturating_add(display_width(items.get(idx)?));
        if column < inner.x.saturating_add(text_width) {
            Some(idx)
        } else {
            None
        }
    }

    /// 精确匹配点击（带前缀版本）
    pub fn hit_test_with_prefix(
        column: u16,
        row: u16,
        inner: Rect,
        items: &[String],
        prefix: &str,
    ) -> Option<usize> {
        let idx = hit_row(column, row, inner, items.len())?;
        let text_width = display_width(prefix).saturating_add(display_width(items.get(idx)?));
        if column < inner.x.saturating_add(text_width) {
            Some(idx)
        } else {
            None
        }
    }

    /// 渲染列表，跳过空字符串项（空字符串渲染为空行但不可选中）
    /// 返回实际可选项数量
    pub fn render_skip_empty(
        f: &mut Frame,
        inner: Rect,
        items: &[String],
        selected: usize,
        focused: bool,
    ) -> usize {
        let hl = Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let normal = Style::default().fg(theme::TEXT_PRIMARY);

        let mut visible_idx = 0usize;
        let lines: Vec<Line> = items
            .iter()
            .map(|text| {
                if text.is_empty() {
                    Line::from(Span::raw(""))
                } else {
                    let is_selected = focused && visible_idx == selected;
                    visible_idx = visible_idx.saturating_add(1);
                    let style = if is_selected { hl } else { normal };
                    Line::from(Span::styled(format!("  {text}"), style))
                }
            })
            .collect();

        let p = Paragraph::new(lines);
        f.render_widget(p, inner);
        visible_idx // 返回可选项总数
    }

    /// 精确匹配点击（跳过空字符串）
    pub fn hit_test_skip_empty(
        column: u16,
        row: u16,
        inner: Rect,
        items: &[String],
    ) -> Option<usize> {
        let rel_row = hit_row(column, row, inner, items.len())?;
        // 计算该行之前有多少非空项
        let mut visible_idx = 0usize;
        for i in 0..=rel_row {
            if let Some(item) = items.get(i).filter(|item| !item.is_empty()) {
                if i == rel_row {
                    let text_width = display_width("  ").saturating_add(display_width(item));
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

fn hit_row(column: u16, row: u16, inner: Rect, item_count: usize) -> Option<usize> {
    let right = inner.x.saturating_add(inner.width);
    let bottom = inner.y.saturating_add(inner.height);
    if column < inner.x || column >= right || row < inner.y || row >= bottom {
        return None;
    }

    let index = usize::from(row.checked_sub(inner.y)?);
    (index < item_count).then_some(index)
}

fn display_width(text: &str) -> u16 {
    u16::try_from(text.width()).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_items_use_terminal_column_width() {
        let items = vec!["中文".to_owned()];
        let inner = Rect::new(10, 4, 20, 2);

        assert_eq!(ClickableList::hit_test(15, 4, inner, &items), Some(0));
        assert_eq!(ClickableList::hit_test(16, 4, inner, &items), None);
    }

    #[test]
    fn prefix_width_and_rect_bounds_are_enforced() {
        let items = vec!["中文".to_owned()];
        let inner = Rect::new(3, 7, 8, 1);

        assert_eq!(
            ClickableList::hit_test_with_prefix(8, 7, inner, &items, "▶ "),
            Some(0)
        );
        assert_eq!(
            ClickableList::hit_test_with_prefix(9, 7, inner, &items, "▶ "),
            None
        );
        assert_eq!(
            ClickableList::hit_test_with_prefix(3, 8, inner, &items, "▶ "),
            None
        );
    }

    #[test]
    fn empty_rows_are_not_clickable_and_keep_visible_indices() {
        let items = vec!["first".to_owned(), String::new(), "第三".to_owned()];
        let inner = Rect::new(0, 0, 20, 3);

        assert_eq!(
            ClickableList::hit_test_skip_empty(1, 0, inner, &items),
            Some(0)
        );
        assert_eq!(
            ClickableList::hit_test_skip_empty(1, 1, inner, &items),
            None
        );
        assert_eq!(
            ClickableList::hit_test_skip_empty(5, 2, inner, &items),
            Some(1)
        );
        assert_eq!(
            ClickableList::hit_test_skip_empty(6, 2, inner, &items),
            None
        );
    }
}
