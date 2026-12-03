//! 「可下载文件」区块：拉取通道的卡片列表、进度，以及下载/撤销按钮。
//!
//! 后端没有 `BoardInput::Offer/Pull/Drop`，拉取通道的入口是 CLI 字符串
//! （`/offer 路径`、`/pull cid`、`/drop cid`，见 durable/pull_client 的 `Pulls::command`），
//! 这里统一用 `BoardInput::Terminal` 派发，不改后端定义。

use super::{view, BoardInput, BoardWindow, Room};
use egui::{Align, Layout, Ui};

/// 列表里的一张卡片，按 cid 唯一。
pub(super) struct CardView {
    pub(super) cid: String,
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) seeds: usize,
    /// 拉取进度（已收字节，总字节）；None 表示没在拉。
    pub(super) progress: Option<(u64, u64)>,
    /// 完成或失败的结果文案。
    pub(super) state: Option<String>,
}

/// 人类可读的大小：1024 进制，保留一位小数。
pub(super) fn human_size(size: u64) -> String {
    const KIB: f64 = 1024.;
    let bytes = size as f64;
    if size < 1024 {
        format!("{size} 字节")
    } else if size < 1024 * 1024 {
        format!("{:.1} KiB", bytes / KIB)
    } else if size < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", bytes / (KIB * KIB))
    } else {
        format!("{:.1} GiB", bytes / (KIB * KIB * KIB))
    }
}

impl Room {
    /// 收到一张卡片：同 cid 只更新，不新增。
    pub(super) fn card_seen(&mut self, cid: String, name: String, size: u64, seeds: usize) {
        if let Some(card) = self.cards.iter_mut().find(|card| card.cid == cid) {
            card.name = name;
            card.size = size;
            card.seeds = seeds;
            return;
        }
        // 刚 /offer 过的文件：Card 事件不带作者，只能按 (名字, 大小) 认领一次。
        if let Some(index) = self
            .pending_offers
            .iter()
            .position(|(offered, bytes)| *offered == name && *bytes == size)
        {
            self.pending_offers.remove(index);
            self.offered.insert(cid.clone());
        }
        self.cards.push(CardView {
            cid,
            name,
            size,
            seeds,
            progress: None,
            state: None,
        });
    }

    /// 拉取进度：按名字更新第一个还没结束的卡片（重名就更新第一张）。
    pub(super) fn card_progress(&mut self, name: &str, done: u64, total: u64) {
        if let Some(card) = self
            .cards
            .iter_mut()
            .find(|card| card.name == name && card.state.is_none())
        {
            card.progress = Some((done, total));
        }
    }

    /// 拉取结束：结果写进对应卡片，并把它从在拉列表里摘掉。
    pub(super) fn card_finished(&mut self, name: &str, state: String) {
        let cid = self
            .cards
            .iter_mut()
            .find(|card| card.name == name && card.state.is_none())
            .map(|card| {
                card.progress = None;
                card.state = Some(state);
                card.cid.clone()
            });
        if let Some(cid) = cid {
            self.pulling.retain(|each| each != &cid);
        }
    }

    /// 拉取失败：`PullFailed` 只带原因，归给最早一单还在拉的卡片。
    pub(super) fn card_failed(&mut self, reason: &str) {
        let Some(cid) = self.pulling.first().cloned() else {
            return;
        };
        if let Some(card) = self.cards.iter_mut().find(|card| card.cid == cid) {
            card.progress = None;
            card.state = Some(format!("拉取失败：{reason}"));
        }
        self.pulling.retain(|each| each != &cid);
    }
}

impl BoardWindow {
    /// 「可下载文件」区块：夹在聊天记录与输入框之间，列表为空时整块不显示。
    pub(super) fn cards_panel(&mut self, ui: &mut Ui) {
        if self.room.cards.is_empty() {
            return;
        }
        let (mut pull, mut drop) = (None, None);
        egui::Panel::bottom("board-cards")
            .resizable(false)
            .show_separator_line(false)
            .frame(view::surface(view::PAPER, 20, 8))
            .show(ui, |ui| {
                ui.label(view::label("可下载文件", 13., view::MUTED));
                egui::ScrollArea::vertical()
                    .max_height(160.)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for card in &self.room.cards {
                            let mine = self.room.offered.contains(&card.cid);
                            let busy = self.room.pulling.iter().any(|each| each == &card.cid);
                            ui.horizontal(|ui| {
                                ui.label(view::label(card.name.clone(), 14., view::INK).strong());
                                ui.label(view::label(
                                    format!(
                                        "{} · {} 个种子",
                                        human_size(card.size),
                                        card.seeds
                                    ),
                                    12.,
                                    view::MUTED,
                                ));
                                match card.progress {
                                    Some((done, total)) => {
                                        let block = done as f32 / total.max(1) as f32;
                                        ui.add(
                                            egui::ProgressBar::new(block)
                                                .desired_width(96.)
                                                .text(format!("{:.0}%", block * 100.)),
                                        );
                                    }
                                    None => {
                                        if let Some(state) = &card.state {
                                            ui.label(view::label(state.clone(), 12., view::MUTED));
                                        }
                                    }
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if mine && view::button(ui, "撤销", false, !busy, 56.) {
                                        drop = Some(card.cid.clone());
                                    }
                                    let text = if busy { "下载中…" } else { "下载" };
                                    if view::button(ui, text, true, !busy, 72.) {
                                        pull = Some(card.cid.clone());
                                    }
                                });
                            });
                        }
                    });
            });
        if let Some(cid) = pull {
            if self.action(BoardInput::Terminal(format!("/pull {cid}"))) {
                self.room.pulling.push(cid);
                self.status.clear();
            }
        }
        if let Some(cid) = drop {
            if self.action(BoardInput::Terminal(format!("/drop {cid}"))) {
                self.room.offered.remove(&cid);
                self.room.cards.retain(|card| card.cid != cid);
                self.status.clear();
            }
        }
    }
}
