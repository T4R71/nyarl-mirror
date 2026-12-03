use super::approval::{JoinPhase, AWAITING};
use super::{BoardWindow, Page};
use egui::{vec2, Align, Button, Color32 as C, Frame, Layout, Margin, Rect, RichText, Stroke, Ui};
use std::time::Instant;

pub(super) const INK: C = C::from_rgb(37, 39, 55);
pub(super) const MUTED: C = C::from_rgb(92, 96, 118);
pub(super) const PAPER: C = C::from_rgb(247, 247, 252);
pub(super) const EDGE: C = C::from_rgb(222, 222, 235);
const ACCENT: C = C::from_rgb(86, 73, 182);
pub(super) const SOFT: C = C::from_rgb(234, 230, 253);
const DARK: C = C::from_rgb(41, 40, 67);
pub(super) const WHITE: C = C::WHITE;
/// 加入页的定性：信封只是编码，谁都能自造一个自洽的邀请码，没有可核验的签名。
const INVITE_WARNING: &str = "邀请码可以被伪造，只加入你信任的人发来的邀请码。";

pub(super) fn label(s: impl Into<String>, size: f32, color: C) -> RichText {
    RichText::new(s).size(size).color(color)
}
pub(super) fn surface(fill: C, x: i8, y: i8) -> Frame {
    Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(x, y))
}
pub(super) fn button(ui: &mut Ui, s: &str, primary: bool, enabled: bool, width: f32) -> bool {
    let (bg, fg) = if primary {
        (ACCENT, WHITE)
    } else {
        (SOFT, ACCENT)
    };
    ui.add_enabled(
        enabled,
        Button::new(label(s, 14., fg))
            .fill(bg)
            .corner_radius(10)
            .min_size(vec2(width, 38.)),
    )
    .clicked()
}

// Two overlapping speech bubbles drawn at the actual display scale.
fn mark(ui: &mut Ui, size: f32, dark: bool) {
    let (r, _) = ui.allocate_exact_size(vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    let pt = |x: f32, y: f32| r.min + vec2(x * size, y * size);
    let base = if dark { C::from_rgb(69, 65, 104) } else { SOFT };
    p.rect_filled(r, (size * 0.27) as u8, base);
    for (x, y, w, h, color) in [
        (0.39, 0.40, 0.44, 0.32, C::from_rgb(166, 153, 226)),
        (0.17, 0.23, 0.51, 0.37, if dark { WHITE } else { ACCENT }),
    ] {
        p.rect_filled(
            Rect::from_min_max(pt(x, y), pt(x + w, y + h)),
            (size * 0.095) as u8,
            color,
        );
        p.add(egui::Shape::convex_polygon(
            vec![
                pt(x + w * 0.18, y + h * 0.86),
                pt(x + w * 0.18, y + h * 1.25),
                pt(x + w * 0.48, y + h * 0.86),
            ],
            color,
            Stroke::NONE,
        ));
    }
    for x in [0.32, 0.43, 0.54] {
        p.circle_filled(pt(x, 0.41), size * 0.022, if dark { ACCENT } else { WHITE });
    }
}

fn avatar(ui: &mut Ui, n: usize, mine: bool) {
    let colors = [
        ACCENT,
        C::from_rgb(45, 116, 111),
        C::from_rgb(154, 84, 90),
        C::from_rgb(94, 105, 154),
    ];
    let c = colors[n % colors.len()];
    let (r, _) = ui.allocate_exact_size(vec2(32., 32.), egui::Sense::hover());
    ui.painter().rect_filled(r, 11, c);
    let initial = if mine {
        "我".into()
    } else if n == 0 {
        "主".into()
    } else {
        n.to_string()
    };
    ui.painter().text(
        r.center(),
        egui::Align2::CENTER_CENTER,
        initial,
        egui::FontId::proportional(14.),
        WHITE,
    );
}

impl BoardWindow {
    pub(super) fn render(&mut self, ui: &mut Ui) {
        ui.visuals_mut().clone_from(&egui::Visuals::light());
        ui.visuals_mut().override_text_color = Some(INK);
        ui.spacing_mut().item_spacing = vec2(8., 8.);
        // 加入申请的两条终局页面先于首页判断：会话结束时 session 已经是 None，
        // 但用户要看到「房主未批准」或「房间已解散」，不能直接回落地页。
        if self.join == JoinPhase::Rejected {
            self.rejected_page(ui);
            return;
        }
        if self.join == JoinPhase::Dissolved {
            self.dissolved_page(ui);
            return;
        }
        let ready = self.room.connected && !self.room.pending;
        let wide = ready && ui.available_width() >= 750.;
        if wide {
            self.rail(ui);
        }
        if self.session.is_none() && self.room.dissolved.is_none() {
            self.landing(ui);
            return;
        }
        let chat = ready && matches!(self.room.page, Page::Chat);
        if !chat {
            self.room.painted = None;
        }
        egui::Panel::top("board-heading")
            .resizable(false)
            .exact_size(73.)
            .frame(surface(WHITE, 22, 12))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    if !wide {
                        mark(ui, 39., false);
                        ui.add_space(3.);
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.;
                        let heading = if matches!(self.room.page, Page::Members | Page::Remove(_)) {
                            if self.room.persistent && !self.room.owner {
                                "房间设置"
                            } else {
                                "群成员"
                            }
                        } else {
                            "群聊"
                        };
                        ui.label(label(heading, 23., INK).strong());
                        let sub = if ready {
                            if self.room.persistent && !self.room.owner {
                                "已加入房间".into()
                            } else {
                                format!("{} 位成员", self.room.members.len())
                            }
                        } else {
                            "正在加入".into()
                        };
                        ui.label(label(sub, 12., MUTED));
                    });
                    if !wide && ready {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if button(
                                ui,
                                if chat {
                                    if self.room.persistent && !self.room.owner {
                                        "设置"
                                    } else {
                                        "成员"
                                    }
                                } else {
                                    "返回聊天"
                                },
                                false,
                                true,
                                66.,
                            ) {
                                self.room.page = if chat { Page::Members } else { Page::Chat };
                                self.status.clear();
                            }
                        });
                    }
                });
            });
        if chat {
            self.composer(ui);
            self.cards_panel(ui);
        }
        egui::CentralPanel::default()
            .frame(surface(PAPER, 20, 14))
            .show(ui, |ui| {
                if self.join == JoinPhase::Awaiting || self.room.pending {
                    self.pending(ui);
                } else if !self.room.connected {
                    ui.vertical_centered(|ui| {
                        ui.add_space(46.);
                        ui.spinner();
                        ui.label(label("正在连接…", 16., MUTED));
                        if button(ui, "取消", false, true, 78.) {
                            self.leave();
                        }
                    });
                } else if chat {
                    if let Some(notice) = self.room.dissolved.clone() {
                        self.dissolved_banner(ui, &notice);
                    }
                    self.approvals(ui);
                    self.conversation(ui);
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| self.people(ui));
                }
            });
    }

    fn rail(&mut self, ui: &mut Ui) {
        egui::Panel::left("board-sidebar")
            .exact_size(166.)
            .resizable(false)
            .show_separator_line(false)
            .frame(surface(DARK, 14, 20))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    mark(ui, 34., true);
                    ui.label(label("会话", 17., WHITE).strong());
                });
                ui.add_space(27.);
                for (s, is_chat) in [
                    ("聊天", true),
                    (
                        if self.room.persistent && !self.room.owner {
                            "房间设置"
                        } else {
                            "群成员"
                        },
                        false,
                    ),
                ] {
                    let active = matches!(self.room.page, Page::Chat) == is_chat;
                    let fill = if active {
                        C::from_rgb(73, 68, 111)
                    } else {
                        DARK
                    };
                    if ui
                        .add(
                            Button::new(label(
                                s,
                                15.,
                                if active { WHITE } else { C::from_gray(205) },
                            ))
                            .fill(fill)
                            .corner_radius(10)
                            .min_size(vec2(ui.available_width(), 39.)),
                        )
                        .clicked()
                    {
                        self.room.page = if is_chat { Page::Chat } else { Page::Members };
                        self.status.clear();
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.horizontal(|ui| {
                        avatar(ui, 0, true);
                        let name = self
                            .room
                            .members
                            .iter()
                            .find(|m| m.id == self.room.device)
                            .map(|m| m.name())
                            .unwrap_or_else(|| "我".into());
                        ui.label(label(name, 14., WHITE));
                    });
                });
            });
    }

    fn landing(&mut self, ui: &mut Ui) {
        egui::CentralPanel::default()
            .frame(surface(PAPER, 16, 12))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let width = (ui.available_width() - 40.).clamp(180., 330.);
                        let gap = if self.custom {
                            12.
                        } else {
                            (ui.available_height() * 0.16).clamp(12., 100.)
                        };
                        ui.vertical_centered(|ui| {
                            ui.add_space(gap);
                            surface(WHITE, 20, 24)
                                .stroke(Stroke::new(1., EDGE))
                                .corner_radius(22)
                                .show(ui, |ui| {
                                    ui.set_width(width);
                                    ui.vertical_centered(|ui| {
                                        mark(ui, 64., false);
                                        ui.add_space(6.);
                                        ui.label(label("群聊", 29., INK).strong());
                                        ui.label(label("离开后，本机不保留聊天记录。", 14., MUTED));
                                        ui.add_space(14.);
                                        if self.join_form {
                                            let field = ui.add(
                                                egui::TextEdit::singleline(&mut self.code)
                                                    .password(true)
                                                    .hint_text("粘贴朋友发来的邀请码")
                                                    .desired_width(width),
                                            );
                                            ui.label(label(INVITE_WARNING, 12., MUTED));
                                            let enter = field.lost_focus()
                                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                            if button(
                                                ui,
                                                "加入房间",
                                                true,
                                                !self.code.trim().is_empty(),
                                                width,
                                            ) || enter
                                            {
                                                self.join_code(ui.ctx().clone());
                                            }
                                            if ui.link("返回").clicked() {
                                                self.join_form = false;
                                                self.code.clear();
                                                self.status.clear();
                                            }
                                        } else {
                                            for id in self.saved.clone() {
                                                ui.horizontal(|ui|{
                                                    if button(ui,&format!("打开房间 · {}",&id[..8]),true,true,width-64.0){
                                                        self.start(ui.ctx().clone(),vec!["open".into(),id.clone()]);
                                                    }
                                                    if ui.link("忘记").clicked(){self.forget_id=Some(id.clone());}
                                                });
                                                if self.forget_id.as_ref()==Some(&id){
                                                    ui.label("删除本机入群凭据后，需要新邀请才能重新加入。群主同时会失去管理权限。");
                                                    ui.horizontal(|ui|{
                                                        if ui.button("取消").clicked(){self.forget_id=None;}
                                                        if ui.button("确认忘记").clicked(){
                                                            self.forget_id=None;
                                                            match crate::network::board::forget_local(&id){
                                                                Ok(())=>self.saved=crate::network::board::saved_rooms(),
                                                                Err(e)=>self.status=e.to_string(),
                                                            }
                                                        }
                                                    });
                                                }
                                            }
                                            if self.custom {
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut self.address)
                                                        .hint_text("服务地址")
                                                        .desired_width(width),
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut self.pin)
                                                        .hint_text("服务方提供的校验码")
                                                        .desired_width(width),
                                                );
                                                if crate::network::board::RelayEndpoint::parse(
                                                    self.address.trim(),
                                                )
                                                .is_ok_and(|e| e.via_tor())
                                                {
                                                    ui.add(
                                                        egui::TextEdit::singleline(
                                                            &mut self.bridge,
                                                        )
                                                        .hint_text("可选：网桥文件")
                                                        .desired_width(width),
                                                    );
                                                }
                                            }
                                            if button(ui, "创建房间", true, true, width) {
                                                self.create(ui.ctx().clone());
                                            }
                                            if button(ui, "用邀请码加入", false, true, width)
                                            {
                                                self.join_form = true;
                                                self.status.clear();
                                            }
                                            if ui
                                                .link(if self.custom {
                                                    "收起服务设置"
                                                } else {
                                                    "服务设置"
                                                })
                                                .clicked()
                                            {
                                                self.custom = !self.custom;
                                                self.status.clear();
                                            }
                                        }
                                        self.notice(ui);
                                    });
                                });
                        });
                    });
            });
    }

    fn notice(&self, ui: &mut Ui) {
        if !self.status.is_empty() {
            ui.label(label(&self.status, 13., MUTED));
        }
        if let Some(left) = self
            .clipboard
            .as_ref()
            .map(|lease| lease.remaining(Instant::now()))
        {
            let text = if left == 0 {
                "正在清除剪贴板里的邀请码…".to_owned()
            } else {
                format!("剪贴板里的邀请码还剩 {left} 秒")
            };
            ui.label(label(text, 12., MUTED));
        }
    }

    fn composer(&mut self, ui: &mut Ui) {
        egui::Panel::bottom("board-compose")
            .resizable(false)
            .show_separator_line(false)
            .frame(surface(WHITE, 20, 14))
            .show(ui, |ui| {
                self.notice(ui);
                if !self.room.unconfirmed.is_empty() {
                    ui.label(label(
                        format!(
                            "{} 位成员近期未确认群名单，仍可发送",
                            self.room.unconfirmed.len()
                        ),
                        12.,
                        MUTED,
                    ));
                }
                if self.room.choose_path.is_some() {
                    ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.room.file_path);
                        if ui.button("确定路径").clicked() {
                            let save = self.room.choose_path.take().flatten();
                            self.room.file_task = Some(super::files::start(
                                ui.ctx().clone(),
                                save,
                                Some(std::path::PathBuf::from(self.room.file_path.trim())),
                            ));
                        }
                        if ui.button("取消").clicked() {
                            self.room.choose_path = None;
                        }
                    });
                }
                ui.add_enabled_ui(self.room.dissolved.is_none(), |ui| {
                    ui.horizontal(|ui| {
                        if button(ui, "文件", false, self.room.file_task.is_none(), 50.) {
                            self.pick(ui.ctx().clone(), None);
                        }
                        let field_width = (ui.available_width() - 83.).max(45.);
                        let field = ui.add_sized(
                            [field_width, 40.],
                            egui::TextEdit::singleline(&mut self.room.draft)
                                .font(egui::FontId::proportional(15.))
                                .align(egui::Align2::LEFT_CENTER)
                                .frame(
                                    surface(PAPER, 12, 6)
                                        .corner_radius(11)
                                        .stroke(Stroke::new(1., EDGE)),
                                )
                                .hint_text("写消息…"),
                        );
                        let enter =
                            field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let clicked =
                            button(ui, "发送", true, !self.room.draft.trim().is_empty(), 72.);
                        if enter || clicked {
                            self.send();
                            field.request_focus();
                        }
                    });
                });
            });
    }

    fn conversation(&mut self, ui: &mut Ui) {
        if self.room.messages.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.32).max(4.));
                mark(ui, 50., false);
                ui.label(
                    label(
                        if self.room.members.len() == 1 {
                            "群聊已创建"
                        } else {
                            "开始聊天吧"
                        },
                        19.,
                        INK,
                    )
                    .strong(),
                );
                if self.room.members.len() == 1
                    && self.room.owner
                    && self.room.dissolved.is_none()
                    && button(ui, "复制邀请码", false, !self.room.issuing, 120.)
                {
                    self.issue();
                }
            });
            return;
        }
        let mut saving = None;
        let mut visible_token = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                for msg in &self.room.messages {
                    let incoming = msg.author.is_some();
                    let layout = if incoming {
                        Layout::left_to_right(Align::Min)
                    } else {
                        Layout::right_to_left(Align::Min)
                    };
                    ui.with_layout(layout, |ui| {
                        if let Some((_, n)) = &msg.author {
                            avatar(ui, *n, false);
                        }
                        let max = (ui.available_width() * 0.77 - 20.).max(45.);
                        ui.with_layout(
                            Layout::top_down(if incoming { Align::Min } else { Align::Max }),
                            |ui| {
                                ui.set_max_width(ui.available_width());
                                if let Some((name, _)) = &msg.author {
                                    ui.label(label(name, 12., MUTED));
                                }
                                let bubble = surface(if incoming { WHITE } else { ACCENT }, 13, 9)
                                    .corner_radius(13)
                                    .stroke(Stroke::new(1., if incoming { EDGE } else { ACCENT }))
                                    .show(ui, |ui| {
                                        ui.set_max_width(max);
                                        ui.add(
                                            egui::Label::new(label(
                                                &msg.text,
                                                15.,
                                                if incoming { INK } else { WHITE },
                                            ))
                                            .wrap()
                                            .selectable(true),
                                        );
                                        if let Some(file) = &msg.file {
                                            if incoming && ui.button("另存为…").clicked() {
                                                saving = Some(file.clone());
                                            }
                                        }
                                    });
                                if ui.is_rect_visible(bubble.response.rect)
                                    && ui.input(|i| i.focused)
                                {
                                    if let Some(key) = &msg.display_token {
                                        visible_token = Some(key.clone());
                                    }
                                }
                                if let Some(delivery) = &msg.delivery {
                                    let status = if delivery.confirmed == 0 {
                                        "已发出 · 暂无接收确认".to_owned()
                                    } else {
                                        format!(
                                            "{}/{} 人已确认接收",
                                            delivery.confirmed, delivery.total
                                        )
                                    };
                                    ui.label(label(status, 12., MUTED));
                                }
                            },
                        );
                    });
                    ui.add_space(5.);
                }
            });
        if let Some(key) = visible_token {
            if self.room.painted.as_ref() == Some(&key)
                && self.action(super::BoardInput::Displayed(key.clone()))
            {
                if let Some(msg) = self
                    .room
                    .messages
                    .iter_mut()
                    .find(|m| m.display_token.as_ref() == Some(&key))
                {
                    msg.display_token = None;
                }
                self.room.painted = None;
            } else {
                self.room.painted = Some(key);
                ui.ctx().request_repaint();
            }
        } else {
            self.room.painted = None;
        }
        if let Some(file) = saving {
            self.pick(ui.ctx().clone(), Some(file));
        }
    }
    fn pending(&mut self, ui: &mut Ui) {
        let awaiting = self.join == JoinPhase::Awaiting;
        ui.vertical_centered(|ui| {
            ui.add_space(36.);
            mark(ui, 54., false);
            ui.spinner();
            if awaiting {
                ui.label(label(AWAITING, 19., INK).strong());
                if !self.status.is_empty() {
                    ui.label(label(&self.status, 12., MUTED));
                }
                // 取消只关掉本机会话；中继上的申请随邀请码到期作废（协议没有撤回入口）。
                if button(ui, "取消", false, true, 96.) {
                    self.leave();
                }
            } else {
                ui.label(label("正在用邀请码加入房间…", 19., INK));
                if ui.link("取消加入").clicked() {
                    self.leave();
                }
            }
        });
    }

    fn people(&mut self, ui: &mut Ui) {
        match &self.room.page {
            Page::Leave | Page::Remove(_) => {
                let leave = matches!(self.room.page, Page::Leave);
                ui.label(
                    label(
                        if leave {
                            "离开群聊？"
                        } else {
                            "移出这位成员？"
                        },
                        22.,
                        INK,
                    )
                    .strong(),
                );
                let hint = if !leave {
                    "对方将无法再收发群消息，之前发出的未用邀请码也会失效。"
                } else {
                    if self.room.persistent {
                        "此设备将退出群组并删除入群凭据。"
                    } else {
                        "本窗口的聊天记录会清空。"
                    }
                };
                ui.label(label(hint, 14., MUTED));
                ui.horizontal(|ui| {
                    if button(ui, "返回", false, true, 76.) {
                        self.room.page = Page::Members;
                    }
                    if button(
                        ui,
                        if leave {
                            "确认离开"
                        } else {
                            "确认移出"
                        },
                        true,
                        true,
                        100.,
                    ) {
                        if leave {
                            if self.room.persistent {
                                self.action(super::BoardInput::Forget);
                            } else {
                                self.leave();
                            }
                        } else if let Page::Remove(id) = &self.room.page {
                            self.action(super::BoardInput::Remove(id.clone()));
                            self.room.page = Page::Members;
                        }
                    }
                });
            }
            _ => {
                let width = (ui.available_width() - 32.).max(80.);
                surface(WHITE, 14, 12)
                    .corner_radius(14)
                    .stroke(Stroke::new(1., EDGE))
                    .show(ui, |ui| {
                        ui.set_width(width);
                        for member in &self.room.members {
                            ui.horizontal(|ui| {
                                let me = member.id == self.room.device;
                                avatar(ui, member.number, me);
                                ui.label(label(member.name(), 15., INK));
                                if me {
                                    ui.label(label("我", 12., MUTED));
                                } else if self.room.unconfirmed.contains(&member.id) {
                                    ui.label(label("近期未确认", 12., MUTED));
                                } else if !self.room.persistent {
                                    ui.label(label("已同步", 12., MUTED));
                                }
                                if self.room.owner && !me {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("移出").clicked() {
                                            self.room.page = Page::Remove(member.id.clone());
                                        }
                                    });
                                }
                            });
                        }
                    });
                if self.room.owner {
                    ui.add_space(8.);
                    if button(
                        ui,
                        "复制邀请码",
                        true,
                        !self.room.issuing
                            && self.room.members.len() < crate::network::board::MAX_MEMBERS,
                        130.,
                    ) {
                        self.issue();
                    }
                }
                self.notice(ui);
                ui.add_space(15.);
                if self.room.persistent && ui.link("关闭聊天，保留房间").clicked() {
                    self.leave();
                }
                if ui.link("退出群组").clicked() {
                    self.room.page = Page::Leave;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::{BoardInput, WaitEntry};
    use std::sync::mpsc::sync_channel;
    use tokio::sync::{mpsc, oneshot};

    /// 收一帧里画出来的全部文本（含嵌套图元），用来断言某句话真的上了界面。
    fn painted(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        fn walk(shape: &egui::Shape, out: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        walk(shape, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for clipped in shapes {
            walk(&clipped.shape, &mut out);
        }
        out
    }

    /// 跑一帧真实渲染，收下界面画出来的全部文本。
    fn frame_texts(view: &mut BoardWindow) -> Vec<String> {
        let screen = Rect::from_min_size(egui::Pos2::ZERO, vec2(420., 900.));
        let ctx = egui::Context::default();
        let mut output = ctx.run_pass(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                let mut ui = Ui::new(
                    ctx.clone(),
                    egui::Id::unique("board-root"),
                    egui::UiBuilder::new().max_rect(screen),
                );
                view.render(&mut ui);
            },
        );
        output.textures_delta.clear();
        painted(&output.shapes)
    }

    /// 加入页必须把提示画出来。
    #[test]
    fn join_form_paints_the_forgery_warning() {
        let mut view = BoardWindow {
            join_form: true,
            ..BoardWindow::default()
        };
        let texts = frame_texts(&mut view);
        assert!(
            texts.iter().any(|text| text == INVITE_WARNING),
            "加入页没有画出伪造提示，画出的文本是 {texts:?}"
        );
    }

    /// 提示紧挨着输入框：输入框提示语 → 伪造提示 → 加入按钮，按绘制顺序。
    #[test]
    fn the_warning_sits_between_the_invite_field_and_the_join_button() {
        let mut view = BoardWindow {
            join_form: true,
            ..BoardWindow::default()
        };
        let texts = frame_texts(&mut view);
        let at = |needle: &str| {
            texts
                .iter()
                .position(|text| text == needle)
                .unwrap_or_else(|| panic!("没有画出「{needle}」，画出的文本是 {texts:?}"))
        };
        assert!(at("粘贴朋友发来的邀请码") < at(INVITE_WARNING));
        assert!(at(INVITE_WARNING) < at("加入房间"));
    }

    /// 提示只留在加入页，首页不重复。
    #[test]
    fn forgery_warning_stays_off_the_landing_page() {
        let mut view = BoardWindow::default();
        let texts = frame_texts(&mut view);
        assert!(
            !texts.iter().any(|text| text == INVITE_WARNING),
            "首页不该出现伪造提示，画出的文本是 {texts:?}"
        );
    }

    fn live_session() -> (super::super::Session, mpsc::Receiver<BoardInput>) {
        let (input, rx) = mpsc::channel(8);
        let (cancel, _stop) = oneshot::channel();
        (
            super::super::Session {
                input,
                cancel,
                output: sync_channel(1).1,
            },
            rx,
        )
    }

    fn waiting(who: &str) -> WaitEntry {
        WaitEntry {
            who: who.into(),
            short: who[..8].into(),
            claimed_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            old: false,
        }
    }

    /// 房主侧：短码、申请时间、等待时长，以及两个按钮都真的画出来。
    #[test]
    fn owner_pending_rows_paint_code_time_wait_and_both_buttons() {
        let (session, _rx) = live_session();
        let mut view = BoardWindow {
            session: Some(session),
            ..BoardWindow::default()
        };
        view.room.connected = true;
        view.room.persistent = true;
        view.room.owner = true;
        view.room.page = Page::Chat;
        view.room.waiting = vec![waiting(&"a".repeat(64))];
        let texts = frame_texts(&mut view);
        for needle in ["待批申请", "aaaaaaaa", "批准", "拒绝"] {
            assert!(
                texts.iter().any(|text| text == needle),
                "没有画出「{needle}」，画出的文本是 {texts:?}"
            );
        }
        assert!(
            texts.iter().any(|text| text.contains("申请于")),
            "没有申请时间，画出的文本是 {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text.contains("已等待")),
            "没有等待时长，画出的文本是 {texts:?}"
        );
    }

    /// 没有申请时不占空间：标题都不出现。
    #[test]
    fn empty_pending_queue_paints_no_block() {
        let (session, _rx) = live_session();
        let mut view = BoardWindow {
            session: Some(session),
            ..BoardWindow::default()
        };
        view.room.connected = true;
        view.room.persistent = true;
        view.room.owner = true;
        view.room.page = Page::Chat;
        let texts = frame_texts(&mut view);
        assert!(
            !texts.iter().any(|text| text == "待批申请"),
            "空队列不该画区块，画出的文本是 {texts:?}"
        );
    }

    /// 加入方：提交后显示等待文案与「取消」。
    #[test]
    fn awaiting_join_paints_the_submitted_copy_and_cancel() {
        let (session, _rx) = live_session();
        let mut view = BoardWindow {
            session: Some(session),
            join: JoinPhase::Awaiting,
            ..BoardWindow::default()
        };
        let texts = frame_texts(&mut view);
        assert!(
            texts.iter().any(|text| text == AWAITING),
            "没有画出等待文案，画出的文本是 {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text == "取消"),
            "没有画出取消按钮，画出的文本是 {texts:?}"
        );
    }

    /// 被拒/超时：显示重新索取邀请码的整句。
    #[test]
    fn rejected_join_paints_the_retry_sentence() {
        let mut view = BoardWindow {
            join: JoinPhase::Rejected,
            ..BoardWindow::default()
        };
        let texts = frame_texts(&mut view);
        assert!(
            texts
                .iter()
                .any(|text| text == "房主未批准，请重新索取邀请码"),
            "没有画出被拒文案，画出的文本是 {texts:?}"
        );
    }

    /// 解散：横幅显示需求原文，且不再回落地页。
    #[test]
    fn dissolved_room_paints_the_banner_instead_of_the_landing_page() {
        let mut view = BoardWindow::default();
        view.room.connected = true;
        view.room.persistent = true;
        view.room.owner = true;
        view.room.dissolved = Some(super::super::approval::Dissolved {
            title: "房间已解散：房主长期未上线".into(),
            detail: "（本机副本已删除）".into(),
        });
        let texts = frame_texts(&mut view);
        assert!(
            texts
                .iter()
                .any(|text| text == "房间已解散：房主长期未上线"),
            "没有画出解散文案，画出的文本是 {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text == "（本机副本已删除）"),
            "没有画出本机清除说明，画出的文本是 {texts:?}"
        );
        assert!(
            !texts.iter().any(|text| text == "创建房间"),
            "解散后不该回落地页，画出的文本是 {texts:?}"
        );
    }
}
