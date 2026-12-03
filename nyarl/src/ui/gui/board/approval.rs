//! 邀请审批的界面状态：房主的待批列表、加入方的申请结果、房间解散。
//!
//! 后端只把「待批列表」作为结构化事件（[`BoardEvent::Pending`]）送来，其余三种状态
//! 沿用后端已有的用户文案：提交申请的 Info 行、拒绝/超时的会话错误、解散的会话错误。
//! 界面在这一层把它们翻成可复用的状态，渲染与动作都不碰网络。

use super::view::{button, label, surface, EDGE, INK, MUTED, PAPER, SOFT, WHITE};
use super::BoardWindow;
use crate::network::board::{BoardInput, WaitEntry};
use egui::{Align, Layout, Stroke, Ui};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 房主侧待批列表的轮询间隔：中继的待批队列是长轮询，拿不到变化也要定期重取。
const REFRESH: Duration = Duration::from_secs(5);
/// 申请已提交：与后端 `WAITING_APPROVAL` 同一句（`client.rs` 的注释要求 CLI、GUI、Android 共用）。
pub(super) const AWAITING: &str = "已提交申请，等待房主批准";
/// 房主没有批准：被拒或邀请码过期。界面用短句，下一步是重新索取邀请码。
pub(super) const NOT_APPROVED: &str = "房主未批准，请重新索取邀请码";
/// 后端拒绝/超时的会话错误（`client::REJECTED`）；界面只拿它判断「这次申请没成」。
const REJECTED: &str = "房主未批准入群申请（已拒绝或邀请码已过期），请向房主重新索取邀请码";
/// 房间解散（房主长期不上线）：需求指定的原文，单独一段显示，测试按整句断言。
pub(super) const DISSOLVED_OWNER_ABSENT: &str = "房间已解散：房主长期未上线";
const PENDING_TITLE: &str = "待批申请";

/// 加入方的申请阶段。
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum JoinPhase {
    /// 没有正在等待的申请（首页、已在房间里）。
    #[default]
    Idle,
    /// 邀请码已提交，等房主批准。
    Awaiting,
    /// 房主未批准：被拒或邀请码过期。
    Rejected,
    /// 还没进房间就发现房间已解散。
    Dissolved,
}

/// 解散提示拆成两段：标题是需求指定的整句，详情放后端附带的本地清除结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Dissolved {
    pub(super) title: String,
    pub(super) detail: String,
}

impl BoardWindow {
    /// 提交申请后的 Info：后端只发了这一句，界面据此把「正在连接」换成等待页。
    pub(super) fn info(&mut self, text: String) {
        if text == AWAITING {
            self.join = JoinPhase::Awaiting;
            self.status.clear();
        } else {
            self.status = text;
        }
    }

    /// 房主收到一份全量待批列表：空列表也要收，用来及时收起区块。
    pub(super) fn approval_list(&mut self, items: Vec<WaitEntry>) {
        self.room.waiting = items;
        self.room.pending_at = Some(Instant::now());
    }

    /// 房主会话里定期重取待批列表；无申请时后端同样回空列表。
    pub(super) fn request_pending_tick(&mut self, ctx: &egui::Context) {
        if !self.room.persistent || !self.room.owner || self.room.dissolved.is_some() {
            return;
        }
        ctx.request_repaint_after(REFRESH);
        self.request_pending();
    }

    /// 立即要一份待批列表（收到申请、批准/拒绝之后）。
    pub(super) fn request_pending(&mut self) {
        if !self.room.persistent || !self.room.owner || self.room.dissolved.is_some() {
            return;
        }
        let now = Instant::now();
        if self
            .room
            .pending_at
            .is_some_and(|at| now.duration_since(at) < REFRESH)
        {
            return;
        }
        self.room.pending_at = Some(now);
        self.action(BoardInput::Terminal("/pending".into()));
    }

    /// 批准/拒绝一条申请：按设备 id 定位，界面先收起这一行，失败时下一次全量会把它带回来。
    pub(super) fn decide(&mut self, approve: bool, who: &str) {
        let command = if approve { "/approve " } else { "/reject " };
        if self.action(BoardInput::Terminal(format!("{command}{who}"))) {
            self.room.waiting.retain(|item| item.who != who);
            self.room.pending_at = None;
            self.status = if approve {
                "正在批准…".into()
            } else {
                "正在拒绝…".into()
            };
        }
    }

    /// 会话结束：解散与拒绝各留一个页面/横幅，其余照旧回到首页。
    pub(super) fn finished(&mut self, error: Option<String>) {
        if let Some(error) = &error {
            if let Some(notice) = dissolution(error) {
                self.room.dissolved = Some(notice);
                self.room.waiting.clear();
                self.room.pending_at = None;
                self.room.pending = false;
                self.room.page = super::Page::Chat;
                self.session = None;
                if self.join == JoinPhase::Awaiting || !self.room.connected {
                    self.join = JoinPhase::Dissolved;
                }
                return;
            }
            if self.join == JoinPhase::Awaiting && error == REJECTED {
                self.join = JoinPhase::Rejected;
                self.session = None;
                self.status.clear();
                return;
            }
        }
        if self.room.dissolved.is_some()
            || matches!(self.join, JoinPhase::Rejected | JoinPhase::Dissolved)
        {
            self.session = None;
            return;
        }
        self.reset(&match error {
            Some(error) => format!("会话已结束。{error}"),
            None => "本次群聊已结束。".into(),
        });
    }

    /// 关掉解散/拒绝页面回到首页；若有会话就先取消。
    pub(super) fn dismiss(&mut self) {
        if let Some(session) = self.session.take() {
            let _ = session.cancel.send(());
        }
        self.room = super::Room::default();
        self.join = JoinPhase::Idle;
        self.status.clear();
    }

    /// 被拒之后直接回到加入页，用户可粘贴新的邀请码。
    pub(super) fn retry_join(&mut self) {
        self.dismiss();
        self.join_form = true;
    }

    /// 房主侧「待批申请」区块：没有申请时在这里直接返回，不占任何高度。
    pub(super) fn approvals(&mut self, ui: &mut Ui) {
        if !self.room.owner || self.room.waiting.is_empty() || self.room.dissolved.is_some() {
            return;
        }
        let items = self.room.waiting.clone();
        let now = unix_now();
        let width = (ui.available_width() - 32.).max(80.);
        let mut approve = None;
        let mut reject = None;
        surface(WHITE, 14, 10)
            .corner_radius(14)
            .stroke(Stroke::new(1., EDGE))
            .show(ui, |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.label(label(PENDING_TITLE, 15., INK).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(label(format!("{} 条", items.len()), 12., MUTED));
                    });
                });
                for item in &items {
                    ui.add_space(2.);
                    ui.horizontal(|ui| {
                        ui.label(label(&item.short, 15., INK).strong());
                        ui.label(label(
                            format!(
                                "申请于 {} · 已等待 {} · 剩 {}",
                                clock(item.claimed_at),
                                span(waited(now, item.claimed_at)),
                                span(item.expires_at.saturating_sub(now)),
                            ),
                            12.,
                            MUTED,
                        ));
                        if item.old {
                            ui.label(label("旧版邀请码", 12., MUTED));
                        }
                    });
                    ui.horizontal(|ui| {
                        if button(ui, "批准", true, true, 72.) {
                            approve = Some(item.who.clone());
                        }
                        if button(ui, "拒绝", false, true, 72.) {
                            reject = Some(item.who.clone());
                        }
                    });
                }
            });
        if let Some(who) = approve {
            self.decide(true, &who);
        }
        if let Some(who) = reject {
            self.decide(false, &who);
        }
    }

    /// 加入方：申请被拒/邀请码过期。
    pub(super) fn rejected_page(&mut self, ui: &mut Ui) {
        let mut retry = false;
        egui::CentralPanel::default()
            .frame(surface(PAPER, 16, 12))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.28).max(24.));
                    ui.label(label(NOT_APPROVED, 19., INK).strong());
                    ui.add_space(8.);
                    if button(ui, "重新输入邀请码", true, true, 160.) {
                        retry = true;
                    }
                });
            });
        if retry {
            self.retry_join();
        }
    }

    /// 加入方：还没进房间就发现房间已解散。
    pub(super) fn dissolved_page(&mut self, ui: &mut Ui) {
        let Some(notice) = self.room.dissolved.clone() else {
            return;
        };
        let mut home = false;
        egui::CentralPanel::default()
            .frame(surface(PAPER, 16, 12))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.28).max(24.));
                    ui.label(label(&notice.title, 19., INK).strong());
                    if !notice.detail.is_empty() {
                        ui.label(label(&notice.detail, 13., MUTED));
                    }
                    ui.add_space(8.);
                    if button(ui, "返回首页", true, true, 130.) {
                        home = true;
                    }
                });
            });
        if home {
            self.dismiss();
        }
    }

    /// 已经在房间里：聊天上方留一条解散横幅，发送入口全部禁用。
    pub(super) fn dissolved_banner(&mut self, ui: &mut Ui, notice: &Dissolved) {
        let mut home = false;
        surface(SOFT, 14, 10).corner_radius(12).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(label(&notice.title, 14., INK).strong());
                if !notice.detail.is_empty() {
                    ui.label(label(&notice.detail, 12., MUTED));
                }
                if ui.link("返回首页").clicked() {
                    home = true;
                }
            });
        });
        if home {
            self.dismiss();
        }
    }
}

/// 后端解散错误 → 界面标题 + 剩余说明。`wipe::ending` 的整句以需求文案开头，
/// 把括号里的本机清除结果留在详情里，标题保持可整句断言。
fn dissolution(error: &str) -> Option<Dissolved> {
    let title = if error.contains("房主长期未上线") {
        DISSOLVED_OWNER_ABSENT
    } else if error.starts_with("房间已被中继回收") {
        "房间已被中继回收"
    } else if error.starts_with("房间已解散") {
        "房间已解散"
    } else if error.starts_with("房间已失效") {
        "房间已失效"
    } else {
        return None;
    };
    let detail = error
        .strip_prefix(title)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    Some(Dissolved {
        title: title.into(),
        detail,
    })
}

/// 等待时长：秒以内说秒，超过一分钟说分秒，再长说小时分。
pub(super) fn span(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} 秒")
    } else if secs < 3600 {
        format!("{} 分 {} 秒", secs / 60, secs % 60)
    } else {
        format!("{} 小时 {} 分", secs / 3600, secs % 3600 / 60)
    }
}

pub(super) fn waited(now: u64, claimed_at: u64) -> u64 {
    now.saturating_sub(claimed_at)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 申请时刻的本地时钟（时:分）；拿不到时区就退回 UTC，绝不让渲染失败。
pub(super) fn clock(epoch: u64) -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
        use windows_sys::Win32::System::Time::{
            FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime,
        };
        // 1601-01-01 到 1970-01-01 的 100ns 数。
        const EPOCH: u64 = 116_444_736_000_000_000;
        let ticks = epoch.saturating_mul(10_000_000).saturating_add(EPOCH);
        let file = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let mut utc = SYSTEMTIME {
            wYear: 0,
            wMonth: 0,
            wDayOfWeek: 0,
            wDay: 0,
            wHour: 0,
            wMinute: 0,
            wSecond: 0,
            wMilliseconds: 0,
        };
        let mut local = utc;
        // SAFETY: 两个指针都指向本栈上的有效 SYSTEMTIME；任一调用失败就退回 UTC。
        let ok = unsafe {
            FileTimeToSystemTime(&file, &mut utc) != 0
                && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
        };
        if ok {
            return format!("{:02}:{:02}", local.wHour, local.wMinute);
        }
    }
    let secs = epoch % 86_400;
    format!("{:02}:{:02}", secs / 3600, secs % 3600 / 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::BoardEvent;
    use crate::ui::gui::board::Session;
    use std::sync::mpsc::sync_channel;
    use tokio::sync::{mpsc, oneshot};

    fn session() -> (Session, mpsc::Receiver<BoardInput>) {
        let (input, rx) = mpsc::channel(8);
        let (cancel, _stop) = oneshot::channel();
        (
            Session {
                input,
                cancel,
                output: sync_channel(1).1,
            },
            rx,
        )
    }

    fn entry(who: &str) -> WaitEntry {
        WaitEntry {
            who: who.into(),
            short: who[..8].into(),
            claimed_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            old: false,
        }
    }

    #[test]
    fn spans_switch_from_seconds_to_minutes_to_hours() {
        assert_eq!(span(0), "0 秒");
        assert_eq!(span(59), "59 秒");
        assert_eq!(span(65), "1 分 5 秒");
        assert_eq!(span(3_660), "1 小时 1 分");
        assert_eq!(waited(1_775, 1_000), 775);
        assert_eq!(waited(1_000, 1_775), 0, "慢钟不能算出负数");
    }

    #[test]
    fn the_clock_is_five_characters_even_when_the_timezone_lookup_fails() {
        let text = clock(1_700_000_000);
        assert_eq!(text.len(), 5, "时刻格式应为 HH:MM：{text}");
        assert_eq!(&text[2..3], ":");
    }

    #[test]
    fn the_dissolve_error_keeps_the_required_sentence_and_the_cleanup_note() {
        let notice = dissolution("房间已解散：房主长期未上线（本机副本已删除）").unwrap();
        assert_eq!(notice.title, DISSOLVED_OWNER_ABSENT);
        assert_eq!(notice.detail, "（本机副本已删除）");
        assert_eq!(
            dissolution("房间已被中继回收").unwrap().title,
            "房间已被中继回收"
        );
        assert!(dissolution("连接已断开，正在重连…").is_none());
    }

    #[test]
    fn submitted_info_moves_the_join_to_awaiting_and_rejection_keeps_a_page() {
        let ctx = egui::Context::default();
        let mut view = BoardWindow::default();
        view.apply(BoardEvent::Info(AWAITING.into()), &ctx);
        assert_eq!(view.join, JoinPhase::Awaiting);
        let (live, _rx) = session();
        view.session = Some(live);
        assert!(!view.room.dissolved.is_some());
        view.finished(Some(REJECTED.into()));
        assert_eq!(view.join, JoinPhase::Rejected);
        assert!(view.session.is_none());
    }

    #[test]
    fn entering_the_room_closes_the_awaiting_page() {
        let ctx = egui::Context::default();
        let mut view = BoardWindow::default();
        view.apply(BoardEvent::Info(AWAITING.into()), &ctx);
        assert_eq!(view.join, JoinPhase::Awaiting);
        view.apply(
            BoardEvent::RoomReady {
                room: "r".repeat(64),
                device: "d".repeat(64),
                address: "127.0.0.1:1".into(),
                pin: "00".repeat(32),
                members: None,
            },
            &ctx,
        );
        assert_eq!(view.join, JoinPhase::Idle, "批准后要回到聊天页");
        assert!(view.room.connected);
    }

    #[test]
    fn a_dissolved_session_keeps_the_room_view_but_stops_sending() {
        let mut view = BoardWindow::default();
        view.room.connected = true;
        view.room.draft = "还没发出去".into();
        let (live, mut rx) = session();
        view.session = Some(live);
        view.finished(Some("房间已解散：房主长期未上线（本机副本已删除）".into()));
        let notice = view.room.dissolved.as_ref().unwrap();
        assert_eq!(notice.title, DISSOLVED_OWNER_ABSENT);
        assert!(view.session.is_none(), "会话结束后不再轮询");
        let (live, _rx) = session();
        view.session = Some(live);
        view.send();
        assert!(rx.try_recv().is_err(), "解散后不能把草稿发出去");
        assert!(view.status.contains("房间已解散"));
    }

    #[test]
    fn deciding_sends_the_device_id_and_hides_the_row() {
        let who = "a".repeat(64);
        let mut view = BoardWindow::default();
        view.room.waiting = vec![entry(&who)];
        let (live, mut rx) = session();
        view.session = Some(live);
        view.decide(true, &who);
        assert!(matches!(
            rx.try_recv().unwrap(),
            BoardInput::Terminal(line) if line == format!("/approve {who}")
        ));
        assert!(view.room.waiting.is_empty());
        assert!(view.room.pending_at.is_none());
    }

    #[test]
    fn an_empty_pending_list_is_stored_so_the_block_can_collapse() {
        let mut view = BoardWindow::default();
        view.approval_list(vec![entry(&"b".repeat(64))]);
        assert_eq!(view.room.waiting.len(), 1);
        assert!(view.room.pending_at.is_some());
        view.approval_list(Vec::new());
        assert!(view.room.waiting.is_empty());
    }

    #[test]
    fn a_pending_request_only_goes_out_for_a_live_owned_room() {
        let mut view = BoardWindow::default();
        let (live, mut rx) = session();
        view.session = Some(live);
        view.request_pending();
        assert!(rx.try_recv().is_err(), "加入方/非持久房间不发 /pending");
        view.room.persistent = true;
        view.room.owner = true;
        view.request_pending();
        assert!(matches!(
            rx.try_recv().unwrap(),
            BoardInput::Terminal(line) if line == "/pending"
        ));
        assert!(view.room.pending_at.is_some());
    }
}
