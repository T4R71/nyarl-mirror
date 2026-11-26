//! 渲染：左边房间列表、中间消息与输入框、底下状态栏、四个弹窗。
//!
//! 这里只画与收集操作，不决定做什么：主界面上的操作折成 [`FrameOut`] 交回
//! [`crate::ui::gui::app::GuiApp::route`]；弹窗里的「确定」直接调 `GuiApp` 的提交方法
//! （弹窗是模态的，结果只有「提交」和「取消」两种）。

use super::app::{AuthPage, ChatLine, Dialog, GuiApp};
use super::client::{path_label, RoomInfo};

/// 左侧面板宽度。
const LEFT_WIDTH: f32 = 210.0;
/// 自己的消息
const MINE_COLOR: egui::Color32 = egui::Color32::from_rgb(120, 190, 255);
/// 对方的消息
const PEER_COLOR: egui::Color32 = egui::Color32::from_gray(210);
/// 系统消息与次要信息
const MUTED_COLOR: egui::Color32 = egui::Color32::from_gray(140);
/// 错误提示
const ERROR_COLOR: egui::Color32 = egui::Color32::from_rgb(240, 120, 120);

/// 主界面这一帧收集到的操作。
pub(super) struct FrameOut {
    pub(super) create_room: egui::Response,
    pub(super) generate_invite: egui::Response,
    pub(super) settings: egui::Response,
    pub(super) room_clicked: Option<String>,
    /// 输入框的 `Response`：界面侧用它的 `lost_focus` 判回车。
    pub(super) input: egui::Response,
    /// 回车或「发送」按钮
    pub(super) send_requested: bool,
}

/// 口令在飞时的进度提示（见 `GuiApp::setup_submit` / `GuiApp::unlock_submit`）。
const AUTH_BUSY_HINT: &str = "正在校验口令、准备身份，可能要几秒…";


/// 口令页：整页显示，要么「创建口令」（新数据根），要么「解锁」（老数据根）。
///
/// 这是第一屏：进不去主界面，所以规则、进度、错误、锁定倒计时都得在这一页上说清。
/// 关窗口就是退出——不新增任何退出路径。
pub(super) fn render_auth(app: &mut GuiApp, ui: &mut egui::Ui) {
    let page = app.auth_page();
    let busy = app.auth_busy();
    let locked = app.lockout_remaining();
    let error = app.auth_error.clone();
    let port = app.state.port;

    egui::CentralPanel::default().show(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space(72.0);
            let title = if page == Some(AuthPage::Setup) {
                "第一次使用：给这个数据根设一个口令"
            } else {
                "输入口令解锁"
            };
            ui.heading(title);
            ui.add_space(12.0);
            if page == Some(AuthPage::Setup) {
                ui.label(
                    egui::RichText::new("口令至少 10 位，且至少包含小写字母、大写字母、数字中的两类。")
                        .color(MUTED_COLOR),
                );
                ui.label(
                    egui::RichText::new("身份与消息都由这个口令保护：忘了就打不开，请自己记牢。")
                        .color(MUTED_COLOR),
                );
            } else {
                ui.label(
                    egui::RichText::new("这个数据根已经设过口令，输入它来载入身份。")
                        .color(MUTED_COLOR),
                );
            }
            ui.add_space(18.0);

            let enter = ui
                .add_sized(
                    [340.0, 26.0],
                    egui::TextEdit::singleline(&mut app.auth_passphrase)
                        .password(true)
                        .hint_text("口令"),
                )
                .lost_focus()
                && ui.input(|input| input.key_pressed(egui::Key::Enter));

            if page == Some(AuthPage::Setup) {
                ui.add_space(8.0);
                ui.add_sized(
                    [340.0, 26.0],
                    egui::TextEdit::singleline(&mut app.auth_confirm)
                        .password(true)
                        .hint_text("再输一次"),
                );
            }

            ui.add_space(16.0);
            // 锁定期间按钮置灰：这期间既不做派生也不发命令
            let enabled = !busy && (page != Some(AuthPage::Unlock) || locked == 0);
            let label = if page == Some(AuthPage::Setup) {
                "创建口令"
            } else {
                "解锁"
            };
            let clicked = ui
                .add_enabled(
                    enabled,
                    egui::Button::new(label).min_size(egui::vec2(170.0, 30.0)),
                )
                .clicked();
            if enabled && (clicked || enter) {
                if page == Some(AuthPage::Setup) {
                    app.setup_submit();
                } else {
                    app.unlock_submit();
                }
            }

            if busy {
                ui.add_space(12.0);
                ui.label(egui::RichText::new(AUTH_BUSY_HINT).color(MUTED_COLOR));
            }
            if locked > 0 {
                ui.add_space(12.0);
                ui.label(
                    egui::RichText::new(format!("尝试次数过多：{locked} 秒后才能再试"))
                        .color(ERROR_COLOR),
                );
            }
            if let Some(error) = &error {
                ui.add_space(12.0);
                ui.label(egui::RichText::new(error).color(ERROR_COLOR));
            }
            if let Some(notice) = app.anchor_notice() {
                ui.add_space(12.0);
                ui.label(egui::RichText::new(notice).color(ERROR_COLOR));
            }

            ui.add_space(28.0);
            ui.label(
                egui::RichText::new(format!(
                    "数据根 {}  ·  端口 {port}",
                    crate::brand::data_root().display()
                ))
                .color(MUTED_COLOR),
            );
            ui.label(egui::RichText::new("关掉窗口即可退出").color(MUTED_COLOR));
        });
    });
}

/// 画一帧。
///
/// 面板顺序有讲究：先占底下的状态栏、再占左侧面板，最后中间填剩下的，
/// 否则左面板会顶到窗口最底下、被状态栏压住。
pub(super) fn render(app: &mut GuiApp, ui: &mut egui::Ui) -> FrameOut {
    status_bar(app, ui);
    let left = left_panel(app, ui);
    let center = message_area(app, ui);
    let ctx = ui.ctx().clone();
    dialogs(&ctx, app);

    FrameOut {
        create_room: left.create,
        generate_invite: left.invite,
        settings: left.settings,
        room_clicked: left.room_clicked,
        input: center.input,
        send_requested: center.send_requested,
    }
}

struct LeftOut {
    create: egui::Response,
    invite: egui::Response,
    settings: egui::Response,
    room_clicked: Option<String>,
}

fn left_panel(app: &GuiApp, ui: &mut egui::Ui) -> LeftOut {
    egui::Panel::left("rooms")
        .resizable(false)
        .exact_size(LEFT_WIDTH)
        .show(ui, |ui| {
            ui.add_space(8.0);
            ui.heading("房间");
            ui.add_space(6.0);

            let mut room_clicked = None;
            let list_height = (ui.available_height() - 130.0).max(80.0);
            egui::ScrollArea::vertical()
                .max_height(list_height)
                .show(ui, |ui| {
                    if app.state.rooms.is_empty() {
                        ui.label(egui::RichText::new("还没有房间").color(MUTED_COLOR));
                    }
                    for room in &app.state.rooms {
                        let selected = app.current_room.as_deref() == Some(room.id.as_str());
                        if ui
                            .selectable_label(selected, room_label(room))
                            .clicked()
                        {
                            room_clicked = Some(room.id.clone());
                        }
                    }
                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(egui::RichText::new("连接").color(MUTED_COLOR));
                    for peer in &app.state.peers {
                        ui.label(format!(
                            "{}  {}{}",
                            short_id(&peer.id),
                            path_label(&peer.path),
                            if peer.online { "" } else { "（离线）" }
                        ));
                    }
                });

            let (settings, invite, create) = ui
                .with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let settings = ui.button("设置");
                    let invite = ui.button("邀请码");
                    let create = ui.button("创建房间");
                    (settings, invite, create)
                })
                .inner;

            LeftOut {
                create,
                invite,
                settings,
                room_clicked,
            }
        })
        .inner
}

struct MessageOut {
    input: egui::Response,
    send_requested: bool,
}

fn message_area(app: &mut GuiApp, ui: &mut egui::Ui) -> MessageOut {
    // 先把要画的东西拷出来，后面才能同时可变借用输入框
    let lines: Vec<ChatLine> = app.current_transcript().to_vec();
    let title = app
        .current_room_name()
        .map_or_else(|| "未选择房间".to_owned(), str::to_owned);
    let room_id = app.current_room.clone();

    egui::CentralPanel::default()
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(title);
                if let Some(room) = &room_id {
                    ui.label(egui::RichText::new(short_id(room)).small().color(MUTED_COLOR));
                }
            });
            ui.separator();

            // 没有可用身份（未初始化 / 需要口令）：写清要在哪里补什么，不要让用户猜
            if let Some(hint) = app.init_hint.clone() {
                ui.label(egui::RichText::new(hint).color(ERROR_COLOR));
                ui.separator();
            }
            invite_box(app, ui);

            let list_height = (ui.available_height() - 60.0).max(60.0);
            egui::ScrollArea::vertical()
                .max_height(list_height)
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &lines {
                        draw_line(ui, line);
                    }
                });

            ui.separator();
            let mut send_requested = false;
            let input = ui
                .horizontal(|ui| {
                    let width = (ui.available_width() - 80.0).max(120.0);
                    let response = ui.add(
                        egui::TextEdit::singleline(&mut app.input)
                            .hint_text("输入消息，回车发送")
                            .desired_width(width),
                    );
                    let send_clicked = ui.button("发送").clicked();
                    // 中文输入不另做处理：egui 的 TextEdit 走 winit 的 IME，
                    // 这里只判「输入框刚失焦且这一帧按了回车」。
                    let enter =
                        response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    send_requested = send_clicked || enter;
                    response
                })
                .inner;

            MessageOut {
                input,
                send_requested,
            }
        })
        .inner
}

fn draw_line(ui: &mut egui::Ui, line: &ChatLine) {
    match line {
        ChatLine::System { text } => {
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new(format!("— {text} —"))
                        .small()
                        .color(MUTED_COLOR),
                );
            });
        }
        ChatLine::Mine { text, ts } => {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(MINE_COLOR, egui::RichText::new("我").strong());
                ui.label(text);
                ui.label(egui::RichText::new(ago(*ts)).small().color(MUTED_COLOR));
            });
            ui.add_space(4.0);
        }
        ChatLine::Peer { sender, text, ts } => {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(PEER_COLOR, egui::RichText::new(short_id(sender)).strong());
                ui.label(text);
                ui.label(egui::RichText::new(ago(*ts)).small().color(MUTED_COLOR));
            });
            ui.add_space(4.0);
        }
    }
}

fn status_bar(app: &GuiApp, ui: &mut egui::Ui) {
    egui::Panel::bottom("status").show(ui, |ui| {
        ui.horizontal(|ui| {
            if app.state.peer_id.is_empty() {
                ui.label(egui::RichText::new("本机 未初始化").color(ERROR_COLOR));
            } else {
                ui.label(format!("本机 {}", short_id(&app.state.peer_id)));
            }
            ui.separator();
            ui.label(format!("端口 {}", app.state.port));
            ui.separator();
            ui.label(format!("路径 {}", app.status_path()));
            ui.separator();
            ui.label(format!("锚 {}", app.status_anchor()));
            ui.separator();
            ui.label(if app.current_room_pinned() {
                "固定 已固定"
            } else {
                "固定 未固定"
            });
            ui.separator();
            ui.label(egui::RichText::new(if app.state.connected {
                "已连接"
            } else {
                "未连接"
            }));
        });
        if app.font_missing {
            ui.label(
                egui::RichText::new("缺少中文字体")
                    .small()
                    .color(MUTED_COLOR),
            );
        }
        // 降级提示：硬件锚用不上就明说，不把安全等级的变化藏在细节里。
        if let Some(notice) = app.anchor_notice() {
            ui.label(egui::RichText::new(notice).small().color(ERROR_COLOR));
        }
    });
}

fn dialogs(ctx: &egui::Context, app: &mut GuiApp) {
    match app.dialog {
        Some(Dialog::CreateRoom) => {
            let mut submit = false;
            let mut cancel = false;
            egui::Window::new("创建房间")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("房间名");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.create_name)
                            .hint_text("例如：老地方")
                            .desired_width(260.0),
                    );
                    ui.add_space(6.0);
                    ui.label("创建码（中继管理员签发，同 /createroom 收的那串）");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.create_code)
                            .hint_text("粘贴 nyarl-room-create: 开头的整串")
                            .desired_width(420.0),
                    );
                    ui.label(
                        egui::RichText::new("建房要中继签发的创建码；没有它建不了房，加入房间用邀请码")
                            .small()
                            .color(MUTED_COLOR),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        submit = ui.button("创建").clicked();
                        cancel = ui.button("取消").clicked();
                    });
                });
            if submit {
                app.create_room_submit();
            } else if cancel {
                app.dialog = None;
            }
        }
        Some(Dialog::JoinRoom) => {
            let mut submit = false;
            let mut cancel = false;
            egui::Window::new("加入房间")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("邀请码（粘贴对方的整串邀请码）");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.join_invite)
                            .hint_text("粘贴邀请码")
                            .desired_width(320.0),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        submit = ui.button("加入").clicked();
                        cancel = ui.button("取消").clicked();
                    });
                });
            if submit {
                app.join_room_submit();
            } else if cancel {
                app.dialog = None;
            }
        }
        Some(Dialog::Settings) => {
            let mut close = false;
            let mut allow_public_endpoint = None;
            egui::Window::new("设置")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ctx, |ui| {
                    if ui
                        .checkbox(&mut app.allow_public_endpoint, "允许公开端点")
                        .changed()
                    {
                        allow_public_endpoint = Some(app.allow_public_endpoint);
                    }
                    ui.label(
                        egui::RichText::new("打开后局域网内的设备可以直接连上你")
                            .small()
                            .color(MUTED_COLOR),
                    );
                    ui.add_space(6.0);
                    ui.separator();
                    ui.label("Tor");
                    ui.label(
                        egui::RichText::new("不可用：当前构建没有编译 Tor 支持")
                            .small()
                            .color(MUTED_COLOR),
                    );
                    ui.add_space(8.0);
                    close = ui.button("关闭").clicked();
                });
            if let Some(allowed) = allow_public_endpoint {
                app.set_allow_public_endpoint(allowed);
            }
            if close {
                app.dialog = None;
            }
        }
        None => {}
    }

    if let Some((code, message)) = app.error.clone() {
        let mut dismiss = false;
        egui::Window::new("出错了")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(egui::RichText::new(message).color(ERROR_COLOR));
                ui.label(
                    egui::RichText::new(format!("代码 {code}"))
                        .small()
                        .color(MUTED_COLOR),
                );
                ui.add_space(6.0);
                dismiss = ui.button("知道了").clicked();
            });
        if dismiss {
            app.error = None;
        }
    }
}

/// 生成邀请码的结果框：内容来自 daemon 的 `SemanticEvt::Invite`，可选中、可一键复制。
///
/// 里面是邀请码全文（含 `#` 后的一次性加入凭据），整个发出去就能加入：
/// 不截断、不改写，否则对方粘贴的码验不过。
fn invite_box(app: &mut GuiApp, ui: &mut egui::Ui) {
    let Some(code) = app.invite_text.clone() else {
        return;
    };
    let mut shown = code;
    let mut dismiss = false;
    ui.horizontal(|ui| {
        ui.label("邀请码");
        let width = (ui.available_width() - 130.0).max(160.0);
        ui.add(
            egui::TextEdit::singleline(&mut shown)
                .desired_width(width)
                .hint_text("守护进程还没有返回邀请码"),
        );
        if ui.button("复制").clicked() {
            ui.ctx().copy_text(shown.clone());
        }
        if ui.button("收起").clicked() {
            dismiss = true;
        }
    });
    ui.separator();
    if dismiss {
        app.invite_text = None;
    }
}

fn room_label(room: &RoomInfo) -> String {
    let pin = if room.pinned { "★" } else { " " };
    let unread = if room.unread > 0 {
        format!(" ●{}", room.unread)
    } else {
        String::new()
    };
    format!(
        "{pin}{}  {}人  {}{unread}",
        room.name,
        room.members,
        path_label(&room.path)
    )
}

/// id 只留前 8 位够看了（界面里没有完整 id 的用处）。
fn short_id(id: &str) -> String {
    if id.chars().count() > 8 {
        format!("{}…", id.chars().take(8).collect::<String>())
    } else {
        id.to_owned()
    }
}

/// 消息时间：只给相对量，省掉时区换算。
fn ago(ts: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(ts);
    let delta = now.saturating_sub(ts);
    match delta {
        0..=59 => "刚刚".to_owned(),
        60..=3599 => format!("{} 分钟前", delta / 60),
        _ => format!("{} 小时前", delta / 3600),
    }
}
