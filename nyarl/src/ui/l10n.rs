use std::sync::atomic::{AtomicU8, Ordering};

/// 0 = Chinese, 1 = English
static CURRENT_LANG: AtomicU8 = AtomicU8::new(0);

pub fn set_lang_en() {
    CURRENT_LANG.store(1, Ordering::Relaxed);
}
pub fn set_lang_zh() {
    CURRENT_LANG.store(0, Ordering::Relaxed);
}
pub fn is_zh() -> bool {
    CURRENT_LANG.load(Ordering::Relaxed) == 0
}
pub fn is_en() -> bool {
    CURRENT_LANG.load(Ordering::Relaxed) == 1
}
pub fn lang_code() -> u8 {
    CURRENT_LANG.load(Ordering::Relaxed)
}

/// 测试用：指定语言表里是否有这个键。不读全局语言状态，避免测试间相互干扰。
#[cfg(test)]
pub(crate) fn has_key(lang: u8, key: &str) -> bool {
    let map = if lang == 1 {
        &TRANSLATIONS_EN
    } else {
        &TRANSLATIONS_ZH
    };
    map.contains_key(key)
}

// ── 中文翻译表 ──
static TRANSLATIONS_ZH: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "app_title" => crate::brand::WINDOW_TITLE,

    // ── 登录界面 ──
    "first_time_title" => "设置密码",
    "first_time_desc" => "创建密码以保护你的身份",
    "first_time_input" => "密码",
    "first_time_confirm" => "确认密码",
    "first_time_button" => "创建",
    "first_time_mismatch" => "两次输入不一致",
    "first_time_too_short" => "太短",
    "return_title" => "输入密码",
    "return_input" => "密码",
    "return_button" => "解锁",
    "confirm_button" => "确认",
    "return_wrong" => "密码错误",
    // ── 首次引导 ──
    "onboarding_title" => crate::brand::ONBOARDING_TITLE_ZH,
    "ob_step1_title" => "选择语言",
    "ob_step1_desc" => "选择你偏好的语言",
    "ob_step2_title" => "设置昵称",
    "ob_step2_desc" => "希望别人怎么称呼你？",
    "ob_nickname_hint" => "留空则随机生成",
    "ob_step3_title" => "设置应用解锁口令",
    "ob_step3_desc" => "选择保护身份的方式",
    "ob_auth_password" => "密码",
    "ob_auth_password_desc" => "可记忆的密码（~1秒登录）",
    "ob_pin_hint" => "TPM 已保护你的身份。\n  PIN 可选 — 仅锁界面不锁数据。\n  可直接跳过。",
    "ob_pin_label" => "输入 4-8 位 PIN（Tab/Enter 跳过）",
    "ob_pin_skip" => "跳过",
    "ob_passphrase_title" => "应用解锁口令",
    "ob_passphrase_hint" => "必须设置且不能为空。身份只能由本机 TPM 与此口令共同解锁；设备或口令丢失后无法恢复。",
    "ob_passphrase_label" => "密码",
    "ob_passphrase_confirm" => "确认密码",
    "ob_passphrase_mismatch" => "两次输入不一致",
    "ob_passphrase_weak" => "密码太弱。至少10位，包含大写/小写/数字中至少两类",
    "ob_step4_title" => "偏好设置",
    "ob_step4_desc" => "配置额外选项",
    "ob_compression" => "启用流量压缩",
    "ob_compression_level" => "压缩等级：",
    "ob_compression_hint" => "0=关闭  1-6=快速  7-15=均衡  16-22=最大",
    "ob_self_destruct" => "密码错误过多后自动焚毁所有数据 🧨",
    "ob_self_destruct_warn" => "⚠️ 身份、消息将永久丢失",
    "ob_step5_title" => "准备就绪！",
    "ob_step5_desc" => "确认你的设置",
    "ob_finish" => crate::brand::ONBOARDING_FINISH_ZH,
    "ob_skip" => "跳过全部",
    "ob_next" => "下一步",
    "ob_back" => "上一步",
    "ob_summary_lang" => "语言",
    "ob_summary_nickname" => "昵称",
    "ob_summary_auth" => "认证",
    "ob_summary_auth_pw" => "密码",
    "ob_summary_hint" => "所有设置均可随时在「设置」中修改",

    // ── 顶栏 ──
    "connect" => "连接",
    "invite" => "邀请",
    "send_file" => "发送文件",
    "clear" => "清空",
    "create_room" => "创建群组",
    "join_room" => "加入群组",
    "settings" => "设置",
    "copy_id" => "复制ID",
    "send" => "发送",

    // ── 面板标题 ──
    "rooms" => "群组",
    "messages" => "消息",
    "no_messages" => "暂无消息",
    "no_messages_hint" => "连接后开始聊天",

    // ── 消息前缀 ──
    "me" => "我",
    "system" => "",
    "room_prefix" => "[群组]",
    "unencrypted" => "[未加密]",
    "unencrypted_msg" => "[未加密] {}: {}",
    "file_sent" => "[文件已发送]",
    "peer" => "对端",

    // ── 通用按钮 ──
    "ok" => "确定",
    "cancel" => "取消",
    "save" => "保存",
    "create" => "创建",
    "join" => "加入",
    "toolbar_connect" => "连接",
    "toolbar_create" => "创建",
    "toolbar_settings" => "设置",
    "nav_title" => "导航",
    "dashboard_title" => "仪表",
    "toolbar_file" => "文件",
    "toolbar_safety" => "安全码",
    "toolbar_disconnect" => "断开连接",
    "toolbar_room_files" => "群文件",
    "toolbar_room_settings" => "房间设置",
    "toolbar_rooms" => "群组",
    "welcome_title" => crate::brand::WINDOW_TITLE,
    "welcome_hint" => "从左侧导航选择一个功能。",

    // ── 弹窗标题 ──
    "notice" => "提示",
    "settings_title" => "设置",
    "create_room_title" => "创建群组",
    "join_room_title" => "加入群组",
    "relay_setup" => "中继设置",
    "welcome" => "",

    // ── 设置标签 ──
    "direct" => "直连",
    "relay" => "中继",
    "tor" => "Tor",
    "tor_bridge" => "网桥:",
    "compression" => "压缩",
    "comp_level" => "级别:",
    "port" => "端口:",
    "username" => "用户名:",
    "language" => "语言:",
    "lang" => "语言",
    "lang_zh" => "中文",
    "lang_en" => "English",

    // ── 群组窗标签 ──
    "room_name" => "群组名称:",
    "enter_room_id" => "群组ID:",
    "leave_room" => "离开",
    "room_invite_policy" => "邀请权限:",
    "room_policy_owner" => "仅创建者",
    "room_policy_all" => "所有成员",
    "room_approval" => "需批准",

    // ── 输入提示 ──
    "hint_normal" => "输入消息…",
    "hint_room" => "发送到群组…",

    // ── 中继弹窗 ──
    "choose_option" => "选择:",
    "opt1_title" => "选项一: 启动本地中继",
    "opt1_desc1" => "将在本机启动中继服务",
    "opt1_desc2" => "其他人可通过此地址连接",
    "start_relay" => "启动中继",
    "opt2_title" => "选项二: 使用已有中继",
    "opt2_desc" => "在设置中输入中继地址",
    "open_settings" => "设置",
    "suggested_addr" => "建议地址:",

    // ── 用户名弹窗 ──
    "enter_display_name" => "显示名称:",
    "username_hint" => "留空随机生成",
    "room_name_hint" => "留空随机生成",

    // ── 状态 / 系统消息 ──
    "listening_port" => "监听端口 {}",
    "port_peerid" => "{} · {}",
    "connected_to" => "已连接到 {}",
    "path_direct" => "直连",
    "path_relay" => "中继",
    "path_unknown" => "未知",
    "path_label" => "路径: {}",
    "peer_identified" => "对端: {}",
    "session_with" => "与 {} 的会话",
    "e2e_established" => "端到端加密",
    "new_peer" => "新对端: {}",
    "disconnected" => "已断开: {}",
    "error" => "错误",
    "decrypt_error" => "解密失败: {:?}",
    "messages_cleared" => "消息已清空",
    "peerid_copied" => "标识已复制",
    "safety" => "安全码: {}",
    "safety_code" => "安全码:",
    "peer_id_label" => "标识:",
    "empty" => "无",
    "port_status" => "端口 {}",

    // ── 群组消息 ──
    "room_created" => "群组已创建: {} (ID: {})",
    "share_room_id" => "分享此ID: /joinroom {}",
    "joined_room" => "已加入 {}",
    "mls_created" => "群组已创建",
    "room_id_share" => "ID: {} — 分享给其他人",
    "mls_init_error" => "群组创建失败: {:?}",
    "joined_room_msg" => "已加入 {}",
    "send_keypackage" => "发送密钥:",
    "join_error" => "加入失败: {:?}",
    "encrypt_error" => "加密失败: {:?}",
    "no_room_key" => "密钥不存在",
    "room_not_found" => "群组不存在",
    "mls_error" => "MLS 错误: {:?}",
    "room_info_name" => "名称: {}",
    "room_info_id" => "ID: {}",
    "room_info_role" => "角色: {}",
    "creator" => "创建者",
    "member" => "成员",
    "pq_key_status" => "密钥: {}",
    "set" => "已置",
    "not_set" => "未置",
    "tip_member" => "用 /joinroom 请求加入",
    "room_id_64" => "ID 须为64位十六进制",
    "invalid_room_id" => "无效 ID",
    "select_room" => "请先选择一个群组",
    "only_creator" => "仅创建者可邀请",

    // ── 房间固定（默认临时，固定后才写历史） ──
    "msg_pinned" => "已固定房间 {}：从现在起该房间的消息写入加密历史（此前消息不补写）",
    "msg_unpinned" => "已取消固定 {}：停止写盘，已写入的历史保留；再次 /pin 继续追加",
    "msg_pin_already" => "房间 {} 已经固定过了",
    "msg_unpin_already" => "房间 {} 本来就没有固定，消息一直只在内存里",
    "msg_pin_no_room" => "没有选中房间：用 /pin <房间号前缀> 指定一个",
    "msg_pin_unknown_room" => "没有匹配 {} 的房间",
    "msg_pin_ambiguous" => "前缀匹配到多个房间：{}（请多给几位房间号）",
    "msg_pin_save_failed" => "房间固定状态保存失败: {}",
    "msg_memory_trimmed" => "内存消息超过上限，已丢弃最旧的 {} 条；用 /pin 固定房间可保留历史",

    // ── 帮助命令 ──
    "help_connect" => "/connect — 连接到对端",
    "help_invite" => "/invite — 生成邀请码",
    "help_createroom" => "/createroom — 创建群组",
    "help_joinroom" => "/joinroom — 加入群组",
    "help_roominfo" => "/roominfo — 群组信息",
    "help_kick" => "/kick — 移出成员（仅创建者）",
    "help_leave" => "/leave — 退出房间",
    "help_pin" => "/pin [房间号前缀] — 固定房间：从现在起写入加密历史",
    "help_unpin" => "/unpin [房间号前缀] — 取消固定：停写并保留已写历史",
    "help_sendfile" => "/sendfile — 发送文件",
    "help_settings" => "/settings — 打开设置",
    "help_status" => "/status — 查看状态",
    "help_allowpublic" => "/allowpublic [on|off] — 地址通告是否带上本机公网出口地址（默认关）",
    "help_clear" => "/clear — 清空消息",

    // ── 执行消息 ──
    "connecting_relay" => "经由中继: {}",
    "connecting_to" => "正在连接到 {}…",
    "file_cancelled" => "已取消",
    "no_session" => "无会话。请先连接。",
    "no_session_short" => "无会话",
    "no_session_connect" => "无会话。先 /connect。",
    "unknown_cmd" => "未知命令: /{}",

    // ── 文件传输 ──
    "sending_file" => "正在发送: {} ({} 块)",
    "file_too_large" => "文件过大 (最大约40MB)",
    "file_read_error" => "文件读取失败: {}",
    "tor_limit" => "Tor模式下文件过大: {} 字节",
    "receiving_file" => "正在接收: {} ({} 块)",
    "file_saved" => "文件已保存: {} ({} 字节)",
    "file_write_error" => "文件写入失败",
    "username_set" => "用户名已设置: {}",

    // ── 中继 ──
    "relay_ready" => "中继已就绪。请重新发送。",
    "relay_started" => "中继已在 {} 启动",
    "relay_starting" => "[中继] 正在端口 {} 启动",
    "relay_err" => "[中继] 错误: {}",
    "no_relay_rooms" => "无中继 — 无法使用群组",
    "no_relay_msgs" => "无中继 — 无法发送",
    "no_relay" => "无中继",
    "no_relay_warn" => "无中继。仅限本地。",
    "relay_label" => "中继: {}",
    "keypackage_1v1" => "1v1模式下，使用 /roomaccept 交换密钥",
    "kp_received" => "已收到来自 {} 的 KeyPackage",
    "room_label" => "群组: {}",

    // ── 设置验证 ──
    "invalid_port" => "端口无效",
    "invalid_comp" => "压缩级别无效",

    // ── 群文件 ──
    "room_file_list" => "群文件",
    "room_file_none" => "(暂无文件)",
    "room_file_fetching" => "正在获取文件列表...",
    "room_file_count" => "{} 个文件",
    "room_file_downloading" => "正在下载: {}",
    "room_file_uploading" => "正在上传: {} ({} 块)",
    "room_file_uploade_ok" => "[文件已上传] {} ({} bytes)",
    "room_file_upload_fail" => "上传失败: {}",
    "room_file_no_relay" => "未配置中继服务器",
    "room_file_no_room" => "请先选择一个群组",
    "room_file_no_key" => "房间加密状态不可用",
    "room_file_list_hint" => "↑↓ 选择  Enter 下载  Esc 关闭",

    // ── 面板 UI ──
    "panel_room_chat_title" => "群聊: {}",
    "panel_1v1_title" => "1v1: {}",
    "panel_1v1_title_path" => "1v1: {} · {}",
    "input_room_chat" => "[群聊]",
    "input_label" => "[输入]",
    "rooms_hint" => "Enter - 选择房间",
    "rooms_empty" => "(无房间)",

    // ── 设置弹窗 ──
    "settings_popup_hint" => "↑↓ 选择, Enter/空格 切换, 输入编辑, F5 保存, Esc 取消",
    "settings_off" => "关闭",
    "settings_device_lock" => "设备锁:",
    "settings_on" => "开",
    "settings_off_val" => "关",
    "settings_tpm_bind" => "TPM 绑定:",
    "settings_tpm_available" => "(可用)",
    "settings_tpm_na" => "(不可用)",
    "anchor_hardware" => "硬件锚",
    "anchor_software" => "软件锚·降级",
    "anchor_unknown" => "未选择",
    "settings_use_tor_1v1" => "一对一 Tor",
    "settings_use_tor_relay" => "中继走 Tor",
    "settings_use_tor_na" => "Tor 不可用",
    "settings_tor_na" => "(Tor 未就绪)",
    "settings_save_hint" => "[F5] 保存  [Esc] 取消",
    "msg_settings_saved" => "设置已保存。重启后网络更改生效。",
    "msg_ready" => "准备就绪，可以开始聊天。",
    "settings_yes" => "是",
    "settings_no" => "否",

    // ── 创建房间弹窗 ──
    "room_name_label" => "名称:",
    "room_policy_label" => "策略:",
    "room_approval_label" => "审批:",
    "room_name_empty" => "(留空随机)",
    "popup_create_hint" => "[Enter] 创建  [Esc] 取消",

    // ── 加入房间弹窗 ──
    "room_id_label" => "房间ID (十六进制):",
    "create_code_label" => "创建码",
    "create_code_empty" => "主机:端口/令牌",
    "invite_code_label" => "邀请码",
    "popup_join_hint" => "[Enter] 加入  [Esc] 取消",

    // ── 连接弹窗 ──
    "connect_address" => "地址:",
    "connect_invalid_invite" => "邀请码无效",
    "popup_connect_hint" => "[Enter] 连接  [Esc] 取消",
    "create_code_empty_hint" => "粘贴创建码以创建房间",
    "create_code_invalid" => "创建码无效",
    "create_code_not_create" => "这是邀请码，不是创建码",
    "create_room_sent" => "房间创建请求已发送",
    "invite_code_empty_hint" => "粘贴邀请码以加入房间",
    "invite_code_invalid" => "邀请码无效",
    "invite_code_not_invite" => "这是创建码，不是邀请码",
    "join_room_sent" => "房间加入请求已发送",

    // ── 中继弹窗 ──
    "relay_need_create" => "需要中继来创建房间",
    "relay_need_join" => "需要中继来加入房间",
    "relay_need_send" => "需要中继来发送消息",
    "relay_no_config" => "未配置中继",
    "relay_option_settings" => "使用 /settings 设置中继。",
    "relay_open_settings_hint" => "[Enter] 打开设置  [Esc] 取消",

    // ── Tor 回退弹窗 ──
    "tor_unavailable" => "Tor 不可用",
    "tor_bootstrap_failed" => "Tor 启动失败。",
    "tor_direct_warn" => "直连模式会暴露你的IP地址。",
    "tor_fallback_action" => "[Enter/Y] 回退到直连模式",
    "tor_exit_action" => "[Esc/N/Q] 退出",

    // ── 断开连接弹窗 ──
    "popup_disconnect" => "断开连接",
    "disconnect_both" => "将断开 1:1 连接并退出当前房间",
    "disconnect_1v1" => "将断开当前 1:1 连接",
    "disconnect_room" => "将退出当前房间",
    "disconnect_none" => "当前无活跃连接",
    "disconnect_confirm" => "确认断开？",
    "disconnect_hint" => "[Enter] 确认断开  [Esc] 取消",

    // ── 安全码弹窗 ──
    "popup_safety" => "安全码",
    "safety_verify_hint" => "请线下验证此安全码以确保连接未被篡改 (MITM)",
    "popup_close_hint" => "[Esc] 关闭",

    // ── 房间设置弹窗 ──
    "popup_room_settings" => "房间设置",
    "settings_name" => "名称:",
    "settings_room_crypto" => "房间加密:",

    // ── 文件发送弹窗 ──
    "popup_send_file" => "发送文件",
    "file_drag_hint" => "📁 拖放文件到终端窗口\n   或手动输入路径",
    "file_path_label" => "路径:",
    "file_send_hint" => "[Enter] 发送  [Esc] 取消",

    // ── 群文件弹窗 ──
    "popup_room_files" => "群文件",

    // ── 登录界面 ──
    "login_title" => "登录",
    "login_welcome" => "欢迎回来",
    "login_unlocked" => "已解锁!",
    "login_loading" => "加载中...",
    "login_passphrase" => "输入密码:",
    "login_quit" => "退出",
    "login_auto_detect" => "(自动检测)",
    "login_no_auth" => "无认证记录",
    "pin_permanent_title" => "身份已锁定",
    "pin_permanent_locked" => "PIN 错误次数已达上限。此身份不提供恢复；只能明确销毁本机数据后创建新身份。",
    "pin_prompt" => "输入 PIN 解锁",
    "pin_wrong" => "PIN 错误",

    // ── 引导流程补充 ──
    "ob_nickname_label" => "昵称 (留空随机生成):",
    "ob_auth_choose" => "选择认证方式:",
    "ob_auth_switch" => "切换",
    "ob_auth_select" => "确认选择",
    "ob_passphrase_repeat" => "重复密码",
    "ob_switch_method" => "切换方式",
    "ob_pref_compression" => "压缩",
    "ob_pref_compression_desc" => "(减少带宽)",
    "ob_pref_selfdestruct" => "自毁",
    "ob_pref_selfdestruct_desc" => "(多次失败自动销毁)",
    "ob_pref_navigate" => "导航",
    "ob_pref_toggle" => "切换",
    "ob_confirm_yes_destruct" => "是 🧨",
    "ob_confirm_setup_status" => "设置状态",
    "ob_confirm_done" => "✓ 完成! Peer ID: ",
    "ob_confirm_creating" => "⟳ 正在创建身份...",
    "ob_confirm_press_enter" => "按 Enter 开始",

    // ── 系统消息 ──
    "msg_copied" => "📋 已复制到剪贴板: {}",
    "msg_copy_failed" => "复制到剪贴板失败",
    "msg_disconnected_1v1" => "已断开 1:1 连接",
    "msg_local_room_keep" => "本地群组不可删除",
    "msg_left_room" => "已退出房间: {}",
    "msg_download_start" => "开始下载: {}",
    "msg_history_locked" => "消息未加密存储：密钥未解锁",

    // ── 命令用法 ──
    "cmd_usage_connect" => "用法: /connect <邀请码>",
    "cmd_usage_duress" => "用法: /duress set <口令> | /duress clear",
    "msg_duress_set" => "已设置假口令（只改了容器头部的密钥槽，文件长度不变）",
    "msg_duress_cleared" => "已清除假口令槽（旧假库内容随之永久不可读）",
    "msg_duress_failed" => "假口令操作失败: {:?}",
    "msg_storage_unavailable" => "存储不可用",
    "cmd_usage_sendfile" => "用法: /sendfile <路径>",
    "cmd_usage_createroom" => "用法: /createroom <名称>",
    "msg_peer_id" => "标识: {}",
    "msg_safety_code" => "安全码: {}",
    "msg_allow_public_endpoint" => "地址通告携带公网地址: {}",
    "msg_allow_public_endpoint_on" => "已开启: 下一次地址通告会带上公网出口地址",
    "msg_allow_public_endpoint_off" => "已关闭: 地址通告只带私网/中继/Tor 地址",
    "msg_allow_public_endpoint_failed" => "未能切换（配置未解锁）: 地址通告携带公网地址仍为 {}",
    "cmd_usage_allowpublic" => "用法: /allowpublic [on|off] (当前: {})",

    // ── 运行时消息 ──
    "status_ready" => "就绪",
    "room_local" => "本地",
    "room_default_name" => "房间-{}",
    "msg_default_room_failed" => "创建默认群组失败: {:?}",
    "msg_restored_rooms" => "恢复 {} 个房间",
    "msg_restored_kp" => "恢复 {} 个对端 KeyPackage",
    "msg_restored_msgs" => "恢复 {} 条消息",
    "passphrase_too_short" => "太短",
    "passphrase_wrong" => "密码错误",

    // ── 服务层消息 ──
    "msg_room_created" => "MLS 房间已创建",
    "msg_room_creator_hint" => "你是房间创建者。",
    "msg_joined_room_id" => "已加入房间 {}",
    "msg_send_kp_hint" => "将此 KeyPackage 发送给房间创建者:",
    "msg_keypackage" => "密钥包: {}",
    "msg_no_room_selected" => "未选择房间。",
    "msg_room_key_unavail" => "房间加密状态不可用。",
    "msg_room_id_short" => "房间 ID: {}...",
    "msg_room_crypto_status" => "房间加密: {}",
    "msg_room_invite" => "房间邀请: {}",
    "msg_no_relay_config" => "未配置中继。使用 /settings 设置。",
    "msg_invite_code" => "邀请码: {}",
    "settings_username" => "用户名",
    "settings_tor_bridge" => "Tor 网桥",
    "settings_download_dir" => "下载目录",
    "settings_storage_dir" => "存储目录",
};

// ── 英文翻译表 ──
static TRANSLATIONS_EN: phf::Map<&'static str, &'static str> = phf::phf_map! {
    "app_title" => crate::brand::WINDOW_TITLE,

    // ── 登录界面 ──
    "first_time_title" => "Set Passphrase",
    "first_time_desc" => "Create a passphrase to protect your identity",
    "first_time_input" => "Passphrase",
    "first_time_confirm" => "Confirm",
    "first_time_button" => "Create",
    "first_time_mismatch" => "Passphrases do not match",
    "first_time_too_short" => "Too short",
    "return_title" => "Enter Passphrase",
    "return_input" => "Passphrase",
    "return_button" => "Unlock",
    "confirm_button" => "Confirm",
    "return_wrong" => "Incorrect",
    // ── 首次引导 ──
    "onboarding_title" => crate::brand::ONBOARDING_TITLE_EN,
    "ob_step1_title" => "Choose Language",
    "ob_step1_desc" => "Select your preferred language",
    "ob_step2_title" => "Set Nickname",
    "ob_step2_desc" => "How should others call you?",
    "ob_nickname_hint" => "Empty for random name",
    "ob_step3_title" => "Set Application Passphrase",
    "ob_step3_desc" => "Choose how to protect your identity",
    "ob_auth_password" => "Password",
    "ob_auth_password_desc" => "Memorable passphrase (~1s login)",
    "ob_pin_hint" => "Your identity is already secured by TPM.\n  A PIN is optional — it only locks the screen,\n  not the data. You can skip this step.",
    "ob_pin_label" => "Enter 4-8 digit PIN (or Tab/Enter to skip)",
    "ob_pin_skip" => "Skip",
    "ob_passphrase_title" => "Application Passphrase",
    "ob_passphrase_hint" => "Required and non-empty. This device's TPM and the application passphrase are both required to unlock the identity. Loss of either is permanent.",
    "ob_passphrase_label" => "Passphrase",
    "ob_passphrase_confirm" => "Confirm",
    "ob_passphrase_mismatch" => "Passphrases do not match",
    "ob_passphrase_weak" => "Too weak. Use at least 10 chars with 2 of: upper, lower, digit",
    "ob_step4_title" => "Preferences",
    "ob_step4_desc" => "Configure additional options",
    "ob_compression" => "Enable compression",
    "ob_compression_level" => "Compression level:",
    "ob_compression_hint" => "0=off  1-6=fast  7-15=balanced  16-22=max",
    "ob_self_destruct" => "Auto-wipe all data after too many wrong attempts 🧨",
    "ob_self_destruct_warn" => "⚠️ Identity and messages will be permanently lost",
    "ob_step5_title" => "All Set!",
    "ob_step5_desc" => "Review your settings",
    "ob_finish" => crate::brand::ONBOARDING_FINISH_EN,
    "ob_skip" => "Skip All",
    "ob_next" => "Next",
    "ob_back" => "Back",
    "ob_summary_lang" => "Language",
    "ob_summary_nickname" => "Nickname",
    "ob_summary_auth" => "Auth",
    "ob_summary_auth_pw" => "Password",
    "ob_summary_hint" => "All settings can be changed later in Settings",

    // ── 顶栏 ──
    "connect" => "Connect",
    "invite" => "Invite",
    "send_file" => "Send File",
    "clear" => "Clear",
    "create_room" => "Create Room",
    "join_room" => "Join Room",
    "settings" => "Settings",
    "copy_id" => "Copy ID",
    "send" => "Send",

    // ── 面板标题 ──
    "rooms" => "Rooms",
    "messages" => "Messages",
    "no_messages" => "No messages",
    "no_messages_hint" => "Connect to start chatting",

    // ── 消息前缀 ──
    "me" => "Me",
    "system" => "",
    "room_prefix" => "[Room]",
    "unencrypted" => "[Unencrypted]",
    "unencrypted_msg" => "[Unencrypted] {}: {}",
    "file_sent" => "[File Sent]",
    "peer" => "Peer",

    // ── 通用按钮 ──
    "ok" => "OK",
    "cancel" => "Cancel",
    "save" => "Save",
    "create" => "Create",
    "join" => "Join",
    "toolbar_connect" => "Connect",
    "toolbar_create" => "Create",
    "toolbar_settings" => "Settings",
    "nav_title" => "Navigate",
    "dashboard_title" => "Dashboard",
    "toolbar_file" => "File",
    "toolbar_safety" => "Safety",
    "toolbar_disconnect" => "Disconnect",
    "toolbar_room_files" => "Files",
    "toolbar_room_settings" => "Room",
    "toolbar_rooms" => "Rooms",
    "welcome_title" => crate::brand::WINDOW_TITLE,
    "welcome_hint" => "Select a function from the left panel.",

    // ── 弹窗标题 ──
    "notice" => "Notice",
    "settings_title" => "Settings",
    "create_room_title" => "Create Room",
    "join_room_title" => "Join Room",
    "relay_setup" => "Relay Setup",
    "welcome" => "",

    // ── 设置标签 ──
    "direct" => "Direct",
    "relay" => "Relay",
    "tor" => "Tor",
    "tor_bridge" => "Bridge:",
    "compression" => "Compression",
    "comp_level" => "Level:",
    "port" => "Port:",
    "username" => "Username:",
    "language" => "Language:",
    "lang" => "Language",
    "lang_zh" => "中文",
    "lang_en" => "English",

    // ── 群组窗标签 ──
    "room_name" => "Room Name:",
    "enter_room_id" => "Room ID:",
    "leave_room" => "Leave",
    "room_invite_policy" => "Invite Policy:",
    "room_policy_owner" => "Owner only",
    "room_policy_all" => "All members",
    "room_approval" => "Require Approval",

    // ── 输入提示 ──
    "hint_normal" => "Type a message…",
    "hint_room" => "Send to room…",

    // ── 中继弹窗 ──
    "choose_option" => "Choose:",
    "opt1_title" => "Option 1: Start local relay",
    "opt1_desc1" => "This will start a relay on your machine",
    "opt1_desc2" => "Others can connect through this address",
    "start_relay" => "Start Relay",
    "opt2_title" => "Option 2: Use existing relay",
    "opt2_desc" => "Enter the relay address in Settings",
    "open_settings" => "Settings",
    "suggested_addr" => "Suggested address:",

    // ── 用户名弹窗 ──
    "enter_display_name" => "Display Name:",
    "username_hint" => "Empty for random",
    "room_name_hint" => "Empty for random",

    // ── 状态 / 系统消息 ──
    "listening_port" => "Listening on {}",
    "port_peerid" => "{} · {}",
    "connected_to" => "Connected to {}",
    "path_direct" => "direct",
    "path_relay" => "relay",
    "path_unknown" => "unknown",
    "path_label" => "Path: {}",
    "peer_identified" => "Peer: {}",
    "session_with" => "Session with {}",
    "e2e_established" => "E2E encrypted",
    "new_peer" => "New peer: {}",
    "disconnected" => "Disconnected: {}",
    "error" => "Error",
    "decrypt_error" => "Decrypt error: {:?}",
    "messages_cleared" => "Messages cleared",
    "peerid_copied" => "Peer ID copied",
    "safety" => "Safety Code: {}",
    "safety_code" => "Safety Code:",
    "peer_id_label" => "Peer ID:",
    "empty" => "None",
    "port_status" => "Port {}",

    // ── 群组消息 ──
    "room_created" => "Room created: {} (ID: {})",
    "share_room_id" => "Share this ID: /joinroom {}",
    "joined_room" => "Joined {}",
    "mls_created" => "Room created",
    "room_id_share" => "ID: {} — share with others",
    "mls_init_error" => "Room creation failed: {:?}",
    "joined_room_msg" => "Joined {}",
    "send_keypackage" => "Send key:",
    "join_error" => "Join failed: {:?}",
    "encrypt_error" => "Encrypt failed: {:?}",
    "no_room_key" => "No key",
    "room_not_found" => "Room not found",
    "mls_error" => "MLS error: {:?}",
    "room_info_name" => "Name: {}",
    "room_info_id" => "ID: {}",
    "room_info_role" => "Role: {}",
    "creator" => "Creator",
    "member" => "Member",
    "pq_key_status" => "Key: {}",
    "set" => "Set",
    "not_set" => "Not set",
    "tip_member" => "Use /joinroom to request entry",
    "room_id_64" => "ID must be 64 hex chars",
    "invalid_room_id" => "Invalid ID",
    "select_room" => "Select a room first",
    "only_creator" => "Only the creator can invite",

    // ── Room pinning (temporary by default; history only when pinned) ──
    "msg_pinned" => "Pinned {}: this room's messages now go to encrypted history (earlier messages are not backfilled)",
    "msg_unpinned" => "Unpinned {}: writing stopped, already-written history is kept; /pin again appends further",
    "msg_pin_already" => "Room {} is already pinned",
    "msg_unpin_already" => "Room {} was not pinned; its messages stay in memory only",
    "msg_pin_no_room" => "No room selected: use /pin <room-id-prefix>",
    "msg_pin_unknown_room" => "No room matches {}",
    "msg_pin_ambiguous" => "Prefix matches several rooms: {} (give more hex digits)",
    "msg_pin_save_failed" => "Failed to save room pin state: {}",
    "msg_memory_trimmed" => "In-memory messages hit the cap: dropped the oldest {}. Use /pin to keep history",

    // ── 帮助命令 ──
    "help_connect" => "/connect — Connect to a peer",
    "help_invite" => "/invite — Generate invite code",
    "help_createroom" => "/createroom — Create a room",
    "help_joinroom" => "/joinroom — Join a room",
    "help_roominfo" => "/roominfo — Room info",
    "help_kick" => "/kick — Remove a member (owner only)",
    "help_leave" => "/leave — Leave the room",
    "help_pin" => "/pin [room-id-prefix] — Pin a room: write its messages to encrypted history",
    "help_unpin" => "/unpin [room-id-prefix] — Unpin: stop writing, keep written history",
    "help_sendfile" => "/sendfile — Send a file",
    "help_settings" => "/settings — Open settings",
    "help_status" => "/status — View status",
    "help_allowpublic" => "/allowpublic [on|off] — Announce this machine's public IP (off by default)",
    "help_clear" => "/clear — Clear messages",

    // ── 执行消息 ──
    "connecting_relay" => "Via relay: {}",
    "connecting_to" => "Connecting to {}…",
    "file_cancelled" => "Cancelled",
    "no_session" => "No session. Connect first.",
    "no_session_short" => "No session",
    "no_session_connect" => "No session. Use /connect first.",
    "unknown_cmd" => "Unknown command: /{}",

    // ── 文件传输 ──
    "sending_file" => "Sending: {} ({} chunks)",
    "file_too_large" => "File too large (max ~40MB)",
    "file_read_error" => "File read error: {}",
    "tor_limit" => "File too large for Tor: {} bytes",
    "receiving_file" => "Receiving: {} ({} chunks)",
    "file_saved" => "File saved: {} ({} bytes)",
    "file_write_error" => "File write error",
    "username_set" => "Username set: {}",

    // ── 中继 ──
    "relay_ready" => "Relay ready. Send again.",
    "relay_started" => "Relay started on {}",
    "relay_starting" => "[Relay] Starting on port {}",
    "relay_err" => "[Relay] Error: {}",
    "no_relay_rooms" => "No relay — rooms unavailable",
    "no_relay_msgs" => "No relay — cannot send",
    "no_relay" => "No relay",
    "no_relay_warn" => "No relay. Local only.",
    "relay_label" => "Relay: {}",
    "keypackage_1v1" => "For 1v1, use /roomaccept to exchange key",
    "kp_received" => "KeyPackage received from {}",
    "room_label" => "Room: {}",

    // ── 设置验证 ──
    "invalid_port" => "Invalid port",
    "invalid_comp" => "Invalid compression level",

    // ── 群文件 ──
    "room_file_list" => "Room Files",
    "room_file_none" => "(no files)",
    "room_file_fetching" => "Fetching file list...",
    "room_file_count" => "{} file(s)",
    "room_file_downloading" => "Downloading: {}",
    "room_file_uploading" => "Uploading: {} ({} chunks)",
    "room_file_uploade_ok" => "[File Uploaded] {} ({} bytes)",
    "room_file_upload_fail" => "Upload failed: {}",
    "room_file_no_relay" => "No relay configured",
    "room_file_no_room" => "Select a room first",
    "room_file_no_key" => "Room crypto state unavailable",
    "room_file_list_hint" => "↑↓ select  Enter download  Esc close",

    // ── 面板 UI ──
    "panel_room_chat_title" => "Room: {}",
    "panel_1v1_title" => "1v1: {}",
    "panel_1v1_title_path" => "1v1: {} · {}",
    "input_room_chat" => "[Room Chat]",
    "input_label" => "[Input]",
    "rooms_hint" => "Enter - Select room",
    "rooms_empty" => "(no rooms)",

    // ── 设置弹窗 ──
    "settings_popup_hint" => "↑↓ select, Enter/Space toggle, type to edit, F5 save, Esc cancel",
    "settings_off" => "off",
    "settings_device_lock" => "Device Lock:",
    "settings_on" => "On",
    "settings_off_val" => "Off",
    "settings_tpm_bind" => "TPM Bind:",
    "settings_tpm_available" => "(available)",
    "settings_tpm_na" => "(N/A)",
    "anchor_hardware" => "HW anchor",
    "anchor_software" => "SW anchor (degraded)",
    "anchor_unknown" => "not chosen",
    "settings_use_tor_1v1" => "1v1 via Tor",
    "settings_use_tor_relay" => "Relay via Tor",
    "settings_use_tor_na" => "Tor not available",
    "settings_tor_na" => "(Tor not ready)",
    "settings_save_hint" => "[F5] Save  [Esc] Cancel",
    "msg_settings_saved" => "Settings saved. Restart to apply network changes.",
    "msg_ready" => "Ready to chat.",
    "settings_yes" => "Yes",
    "settings_no" => "No",

    // ── 创建房间弹窗 ──
    "room_name_label" => "Name:",
    "room_policy_label" => "Policy:",
    "room_approval_label" => "Approval:",
    "room_name_empty" => "(empty=random)",
    "popup_create_hint" => "[Enter] Create  [Esc] Cancel",

    // ── 加入房间弹窗 ──
    "room_id_label" => "Room ID (hex):",
    "create_code_label" => "Create Code",
    "create_code_empty" => "host:port/token",
    "invite_code_label" => "Invite Code",
    "popup_join_hint" => "[Enter] Join  [Esc] Cancel",

    // ── 连接弹窗 ──
    "connect_address" => "Address:",
    "connect_invalid_invite" => "Invalid invite code",
    "popup_connect_hint" => "[Enter] Connect  [Esc] Cancel",
    "create_code_empty_hint" => "Paste a create code to create a room",
    "create_code_invalid" => "Invalid create code",
    "create_code_not_create" => "This is an invite code, not a create code",
    "create_room_sent" => "Room creation request sent",
    "invite_code_empty_hint" => "Paste an invite code to join a room",
    "invite_code_invalid" => "Invalid invite code",
    "invite_code_not_invite" => "This is a create code, not an invite code",
    "join_room_sent" => "Room join request sent",

    // ── 中继弹窗 ──
    "relay_need_create" => "Need a relay to create rooms",
    "relay_need_join" => "Need a relay to join rooms",
    "relay_need_send" => "Need a relay to send messages",
    "relay_no_config" => "No relay configured",
    "relay_option_settings" => "Use /settings to set a relay.",
    "relay_open_settings_hint" => "[Enter] Open Settings  [Esc] Cancel",

    // ── Tor 回退弹窗 ──
    "tor_unavailable" => "Tor Unavailable",
    "tor_bootstrap_failed" => "Tor failed to bootstrap.",
    "tor_direct_warn" => "Direct mode will expose your IP address.",
    "tor_fallback_action" => "[Enter/Y] Fallback to direct mode",
    "tor_exit_action" => "[Esc/N/Q] Exit",

    // ── 断开连接弹窗 ──
    "popup_disconnect" => "Disconnect",
    "disconnect_both" => "Will disconnect 1v1 and leave room",
    "disconnect_1v1" => "Will disconnect 1v1",
    "disconnect_room" => "Will leave room",
    "disconnect_none" => "No active connection",
    "disconnect_confirm" => "Confirm disconnect?",
    "disconnect_hint" => "[Enter] Confirm  [Esc] Cancel",

    // ── 安全码弹窗 ──
    "popup_safety" => "Safety Code",
    "safety_verify_hint" => "Verify this safety code offline to prevent MITM attacks",
    "popup_close_hint" => "[Esc] Close",

    // ── 房间设置弹窗 ──
    "popup_room_settings" => "Room Settings",
    "settings_name" => "Name:",
    "settings_room_crypto" => "Room Crypto:",

    // ── 文件发送弹窗 ──
    "popup_send_file" => "Send File",
    "file_drag_hint" => "📁 Drag file to terminal\n   or type path manually",
    "file_path_label" => "Path:",
    "file_send_hint" => "[Enter] Send  [Esc] Cancel",

    // ── 群文件弹窗 ──
    "popup_room_files" => "Room Files",

    // ── 登录界面 ──
    "login_title" => "Login",
    "login_welcome" => "Welcome back",
    "login_unlocked" => "Unlocked!",
    "login_loading" => "Loading...",
    "login_passphrase" => "Enter passphrase:",
    "login_quit" => "Quit",
    "login_auto_detect" => "(auto-detect)",
    "login_no_auth" => "No auth record",
    "pin_permanent_title" => "Identity Locked",
    "pin_permanent_locked" => "The PIN attempt limit was reached. This identity has no recovery path; explicitly destroy the local profile before creating a new identity.",
    "pin_prompt" => "Enter PIN to unlock",
    "pin_wrong" => "Wrong PIN",

    // ── 引导流程补充 ──
    "ob_nickname_label" => "Nickname (empty = random):",
    "ob_auth_choose" => "Choose authentication method:",
    "ob_auth_switch" => "Switch",
    "ob_auth_select" => "Select",
    "ob_passphrase_repeat" => "Repeat passphrase",
    "ob_switch_method" => "Switch method",
    "ob_pref_compression" => "Compression",
    "ob_pref_compression_desc" => "(reduce bandwidth)",
    "ob_pref_selfdestruct" => "Auto-destruct",
    "ob_pref_selfdestruct_desc" => "(destroy on wrong attempts)",
    "ob_pref_navigate" => "Navigate",
    "ob_pref_toggle" => "Toggle",
    "ob_confirm_yes_destruct" => "Yes 🧨",
    "ob_confirm_setup_status" => "Setup Status",
    "ob_confirm_done" => "✓ Done! Peer ID: ",
    "ob_confirm_creating" => "⟳ Creating identity...",
    "ob_confirm_press_enter" => "Press Enter to start",

    // ── 系统消息 ──
    "msg_copied" => "📋 Copied to clipboard: {}",
    "msg_copy_failed" => "Failed to copy to clipboard",
    "msg_disconnected_1v1" => "Disconnected 1v1",
    "msg_local_room_keep" => "Local room cannot be deleted",
    "msg_left_room" => "Left room: {}",
    "msg_download_start" => "Downloading: {}",
    "msg_history_locked" => "Messages not encrypted: key locked",

    // ── 命令用法 ──
    "cmd_usage_connect" => "Usage: /connect <invite-code>",
    "cmd_usage_duress" => "Usage: /duress set <passphrase> | /duress clear",
    "msg_duress_set" => "Duress passphrase set (only the header key slot changed; file length unchanged)",
    "msg_duress_cleared" => "Duress key slot cleared (the old decoy vault is now permanently unreadable)",
    "msg_duress_failed" => "Duress passphrase operation failed: {:?}",
    "msg_storage_unavailable" => "Storage unavailable",
    "cmd_usage_sendfile" => "Usage: /sendfile <path>",
    "cmd_usage_createroom" => "Usage: /createroom <name>",
    "msg_peer_id" => "PeerId: {}",
    "msg_safety_code" => "Safety: {}",
    "msg_allow_public_endpoint" => "Public address in announcements: {}",
    "msg_allow_public_endpoint_on" => "Enabled: the next address announcement includes the public IP",
    "msg_allow_public_endpoint_off" => "Disabled: announcements carry only private/relay/Tor addresses",
    "msg_allow_public_endpoint_failed" => "Not changed (configuration is locked): public address in announcements stays {}",
    "cmd_usage_allowpublic" => "Usage: /allowpublic [on|off] (current: {})",

    // ── 运行时消息 ──
    "status_ready" => "Ready",
    "room_local" => "Local",
    "room_default_name" => "Room-{}",
    "msg_default_room_failed" => "Default room creation failed: {:?}",
    "msg_restored_rooms" => "Restored {} rooms",
    "msg_restored_kp" => "Restored {} KeyPackages",
    "msg_restored_msgs" => "Restored {} messages",
    "passphrase_too_short" => "Too short",
    "passphrase_wrong" => "Wrong passphrase",

    // ── 服务层消息 ──
    "msg_room_created" => "MLS room created",
    "msg_room_creator_hint" => "You are the room creator.",
    "msg_joined_room_id" => "Joined room {}",
    "msg_send_kp_hint" => "Send this KeyPackage to the room creator:",
    "msg_keypackage" => "KeyPackage: {}",
    "msg_no_room_selected" => "No room selected.",
    "msg_room_key_unavail" => "Room crypto state unavailable.",
    "msg_room_id_short" => "Room ID: {}...",
    "msg_room_crypto_status" => "Room crypto: {}",
    "msg_room_invite" => "Room invite: {}",
    "msg_no_relay_config" => "No relay configured. Use /settings to set one.",
    "msg_invite_code" => "Invite code: {}",
    "settings_username" => "Username",
    "settings_tor_bridge" => "Tor Bridge",
    "settings_download_dir" => "Download Dir",
    "settings_storage_dir" => "Vault Dir",
};

/// 路径标签（直连 / 中继 / 未知）：中继路径必须显式可见，不能空着。
pub fn path_label(path: crate::network::node::PathKind) -> &'static str {
    match path {
        crate::network::node::PathKind::Direct => tr("path_direct"),
        crate::network::node::PathKind::Relay => tr("path_relay"),
        crate::network::node::PathKind::Unknown => tr("path_unknown"),
    }
}

/// 设备锚标签：短码来自 daemon 快照（前端不探测 TPM，判据只在 daemon 侧）。
pub fn anchor_label(code: &str) -> &'static str {
    match crate::auth::anchor::AnchorKind::from_code(code) {
        Some(crate::auth::anchor::AnchorKind::Hardware) => tr("anchor_hardware"),
        Some(crate::auth::anchor::AnchorKind::Software) => tr("anchor_software"),
        None => tr("anchor_unknown"),
    }
}

/// Get translated string. Key -> (zh, en)
pub fn tr(key: &str) -> &'static str {
    let map = if CURRENT_LANG.load(Ordering::Relaxed) == 1 {
        &TRANSLATIONS_EN
    } else {
        &TRANSLATIONS_ZH
    };
    map.get(key).copied().unwrap_or_else(|| {
        if CURRENT_LANG.load(Ordering::Relaxed) == 1 {
            "(missing en)"
        } else {
            "(missing zh)"
        }
    })
}

/// Format a translation with one argument
pub fn tr_fmt1(key: &str, a1: &dyn std::fmt::Display) -> String {
    tr(key)
        .replacen("{}", &a1.to_string(), 1)
        .replacen("{:?}", &a1.to_string(), 1)
}

/// Format a translation with two arguments
pub fn tr_fmt2(key: &str, a1: &dyn std::fmt::Display, a2: &dyn std::fmt::Display) -> String {
    tr(key)
        .replacen("{}", &a1.to_string(), 1)
        .replacen("{}", &a2.to_string(), 1)
}

/// Generate a random 4-char hex suffix
pub fn random_suffix() -> String {
    use rand::RngCore as _;
    let mut buf = [0u8; 2];
    rand::rng().fill_bytes(&mut buf);
    format!("{:02X}{:02X}", buf[0], buf[1])
}

/// Generate a random username
pub fn random_username(_en: bool) -> String {
    format!("User-{}", random_suffix())
}

/// Generate a random room name
pub fn random_room_name(_en: bool) -> String {
    format!("Room-{}", random_suffix())
}
