//! 渲染用的读取助手：本地模式直接算，远程模式读 daemon 下发的镜像值。

use crate::app::App;
use crate::store::config::TransportPolicy;
use crate::ui::l10n;

impl App {
    /// 该房间是否持有 PQ 房间密钥（远程模式读快照）
    #[must_use]
    pub fn room_has_pq_room_key(&self, room_id: &[u8; 32]) -> bool {
        if self.mirror.remote {
            return self
                .mirror
                .room_has_key
                .get(room_id)
                .copied()
                .unwrap_or(false);
        }
        self.room
            .room_keys
            .get(room_id)
            .map(|state| state.has_pq_room_key())
            .unwrap_or(false)
    }

    /// 房间传输策略的显示文案（远程模式读快照）
    #[must_use]
    pub fn room_transport_label(&self, room_id: &[u8; 32]) -> &'static str {
        if self.mirror.remote {
            return match self.mirror.room_transport.get(room_id).copied() {
                Some(0) => l10n::tr("settings_on"),
                Some(1) => l10n::tr("settings_off_val"),
                _ => l10n::tr("settings_use_tor_na"),
            };
        }
        let policy = self
            .storage
            .as_ref()
            .map(|storage| crate::store::config::room_transport_policy(storage, room_id));
        match policy {
            Some(Ok(TransportPolicy::TorRequired)) => l10n::tr("settings_on"),
            Some(Ok(TransportPolicy::DirectLocalOnly)) => l10n::tr("settings_off_val"),
            _ => l10n::tr("settings_use_tor_na"),
        }
    }
}
