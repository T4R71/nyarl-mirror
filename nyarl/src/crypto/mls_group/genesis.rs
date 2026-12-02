//! development room 不可变创世体的读取（写入只发生在反序列化 snapshot 时）。

use super::*;

impl MlsGroupState {
    #[must_use]
    pub fn development_room_genesis(&self) -> Option<&SignedDevelopmentRoomGenesis> {
        self.development_room_genesis.as_ref()
    }
}
