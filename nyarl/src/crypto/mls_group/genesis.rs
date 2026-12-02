//! development room 不可变创世体的签发、绑定与读取。

use super::*;

impl MlsGroupState {
    pub fn sign_and_bind_development_room_genesis(
        &mut self,
        core: DevelopmentRoomGenesisCore,
    ) -> Result<SignedDevelopmentRoomGenesis, PqcError> {
        if !self.is_creator {
            return Err(PqcError::Crypto(
                "only the room creator can sign development genesis".into(),
            ));
        }
        if core.creator_room_auth_public_key != self.room_auth_public_key() {
            return Err(PqcError::Crypto(
                "development genesis creator room key mismatch".into(),
            ));
        }
        let signer = SigningKey::from_bytes(&self.room_auth_signing_seed);
        let signed =
            SignedDevelopmentRoomGenesis::sign(core, &signer).map_err(PqcError::Crypto)?;
        self.bind_development_room_genesis(signed.clone())?;
        Ok(signed)
    }

    pub fn bind_development_room_genesis(
        &mut self,
        signed: SignedDevelopmentRoomGenesis,
    ) -> Result<(), PqcError> {
        signed.verify().map_err(PqcError::Crypto)?;
        if self.is_creator
            && signed.core.creator_room_auth_public_key != self.room_auth_public_key()
        {
            return Err(PqcError::Crypto(
                "development genesis is not bound to this creator state".into(),
            ));
        }
        if let Some(group) = &self.group {
            if group.group_id().as_slice() != signed.core.room_id {
                return Err(PqcError::Crypto(
                    "development genesis room id does not match MLS group id".into(),
                ));
            }
        }
        if let Some(existing) = &self.development_room_genesis {
            if existing != &signed {
                return Err(PqcError::Crypto(
                    "development room genesis is immutable once bound".into(),
                ));
            }
            return Ok(());
        }
        self.development_room_genesis = Some(signed);
        Ok(())
    }

    #[must_use]
    pub fn development_room_genesis(&self) -> Option<&SignedDevelopmentRoomGenesis> {
        self.development_room_genesis.as_ref()
    }

    pub fn sign_development_room_invite(
        &self,
        core: DevelopmentRoomInviteCore,
    ) -> Result<DevelopmentRoomInvite, PqcError> {
        if !self.is_creator {
            return Err(PqcError::Crypto(
                "development profile only permits creator-signed invitations".into(),
            ));
        }
        let genesis = self
            .development_room_genesis
            .clone()
            .ok_or_else(|| PqcError::Crypto("development room genesis is missing".into()))?;
        let signer = SigningKey::from_bytes(&self.room_auth_signing_seed);
        DevelopmentRoomInvite::sign(genesis, core, &signer).map_err(PqcError::Crypto)
    }

}
