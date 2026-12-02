//! Authentication of the live group's administrative envelopes, outside MLS.
use super::{fields, fingerprint, member_auth, pack, MlsGroupState, Result};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};

const ID_DOMAIN: &[u8] = b"room5/owner-id/ed25519+ml-dsa-65";
const SIGN_DOMAIN: &[u8] = b"room5/owner-control/ed25519+ml-dsa-65";

#[derive(Clone, Copy)]
pub(super) enum Purpose {
    Welcome,
    Commit,
}
impl Purpose {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Welcome => b"welcome",
            Self::Commit => b"commit",
        }
    }
}

fn key_id(ed: &[u8], pq: &[u8]) -> [u8; 32] {
    fingerprint(&pack(&[ID_DOMAIN, ed, pq]))
}

pub(super) struct OwnerSigner(member_auth::PqSigner);
impl OwnerSigner {
    pub(super) fn generate() -> Result<Self> {
        Ok(Self(member_auth::PqSigner::generate()?))
    }
    pub(super) fn fingerprint(&self, state: &MlsGroupState) -> [u8; 32] {
        key_id(&state.room_auth_public_key(), &self.0.public_key())
    }
    pub(super) fn sign(
        &self,
        state: &MlsGroupState,
        pin: &[u8; 32],
        purpose: Purpose,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let message = pack(&[SIGN_DOMAIN, purpose.label(), pin, body]);
        let ed = state.sign_board_control(&message)?;
        let pq = self.0.sign(&message)?;
        Ok(pack(&[
            body,
            &state.room_auth_public_key(),
            &self.0.public_key(),
            &ed,
            &pq,
        ]))
    }
}

pub(super) fn verify<'a>(pin: &[u8; 32], purpose: Purpose, envelope: &'a [u8]) -> Result<&'a [u8]> {
    let parts = fields(envelope)?;
    let &[body, ed, pq, ed_sig, pq_sig] = parts.as_slice() else {
        return Err("需要群主双签名".into());
    };
    if &key_id(ed, pq) != pin {
        return Err("群主身份与邀请不一致".into());
    }
    let message = pack(&[SIGN_DOMAIN, purpose.label(), pin, body]);
    EdKey::from_bytes(ed.try_into()?)?
        .verify_strict(&message, &EdSignature::from_slice(ed_sig)?)?;
    member_auth::verify(pq, pq_sig, &message)?;
    Ok(body)
}
