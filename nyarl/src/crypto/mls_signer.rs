//! Ed25519 MLS credentials. The three TLS fields match previously stored signers.
use ed25519_dalek::{Signer as _, SigningKey};
use openmls_traits::{
    signatures::{Signer, SignerError},
    types::{CryptoError, SignatureScheme},
};
use tls_codec::{TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize};
use zeroize::{Zeroize as _, Zeroizing};

#[derive(TlsSerialize, TlsSize, TlsDeserialize, TlsDeserializeBytes)]
pub(super) struct SignatureKeyPair {
    private: Vec<u8>,
    public: Vec<u8>,
    signature_scheme: SignatureScheme,
}

impl Drop for SignatureKeyPair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl SignatureKeyPair {
    pub(super) fn new(signature_scheme: SignatureScheme) -> Result<Self, CryptoError> {
        if signature_scheme != SignatureScheme::ED25519 {
            return Err(CryptoError::UnsupportedSignatureScheme);
        }
        let seed = Zeroizing::new(rand::random());
        let public = SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec();
        Ok(Self {
            private: seed.to_vec(),
            public,
            signature_scheme,
        })
    }
    pub(super) fn public(&self) -> &[u8] {
        &self.public
    }
}

impl Signer for SignatureKeyPair {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError> {
        if self.signature_scheme != SignatureScheme::ED25519 {
            return Err(SignerError::SigningError);
        }
        let key =
            SigningKey::try_from(self.private.as_slice()).map_err(|_| SignerError::SigningError)?;
        if key.verifying_key().as_bytes().as_slice() != self.public {
            return Err(SignerError::SigningError);
        }
        Ok(key.sign(data).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        self.signature_scheme
    }
}
