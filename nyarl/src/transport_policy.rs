use crate::error::PqcError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportPolicy {
    DirectLocalOnly,
    TorRequired,
}

impl TransportPolicy {
    pub const TOR_REQUIRED_WIRE: u8 = 1;
    pub const DIRECT_LOCAL_ONLY_WIRE: u8 = 2;

    #[must_use]
    pub const fn requires_tor(self) -> bool {
        matches!(self, Self::TorRequired)
    }

    pub const fn to_wire(self) -> u8 {
        match self {
            Self::DirectLocalOnly => Self::DIRECT_LOCAL_ONLY_WIRE,
            Self::TorRequired => Self::TOR_REQUIRED_WIRE,
        }
    }

    /// Decode the frozen protocol value. Unknown values are never treated as
    /// direct connectivity.
    pub fn from_wire(value: u8) -> Result<Self, PqcError> {
        match value {
            Self::TOR_REQUIRED_WIRE => Ok(Self::TorRequired),
            Self::DIRECT_LOCAL_ONLY_WIRE => Ok(Self::DirectLocalOnly),
            _ => Err(PqcError::Crypto(
                "unknown room transport policy value".into(),
            )),
        }
    }
}
