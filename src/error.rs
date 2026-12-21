// Copyright 2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The crate's error type.
//!
//! Every fallible function returns [`Error`], which carries an [`ErrorKind`] and a message.
//! Messages say what was expected and what was found, and never include the key or seed that
//! was passed in, so an error can be logged without leaking a secret.

use core::fmt;
use std::error::Error as StdError;

/// An nkeys error: a kind and an optional description.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    description: Option<String>,
}

/// What kind of error occurred.
///
/// The type is `#[non_exhaustive]`: code matching on it needs a wildcard arm.
#[non_exhaustive]
#[derive(Debug, Copy, Clone, PartialEq)]
pub enum ErrorKind {
    /// The prefix of an encoded key is not a known nkey type, or not one the operation
    /// accepts.
    InvalidPrefix,
    /// An encoded key has the wrong length.
    InvalidKeyLength,
    /// A signature did not verify, or a public key is not a valid Ed25519 public key.
    VerifyError,
    /// Signing failed, or a key pair without a seed was asked to sign.
    SignatureError,
    /// The checksum of an encoded key does not match its data.
    ChecksumFailure,
    /// An encoded key is not the canonical encoding of any key.
    CodecFailure,
    /// The key is of the wrong type for the operation: a curve key where a signing key is
    /// needed, or the reverse; a post-quantum key ID, private key or seed where a public key is
    /// needed, a post-quantum public key, ID or private key where a seed is needed, or a full
    /// post-quantum public key where an ID is; a key pair without a seed asked
    /// for its seed; or a key of an unexpected role.
    IncorrectKeyType,
    /// A payload is not valid, or failed to decrypt.
    InvalidPayload,
    /// A signature does not have the expected length: 64 bytes for Ed25519, and 2,420, 3,309 or
    /// 4,627 bytes for ML-DSA-44, ML-DSA-65 or ML-DSA-87.
    InvalidSignatureLength,
    /// A curve peer key, the recipient of a seal or the sender of an open, gives an all-zero
    /// X25519 shared secret with this key: the check of RFC 7748 section 6.1, which every
    /// low-order point fails and no key made from a seed does.
    InvalidPeerKey,
    /// A post-quantum algorithm or key that is valid, given to a build of the crate without the
    /// feature it needs: `pq` for ML-DSA, `xkeys-pq` for an X-Wing curve key. That is an ML-DSA
    /// [`SigningAlgorithm`](crate::SigningAlgorithm) or the X-Wing
    /// [`CurveAlgorithm`](crate::CurveAlgorithm) passed to a key constructor, or a valid
    /// post-quantum key string, in the format of Go nkeys v0.5, passed to a function that makes a
    /// key or checks one for this build: `KeyPair::from_seed`, `KeyPair::from_public_key`,
    /// `XKey::from_seed`, `XKey::from_public_key`, `check_public_key` and the like. The
    /// module-level `from_public_key` and `decode_seed` decode every algorithm in every build and
    /// never give it. [`is_post_quantum_key`](crate::is_post_quantum_key) tells such strings
    /// apart. An input that is wrong in every build is refused for that reason instead, whatever
    /// the features.
    PostQuantumNotEnabled,
    /// The algorithm is not known, or is not one a key of this role may have, or not one the
    /// operation supports: the curve role given to a signing key pair's constructor (curve keys
    /// are `XKey`s), ML-DSA with the curve role, X25519 or X-Wing with a signing role (in a key
    /// string or given to a constructor), or an [`Algorithm`](crate::Algorithm) of the other kind
    /// converted to a [`SigningAlgorithm`](crate::SigningAlgorithm) or
    /// [`CurveAlgorithm`](crate::CurveAlgorithm).
    InvalidAlgorithm,
    /// A signing context is longer than 255 bytes, the most FIPS 204 allows.
    InvalidContext,
    /// A non-empty signing context was given to a key whose algorithm has none: Ed25519.
    ContextNotSupported,
    /// A valid public key whose ID is not the ID it was checked against.
    KeyIdMismatch,
}

/// Builds an [`Error`](crate::error::Error) of the given [`ErrorKind`](crate::error::ErrorKind)
/// variant, with a message given as a string or as `format!` arguments.
///
/// ```
/// use nats_nkeys::{err, error::ErrorKind};
///
/// let e = err!(InvalidKeyLength, "expected {} characters, got {}", 56, 57);
/// assert_eq!(e.kind(), ErrorKind::InvalidKeyLength);
/// assert_eq!(
///     e.to_string(),
///     "Invalid key length: expected 56 characters, got 57"
/// );
/// ```
#[macro_export]
macro_rules! err {
    ($variant:ident, $msg:expr) => {
        $crate::error::Error::new($crate::error::ErrorKind::$variant, Some($msg))
    };
    ($variant:ident, $fmt:expr, $($arg:tt)+) => {
        $crate::err!($variant, &format!($fmt, $($arg)+))
    };
}

impl ErrorKind {
    /// A short, fixed description of the kind.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::InvalidPrefix => "Invalid byte prefix",
            ErrorKind::InvalidKeyLength => "Invalid key length",
            ErrorKind::VerifyError => "Signature verification failure",
            ErrorKind::SignatureError => "Signature failure",
            ErrorKind::ChecksumFailure => "Checksum match failure",
            ErrorKind::CodecFailure => "Codec failure",
            ErrorKind::IncorrectKeyType => "Incorrect key type",
            ErrorKind::InvalidPayload => "Invalid payload",
            ErrorKind::InvalidSignatureLength => "Invalid signature length",
            ErrorKind::InvalidPeerKey => "Invalid peer key",
            ErrorKind::PostQuantumNotEnabled => "Post-quantum key not supported by this build",
            ErrorKind::InvalidAlgorithm => "Invalid algorithm",
            ErrorKind::InvalidContext => "Invalid signature context",
            ErrorKind::ContextNotSupported => "Signature context not supported",
            ErrorKind::KeyIdMismatch => "Public key does not match ID",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Error {
    /// Creates an error of the given kind, with an optional description.
    pub fn new(kind: ErrorKind, description: Option<&str>) -> Self {
        Error {
            kind,
            description: description.map(str::to_owned),
        }
    }

    /// The kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.description {
            Some(desc) => write!(f, "{}: {}", self.kind.as_str(), desc),
            None => f.write_str(self.kind.as_str()),
        }
    }
}

impl StdError for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_with_and_without_description() {
        assert_eq!(
            err!(InvalidKeyLength, "Testing").to_string(),
            "Invalid key length: Testing"
        );
        assert_eq!(
            err!(InvalidKeyLength, "Testing {}", 1).to_string(),
            "Invalid key length: Testing 1"
        );
        assert_eq!(
            Error::new(ErrorKind::CodecFailure, None).to_string(),
            "Codec failure"
        );
    }

    #[test]
    fn errors_are_send_sync_and_boxable() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<Error>();
        let boxed: Box<dyn StdError + Send + Sync> = Box::new(err!(VerifyError, "x"));
        assert_eq!(boxed.to_string(), "Signature verification failure: x");
    }
}
