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

//! Key strings of every algorithm: the classical one-byte key header and
//! two-byte seed header of Ed25519 and X25519 keys, and the post-quantum `<Role>PQ<Param>`
//! headers of Go nkeys v0.5, for seeds, full public keys, hash IDs and private keys.
//!
//! It reuses the base32 and CRC-16 of the codec core, `codec.rs`, which stays as it is: the
//! Ed25519 and X25519 paths of the crate still decode through the core alone. This module is not
//! part of what `scripts/check-aeneas.sh` checks; it allocates, and its inputs run to 4,156
//! characters.
//!
//! The rules are Go nkeys' (`strkey.go` of Go nkeys v0.5.1), stricter in one place: a payload
//! of the wrong length for its kind and algorithm is refused when encoding too.
//!
//! The module is compiled in every build, without `pq` too, where only its decoding is used: the
//! credentials and key-file parsers, `is_post_quantum_key`, `algorithm`, `prefix`, and the
//! refusals that name a missing feature recognize post-quantum strings in any build. The ID
//! hashing, the one part that needs a dependency (sha2), is compiled with `pq` only; of the public
//! types, `Algorithm`, `SigningAlgorithm` and `CurveAlgorithm` are exported in every build and the
//! others with `pq` only.

// Without `pq`, only the decoding has callers, so the rest is dead code there.
#![cfg_attr(not(feature = "pq"), allow(dead_code))]

use core::fmt;
use core::str::FromStr;

#[cfg(feature = "pq")]
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::codec::{self, KeyPairType};
use crate::error::Error;
use crate::{Result, err};

// ---------------------------------------------------------------------------------------------
// Algorithms and kinds

/// The algorithm of a key of any kind, signing or curve: what the decoders report.
///
/// The names are Go nkeys' (`Alg.String()`): `ed25519`, `x25519`, `ml-dsa-44`, `ml-dsa-65`,
/// `ml-dsa-87` and `xwing-ml-dsa-44`. The type is `#[non_exhaustive]`: code matching on it needs
/// a wildcard arm.
///
/// The constructors take the narrower [`SigningAlgorithm`] or [`CurveAlgorithm`]; `From` and
/// `TryFrom` convert between them and this type. Every variant exists in every build, whatever the
/// features; a constructor refuses one the build cannot make at run time, with
/// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled).
///
/// It has no default, by design: a key's algorithm is always named, as Go nkeys main's zero
/// `AlgUnknown` makes every constructor fail.
///
/// ```compile_fail
/// let _: nats_nkeys::Algorithm = Default::default();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Ed25519, the classical signing algorithm of the operator, account, user, server and
    /// cluster roles.
    Ed25519,
    /// X25519, the classical curve-key algorithm (the xkv1 sealed format).
    X25519,
    /// ML-DSA-44 (FIPS 204, NIST category 2), a post-quantum signing algorithm.
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, NIST category 3), a post-quantum signing algorithm.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, NIST category 5), a post-quantum signing algorithm.
    MlDsa87,
    /// X-Wing (MLKEM768-X25519) with an ML-DSA-44 sender key, the post-quantum curve-key
    /// algorithm (the xkv2 sealed format).
    XWingMlDsa44,
}

impl Algorithm {
    /// Go nkeys' name of the algorithm, such as `ml-dsa-44`.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ed25519",
            Algorithm::X25519 => "x25519",
            Algorithm::MlDsa44 => "ml-dsa-44",
            Algorithm::MlDsa65 => "ml-dsa-65",
            Algorithm::MlDsa87 => "ml-dsa-87",
            Algorithm::XWingMlDsa44 => "xwing-ml-dsa-44",
        }
    }

    /// Whether the algorithm is post-quantum: ML-DSA, or X-Wing with ML-DSA-44.
    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Algorithm::Ed25519 | Algorithm::X25519)
    }

    /// Whether keys of this algorithm sign and verify: Ed25519 and ML-DSA, the algorithms of
    /// [`SigningAlgorithm`]. False for the curve-key algorithms. Go nkeys' `Alg.CanVerify`.
    pub fn can_verify(self) -> bool {
        !self.is_curve()
    }

    /// Whether the algorithm is a curve-key (sealing) algorithm rather than a signing one.
    pub(crate) fn is_curve(self) -> bool {
        matches!(self, Algorithm::X25519 | Algorithm::XWingMlDsa44)
    }

    /// Whether keys of this algorithm may have the given role: X25519 and X-Wing only the curve
    /// role, the signing algorithms every other role.
    pub(crate) fn allows_role(self, role: &KeyPairType) -> bool {
        self.is_curve() == matches!(role, KeyPairType::Curve)
    }

    /// The base32 value of the parameter character of the post-quantum header: `2`, `3`, `5`
    /// or `W`.
    fn param(self) -> Option<u8> {
        match self {
            Algorithm::MlDsa44 => Some(26),
            Algorithm::MlDsa65 => Some(27),
            Algorithm::MlDsa87 => Some(29),
            Algorithm::XWingMlDsa44 => Some(22),
            Algorithm::Ed25519 | Algorithm::X25519 => None,
        }
    }

    fn from_param(param: u8) -> Option<Algorithm> {
        match param {
            26 => Some(Algorithm::MlDsa44),
            27 => Some(Algorithm::MlDsa65),
            29 => Some(Algorithm::MlDsa87),
            22 => Some(Algorithm::XWingMlDsa44),
            _ => None,
        }
    }

    /// The length of a raw public key.
    pub(crate) fn public_key_len(self) -> usize {
        match self {
            Algorithm::Ed25519 | Algorithm::X25519 => 32,
            Algorithm::MlDsa44 => MLDSA44_PUBLIC_KEY_LEN,
            Algorithm::MlDsa65 => 1952,
            Algorithm::MlDsa87 => 2592,
            Algorithm::XWingMlDsa44 => XWING_PUBLIC_KEY_LEN + MLDSA44_PUBLIC_KEY_LEN,
        }
    }

    /// The length of the digest of a post-quantum ID; `None` for the classical algorithms,
    /// whose public key is their ID.
    fn id_len(self) -> Option<usize> {
        match self {
            Algorithm::MlDsa44 | Algorithm::XWingMlDsa44 => Some(32),
            Algorithm::MlDsa65 => Some(48),
            Algorithm::MlDsa87 => Some(64),
            Algorithm::Ed25519 | Algorithm::X25519 => None,
        }
    }

    /// The length of a private-key payload: an Ed25519 seed followed by its public key, or
    /// else the 32-byte seed.
    fn private_key_len(self) -> usize {
        if self == Algorithm::Ed25519 { 64 } else { 32 }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    /// Parses Go nkeys' name of an algorithm, exactly: `ed25519`, `x25519`, `ml-dsa-44`,
    /// `ml-dsa-65`, `ml-dsa-87` or `xwing-ml-dsa-44`. Any other name is refused with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm).
    fn from_str(s: &str) -> Result<Algorithm> {
        const ALL: [Algorithm; 6] = [
            Algorithm::Ed25519,
            Algorithm::X25519,
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
            Algorithm::XWingMlDsa44,
        ];
        ALL.iter()
            .copied()
            .find(|a| a.name() == s)
            .ok_or_else(|| err!(InvalidAlgorithm, "not a known algorithm name"))
    }
}

/// The algorithm of a signing key pair, a [`KeyPair`](crate::KeyPair): what its constructors take
/// and [`KeyPair::algorithm`](crate::KeyPair::algorithm) returns. Go nkeys' `Alg` restricted to
/// the algorithms of its `SignatureAlgorithms`.
///
/// Ed25519 in every build; ML-DSA-44, ML-DSA-65 and ML-DSA-87 need the `pq` feature (on by
/// default) to make a key, and a build without it refuses them at run time with
/// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled). Every variant exists
/// in every build. The names are Go's, as [`Algorithm`]'s. The type is `#[non_exhaustive]`: code
/// matching on it needs a wildcard arm. It has no default, by design.
///
/// [`Algorithm`] converts to it with `TryFrom`, which refuses a curve-key algorithm with
/// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm), and it converts to
/// [`Algorithm`] with `From`.
///
/// ```compile_fail
/// let _: nats_nkeys::SigningAlgorithm = Default::default();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigningAlgorithm {
    /// Ed25519, the classical signing algorithm: in every build.
    Ed25519,
    /// ML-DSA-44 (FIPS 204, NIST category 2), a post-quantum signing algorithm: needs `pq`.
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, NIST category 3), a post-quantum signing algorithm: needs `pq`.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, NIST category 5), a post-quantum signing algorithm: needs `pq`.
    MlDsa87,
}

/// The algorithm of a curve key, an `XKey` (the `xkeys` feature): what its constructors take and
/// `XKey::algorithm` returns. Go nkeys' `Alg` restricted to the curve algorithms.
///
/// X25519 (the xkv1 sealed format) with `xkeys`; X-Wing with ML-DSA-44 (the xkv2 sealed format)
/// needs `xkeys-pq` to make a key, and a build without it refuses it at run time with
/// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled). Every variant exists
/// in every build. The names are Go's, as [`Algorithm`]'s. The type is `#[non_exhaustive]`: code
/// matching on it needs a wildcard arm. It has no default, by design.
///
/// [`Algorithm`] converts to it with `TryFrom`, which refuses a signing algorithm with
/// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm), and it converts to
/// [`Algorithm`] with `From`.
///
/// ```compile_fail
/// let _: nats_nkeys::CurveAlgorithm = Default::default();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CurveAlgorithm {
    /// X25519, the classical curve-key algorithm (the xkv1 sealed format).
    X25519,
    /// X-Wing (MLKEM768-X25519) with an ML-DSA-44 sender key, the post-quantum curve-key
    /// algorithm (the xkv2 sealed format): needs `xkeys-pq`.
    XWingMlDsa44,
}

impl SigningAlgorithm {
    /// Go nkeys' name of the algorithm, such as `ml-dsa-44`.
    pub fn name(self) -> &'static str {
        Algorithm::from(self).name()
    }

    /// Whether the algorithm is post-quantum: ML-DSA.
    pub fn is_post_quantum(self) -> bool {
        Algorithm::from(self).is_post_quantum()
    }
}

impl CurveAlgorithm {
    /// Go nkeys' name of the algorithm, such as `xwing-ml-dsa-44`.
    pub fn name(self) -> &'static str {
        Algorithm::from(self).name()
    }

    /// Whether the algorithm is post-quantum: X-Wing with ML-DSA-44.
    pub fn is_post_quantum(self) -> bool {
        Algorithm::from(self).is_post_quantum()
    }
}

impl From<SigningAlgorithm> for Algorithm {
    fn from(alg: SigningAlgorithm) -> Algorithm {
        match alg {
            SigningAlgorithm::Ed25519 => Algorithm::Ed25519,
            SigningAlgorithm::MlDsa44 => Algorithm::MlDsa44,
            SigningAlgorithm::MlDsa65 => Algorithm::MlDsa65,
            SigningAlgorithm::MlDsa87 => Algorithm::MlDsa87,
        }
    }
}

impl From<CurveAlgorithm> for Algorithm {
    fn from(alg: CurveAlgorithm) -> Algorithm {
        match alg {
            CurveAlgorithm::X25519 => Algorithm::X25519,
            CurveAlgorithm::XWingMlDsa44 => Algorithm::XWingMlDsa44,
        }
    }
}

impl TryFrom<Algorithm> for SigningAlgorithm {
    type Error = Error;

    /// The signing algorithm `alg` is. A curve-key algorithm, X25519 or X-Wing, is refused with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm), as Go's constructors refuse
    /// it for a signing role with `ErrInvalidAlgorithm`.
    fn try_from(alg: Algorithm) -> Result<SigningAlgorithm> {
        match alg {
            Algorithm::Ed25519 => Ok(SigningAlgorithm::Ed25519),
            Algorithm::MlDsa44 => Ok(SigningAlgorithm::MlDsa44),
            Algorithm::MlDsa65 => Ok(SigningAlgorithm::MlDsa65),
            Algorithm::MlDsa87 => Ok(SigningAlgorithm::MlDsa87),
            Algorithm::X25519 | Algorithm::XWingMlDsa44 => Err(err!(
                InvalidAlgorithm,
                "{} is a curve-key algorithm, not a signing one; curve keys are XKeys",
                alg
            )),
        }
    }
}

impl TryFrom<Algorithm> for CurveAlgorithm {
    type Error = Error;

    /// The curve-key algorithm `alg` is. A signing algorithm, Ed25519 or ML-DSA, is refused with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm), as Go's constructors refuse
    /// it for the curve role with `ErrInvalidAlgorithm`.
    fn try_from(alg: Algorithm) -> Result<CurveAlgorithm> {
        match alg {
            Algorithm::X25519 => Ok(CurveAlgorithm::X25519),
            Algorithm::XWingMlDsa44 => Ok(CurveAlgorithm::XWingMlDsa44),
            Algorithm::Ed25519 | Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                Err(err!(
                    InvalidAlgorithm,
                    "{} is a signing algorithm, not a curve-key one; signing keys are KeyPairs",
                    alg
                ))
            }
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for CurveAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SigningAlgorithm {
    type Err = Error;

    /// Parses Go nkeys' name of a signing algorithm, exactly: `ed25519`, `ml-dsa-44`, `ml-dsa-65`
    /// or `ml-dsa-87`. Any other name, a curve-key algorithm's included, is refused with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm).
    fn from_str(s: &str) -> Result<SigningAlgorithm> {
        Algorithm::from_str(s)?.try_into()
    }
}

impl FromStr for CurveAlgorithm {
    type Err = Error;

    /// Parses Go nkeys' name of a curve-key algorithm, exactly: `x25519` or `xwing-ml-dsa-44`. Any
    /// other name, a signing algorithm's included, is refused with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm).
    fn from_str(s: &str) -> Result<CurveAlgorithm> {
        Algorithm::from_str(s)?.try_into()
    }
}

/// What an encoded key holds.
///
/// The type is `#[non_exhaustive]`: code matching on it needs a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// A seed, from which the key pair is derived: `S` and the role letter.
    Seed,
    /// A full public key.
    PublicKey,
    /// The hash ID of a post-quantum public key. An Ed25519 or X25519 public key is its own
    /// ID and decodes as [`PublicKey`](KeyKind::PublicKey).
    Id,
    /// A private key, `P…`, which carries no role.
    PrivateKey,
}

impl KeyKind {
    /// Go nkeys' name of the kind: `seed`, `public`, `id` or `private`.
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::Seed => "seed",
            KeyKind::PublicKey => "public",
            KeyKind::Id => "id",
            KeyKind::PrivateKey => "private",
        }
    }
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ---------------------------------------------------------------------------------------------
// Sizes

/// The length of an ML-DSA-44 public key.
pub(crate) const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
/// The length of an X-Wing public key: ML-KEM-768 (1,184 bytes) then X25519 (32).
pub(crate) const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// The length of the ML-KEM-768 encapsulation key at the start of an X-Wing public key.
const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
/// The length of every seed.
pub(crate) const SEED_LEN: usize = 32;

/// The longest valid key string: an ML-DSA-87 public key. Longer input is refused before it is
/// decoded.
pub(crate) const MAX_ENCODED_LEN: usize = 4156;

/// The length of the encoding of `raw` bytes, header and CRC included.
const fn encoded_len(raw: usize) -> usize {
    (raw * 8).div_ceil(5)
}

/// Whether `s` has the length of a post-quantum seed string, 61, and spells `PQ` after `S` and
/// the role letter. The crate's other paths take every other string as they always have, so a
/// mistyped classical seed keeps its classical error.
pub(crate) fn looks_like_pq_seed(s: &str) -> bool {
    s.len() == encoded_len(4 + SEED_LEN + 2) && s.as_bytes().get(2..4) == Some(b"PQ")
}

/// Whether `s` has the length of a post-quantum public key or ID string and spells `PQ` after
/// the role letter.
pub(crate) fn looks_like_pq_public_key_or_id(s: &str) -> bool {
    is_pq_public_or_id_len(s.len()) && s.as_bytes().get(1..3) == Some(b"PQ")
}

/// Whether `n` is the length of a post-quantum public key or ID string: 2,108, 3,132, 4,156
/// and 4,053 for the public keys of ML-DSA-44, ML-DSA-65, ML-DSA-87 and X-Wing, and 60, 85 and
/// 111 for the IDs. A post-quantum private key is 60 characters too.
fn is_pq_public_or_id_len(n: usize) -> bool {
    [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::XWingMlDsa44,
    ]
    .iter()
    .any(|a| {
        n == encoded_len(3 + a.public_key_len() + 2)
            || a.id_len().is_some_and(|d| n == encoded_len(3 + d + 2))
    })
}

// Header geometry: the base32 values of `S`, `P` and `Q`, and the bits of the post-quantum
// headers (Go's pqLeadLow3, pqByte1Val, pqIDBit and pqSeedB1Low).
const PQ_LEAD_LOW3: u8 = 0x03;
const PQ_BYTE1_MASK: u8 = 0xFE;
const PQ_BYTE1_VAL: u8 = 0xE0;
const PQ_ID_BIT: u8 = 0x08;
const PQ_SEED_B1_LOW: u8 = 0x1F;

// ---------------------------------------------------------------------------------------------
// Errors

/// Why a key string, or a request to encode one, was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqError {
    /// Too long, a payload of the wrong length for its kind and algorithm, or a decoded body
    /// too short to hold a header.
    Length,
    /// Not canonical base32: a character outside `A-Z2-7`, a final group that cannot hold a
    /// byte, or non-zero unused bits.
    Encoding,
    /// The CRC does not match.
    Checksum,
    /// The header is not one the format defines: an unknown role or parameter, reserved bits
    /// set, or an ID-flagged private key.
    Header,
    /// The role and the algorithm do not go together.
    RoleAlg,
}

impl PqError {
    /// The crate's error, built from the reason alone, so it cannot echo the input.
    pub(crate) fn to_error(self) -> Error {
        match self {
            PqError::Length => err!(
                InvalidKeyLength,
                "not a valid length for an nkey of this kind and algorithm"
            ),
            PqError::Encoding => err!(CodecFailure, "not a canonical nkey encoding"),
            PqError::Checksum => err!(ChecksumFailure, "checksum mismatch"),
            PqError::Header => err!(InvalidPrefix, "not a known nkey header"),
            PqError::RoleAlg => err!(
                InvalidAlgorithm,
                "the algorithm is not one keys of this role may have"
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Decoding

/// A decoded key string of any kind and algorithm: what [`decode_key`](crate::decode_key)
/// returns.
///
/// The payload is wiped when dropped, since it may be a seed or a private key. `Debug` shows the
/// kind, role and algorithm, not the payload.
pub struct DecodedKey {
    pub(crate) kind: KeyKind,
    /// `None` for a private key.
    pub(crate) role: Option<KeyPairType>,
    pub(crate) alg: Algorithm,
    pub(crate) payload: Zeroizing<Vec<u8>>,
}

impl DecodedKey {
    /// What the string holds: a seed, a full public key, a post-quantum ID or a private key.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The role, or `None` for a private key, which carries none.
    pub fn role(&self) -> Option<KeyPairType> {
        self.role.clone()
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The payload: the 32-byte seed; the raw public key; the digest of a post-quantum ID (32,
    /// 48 or 64 bytes); or the private key (an Ed25519 seed followed by its public key, else
    /// the 32-byte seed). It is secret for a seed and a private key.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Whether the string can be used as a key ID: a post-quantum ID, or an Ed25519 or X25519
    /// public key, which is its own ID. Go nkeys' `Info.IsID`.
    pub fn is_id(&self) -> bool {
        match self.kind {
            KeyKind::Id => true,
            KeyKind::PublicKey => !self.alg.is_post_quantum(),
            _ => false,
        }
    }
}

impl fmt::Debug for DecodedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedKey")
            .field("kind", &self.kind)
            .field("role", &self.role)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// Decodes any key string, strictly: canonical base32 (no whitespace, upper case only, zero
/// unused bits), a matching CRC, a header the format defines, a role and algorithm that go
/// together, and a payload of the right length for the kind and algorithm. The key material
/// itself is not checked.
pub(crate) fn decode(input: &[u8]) -> core::result::Result<DecodedKey, PqError> {
    let body = decode_body(input)?;
    let header = parse_header(&body)?;
    if expected_len(header.kind, header.alg) != Some(header.payload.len()) {
        return Err(PqError::Length);
    }
    Ok(DecodedKey {
        kind: header.kind,
        role: header.role,
        alg: header.alg,
        payload: Zeroizing::new(header.payload.to_vec()),
    })
}

/// The noun of a kind of key string, as the crate's refusals spell it: the one table of them.
pub(crate) fn kind_noun(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Seed => "seed",
        KeyKind::PublicKey => "public key",
        KeyKind::Id => "key ID",
        KeyKind::PrivateKey => "private key",
    }
}

/// The refusal, with `IncorrectKeyType`, of a decoded key string of another kind than the one
/// wanted, such as "expected a public key, got a post-quantum key ID, which names a key but cannot
/// verify". Every such refusal in the crate is built here, so each case has one message.
pub(crate) fn wrong_kind(want: KeyKind, got: &DecodedKey) -> Error {
    err!(
        IncorrectKeyType,
        "expected a {}, got a {}{}{}",
        kind_noun(want),
        if got.alg.is_post_quantum() {
            "post-quantum "
        } else {
            ""
        },
        kind_noun(got.kind),
        if got.kind == KeyKind::Id && want == KeyKind::PublicKey {
            ", which names a key but cannot verify"
        } else {
            ""
        }
    )
}

/// Decodes a canonical key string (nothing trimmed) with [`decode`] and requires the given kind,
/// else [`wrong_kind`].
pub(crate) fn decode_kind(source: &str, want: KeyKind) -> Result<DecodedKey> {
    let decoded = decode(source.as_bytes()).map_err(|e| e.to_error())?;
    if decoded.kind == want {
        Ok(decoded)
    } else {
        Err(wrong_kind(want, &decoded))
    }
}

/// The prefix byte and algorithm of any key string, as Go nkeys' `Prefix` and `Algorithm` give
/// them: the role's prefix byte for a public key or ID, [`codec::PREFIX_BYTE_SEED`] for a seed
/// and [`codec::PREFIX_BYTE_PRIVATE`] for a private key. `None` where Go gives
/// `PrefixByteUnknown` and `AlgUnknown`.
///
/// The checks are [`decode`]'s but one, as in Go's `decode`, `decodeHeader` and
/// `decodeSeedRaw`: only a seed's payload length is checked, so a public key, ID or private key
/// with a payload of any length still gives its prefix and algorithm.
pub(crate) fn classify(input: &[u8]) -> Option<(u8, Algorithm)> {
    let body = decode_body(input).ok()?;
    let header = parse_header(&body).ok()?;
    let prefix = match (header.kind, &header.role) {
        (KeyKind::Seed, _) if header.payload.len() != SEED_LEN => return None,
        (KeyKind::Seed, _) => codec::PREFIX_BYTE_SEED,
        (KeyKind::PrivateKey, _) => codec::PREFIX_BYTE_PRIVATE,
        (_, Some(role)) => codec::prefix_byte(role),
        (_, None) => return None,
    };
    Some((prefix, header.alg))
}

/// Go nkeys' `decode`: canonical base32 of at most 4,156 characters, at least four decoded
/// bytes, and a matching CRC. Returns the decoded body without its CRC.
fn decode_body(input: &[u8]) -> core::result::Result<Zeroizing<Vec<u8>>, PqError> {
    if input.is_empty() || input.len() > MAX_ENCODED_LEN {
        return Err(PqError::Length);
    }
    let mut raw = Zeroizing::new(vec![0u8; input.len() * 5 / 8]);
    codec::b32_decode(input, &mut raw).map_err(|e| match e {
        codec::CodecError::Length => PqError::Length,
        _ => PqError::Encoding,
    })?;
    if raw.len() < 4 {
        return Err(PqError::Length);
    }
    let n = raw.len() - 2;
    let stored = u16::from(raw[n]) | (u16::from(raw[n + 1]) << 8);
    if codec::crc16(&raw[..n]) != stored {
        return Err(PqError::Checksum);
    }
    raw.truncate(n);
    Ok(raw)
}

/// The header of a decoded key string, and the payload after it, whatever its length.
struct Header<'a> {
    kind: KeyKind,
    /// `None` for a private key.
    role: Option<KeyPairType>,
    alg: Algorithm,
    payload: &'a [u8],
}

/// Parses the header of the body of a decoded string, CRC removed: the kind, role and
/// algorithm, which must go together. The payload length is not checked.
fn parse_header(body: &[u8]) -> core::result::Result<Header<'_>, PqError> {
    // The decoded body of a string decode accepts is at least two bytes.
    let (b0, b1) = (body[0], body[1]);
    if b0 & 0xF8 == codec::PREFIX_BYTE_SEED {
        let role_byte = ((b0 & 0x07) << 5) | ((b1 & 0xC0) >> 3);
        let role = codec::role_of_prefix_byte(role_byte).ok_or(PqError::Header)?;
        return match b1 & 0x3F {
            0 => {
                let alg = classical_alg(&role);
                header(KeyKind::Seed, Some(role), alg, &body[2..])
            }
            PQ_SEED_B1_LOW => {
                if body.len() < 4 || body[2] & 0xF0 != 0 || body[3] & 0x7F != 0 {
                    return Err(PqError::Header);
                }
                let param = ((body[2] & 0x0F) << 1) | (body[3] >> 7);
                let alg = Algorithm::from_param(param).ok_or(PqError::Header)?;
                header(KeyKind::Seed, Some(role), alg, &body[4..])
            }
            _ => Err(PqError::Header),
        };
    }

    let prefix = b0 & 0xF8;
    let private = prefix == codec::PREFIX_BYTE_PRIVATE;
    let role = if private {
        None
    } else {
        Some(codec::role_of_prefix_byte(prefix).ok_or(PqError::Header)?)
    };
    match b0 & 0x07 {
        0 => {
            let payload = &body[1..];
            match role {
                // Go reads a 32-byte private key as X25519 and any other as Ed25519.
                None => {
                    let alg = if payload.len() == 32 {
                        Algorithm::X25519
                    } else {
                        Algorithm::Ed25519
                    };
                    header(KeyKind::PrivateKey, None, alg, payload)
                }
                Some(role) => {
                    let alg = classical_alg(&role);
                    header(KeyKind::PublicKey, Some(role), alg, payload)
                }
            }
        }
        PQ_LEAD_LOW3 => {
            if body.len() < 3 || b1 & PQ_BYTE1_MASK != PQ_BYTE1_VAL || body[2] & 0x07 != 0 {
                return Err(PqError::Header);
            }
            let param = ((b1 & 0x01) << 4) | (body[2] >> 4);
            let alg = Algorithm::from_param(param).ok_or(PqError::Header)?;
            let is_id = body[2] & PQ_ID_BIT != 0;
            let kind = match (&role, is_id) {
                (None, true) => return Err(PqError::Header),
                (None, false) => KeyKind::PrivateKey,
                (Some(_), true) => KeyKind::Id,
                (Some(_), false) => KeyKind::PublicKey,
            };
            header(kind, role, alg, &body[3..])
        }
        _ => Err(PqError::Header),
    }
}

/// The classical algorithm of a role: X25519 for the curve role, Ed25519 for the others.
fn classical_alg(role: &KeyPairType) -> Algorithm {
    if matches!(role, KeyPairType::Curve) {
        Algorithm::X25519
    } else {
        Algorithm::Ed25519
    }
}

fn expected_len(kind: KeyKind, alg: Algorithm) -> Option<usize> {
    match kind {
        KeyKind::Seed => Some(SEED_LEN),
        KeyKind::PublicKey => Some(alg.public_key_len()),
        KeyKind::Id => alg.id_len(),
        KeyKind::PrivateKey => Some(alg.private_key_len()),
    }
}

/// A parsed header, once its role and algorithm are found to go together.
fn header(
    kind: KeyKind,
    role: Option<KeyPairType>,
    alg: Algorithm,
    payload: &[u8],
) -> core::result::Result<Header<'_>, PqError> {
    if let Some(role) = &role
        && !alg.allows_role(role)
    {
        return Err(PqError::RoleAlg);
    }
    Ok(Header {
        kind,
        role,
        alg,
        payload,
    })
}

// ---------------------------------------------------------------------------------------------
// Encoding

/// The header of a public key (`is_id` false), an ID (`is_id` true) or, with `prefix` the
/// private-key prefix byte, a private key.
fn key_header(prefix: u8, alg: Algorithm, is_id: bool) -> ([u8; 3], usize) {
    match alg.param() {
        None => ([prefix, 0, 0], 1),
        Some(param) => {
            let b0 = prefix | PQ_LEAD_LOW3;
            let b1 = PQ_BYTE1_VAL | ((param >> 4) & 0x01);
            let b2 = ((param & 0x0F) << 4) | if is_id { PQ_ID_BIT } else { 0 };
            ([b0, b1, b2], 3)
        }
    }
}

/// The header of a seed of the given role.
fn seed_header(role: &KeyPairType, alg: Algorithm) -> ([u8; 4], usize) {
    let p = codec::prefix_byte(role);
    let b0 = codec::PREFIX_BYTE_SEED | (p >> 5);
    match alg.param() {
        None => ([b0, (p & 31) << 3, 0, 0], 2),
        Some(param) => {
            let b1 = ((p & 0x18) << 3) | PQ_SEED_B1_LOW;
            let b2 = (param >> 1) & 0x0F;
            let b3 = (param & 0x01) << 7;
            ([b0, b1, b2, b3], 4)
        }
    }
}

/// Base32 of `header || payload || CRC`, as ASCII bytes in a buffer wiped when dropped.
fn frame(header: &[u8], payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(header.len() + payload.len() + 2));
    raw.extend_from_slice(header);
    raw.extend_from_slice(payload);
    let crc = codec::crc16(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    let mut out = Zeroizing::new(vec![0u8; (raw.len() * 8).div_ceil(5)]);
    codec::b32_encode(&raw, &mut out);
    out
}

fn check(
    kind: KeyKind,
    role: Option<&KeyPairType>,
    alg: Algorithm,
    payload: &[u8],
) -> core::result::Result<(), PqError> {
    if let Some(role) = role
        && !alg.allows_role(role)
    {
        return Err(PqError::RoleAlg);
    }
    match expected_len(kind, alg) {
        Some(n) if n == payload.len() => Ok(()),
        _ => Err(PqError::Length),
    }
}

/// Encodes a seed. The output holds the seed; it is wiped when dropped.
pub(crate) fn encode_seed(
    role: &KeyPairType,
    alg: Algorithm,
    seed: &[u8],
) -> core::result::Result<Zeroizing<Vec<u8>>, PqError> {
    check(KeyKind::Seed, Some(role), alg, seed)?;
    let (header, n) = seed_header(role, alg);
    Ok(frame(&header[..n], seed))
}

/// Encodes a full public key.
pub(crate) fn encode_public_key(
    role: &KeyPairType,
    alg: Algorithm,
    key: &[u8],
) -> core::result::Result<String, PqError> {
    check(KeyKind::PublicKey, Some(role), alg, key)?;
    let (header, n) = key_header(codec::prefix_byte(role), alg, false);
    Ok(ascii(&frame(&header[..n], key)))
}

/// Encodes the ID of a post-quantum public key from its digest.
#[cfg(feature = "pq")]
fn encode_id(
    role: &KeyPairType,
    alg: Algorithm,
    digest: &[u8],
) -> core::result::Result<String, PqError> {
    check(KeyKind::Id, Some(role), alg, digest)?;
    let (header, n) = key_header(codec::prefix_byte(role), alg, true);
    Ok(ascii(&frame(&header[..n], digest)))
}

/// Encodes a private key. The output holds the key; it is wiped when dropped.
#[cfg_attr(not(feature = "xkeys-pq"), allow(dead_code))]
pub(crate) fn encode_private_key(
    alg: Algorithm,
    payload: &[u8],
) -> core::result::Result<Zeroizing<Vec<u8>>, PqError> {
    check(KeyKind::PrivateKey, None, alg, payload)?;
    let (header, n) = key_header(codec::PREFIX_BYTE_PRIVATE, alg, false);
    Ok(frame(&header[..n], payload))
}

/// The digest of a post-quantum ID: the hash of the public-key header (ID bit clear) and the raw
/// public key, with SHA-256 for ML-DSA-44 and X-Wing, SHA-384 for ML-DSA-65 and SHA-512 for
/// ML-DSA-87. `None` for a classical algorithm.
#[cfg(feature = "pq")]
pub(crate) fn id_digest(role: &KeyPairType, alg: Algorithm, raw_public: &[u8]) -> Option<Vec<u8>> {
    let (header, n) = key_header(codec::prefix_byte(role), alg, false);
    let header = &header[..n];
    match alg {
        Algorithm::MlDsa44 | Algorithm::XWingMlDsa44 => Some(
            Sha256::new()
                .chain_update(header)
                .chain_update(raw_public)
                .finalize()
                .to_vec(),
        ),
        Algorithm::MlDsa65 => Some(
            Sha384::new()
                .chain_update(header)
                .chain_update(raw_public)
                .finalize()
                .to_vec(),
        ),
        Algorithm::MlDsa87 => Some(
            Sha512::new()
                .chain_update(header)
                .chain_update(raw_public)
                .finalize()
                .to_vec(),
        ),
        Algorithm::Ed25519 | Algorithm::X25519 => None,
    }
}

/// The ID string of a public key whose role, algorithm and length are already valid: the public
/// key itself for a classical algorithm, else the hash ID.
#[cfg(feature = "pq")]
pub(crate) fn id_of(role: &KeyPairType, alg: Algorithm, raw_public: &[u8]) -> String {
    let encoded = match id_digest(role, alg, raw_public) {
        None => encode_public_key(role, alg, raw_public),
        Some(digest) => encode_id(role, alg, &digest),
    };
    encoded.expect("the caller passes a valid role, algorithm and public key length")
}

fn ascii(bytes: &[u8]) -> String {
    // The base32 encoder writes only `A-Z2-7`.
    bytes.iter().map(|&b| char::from(b)).collect()
}

// ---------------------------------------------------------------------------------------------
// Key material

/// Whether the X-Wing part of an X-Wing public key, its first 1,216 bytes, is one Go's
/// crypto/hpke `MLKEM768X25519().NewPublicKey` accepts: the ML-KEM-768 encapsulation key passes
/// the modulus check of FIPS 203 section 7.2 (every 12-bit coefficient below q = 3329). The
/// X25519 part may be any 32 bytes, as crypto/ecdh's X25519 `NewPublicKey` takes any.
pub(crate) fn xwing_public_key_is_valid(xwing: &[u8]) -> bool {
    if xwing.len() != XWING_PUBLIC_KEY_LEN {
        return false;
    }
    // ByteEncode12 of 3 polynomials of 256 coefficients, then the 32-byte seed rho.
    let t = &xwing[..MLKEM768_PUBLIC_KEY_LEN - 32];
    t.as_chunks::<3>().0.iter().all(|c| {
        let c0 = u16::from(c[0]) | (u16::from(c[1] & 0x0F) << 8);
        let c1 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
        c0 < 3329 && c1 < 3329
    })
}

/// Whether the key material of a decoded post-quantum public key parses as Go nkeys'
/// `FromPublicKey` parses it. Every ML-DSA public key of the right length does (FIPS 204's
/// `pkDecode` has no invalid input); an X-Wing curve key needs a valid X-Wing part.
pub(crate) fn pq_public_key_is_valid(alg: Algorithm, key: &[u8]) -> bool {
    match alg {
        Algorithm::XWingMlDsa44 => xwing_public_key_is_valid(&key[..XWING_PUBLIC_KEY_LEN]),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_spell_role_pq_param() {
        let seed = [0u8; 32];
        for (role, alg, start) in [
            (KeyPairType::User, Algorithm::MlDsa44, "SUPQ2"),
            (KeyPairType::Account, Algorithm::MlDsa65, "SAPQ3"),
            (KeyPairType::Operator, Algorithm::MlDsa87, "SOPQ5"),
            (KeyPairType::Server, Algorithm::MlDsa44, "SNPQ2"),
            (KeyPairType::Cluster, Algorithm::MlDsa44, "SCPQ2"),
            (KeyPairType::Curve, Algorithm::XWingMlDsa44, "SXPQW"),
            (KeyPairType::User, Algorithm::Ed25519, "SUA"),
            (KeyPairType::Curve, Algorithm::X25519, "SXA"),
        ] {
            let s = encode_seed(&role, alg, &seed).unwrap();
            assert!(s.starts_with(start.as_bytes()), "{alg}");
            let d = decode(&s).unwrap();
            assert_eq!(d.kind, KeyKind::Seed);
            assert_eq!(d.role, Some(role));
            assert_eq!(d.alg, alg);
            assert_eq!(&d.payload[..], &seed);
        }
    }

    #[test]
    fn every_payload_length_is_checked_both_ways() {
        for alg in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
            let n = alg.public_key_len();
            for len in [0, n - 1, n + 1] {
                let key = vec![0u8; len];
                assert_eq!(
                    encode_public_key(&KeyPairType::User, alg, &key).unwrap_err(),
                    PqError::Length
                );
            }
            // A body one byte short decodes to a length error, not a panic.
            let (header, h) = key_header(codec::prefix_byte(&KeyPairType::User), alg, false);
            let short = frame(&header[..h], &vec![0u8; n - 1]);
            assert_eq!(decode(&short).err(), Some(PqError::Length));
        }
    }

    #[test]
    fn role_and_algorithm_must_go_together() {
        assert_eq!(
            encode_seed(&KeyPairType::Curve, Algorithm::MlDsa44, &[0; 32]).unwrap_err(),
            PqError::RoleAlg
        );
        assert_eq!(
            encode_seed(&KeyPairType::User, Algorithm::XWingMlDsa44, &[0; 32]).unwrap_err(),
            PqError::RoleAlg
        );
        // A user header with the X-Wing parameter, framed by hand.
        let (header, h) = key_header(
            codec::prefix_byte(&KeyPairType::User),
            Algorithm::XWingMlDsa44,
            true,
        );
        let s = frame(&header[..h], &[0u8; 32]);
        assert_eq!(decode(&s).err(), Some(PqError::RoleAlg));
    }

    #[test]
    fn an_id_flagged_private_key_is_a_header_error() {
        let (header, h) = key_header(codec::PREFIX_BYTE_PRIVATE, Algorithm::MlDsa44, true);
        let s = frame(&header[..h], &[0u8; 32]);
        assert_eq!(decode(&s).err(), Some(PqError::Header));
    }

    #[test]
    fn overlong_and_empty_input_is_refused_first() {
        assert_eq!(decode(b"").err(), Some(PqError::Length));
        let long = vec![b'A'; MAX_ENCODED_LEN + 1];
        assert_eq!(decode(&long).err(), Some(PqError::Length));
    }

    #[test]
    fn mlkem_modulus_check() {
        let mut key = vec![0u8; XWING_PUBLIC_KEY_LEN];
        assert!(xwing_public_key_is_valid(&key));
        // The rho seed and the X25519 part are not coefficients.
        key[MLKEM768_PUBLIC_KEY_LEN - 32..].fill(0xFF);
        assert!(xwing_public_key_is_valid(&key));
        // 3328 = 0xD00 is the largest coefficient, in either half of a 3-byte group.
        key[0] = 0x00;
        key[1] = 0x0D;
        assert!(xwing_public_key_is_valid(&key));
        key[0] = 0x01;
        assert!(!xwing_public_key_is_valid(&key));
        key[0] = 0;
        key[1] = 0;
        // The second coefficient of the last group, bytes 1,149 to 1,151: 3329 = 0xD01, then
        // 3328.
        key[1150] = 0x10;
        key[1151] = 0xD0;
        assert!(!xwing_public_key_is_valid(&key));
        key[1150] = 0x00;
        assert!(xwing_public_key_is_valid(&key));
        assert!(!xwing_public_key_is_valid(&key[1..]));
    }
}
