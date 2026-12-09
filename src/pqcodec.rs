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

//! Key strings of the post-quantum formats of Go nkeys v0.5 (nats-io/nkeys#101), recognised
//! in every build: the `<Role>PQ<Param>` headers of ML-DSA and X-Wing seeds, full public keys,
//! hash IDs and private keys, and the classical one-byte key and two-byte seed headers they
//! share a format with.
//!
//! This version of the crate uses no post-quantum key. It decodes their strings only to tell them
//! apart: so that a credentials file never hands out a post-quantum seed as its JWT, a key file's
//! post-quantum key is found, and the constructors refuse a valid one with
//! `ErrorKind::PostQuantumNotEnabled`, which names the reason, rather than as a malformed key.
//!
//! It reuses the base32 and CRC-16 of the codec core, `codec.rs`, which stays as it is. This
//! module is not part of what `scripts/check-aeneas.sh` checks; it allocates, and its inputs run
//! to 4,156 characters. The rules are Go nkeys' (`strkey.go` of nats-io/nkeys#101).

use zeroize::Zeroizing;

use crate::codec::{self, KeyPairType};
use crate::err;
use crate::error::Error;

// ---------------------------------------------------------------------------------------------
// Algorithms and kinds

/// The algorithm of a key.
///
/// The names are Go nkeys' (`Alg.String()`): `ed25519`, `x25519`, `ml-dsa-44`, `ml-dsa-65`,
/// `ml-dsa-87` and `xwing-ml-dsa-44`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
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
    pub(crate) fn name(self) -> &'static str {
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
    pub(crate) fn is_post_quantum(self) -> bool {
        !matches!(self, Algorithm::Ed25519 | Algorithm::X25519)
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
    #[cfg(test)]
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

/// What an encoded key holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyKind {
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

/// A decoded key string. The payload is wiped when dropped, since it may be a seed or a private
/// key.
pub(crate) struct DecodedKey {
    pub(crate) kind: KeyKind,
    /// `None` for a private key.
    pub(crate) role: Option<KeyPairType>,
    pub(crate) alg: Algorithm,
    pub(crate) payload: Zeroizing<Vec<u8>>,
}

/// Decodes any key string, strictly: canonical base32 (no whitespace, upper case only, zero
/// unused bits), a matching CRC, a header the format defines, a role and algorithm that go
/// together, and a payload of the right length for the kind and algorithm. The key material
/// itself is not checked.
pub(crate) fn decode(input: &[u8]) -> core::result::Result<DecodedKey, PqError> {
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
    parse_body(&raw[..n])
}

/// Parses the body of a decoded string, CRC removed.
fn parse_body(body: &[u8]) -> core::result::Result<DecodedKey, PqError> {
    // The decoded body of a string decode accepts is at least two bytes.
    let (b0, b1) = (body[0], body[1]);
    if b0 & 0xF8 == codec::PREFIX_BYTE_SEED {
        let role_byte = ((b0 & 0x07) << 5) | ((b1 & 0xC0) >> 3);
        let role = codec::role_of_prefix_byte(role_byte).ok_or(PqError::Header)?;
        return match b1 & 0x3F {
            0 => {
                let alg = classical_alg(&role);
                finish(KeyKind::Seed, Some(role), alg, &body[2..])
            }
            PQ_SEED_B1_LOW => {
                if body.len() < 4 || body[2] & 0xF0 != 0 || body[3] & 0x7F != 0 {
                    return Err(PqError::Header);
                }
                let param = ((body[2] & 0x0F) << 1) | (body[3] >> 7);
                let alg = Algorithm::from_param(param).ok_or(PqError::Header)?;
                finish(KeyKind::Seed, Some(role), alg, &body[4..])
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
                    finish(KeyKind::PrivateKey, None, alg, payload)
                }
                Some(role) => {
                    let alg = classical_alg(&role);
                    finish(KeyKind::PublicKey, Some(role), alg, payload)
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
            finish(kind, role, alg, &body[3..])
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

fn finish(
    kind: KeyKind,
    role: Option<KeyPairType>,
    alg: Algorithm,
    payload: &[u8],
) -> core::result::Result<DecodedKey, PqError> {
    if let Some(role) = &role {
        if !alg.allows_role(role) {
            return Err(PqError::RoleAlg);
        }
    }
    if expected_len(kind, alg) != Some(payload.len()) {
        return Err(PqError::Length);
    }
    Ok(DecodedKey {
        kind,
        role,
        alg,
        payload: Zeroizing::new(payload.to_vec()),
    })
}

// ---------------------------------------------------------------------------------------------
// Encoding, for the tests

/// The header of a public key (`is_id` false), an ID (`is_id` true) or, with `prefix` the
/// private-key prefix byte, a private key.
#[cfg(test)]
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
#[cfg(test)]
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
#[cfg(test)]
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
    t.chunks_exact(3).all(|c| {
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
            let (header, h) = seed_header(&role, alg);
            let s = frame(&header[..h], &seed);
            assert!(s.starts_with(start.as_bytes()), "{alg:?}");
            let d = decode(&s).unwrap();
            assert_eq!(d.kind, KeyKind::Seed);
            assert_eq!(d.role, Some(role));
            assert_eq!(d.alg, alg);
            assert_eq!(&d.payload[..], &seed);
        }
    }

    #[test]
    fn a_short_payload_is_a_length_error() {
        for alg in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
            let n = alg.public_key_len();
            // A body one byte short decodes to a length error, not a panic.
            let (header, h) = key_header(codec::prefix_byte(&KeyPairType::User), alg, false);
            let short = frame(&header[..h], &vec![0u8; n - 1]);
            assert_eq!(decode(&short).err(), Some(PqError::Length));
        }
    }

    #[test]
    fn role_and_algorithm_must_go_together() {
        // A curve seed with an ML-DSA parameter, framed by hand.
        let (header, h) = seed_header(&KeyPairType::Curve, Algorithm::MlDsa44);
        let s = frame(&header[..h], &[0u8; 32]);
        assert_eq!(decode(&s).err(), Some(PqError::RoleAlg));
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
