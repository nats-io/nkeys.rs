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

//! The codec core: base32, CRC-16, the prefix and role rules of the nkeys format, and the role
//! checks of the Ed25519 key pair.
//!
//! This file is kept in the subset of Rust that Charon and Aeneas translate to Lean, so that
//! proofs about it as it ships are possible; this repository publishes no proofs. Two things are
//! enforced:
//!
//! - it depends on `core` alone: no `std`, no `alloc`, no other module of this crate and no
//!   other crate. `fv/lib.rs` compiles it on its own under `#![no_std]` with no dependencies,
//!   so anything else fails to build there;
//! - Charon and Aeneas translate it with no error, and the generated Lean has no `sorry` and
//!   no `axiom`. `scripts/check-aeneas.sh` checks this, and CI runs it.
//!
//! The rest are conventions kept so that proofs about the file stay practical, which nothing
//! enforces: the toolchain the check
//! pins also translates a `for` loop and a `return` inside a loop, but they make the proofs
//! harder.
//!
//! - loops are `while` loops, with no `return` or `?` inside a loop and no `for`;
//! - no `unsafe` (the crate forbids it), no `u8 as char` (which the check refuses today), no
//!   `String`, no heap, no trait objects, no generics;
//! - secret bytes are written only into buffers the caller owns and wipes; the core keeps no
//!   secret of its own beyond its local scalars;
//! - every array index is guarded or provably in bounds, so no function panics on any input.
//!
//! Every rule here is a rule of the nkeys format: a string is accepted only if it is the one
//! canonical encoding of what it decodes to.

/// The prefix byte of an encoded seed. Base32-encodes to `S`.
pub const PREFIX_BYTE_SEED: u8 = 18 << 3;
/// The prefix byte of an encoded private key. Base32-encodes to `P`.
#[cfg_attr(not(feature = "xkeys"), allow(dead_code))]
pub const PREFIX_BYTE_PRIVATE: u8 = 15 << 3;
/// The prefix byte of a server key. Base32-encodes to `N`.
pub const PREFIX_BYTE_SERVER: u8 = 13 << 3;
/// The prefix byte of a cluster key. Base32-encodes to `C`.
pub const PREFIX_BYTE_CLUSTER: u8 = 2 << 3;
/// The prefix byte of an operator key. Base32-encodes to `O`.
pub const PREFIX_BYTE_OPERATOR: u8 = 14 << 3;
/// The prefix byte of an account key. Base32-encodes to `A`.
pub const PREFIX_BYTE_ACCOUNT: u8 = 0;
/// The prefix byte of a user key. Base32-encodes to `U`.
pub const PREFIX_BYTE_USER: u8 = 20 << 3;
/// The prefix byte of a curve (X25519) key. Base32-encodes to `X`.
pub const PREFIX_BYTE_CURVE: u8 = 23 << 3;

/// The length of an encoded public key: base32 of a prefix byte, 32 key bytes and a CRC.
pub const ENCODED_PUBLIC_KEY_LEN: usize = 56;
/// The length of an encoded seed: base32 of two header bytes, 32 seed bytes and a CRC.
pub const ENCODED_SEED_LEN: usize = 58;
/// The decoded length of an encoded public key.
pub const RAW_PUBLIC_KEY_LEN: usize = 35;
/// The decoded length of an encoded seed.
pub const RAW_SEED_LEN: usize = 36;

/// The role of a key: what kind of identity it names.
///
/// The role is what the first character of a public key says: `O` operator, `A` account, `U`
/// user, `N` server, `C` cluster, or `X` for a curve key, which is an X25519 key rather than an
/// Ed25519 one. A seed carries the same role letter as its second character.
///
/// The type is `#[non_exhaustive]`: code matching on it needs a wildcard arm.
#[non_exhaustive]
#[derive(Clone, PartialEq)]
pub enum KeyPairType {
    /// A server identity, prefix `N`.
    Server,
    /// A cluster identity, prefix `C`.
    Cluster,
    /// An operator identity, prefix `O`.
    Operator,
    /// An account identity, prefix `A`.
    Account,
    /// A user identity, prefix `U`.
    User,
    /// A curve (X25519) key, prefix `X`, used for sealing payloads rather than signing.
    Curve,
}

/// Why the core refused an input. The crate's error type adds the message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The input has the wrong length for this kind of key.
    Length,
    /// The input is not a canonical encoding: a character outside `A-Z2-7`, a non-zero
    /// unused bit, or non-zero low bits in the prefix or role byte.
    Encoding,
    /// The CRC does not match the data.
    Checksum,
    /// The prefix or the role is not one this operation accepts.
    Prefix,
    /// The key is one of the small-order Ed25519 public keys, which are refused.
    SmallOrder,
    /// A curve role where only an Ed25519 role is accepted.
    CurveRole,
    /// An Ed25519 role where only the curve role is accepted.
    #[cfg_attr(not(feature = "xkeys"), allow(dead_code))]
    Ed25519Role,
}

/// The prefix byte of a role.
pub fn prefix_byte(role: &KeyPairType) -> u8 {
    match role {
        KeyPairType::Server => PREFIX_BYTE_SERVER,
        KeyPairType::Cluster => PREFIX_BYTE_CLUSTER,
        KeyPairType::Operator => PREFIX_BYTE_OPERATOR,
        KeyPairType::Account => PREFIX_BYTE_ACCOUNT,
        KeyPairType::User => PREFIX_BYTE_USER,
        KeyPairType::Curve => PREFIX_BYTE_CURVE,
    }
}

/// The role a prefix byte names, compared exactly: no bit of the byte is masked.
pub fn role_of_prefix_byte(b: u8) -> Option<KeyPairType> {
    if b == PREFIX_BYTE_SERVER {
        Some(KeyPairType::Server)
    } else if b == PREFIX_BYTE_CLUSTER {
        Some(KeyPairType::Cluster)
    } else if b == PREFIX_BYTE_OPERATOR {
        Some(KeyPairType::Operator)
    } else if b == PREFIX_BYTE_ACCOUNT {
        Some(KeyPairType::Account)
    } else if b == PREFIX_BYTE_USER {
        Some(KeyPairType::User)
    } else if b == PREFIX_BYTE_CURVE {
        Some(KeyPairType::Curve)
    } else {
        None
    }
}

/// Whether a role is an Ed25519 role. Every role but `Curve` is.
pub fn is_ed25519_role(role: &KeyPairType) -> bool {
    !matches!(role, KeyPairType::Curve)
}

// ---------------------------------------------------------------------------------------------
// CRC-16/XMODEM

/// CRC-16/XMODEM (polynomial 0x1021, initial value 0, no reflection, no final xor) of
/// `data`, bit by bit, as the nkeys format defines it.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    let mut i: usize = 0;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut k: u32 = 0;
        while k < 8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            k += 1;
        }
        i += 1;
    }
    crc
}

/// Whether the last two bytes of `raw` are the little-endian CRC of the bytes before them.
/// False if `raw` is shorter than two bytes.
fn crc_matches(raw: &[u8]) -> bool {
    let n = raw.len();
    if n < 2 {
        false
    } else {
        let crc = crc16(&raw[..n - 2]);
        let stored = (raw[n - 2] as u16) | ((raw[n - 1] as u16) << 8);
        crc == stored
    }
}

/// Writes the little-endian CRC of everything before the last two bytes of `raw` into those
/// two bytes. Does nothing if `raw` is shorter than two bytes.
fn put_crc(raw: &mut [u8]) {
    let n = raw.len();
    if n >= 2 {
        let crc = crc16(&raw[..n - 2]);
        raw[n - 2] = (crc & 0xFF) as u8;
        raw[n - 1] = (crc >> 8) as u8;
    }
}

// ---------------------------------------------------------------------------------------------
// Base32: RFC 4648 alphabet, no padding, canonical decoding only

/// The character of a 5-bit symbol: `A`..`Z` for 0..25, `2`..`7` for 26..31.
fn symbol_char(v: u8) -> u8 {
    let v = v & 31;
    if v < 26 { b'A' + v } else { b'2' + (v - 26) }
}

/// The 5-bit symbol of a character, or `None` for anything outside `A-Z2-7`.
// Plain comparisons rather than `RangeInclusive::contains`, which goes through trait calls
// into `core` that Aeneas has no model of.
#[allow(clippy::manual_range_contains)]
fn char_symbol(c: u8) -> Option<u8> {
    if c >= b'A' && c <= b'Z' {
        Some(c - b'A')
    } else if c >= b'2' && c <= b'7' {
        Some(c - b'2' + 26)
    } else {
        None
    }
}

/// Base32-encodes `input` into `out`, without padding, setting the unused low bits of the
/// last symbol to zero.
///
/// The encoding of `n` bytes is `ceil(8 n / 5)` characters. Every write is guarded, so a
/// shorter `out` receives a prefix of the encoding and the function never panics; the callers
/// in this crate always pass an `out` of exactly that length.
pub fn b32_encode(input: &[u8], out: &mut [u8]) {
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut i: usize = 0;
    let mut j: usize = 0;
    while i < input.len() || bits >= 5 {
        if bits >= 5 {
            bits -= 5;
            if j < out.len() {
                out[j] = symbol_char(((buf >> bits) & 31) as u8);
            }
            j += 1;
        } else {
            buf = ((buf << 8) | (input[i] as u32)) & 0xFFF;
            bits += 8;
            i += 1;
        }
    }
    if bits > 0 && j < out.len() {
        out[j] = symbol_char(((buf << (5 - bits)) & 31) as u8);
    }
}

/// Strict base32 decoding of `input` into `out`, which must be exactly as long as the decoded
/// bytes, `floor(5 n / 8)` for `n` characters.
///
/// Refused with [`CodecError::Encoding`]: a length of 1, 3 or 6 modulo 8 (a final group
/// that cannot hold a whole byte), a character outside `A-Z2-7` (so lower case, `=`, CR and
/// LF too), and non-zero unused bits in the last character. Refused with
/// [`CodecError::Length`]: an `out` of the wrong length.
pub fn b32_decode(input: &[u8], out: &mut [u8]) -> Result<(), CodecError> {
    let r = input.len() % 8;
    if r == 1 || r == 3 || r == 6 {
        return Err(CodecError::Encoding);
    }
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut i: usize = 0;
    let mut j: usize = 0;
    let mut bad_char = false;
    let mut overflow = false;
    while i < input.len() && !bad_char {
        match char_symbol(input[i]) {
            Some(v) => {
                buf = ((buf << 5) | (v as u32)) & 0xFFF;
                bits += 5;
                if bits >= 8 {
                    bits -= 8;
                    if j < out.len() {
                        out[j] = ((buf >> bits) & 0xFF) as u8;
                        j += 1;
                    } else {
                        overflow = true;
                    }
                }
                i += 1;
            }
            None => {
                bad_char = true;
            }
        }
    }
    if bad_char {
        Err(CodecError::Encoding)
    } else if overflow || j != out.len() {
        Err(CodecError::Length)
    } else if buf & ((1u32 << bits) - 1) != 0 {
        Err(CodecError::Encoding)
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Small-order Ed25519 public keys

/// The small-order encodings Go nkeys and libsodium list. With the sign bit (the top bit of
/// the last byte) ignored they cover all eight small-order points, including the non-canonical
/// encodings of y = p and y = p + 1.
const SMALL_ORDER_KEYS: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        38, 232, 149, 143, 194, 178, 39, 176, 69, 195, 244, 137, 242, 239, 152, 240, 213, 223, 172,
        5, 211, 198, 51, 57, 177, 56, 2, 136, 109, 83, 252, 5,
    ],
    [
        199, 23, 106, 112, 61, 77, 216, 79, 186, 60, 11, 118, 13, 16, 103, 15, 42, 32, 83, 250, 44,
        57, 204, 198, 78, 199, 253, 119, 146, 172, 3, 122,
    ],
    [
        236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ],
    [
        237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ],
    [
        238, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ],
];

/// Whether `key` is one of the small-order encodings, with its sign bit ignored.
pub fn is_small_order(key: &[u8; 32]) -> bool {
    let mut found = false;
    let mut n: usize = 0;
    while n < 7 {
        let bad = &SMALL_ORDER_KEYS[n];
        let mut same = (key[31] & 0x7F) == bad[31];
        let mut i: usize = 0;
        while i < 31 {
            if key[i] != bad[i] {
                same = false;
            }
            i += 1;
        }
        if same {
            found = true;
        }
        n += 1;
    }
    found
}

// ---------------------------------------------------------------------------------------------
// Public keys

/// Encodes a public key: base32 of the role's prefix byte, the 32 key bytes and their CRC.
pub fn encode_public_key(role: &KeyPairType, key: &[u8; 32], out: &mut [u8; 56]) {
    let mut raw = [0u8; RAW_PUBLIC_KEY_LEN];
    encode_key32(prefix_byte(role), key, &mut raw, out);
}

/// Encodes a 32-byte private key, as a curve key's `private_key` writes it, into `out`, using
/// `raw` as scratch: base32 of the private-key prefix byte `P`, the 32 key bytes and their CRC.
/// Both buffers hold secret bytes afterwards; the caller wipes them.
#[cfg_attr(not(feature = "xkeys"), allow(dead_code))]
pub fn encode_private_key(key: &[u8; 32], raw: &mut [u8; 35], out: &mut [u8; 56]) {
    encode_key32(PREFIX_BYTE_PRIVATE, key, raw, out);
}

/// Base32 of `prefix`, the 32 bytes of `key` and their CRC, framed in `raw`.
fn encode_key32(prefix: u8, key: &[u8; 32], raw: &mut [u8; 35], out: &mut [u8; 56]) {
    raw[0] = prefix;
    let mut i: usize = 0;
    while i < 32 {
        raw[i + 1] = key[i];
        i += 1;
    }
    put_crc(raw);
    b32_encode(raw, out);
}

/// Decodes a public key of any role, curve included, into `key`, and returns its role.
///
/// The input must be exactly 56 characters, canonical base32, with a matching CRC and an
/// exact role prefix byte; an Ed25519 key must not be one of the small-order keys. The rule
/// does not apply to curve keys. Whether an Ed25519 key is a curve point at all is checked
/// outside the core.
pub fn decode_public_key(input: &[u8], key: &mut [u8; 32]) -> Result<KeyPairType, CodecError> {
    let role = decode_public_key_format(input, key)?;
    if is_ed25519_role(&role) && is_small_order(key) {
        return Err(CodecError::SmallOrder);
    }
    Ok(role)
}

/// The format half of [`decode_public_key`]: length, canonical base32, CRC and an exact role
/// prefix byte, with no rule about the key bytes. Decodes into `key` and returns the role.
pub fn decode_public_key_format(
    input: &[u8],
    key: &mut [u8; 32],
) -> Result<KeyPairType, CodecError> {
    if input.len() != ENCODED_PUBLIC_KEY_LEN {
        return Err(CodecError::Length);
    }
    let mut raw = [0u8; RAW_PUBLIC_KEY_LEN];
    b32_decode(input, &mut raw)?;
    if !crc_matches(&raw) {
        return Err(CodecError::Checksum);
    }
    if raw[0] & 7 != 0 {
        return Err(CodecError::Encoding);
    }
    let role = match role_of_prefix_byte(raw[0]) {
        Some(role) => role,
        None => return Err(CodecError::Prefix),
    };
    let mut i: usize = 0;
    while i < 32 {
        key[i] = raw[i + 1];
        i += 1;
    }
    Ok(role)
}

// ---------------------------------------------------------------------------------------------
// Seeds

/// Encodes a seed into `out`, using `raw` as scratch: base32 of the seed prefix with the role
/// spread over two header bytes, the 32 seed bytes and their CRC. Both buffers hold secret
/// bytes afterwards; the caller wipes them.
pub fn encode_seed(role: &KeyPairType, seed: &[u8; 32], raw: &mut [u8; 36], out: &mut [u8; 58]) {
    let p = prefix_byte(role);
    raw[0] = PREFIX_BYTE_SEED | (p >> 5);
    raw[1] = (p & 31) << 3;
    let mut i: usize = 0;
    while i < 32 {
        raw[i + 2] = seed[i];
        i += 1;
    }
    put_crc(raw);
    b32_encode(raw, out);
}

/// Decodes a seed of any role, curve included, into `raw`, and returns its role. The seed
/// itself is `raw[2..34]`; `raw` holds secret bytes afterwards, whatever the result, and the
/// caller wipes it.
///
/// The input must be exactly 58 characters, canonical base32, with a matching CRC, the seed
/// prefix, zero low bits in the second header byte and an exact role.
pub fn decode_seed(input: &[u8], raw: &mut [u8; 36]) -> Result<KeyPairType, CodecError> {
    if input.len() != ENCODED_SEED_LEN {
        return Err(CodecError::Length);
    }
    b32_decode(input, raw)?;
    if !crc_matches(raw) {
        return Err(CodecError::Checksum);
    }
    let b1 = raw[0];
    let b2 = raw[1];
    if b1 & 0xF8 != PREFIX_BYTE_SEED {
        return Err(CodecError::Prefix);
    }
    if b2 & 7 != 0 {
        return Err(CodecError::Encoding);
    }
    match role_of_prefix_byte(((b1 & 7) << 5) | (b2 >> 3)) {
        Some(role) => Ok(role),
        None => Err(CodecError::Prefix),
    }
}

// ---------------------------------------------------------------------------------------------
// The role checks of the Ed25519 key pair. Each decides before any call into the signature
// library, so these functions are what the key pair's refusals of curve keys rest on.

/// The role check of the Ed25519 key pair's `new` and `from_raw_seed`: a curve role is refused.
pub fn check_ed25519_role(role: &KeyPairType) -> Result<(), CodecError> {
    if is_ed25519_role(role) {
        Ok(())
    } else {
        Err(CodecError::CurveRole)
    }
}

/// The decoding of the Ed25519 key pair's `from_seed`: [`decode_seed`], then a curve seed is
/// refused. On success the role is an Ed25519 role and the seed is `raw[2..34]`.
pub fn decode_ed25519_seed(input: &[u8], raw: &mut [u8; 36]) -> Result<KeyPairType, CodecError> {
    let role = decode_seed(input, raw)?;
    check_ed25519_role(&role)?;
    Ok(role)
}

/// The decoding of the Ed25519 key pair's `from_public_key`: [`decode_public_key`], then a
/// curve key is refused. On success the role is an Ed25519 role.
pub fn decode_ed25519_public_key(
    input: &[u8],
    key: &mut [u8; 32],
) -> Result<KeyPairType, CodecError> {
    let role = decode_public_key(input, key)?;
    check_ed25519_role(&role)?;
    Ok(role)
}

// ---------------------------------------------------------------------------------------------
// The role checks of the curve key pair, `XKey`. Each decides before any call into the box
// library, so a curve key pair never holds an Ed25519 key. Without the crate's `xkeys` feature
// they have no caller in the crate, hence the `allow(dead_code)` (`fv/` declares the feature
// only so the attribute names a known one).

/// The role check of the curve key pair: only the curve role is accepted.
#[cfg_attr(not(feature = "xkeys"), allow(dead_code))]
pub fn check_curve_role(role: &KeyPairType) -> Result<(), CodecError> {
    if is_ed25519_role(role) {
        Err(CodecError::Ed25519Role)
    } else {
        Ok(())
    }
}

/// The decoding of the curve key pair's `from_seed`: [`decode_seed`], then an Ed25519 seed is
/// refused. On success the seed is `raw[2..34]`.
#[cfg_attr(not(feature = "xkeys"), allow(dead_code))]
pub fn decode_curve_seed(input: &[u8], raw: &mut [u8; 36]) -> Result<(), CodecError> {
    let role = decode_seed(input, raw)?;
    check_curve_role(&role)
}

/// The decoding of the curve key pair's `from_public_key`: [`decode_public_key_format`], then
/// an Ed25519 key is refused, whatever its bytes, before any rule about them (the small-order
/// rule of [`decode_public_key`] applies only to Ed25519 keys, so it would never accept one
/// here).
#[cfg_attr(not(feature = "xkeys"), allow(dead_code))]
pub fn decode_curve_public_key(input: &[u8], key: &mut [u8; 32]) -> Result<(), CodecError> {
    let role = decode_public_key_format(input, key)?;
    check_curve_role(&role)
}
