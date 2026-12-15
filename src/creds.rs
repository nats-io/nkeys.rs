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

//! Credentials files and key files.
//!
//! A credentials (`.creds`) file, as `nsc` and the NATS CLI write it, holds a user JWT and the
//! user's seed, each between two lines of dashes:
//!
//! ```text
//! -----BEGIN NATS USER JWT-----
//! eyJ0eXAiOiJKV1QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ...
//! ------END NATS USER JWT------
//!
//! ************************* IMPORTANT *************************
//! NKEY Seed printed below can be used to sign and prove identity.
//! NKEYs are sensitive and should be treated as secrets.
//!
//! -----BEGIN USER NKEY SEED-----
//! SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI
//! ------END USER NKEY SEED------
//!
//! *************************************************************
//! ```
//!
//! The parsers follow Go nkeys' `ParseDecoratedJWT`, `ParseDecoratedNKey` and
//! `ParseDecoratedUserNKey`. They read a file first exactly as Go's parsers do, and use that
//! reading whenever it gives a usable JWT or seed, so they return what Go returns wherever Go
//! succeeds. Only when it does not do they read the file again with every line trimmed, so that
//! whitespace around the lines, which breaks Go's reading, does not stop them. The keys
//! themselves are always parsed strictly.
//!
//! The parsers take text. A file that is not UTF-8, such as one with a Latin-1 comment line, is
//! the caller's to convert; [`read_key_file`] reads its file as bytes and skips such lines.

use zeroize::{Zeroize, Zeroizing};

use crate::codec;
use crate::error::Error;
use crate::{KeyPair, KeyPairType, Result, err};

/// The values of the decorated blocks of `contents`, in order, as Go's creds parsing finds
/// them: a line that ends with at least three dashes and has three more before them (anything
/// may come before), a value filling the next line, and a line that starts and ends with at
/// least three dashes. Lines end in LF or CRLF; nothing else is trimmed.
///
/// Go's two parsers differ in one place: Go's jwt package also takes a closing line that ends
/// the input with no line ending, Go nkeys does not. `closing_at_end` chooses the jwt package's
/// reading.
fn go_blocks(contents: &str, closing_at_end: bool) -> impl Iterator<Item = &str> {
    // The opening line and the value have a line ending after them, as a line follows each.
    let lines = ended_lines(contents);
    blocks(lines, move |(opening, _), (value, _), (closing, ended)| {
        let closing = if ended {
            strip_cr(closing)
        } else if closing_at_end && !closing.ends_with('\r') {
            closing
        } else {
            return None;
        };
        let value = strip_cr(value);
        let block = is_opening_line(strip_cr(opening))
            && is_decorated_value(value)
            && is_closing_line(closing);
        block.then_some(value)
    })
}

/// The values of the decorated blocks of `contents` with every line trimmed first, for files
/// whose whitespace breaks Go's reading. A block is one of Go's, opening line, value and closing
/// line, once the lines are trimmed: a line such as `x---END---` opens a block but does not close
/// one.
fn trimmed_blocks(contents: &str) -> impl Iterator<Item = &str> {
    let lines = contents.split('\n').map(str::trim);
    blocks(lines, |opening, value, closing| {
        let block =
            is_opening_line(opening) && is_decorated_value(value) && is_closing_line(closing);
        block.then_some(value)
    })
}

/// The lines of `contents`, split at LF as `str::split` splits them, each with whether a line
/// ending follows it: every line does but the last.
fn ended_lines(contents: &str) -> impl Iterator<Item = (&str, bool)> {
    let mut lines = contents.split('\n').peekable();
    core::iter::from_fn(move || {
        let line = lines.next()?;
        Some((line, lines.peek().is_some()))
    })
}

/// The values of the blocks in `lines`, found one at a time, with no more than three lines held:
/// `block` gives the value of three lines in a row that are a block, opening line, value and
/// closing line, or `None`. Each block found is skipped whole, and the search goes on after it;
/// otherwise it goes on from the next line.
fn blocks<'a, L: Copy>(
    mut lines: impl Iterator<Item = L>,
    block: impl Fn(L, L, L) -> Option<&'a str>,
) -> impl Iterator<Item = &'a str> {
    // The first two lines of the next three, once a search from them has failed.
    let mut held: Option<(L, L)> = None;
    core::iter::from_fn(move || {
        loop {
            let (first, second) = match held.take() {
                Some(two) => two,
                None => (lines.next()?, lines.next()?),
            };
            let third = lines.next()?;
            if let Some(value) = block(first, second, third) {
                return Some(value);
            }
            held = Some((second, third));
        }
    })
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

/// An opening line: it ends with at least three dashes and has at least three more dashes
/// before them, as in `-----BEGIN NATS USER JWT-----`.
fn is_opening_line(line: &str) -> bool {
    line.strip_suffix("---")
        .is_some_and(|rest| rest.contains("---"))
}

/// A closing line: it starts with at least three dashes and ends with at least three more.
fn is_closing_line(line: &str) -> bool {
    line.strip_prefix("---")
        .is_some_and(|rest| rest.ends_with("---"))
}

/// A decorated value: one or more ASCII letters, digits, `_`, `-`, `.` or `=`, the characters
/// of an nkey and of a JWT.
fn is_decorated_value(line: &str) -> bool {
    !line.is_empty()
        && line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'='))
}

/// Whether `value` decodes as a classical (Ed25519 or X25519) nkey seed of any role. Decodes
/// into a buffer that is wiped.
fn is_classical_seed(value: &str) -> bool {
    let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
    codec::decode_seed(value.as_bytes(), &mut raw).is_ok()
}

/// Whether `value` decodes as a post-quantum seed (`S<Role>PQ<Param>…`, 61 characters, as Go
/// nkeys v0.5 writes for a post-quantum key), in every build: the `pq` feature is not needed to
/// recognize one. The decoded payload is wiped.
fn is_pq_seed(value: &str) -> bool {
    crate::pqcodec::looks_like_pq_seed(value)
        && crate::pqcodec::decode(value.as_bytes())
            .is_ok_and(|d| d.kind == crate::pqcodec::KeyKind::Seed)
}

/// Whether `value` is an nkey seed in any format this crate knows, whatever its features.
fn is_seed(value: &str) -> bool {
    is_classical_seed(value) || is_pq_seed(value)
}

/// The fewest bytes a private key string decodes to, CRC aside: the prefix byte and the 32 bytes
/// of an X25519 private key. Every other private key decodes to more.
const MIN_PRIVATE_KEY_LEN: usize = 33;

/// Whether `value` is a seed or a private key in any spelling: read with ASCII letter case
/// ignored and every `=` dropped, it is a string that some Go nkeys version from v0.1.3 to v0.5.1
/// takes for a seed of at least 32 bytes or a private key of at least 32 bytes once its base32 is
/// read as v0.4.18 and earlier read it, the most lenient: the unused low bits of the last
/// character are ignored, and so is a last group of one, three or six characters. A seed is a
/// classical seed as `DecodeSeed` up to v0.4.18 takes it (a valid role in the low bits of the
/// first byte and the high five of the second, and at least the 32 bytes of the seed: before
/// v0.4.16 more bytes may follow) or a post-quantum seed as v0.5 takes it; a private key is any
/// string with the private-key prefix and a matching CRC, as `Decode` up to v0.4.18 takes it, of
/// at least [`MIN_PRIVATE_KEY_LEN`] bytes. What a credentials file's JWT must never be.
fn is_secret(value: &str) -> bool {
    let mut symbols = value
        .bytes()
        .filter(|&b| b != b'=')
        .map(|b| b.to_ascii_uppercase());
    // The first character holds the top five bits of the prefix byte: `S` for a seed, `P` for a
    // private key.
    let first = symbols.next();
    if !matches!(first, Some(b'S' | b'P')) {
        return false;
    }
    let mut decoded = GoDecoder::new();
    for c in first.into_iter().chain(symbols) {
        let Some(symbol) = base32_symbol(c) else {
            return false;
        };
        decoded.push(symbol);
    }
    decoded.finish();
    if !decoded.crc_matches() {
        return false;
    }
    // The bytes before the CRC.
    let len = decoded.len - 2;
    let head = &decoded.head;
    if first == Some(b'P') {
        return len >= MIN_PRIVATE_KEY_LEN;
    }
    // Go nkeys' `DecodeSeed` before v0.5: the role is in the low three bits of the first byte and
    // the high five of the second, and the low three bits of the second are not read. Before
    // v0.4.16 the seed can be followed by more bytes, which signing ignores.
    let classical =
        len >= 34 && codec::role_of_prefix_byte(((head[0] & 7) << 5) | (head[1] >> 3)).is_some();
    // A post-quantum seed, as Go nkeys v0.5 decodes it, from its canonical spelling.
    let post_quantum = len == 36 && {
        let mut canonical = Zeroizing::new([0u8; 61]);
        codec::b32_encode(&head[..38], &mut canonical[..]);
        core::str::from_utf8(&canonical[..]).is_ok_and(is_pq_seed)
    };
    classical || post_quantum
}

/// The value of a base32 character, upper case.
fn base32_symbol(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'2'..=b'7' => Some(c - b'2' + 26),
        _ => None,
    }
}

/// Go's base32 decoding without padding, as Go nkeys v0.4 uses it, one character at a time: each
/// group of eight characters gives five bytes, and a last group of two, four, five or seven
/// characters gives one, two, three or four. The unused low bits of the last character are
/// ignored, and so is a last group of one, three or six characters. Only the count of the bytes,
/// the first 38 of them, the last two and the CRC-16 of those before are kept, and wiped when
/// dropped.
struct GoDecoder {
    /// The characters of the group being read, as base32 values.
    group: [u8; 8],
    in_group: usize,
    /// How many bytes have been decoded.
    len: usize,
    /// The first bytes decoded, as many as a post-quantum seed has with its CRC.
    head: [u8; 38],
    /// The last two bytes decoded: the CRC once the input is read.
    last: [u8; 2],
    /// The CRC-16 of the bytes decoded before the last two.
    crc: u16,
}

impl GoDecoder {
    fn new() -> GoDecoder {
        GoDecoder {
            group: [0; 8],
            in_group: 0,
            len: 0,
            head: [0; 38],
            last: [0; 2],
            crc: 0,
        }
    }

    fn push(&mut self, symbol: u8) {
        self.group[self.in_group] = symbol;
        self.in_group += 1;
        if self.in_group == 8 {
            self.flush(5);
        }
    }

    fn finish(&mut self) {
        let bytes = match self.in_group {
            2 => 1,
            4 => 2,
            5 => 3,
            7 => 4,
            _ => 0,
        };
        self.flush(bytes);
    }

    /// Decodes the first `bytes` bytes of the group, the characters not read counting as zero.
    fn flush(&mut self, bytes: usize) {
        let mut bits = self
            .group
            .iter()
            .fold(0u64, |acc, &symbol| (acc << 5) | u64::from(symbol));
        for i in 0..bytes {
            self.push_byte((bits >> (32 - 8 * i)) as u8);
        }
        bits.zeroize();
        self.group.zeroize();
        self.in_group = 0;
    }

    fn push_byte(&mut self, byte: u8) {
        if let Some(slot) = self.head.get_mut(self.len) {
            *slot = byte;
        }
        if self.len >= 2 {
            self.crc = crc16_update(self.crc, self.last[0]);
        }
        self.last = [self.last[1], byte];
        self.len += 1;
    }

    /// Whether there are at least four bytes, as Go requires, and the last two are the
    /// little-endian CRC-16 of the bytes before them.
    fn crc_matches(&self) -> bool {
        self.len >= 4 && self.crc == u16::from_le_bytes(self.last)
    }
}

impl Drop for GoDecoder {
    fn drop(&mut self) {
        self.group.zeroize();
        self.head.zeroize();
        self.last.zeroize();
        self.crc.zeroize();
    }
}

/// [`codec::crc16`], the CRC-16/XMODEM of the nkeys format, one byte at a time.
fn crc16_update(mut crc: u16, byte: u8) -> u16 {
    crc ^= u16::from(byte) << 8;
    for _ in 0..8 {
        crc = if crc & 0x8000 != 0 {
            (crc << 1) ^ 0x1021
        } else {
            crc << 1
        };
    }
    crc
}

/// A value that can be handed out as a JWT: a single decorated-value token that is not a seed
/// or a private key in any spelling, and has no line that is one. Post-quantum keys count in
/// every build.
fn is_usable_jwt(value: &str) -> bool {
    is_decorated_value(value) && !value.split('\n').any(|line| is_secret(line.trim()))
}

/// The user JWT of a credentials file.
///
/// It is the value of the file's first decorated block as Go reads the file. Go nkeys (which
/// nats.go uses) and Go's jwt package differ only on a closing line that ends the file with no
/// line ending; this returns Go nkeys' JWT wherever that is usable, otherwise the jwt package's.
/// If neither is a usable JWT (a seed, or no block at all, as when whitespace around the lines
/// hides the blocks from Go), it is the first block of the file read with its lines trimmed. A
/// file with no block in either reading is taken to be the JWT itself, trimmed, as in Go, but
/// only if it is a single token of the characters of a JWT.
///
/// Never returns a seed or a private key (`P…`) of any algorithm: no string that Go nkeys, from
/// v0.1.3 to v0.5.1, loads as a seed of at least 32 bytes or decodes as a private key of at least
/// 32 bytes, nor such a string in lower or mixed case, with `=` signs added (such as base32
/// padding), or with other bits in the unused low bits of its last character. Go nkeys v0.4.18
/// and earlier (nats.go v1.56 and the NATS CLI v0.5 build with v0.4.16) decode leniently: they
/// ignore a last group of one, three or six base32 characters and the low bits of a seed's
/// second byte, take a private-key string of any length and, before v0.4.16, a seed followed by
/// more bytes, signing with its first 32. Each of these counts, a seed or a private-key string
/// once it holds 32 bytes after its header, as every seed and private key does. Post-quantum keys
/// count in every build, with or without the `pq` feature.
///
/// A file where no reading gives a usable JWT is refused with
/// [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload): a file whose first block is such
/// a key in every reading (a file with no JWT, or with its seed first), and a file with no block
/// that is not a single JWT-like token (a key file, or a file with a seed line in it). The JWT is
/// not checked further.
///
/// ```
/// let creds = "-----BEGIN NATS USER JWT-----\neyJ0eXAi.eyJqdGki.c_XQT04w\n------END NATS USER JWT------\n";
/// assert_eq!(nats_nkeys::parse_decorated_jwt(creds)?, "eyJ0eXAi.eyJqdGki.c_XQT04w");
/// # Ok::<(), nats_nkeys::error::Error>(())
/// ```
pub fn parse_decorated_jwt(contents: &str) -> Result<&str> {
    // The readings in order: Go nkeys, Go's jwt package, the trimmed reading, and, as Go takes a
    // file with no block, the whole file. The first usable JWT is the answer, so it is Go nkeys'
    // wherever that is usable, and otherwise the jwt package's wherever that is.
    let first_blocks = [
        go_blocks(contents, false).next(),
        go_blocks(contents, true).next(),
        trimmed_blocks(contents).next(),
        Some(contents.trim()),
    ];
    let candidates = first_blocks.into_iter().flatten();
    let mut first = None;
    for candidate in candidates {
        if is_usable_jwt(candidate) {
            return Ok(candidate);
        }
        first.get_or_insert(candidate);
    }
    let reason = if first.is_some_and(is_secret) {
        "the credentials file holds an nkey seed or private key where its user JWT should be"
    } else {
        "no user JWT found: the file has no decorated block holding a JWT and is not a single JWT"
    };
    Err(err!(InvalidPayload, reason))
}

/// The key pair of the nkey seed in a credentials file or a decorated key file.
///
/// As in Go nkeys, the seed is the value of the second decorated block, or, in a file with fewer
/// than two blocks, the first line that starts with `SO`, `SA` or `SU`. Go nkeys (which nats.go
/// uses) and Go's jwt package differ only on a closing line that ends the file with no line
/// ending; this returns Go nkeys' seed wherever that is usable, otherwise the jwt package's,
/// otherwise the seed of the file read again with its lines trimmed.
///
/// As in Go nkeys, only operator, account and user seeds are taken. If no reading gives a usable
/// seed, the error is that of the first reading's candidate:
/// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if it does not start with
/// `SO`, `SA` or `SU` (a JWT in the second block, a server or curve seed, or a seed in lower
/// case), the error of [`KeyPair::from_seed`] if it starts so but does not parse, and
/// [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if the file has no candidate at
/// all.
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), a
/// post-quantum seed (`SUPQ2…` and the like, 61 characters) is taken too and gives an ML-DSA key
/// pair (see the crate documentation, "What `pq` widens"). Without it, such a seed is refused
/// with [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled).
pub fn parse_decorated_nkey(contents: &str) -> Result<KeyPair> {
    parse_seed(contents, |_| true)
}

/// The key pair of the user seed in a credentials file.
///
/// The readings and their order are those of [`parse_decorated_nkey`], but a reading's seed is
/// usable here only if it is a user seed: this returns Go nkeys' user seed wherever Go nkeys'
/// `ParseDecoratedUserNKey` succeeds, otherwise the jwt package's, otherwise that of the
/// trimmed reading. A file whose seed, in every reading, is of another role is refused with
/// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType); other refusals are those of
/// [`parse_decorated_nkey`].
///
/// ```
/// let creds = "-----BEGIN USER NKEY SEED-----\r\n\
///              SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI\r\n\
///              ------END USER NKEY SEED------\r\n";
/// let user = nats_nkeys::parse_decorated_user_nkey(creds)?;
/// assert_eq!(user.key_pair_type(), nats_nkeys::KeyPairType::User);
/// # Ok::<(), nats_nkeys::error::Error>(())
/// ```
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), a
/// post-quantum seed (`SUPQ2…` and the like, 61 characters) is taken too and gives an ML-DSA key
/// pair (see the crate documentation, "What `pq` widens"). Without it, such a seed is refused
/// with [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled).
pub fn parse_decorated_user_nkey(contents: &str) -> Result<KeyPair> {
    parse_seed(contents, |kp| kp.key_pair_type() == KeyPairType::User)
}

/// The first seed of `contents`, reading by reading, that parses and that `wanted` accepts.
fn parse_seed(contents: &str, wanted: impl Fn(&KeyPair) -> bool) -> Result<KeyPair> {
    let seed_line = contents
        .split('\n')
        .map(str::trim)
        .find(|line| starts_with_seed_prefix(line));
    // Each reading's candidate: its second block, or, with fewer than two blocks, the first line
    // that starts with SO, SA or SU, as Go does. The readings in order: Go nkeys, Go's jwt
    // package, then the trimmed reading. The first usable seed is the answer, so it is Go nkeys'
    // wherever that is usable, and otherwise the jwt package's wherever that is.
    let candidates = [
        seed_candidate(go_blocks(contents, false), seed_line),
        seed_candidate(go_blocks(contents, true), seed_line),
        seed_candidate(trimmed_blocks(contents), seed_line),
    ];
    let mut first_error = None;
    for candidate in candidates.into_iter().flatten() {
        let result = if starts_with_seed_prefix(candidate) {
            KeyPair::from_seed(candidate).and_then(|kp| {
                if wanted(&kp) {
                    Ok(kp)
                } else {
                    Err(err!(
                        IncorrectKeyType,
                        "expected a user seed in the credentials file, got a seed of another role"
                    ))
                }
            })
        } else {
            Err(not_a_creds_seed())
        };
        match result {
            Ok(kp) => return Ok(kp),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    Err(first_error.unwrap_or_else(|| err!(InvalidPayload, "no nkey seed found")))
}

/// A reading's seed candidate: its second block, or, with fewer than two blocks, the first line
/// that starts with SO, SA or SU.
fn seed_candidate<'a>(
    mut blocks: impl Iterator<Item = &'a str>,
    seed_line: Option<&'a str>,
) -> Option<&'a str> {
    blocks.nth(1).or(seed_line)
}

fn starts_with_seed_prefix(line: &str) -> bool {
    line.starts_with("SO") || line.starts_with("SA") || line.starts_with("SU")
}

fn not_a_creds_seed() -> Error {
    err!(
        IncorrectKeyType,
        "expected an operator, account or user seed in the credentials file"
    )
}

/// Whether `line` is an nkey: a seed or a public key of any role, curve keys included.
fn is_nkey(line: &str) -> bool {
    is_seed(line)
        || crate::classical_public_key(line, crate::PqTaker::Raw32).is_ok()
        || is_pq_public_key(line)
}

/// Whether `line` is a full post-quantum public key of any role whose key material parses, in
/// every build.
fn is_pq_public_key(line: &str) -> bool {
    crate::pqcodec::looks_like_pq_public_key_or_id(line)
        && crate::pqcodec::decode(line.as_bytes()).is_ok_and(|d| {
            d.kind == crate::pqcodec::KeyKind::PublicKey
                && crate::pqcodec::pq_public_key_is_valid(d.alg, &d.payload)
        })
}

fn no_key_found() -> Error {
    err!(InvalidPayload, "no nkey seed or public key found")
}

/// The nkey in the contents of a key file: the first line that, trimmed, is a seed or a public
/// key of any role, curve keys included. [`KeyPair::from_seed`] ignores the whitespace around a
/// key, so a file holding the key alone can go to it as it is; a file with other lines, such as a
/// comment, needs this.
///
/// A file with no such line is refused with
/// [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload).
///
/// ```
/// let seed = nats_nkeys::parse_key_file(
///     "SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI\r\n",
/// )?;
/// let user = nats_nkeys::KeyPair::from_seed(seed)?;
/// # Ok::<(), nats_nkeys::error::Error>(())
/// ```
///
/// Post-quantum seeds and full public keys count as nkeys too, in every build, so the line
/// returned can be up to 4,156 characters. A build without the `pq` feature then refuses such a
/// key in [`KeyPair::from_seed`] or [`KeyPair::from_public_key`] with
/// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled), which says why.
pub fn parse_key_file(contents: &str) -> Result<&str> {
    contents
        .split('\n')
        .map(str::trim)
        .find(|line| is_nkey(line))
        .ok_or_else(no_key_found)
}

/// The largest key file [`read_key_file`] reads, 1 MiB. A key file holds a line or two, so
/// anything larger is not one; the limit also stops a read from a FIFO that never ends.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
const KEY_FILE_LIMIT: usize = 1 << 20;

/// Reads a key file and returns its nkey, a seed or a public key, in a string wiped when
/// dropped: the first line that, trimmed, is a seed or a public key, as [`parse_key_file`]
/// finds it, each line trimmed as that function trims it. The file is read as bytes, so a line
/// that is not UTF-8, such as a Latin-1 comment, is skipped rather than stopping the read.
///
/// The contents are read into a buffer that is wiped when the buffer grows and when the call
/// returns, so no copy of the file is left in freed memory, whatever the file (a FIFO
/// included). Files over 1 MiB are refused.
///
/// I/O errors are returned as they are; a file with no nkey, or one over 1 MiB, gives an error
/// of kind [`InvalidData`](std::io::ErrorKind::InvalidData) whose source is the crate's
/// [`Error`].
///
/// Not available on wasm32-unknown-unknown, which has no file system.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn read_key_file(path: impl AsRef<std::path::Path>) -> std::io::Result<crate::SecretString> {
    use std::io::{ErrorKind, Read};

    let invalid = |e: Error| std::io::Error::new(ErrorKind::InvalidData, e);
    let mut file = std::fs::File::open(path)?;
    let hint = file
        .metadata()
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
        .unwrap_or(0);
    // The first `len` bytes of `buf` are the file read so far, and the rest is zeros for the next
    // read to fill: each buffer is zeroed once, when it is made, rather than before every read.
    let mut buf = Zeroizing::new(vec![0u8; hint.clamp(64, KEY_FILE_LIMIT) + 1]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            if len > KEY_FILE_LIMIT {
                return Err(invalid(err!(
                    InvalidPayload,
                    "the key file is larger than 1 MiB"
                )));
            }
            // Grow into a new buffer and let the old one be wiped as it drops, rather than let
            // the allocator move the contents and free the old copy unwiped.
            let mut bigger = Zeroizing::new(vec![0u8; buf.len() * 2]);
            bigger[..len].copy_from_slice(&buf[..len]);
            buf = bigger;
        }
        match file.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if len > KEY_FILE_LIMIT {
        return Err(invalid(err!(
            InvalidPayload,
            "the key file is larger than 1 MiB"
        )));
    }
    let key = buf[..len]
        .split(|&b| b == b'\n')
        .filter_map(|line| core::str::from_utf8(line).ok())
        .map(str::trim)
        .find(|line| is_nkey(line))
        .ok_or_else(|| invalid(no_key_found()))?;
    Ok(crate::secret::secret_from_ascii(key.as_bytes()))
}
