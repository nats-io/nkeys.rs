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

//! The credentials parsers on any input: no panic, the JWT never has a line that is a seed or a
//! private key in any spelling, and a key file gives a seed or a valid public key.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nats_nkeys::KeyKind;

/// Whether `value` holds a secret in any spelling Go nkeys reads: with ASCII letter case ignored
/// and every `=` dropped, its base32 read as Go nkeys v0.4 reads it, with a matching CRC, is a
/// classical seed as `DecodeSeed` before v0.4.16 takes it, holding at least the seed's 32 bytes,
/// a post-quantum seed as v0.5's `decodeSeedRaw` takes it, or a private-key string holding at
/// least 32 bytes after its prefix byte.
///
/// Written from Go's source (`encoding/base32`, nkeys v0.4.15, v0.4.16 and v0.5.1 `strkey.go`),
/// not from the crate's, so that each checks the other. The whole rule is in this function.
fn is_secret(value: &str) -> bool {
    /// Go's `base32.StdEncoding.WithPadding(base32.NoPadding).Decode`: CR and LF are skipped, a
    /// group of eight characters gives five bytes, a last group of two, four, five or seven
    /// gives one to four, and a last group of one, three or six gives none. The unused low bits
    /// of the last character are not checked.
    fn go_base32(src: &[u8]) -> Option<Vec<u8>> {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let symbols = src
            .iter()
            .filter(|&&c| c != b'\r' && c != b'\n')
            .map(|&c| ALPHABET.iter().position(|&a| a == c).map(|v| v as u8))
            .collect::<Option<Vec<u8>>>()?;
        let mut out = Vec::with_capacity(symbols.len() * 5 / 8);
        for group in symbols.chunks(8) {
            let d = |i: usize| group.get(i).copied().unwrap_or(0);
            let quantum = [
                d(0) << 3 | d(1) >> 2,
                d(1) << 6 | d(2) << 1 | d(3) >> 4,
                d(3) << 4 | d(4) >> 1,
                d(4) << 7 | d(5) << 2 | d(6) >> 3,
                d(6) << 5 | d(7),
            ];
            let n = match group.len() {
                8 => 5,
                7 => 4,
                5 => 3,
                4 => 2,
                2 => 1,
                _ => 0,
            };
            out.extend_from_slice(&quantum[..n]);
        }
        Some(out)
    }

    /// CRC-16/XMODEM, Go nkeys' `crc16`.
    fn crc16(data: &[u8]) -> u16 {
        let mut crc = 0u16;
        for &b in data {
            crc ^= u16::from(b) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 {
                    (crc << 1) ^ 0x1021
                } else {
                    crc << 1
                };
            }
        }
        crc
    }

    /// Go nkeys' public prefix bytes: account, cluster, server, operator, user, curve.
    fn is_public_prefix(b: u8) -> bool {
        matches!(b, 0 | 16 | 104 | 112 | 160 | 184)
    }

    let spelled: Vec<u8> = value
        .bytes()
        .filter(|&b| b != b'=')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    let Some(raw) = go_base32(&spelled) else {
        return false;
    };
    // Go nkeys' `decode`: at least four bytes, the last two the little-endian CRC of the rest.
    if raw.len() < 4 {
        return false;
    }
    let (body, crc) = raw.split_at(raw.len() - 2);
    if crc16(body) != u16::from_le_bytes([crc[0], crc[1]]) {
        return false;
    }
    match body[0] & 0xF8 {
        // A seed, `S`.
        0x90 => {
            // `DecodeSeed` before v0.4.16: the role from the low three bits of the first byte and
            // the high five of the second, then any number of bytes; `FromSeed` signs with the
            // first 32. (v0.4.16 and later take exactly 32.)
            let role = (body[0] & 0x07) << 5 | (body[1] & 0xF8) >> 3;
            let classical = is_public_prefix(role) && body.len() >= 2 + 32;
            // v0.5's `decodeSeedRaw`, post-quantum header: the role from the high two bits of
            // the second byte, then `PQ` and the parameter, then 32 bytes; ML-DSA for the signing
            // roles, X-Wing for the curve role.
            let role = (body[0] & 0x07) << 5 | (body[1] & 0xC0) >> 3;
            let post_quantum = is_public_prefix(role)
                && body[1] & 0x3F == 0x1F
                && body.len() == 4 + 32
                && body[2] & 0xF0 == 0
                && body[3] & 0x7F == 0
                && match (body[2] & 0x0F) << 1 | body[3] >> 7 {
                    26 | 27 | 29 => role != 184,
                    22 => role == 184,
                    _ => false,
                };
            classical || post_quantum
        }
        // A private key, `P`, as v0.4's `Decode` takes it, holding at least a seed's 32 bytes.
        0x78 => body.len() > 32,
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(jwt) = nats_nkeys::parse_decorated_jwt(s) {
        assert!(!jwt.is_empty());
        for line in jwt.lines() {
            assert!(!is_secret(line.trim()), "{line:?}");
        }
    }
    let _ = nats_nkeys::parse_decorated_nkey(s);
    if let Ok(user) = nats_nkeys::parse_decorated_user_nkey(s) {
        assert_eq!(user.key_pair_type(), nats_nkeys::KeyPairType::User);
    }
    if let Ok(key) = nats_nkeys::parse_key_file(s) {
        // A seed, or a public key whose role's typed check accepts it, of any algorithm.
        let d = nats_nkeys::decode_key(key).unwrap();
        match d.kind() {
            KeyKind::Seed => {}
            KeyKind::PublicKey => {
                assert!(nats_nkeys::check_public_key(key, d.role().unwrap()).is_ok());
            }
            kind => panic!("a key file gave a {kind:?}"),
        }
    }
});
