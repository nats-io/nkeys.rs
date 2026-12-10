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

//! Post-quantum key strings, in the format of Go nkeys v0.5, in every build: recognised by
//! `is_post_quantum_key`, found by the key-file parser, and refused by the constructors that
//! cannot take them with an error that names the reason (the missing feature, or the wrong kind
//! of key), not as malformed input. With the features that take them, they load.
//!
//! The strings are built here by a small encoder of the format's own (base32, CRC-16/XMODEM and
//! the `<Role>PQ<Param>` headers), checked against one of Go's vector seeds.

use nats_nkeys::error::ErrorKind;
use nats_nkeys::{KeyPair, is_post_quantum_key, parse_decorated_nkey, parse_key_file};

const USER: u8 = 20 << 3;
const CURVE: u8 = 23 << 3;
const PRIVATE: u8 = 15 << 3;
const ML_DSA_44: u8 = 26;
const X_WING: u8 = 22;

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

fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

fn frame(header: &[u8], payload: &[u8]) -> String {
    let mut raw = [header, payload].concat();
    let crc = crc16(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    base32(&raw)
}

fn seed(role: u8, param: u8, payload: &[u8; 32]) -> String {
    let header = [
        (18 << 3) | (role >> 5),
        ((role & 0x18) << 3) | 0x1F,
        (param >> 1) & 0x0F,
        (param & 1) << 7,
    ];
    frame(&header, payload)
}

fn key(prefix: u8, param: u8, is_id: bool, payload: &[u8]) -> String {
    let header = [
        prefix | 3,
        0xE0 | ((param >> 4) & 1),
        ((param & 0x0F) << 4) | if is_id { 8 } else { 0 },
    ];
    frame(&header, payload)
}

/// One string of each kind: an ML-DSA-44 user seed, public key, ID and private key, and an
/// X-Wing curve seed, public key and ID.
struct Strings {
    mldsa_seed: String,
    mldsa_public: String,
    mldsa_id: String,
    mldsa_private: String,
    xwing_seed: String,
    xwing_public: String,
    xwing_id: String,
}

fn strings() -> Strings {
    let raw: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    Strings {
        mldsa_seed: seed(USER, ML_DSA_44, &raw),
        mldsa_public: key(USER, ML_DSA_44, false, &[7; 1312]),
        mldsa_id: key(USER, ML_DSA_44, true, &[8; 32]),
        mldsa_private: key(PRIVATE, ML_DSA_44, false, &raw),
        xwing_seed: seed(CURVE, X_WING, &raw),
        // An all-zero ML-KEM-768 part passes the modulus check.
        xwing_public: key(CURVE, X_WING, false, &[0; 1216 + 1312]),
        xwing_id: key(CURVE, X_WING, true, &[9; 32]),
    }
}

#[test]
fn the_encoder_writes_go_s_strings() {
    // Go nkeys v0.5.0's vector `ml-dsa-44-user`: raw seed 20 21 … 3f.
    assert_eq!(
        strings().mldsa_seed,
        "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2"
    );
    assert_eq!(strings().mldsa_public.len(), 2108);
    assert_eq!(strings().mldsa_id.len(), 60);
    assert_eq!(strings().xwing_public.len(), 4053);
}

#[test]
fn every_post_quantum_string_is_recognised_and_nothing_else() {
    let s = strings();
    for pq in [
        &s.mldsa_seed,
        &s.mldsa_public,
        &s.mldsa_id,
        &s.mldsa_private,
        &s.xwing_seed,
        &s.xwing_public,
        &s.xwing_id,
    ] {
        assert!(is_post_quantum_key(pq), "{pq}");
        // Whitespace around the string is ignored, as the constructors ignore it.
        assert!(is_post_quantum_key(&format!(" {pq}\r\n")), "{pq}");
    }
    let classical_seed = "SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI";
    let classical_public = KeyPair::from_seed(classical_seed).unwrap().public_key();
    let mut bad_crc = s.mldsa_seed.clone().into_bytes();
    let last = bad_crc.len() - 1;
    bad_crc[last] = if bad_crc[last] == b'A' { b'B' } else { b'A' };
    let bad_crc = String::from_utf8(bad_crc).unwrap();
    for not_pq in [
        classical_seed,
        classical_public.as_str(),
        bad_crc.as_str(),
        "",
        "SUPQ2",
        &s.mldsa_seed.to_lowercase(),
        &format!("{}\n{}", &s.mldsa_seed[..30], &s.mldsa_seed[30..]),
    ] {
        assert!(!is_post_quantum_key(not_pq), "{not_pq:?}");
    }
    // A corrupted post-quantum string is refused as corrupted, in every build.
    assert_eq!(
        KeyPair::from_seed(&bad_crc).unwrap_err().kind(),
        ErrorKind::ChecksumFailure
    );
}

#[test]
fn key_pairs_take_or_refuse_post_quantum_strings_by_name() {
    let s = strings();
    let pq = cfg!(feature = "pq");
    let seed = KeyPair::from_seed(&s.mldsa_seed);
    let public = KeyPair::from_public_key(&s.mldsa_public);
    if pq {
        assert_eq!(&*seed.unwrap().seed().unwrap(), s.mldsa_seed);
        assert_eq!(public.unwrap().public_key(), s.mldsa_public);
    } else {
        let e = seed.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PostQuantumNotEnabled);
        assert!(e.to_string().contains("`pq` feature"), "{e}");
        assert!(e.to_string().contains("ml-dsa-44"), "{e}");
        let e = public.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PostQuantumNotEnabled);
    }
    // The wrong kind of key is the wrong kind in every build.
    for (source, what) in [
        (&s.mldsa_id, "an ID"),
        (&s.mldsa_private, "a private key"),
        (&s.xwing_public, "a curve key"),
    ] {
        let e = KeyPair::from_public_key(source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{what}: {e}");
    }
    let e = KeyPair::from_seed(&s.xwing_seed).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{e}");

    // The module-level decoders give 32-byte keys only, in every build.
    assert_eq!(
        nats_nkeys::from_public_key(&s.mldsa_public)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidAlgorithm
    );
    assert_eq!(
        nats_nkeys::decode_seed(&s.mldsa_seed).unwrap_err().kind(),
        ErrorKind::InvalidAlgorithm
    );
}

/// Go nkeys v0.5.0's classical-only `Decode` and `DecodeSeed` refuse every post-quantum string
/// with `ErrInvalidAlgorithm`. Their counterparts here, the module-level `from_public_key` and
/// `decode_seed`, which give 32-byte keys only, refuse every one too, whatever its kind and
/// algorithm, with `InvalidAlgorithm`, in every build. The typed checks, which take full
/// post-quantum public keys under `pq`, say why they cannot here: `PostQuantumNotEnabled` for a
/// full public key without `pq`, `IncorrectKeyType` for another kind.
#[test]
fn the_classical_only_decoders_refuse_every_post_quantum_string() {
    let s = strings();
    let want = ErrorKind::InvalidAlgorithm;
    for (what, source) in [
        ("ML-DSA seed", &s.mldsa_seed),
        ("ML-DSA public key", &s.mldsa_public),
        ("ML-DSA ID", &s.mldsa_id),
        ("ML-DSA private key", &s.mldsa_private),
        ("X-Wing seed", &s.xwing_seed),
        ("X-Wing public key", &s.xwing_public),
        ("X-Wing ID", &s.xwing_id),
    ] {
        assert!(is_post_quantum_key(source), "{what}");
        let public = nats_nkeys::from_public_key(source).unwrap_err();
        assert_eq!(public.kind(), want, "from_public_key, {what}: {public}");
        let seed = nats_nkeys::decode_seed(source).unwrap_err();
        assert_eq!(seed.kind(), want, "decode_seed, {what}: {seed}");
        // Whitespace around the string changes nothing.
        let padded = format!(" {source}\n");
        let public = nats_nkeys::from_public_key(&padded).unwrap_err();
        assert_eq!(public.kind(), want, "from_public_key, padded {what}");
    }
    for (role, source) in [
        (nats_nkeys::KeyPairType::User, &s.mldsa_public),
        (nats_nkeys::KeyPairType::Curve, &s.xwing_public),
    ] {
        let check = nats_nkeys::check_public_key(source, role);
        if cfg!(feature = "pq") {
            assert!(check.is_ok(), "{check:?}");
        } else {
            assert_eq!(check.unwrap_err().kind(), ErrorKind::PostQuantumNotEnabled);
        }
    }
    for source in [&s.mldsa_seed, &s.mldsa_id, &s.mldsa_private, &s.xwing_id] {
        let check = nats_nkeys::check_public_key(source, nats_nkeys::KeyPairType::User);
        assert_eq!(check.unwrap_err().kind(), ErrorKind::IncorrectKeyType);
    }
}

#[test]
fn key_files_and_credentials_hold_post_quantum_keys() {
    let s = strings();
    for line in [&s.mldsa_seed, &s.mldsa_public, &s.xwing_public] {
        let file = format!("# a key\r\n{line}\r\n");
        assert_eq!(parse_key_file(&file).unwrap(), line.as_str());
    }
    // An ID or a private key is not a key file's key.
    for line in [&s.mldsa_id, &s.mldsa_private] {
        assert!(parse_key_file(&format!("{line}\n")).is_err());
    }
    let creds = format!(
        "-----BEGIN NATS USER JWT-----\neyJ0eXAi.eyJqdGki.c_XQT04w\n------END NATS USER JWT------\n\n\
         -----BEGIN USER NKEY SEED-----\n{}\n------END USER NKEY SEED------\n",
        s.mldsa_seed
    );
    let parsed = parse_decorated_nkey(&creds);
    if cfg!(feature = "pq") {
        assert_eq!(&*parsed.unwrap().seed().unwrap(), s.mldsa_seed);
    } else {
        assert_eq!(parsed.unwrap_err().kind(), ErrorKind::PostQuantumNotEnabled);
    }
}

#[cfg(feature = "xkeys")]
#[test]
fn curve_keys_take_or_refuse_x_wing_strings_by_name() {
    use nats_nkeys::XKey;
    let s = strings();
    let seed = XKey::from_seed(&s.xwing_seed);
    let public = XKey::from_public_key(&s.xwing_public);
    if cfg!(feature = "xkeys-pq") {
        assert_eq!(&*seed.unwrap().seed().unwrap(), s.xwing_seed);
        assert_eq!(public.unwrap().public_key(), s.xwing_public);
    } else {
        let e = seed.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PostQuantumNotEnabled);
        assert!(e.to_string().contains("`xkeys-pq` feature"), "{e}");
        assert_eq!(public.unwrap_err().kind(), ErrorKind::PostQuantumNotEnabled);
    }
    let e = XKey::from_seed(&s.mldsa_seed).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "a signing seed: {e}");
    for (source, what) in [
        (&s.mldsa_public, "a signing key"),
        (&s.xwing_id, "a curve ID"),
    ] {
        let e = XKey::from_public_key(source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{what}: {e}");
    }
}
