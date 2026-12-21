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

//! Post-quantum key strings, in the format of Go nkeys v0.5, in every build: recognized by
//! `is_post_quantum_key`, found by the key-file parser, and refused by the constructors that
//! cannot take them with an error that names the reason (the missing feature, or the wrong kind
//! of key), not as malformed input. With the features that take them, they load.
//!
//! The strings are built here by a small encoder of the format's own (base32, CRC-16/XMODEM and
//! the `<Role>PQ<Param>` headers), checked against one of Go's vector seeds.

use nats_nkeys::error::ErrorKind;
use nats_nkeys::{Algorithm, KeyPair, is_post_quantum_key, parse_decorated_nkey, parse_key_file};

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
    // Go nkeys v0.5.1's vector `ml-dsa-44-user`: raw seed 20 21 … 3f.
    assert_eq!(
        strings().mldsa_seed,
        "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2"
    );
    assert_eq!(strings().mldsa_public.len(), 2108);
    assert_eq!(strings().mldsa_id.len(), 60);
    assert_eq!(strings().xwing_public.len(), 4053);
}

#[test]
fn every_post_quantum_string_is_recognized_and_nothing_else() {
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
}

/// The module-level `decode_seed` is Go nkeys main's `DecodeSeed`: it returns the prefix byte,
/// the algorithm and the seed of every algorithm, in every build, since it decodes and makes no
/// key. Whitespace around the seed is ignored. Any other kind of post-quantum string is refused.
#[test]
fn decode_seed_takes_every_algorithm_in_every_build() {
    let s = strings();
    let raw: Vec<u8> = (0x20..0x40).collect();
    for (seed, want) in [
        (&s.mldsa_seed, (USER, Algorithm::MlDsa44)),
        (&s.xwing_seed, (CURVE, Algorithm::XWingMlDsa44)),
    ] {
        for source in [seed.clone(), format!(" {seed}\r\n")] {
            let (prefix, alg, got) = nats_nkeys::decode_seed(&source).unwrap();
            assert_eq!((prefix, alg), want, "{source:?}");
            assert_eq!(got, raw);
        }
    }
    // Another kind of post-quantum string is refused as `from_public_key` refuses a seed.
    for (what, source, kind) in [
        ("ML-DSA public key", &s.mldsa_public, "public key"),
        ("ML-DSA ID", &s.mldsa_id, "key ID"),
        ("ML-DSA private key", &s.mldsa_private, "private key"),
        ("X-Wing public key", &s.xwing_public, "public key"),
        ("X-Wing ID", &s.xwing_id, "key ID"),
    ] {
        let e = nats_nkeys::decode_seed(source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{what}: {e}");
        let says = format!("expected a seed, got a post-quantum {kind}");
        assert!(e.to_string().ends_with(&says), "{what}: {e}");
    }
    // A corrupted one gets the post-quantum decoder's own error: a changed character in the
    // payload, a checksum mismatch.
    let mut bad_crc = s.mldsa_id.clone().into_bytes();
    bad_crc[20] = if bad_crc[20] == b'A' { b'B' } else { b'A' };
    let bad_crc = String::from_utf8(bad_crc).unwrap();
    assert_eq!(
        nats_nkeys::decode_seed(&bad_crc).unwrap_err().kind(),
        ErrorKind::ChecksumFailure
    );
    // A role and an algorithm that do not go together, as Go's DecodeSeed refuses them.
    let raw32: [u8; 32] = raw.clone().try_into().unwrap();
    for (what, source) in [
        ("ML-DSA curve seed", seed(CURVE, ML_DSA_44, &raw32)),
        ("X-Wing user seed", seed(USER, X_WING, &raw32)),
    ] {
        let e = nats_nkeys::decode_seed(&source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm, "{what}: {e}");
    }
    // An unknown parameter, and a reserved bit set in the header's fourth byte (`95 1f 0d 01`),
    // are headers the format does not define.
    let reserved_bit = frame(&[0x95, 0x1F, 0x0D, 0x01], &raw32);
    assert!(reserved_bit.starts_with("SUPQ2"), "{reserved_bit}");
    for (what, source) in [
        ("unknown parameter", seed(USER, 0, &raw32)),
        ("reserved bit, fourth byte", reserved_bit),
    ] {
        let e = nats_nkeys::decode_seed(&source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidPrefix, "{what}: {e}");
    }
    // A reserved bit set in the third byte (`95 1f 10 00`) turns `PQ` into `PR`: not a
    // post-quantum seed, and 61 characters is not the length of a classical one.
    let third_byte = frame(&[0x95, 0x1F, 0x10, 0x00], &raw32);
    assert!(third_byte.starts_with("SUPR"), "{third_byte}");
    let e = nats_nkeys::decode_seed(&third_byte).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidKeyLength, "{e}");
}

/// The module-level `from_public_key` is Go nkeys main's `FromPublicKey`: it returns the prefix
/// byte, the algorithm and the key bytes of a full public key of any algorithm whose key material
/// parses, in every build, whatever the features, since it decodes and makes no key (the key
/// material check is compiled into every build). An ID, a private key or a seed is refused with
/// `IncorrectKeyType`. `KeyPair::from_public_key` and `XKey::from_public_key` still refuse a key
/// the build cannot use.
#[test]
fn from_public_key_takes_post_quantum_keys_in_every_build() {
    let s = strings();
    for source in [s.mldsa_public.clone(), format!(" {}\n", s.mldsa_public)] {
        assert_eq!(
            nats_nkeys::from_public_key(&source).unwrap(),
            (USER, Algorithm::MlDsa44, vec![7; 1312])
        );
    }
    assert_eq!(
        nats_nkeys::from_public_key(&s.xwing_public).unwrap(),
        (CURVE, Algorithm::XWingMlDsa44, vec![0; 1216 + 1312])
    );
    // The key pair constructor answers whether this build can use the key.
    assert_eq!(
        KeyPair::from_public_key(&s.mldsa_public).is_ok(),
        cfg!(feature = "pq")
    );
    // A post-quantum ID where a public key is wanted gets one message, whatever the function and
    // the build.
    for id in [&s.mldsa_id, &s.xwing_id] {
        #[cfg(feature = "xkeys")]
        let curve = Some(nats_nkeys::XKey::from_public_key(id).unwrap_err());
        #[cfg(not(feature = "xkeys"))]
        let curve = None;
        let refusals = [
            nats_nkeys::from_public_key(id).unwrap_err(),
            KeyPair::from_public_key(id).unwrap_err(),
            nats_nkeys::check_public_key(id, nats_nkeys::KeyPairType::User).unwrap_err(),
        ];
        for e in refusals.into_iter().chain(curve) {
            assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{e}");
            assert!(
                e.to_string().ends_with(
                    "expected a public key, got a post-quantum key ID, which names a key but \
                     cannot verify"
                ),
                "{e}"
            );
        }
    }
    // Not a public key: Go's ErrKeyIDNotPublicKey for an ID, ErrInvalidPublicKey for the rest.
    for (what, source) in [
        ("ML-DSA ID", &s.mldsa_id),
        ("ML-DSA private key", &s.mldsa_private),
        ("X-Wing ID", &s.xwing_id),
        ("ML-DSA seed", &s.mldsa_seed),
        ("X-Wing seed", &s.xwing_seed),
    ] {
        let e = nats_nkeys::from_public_key(source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{what}: {e}");
    }
    // Wrong in every build: an X-Wing key whose ML-KEM-768 part fails the modulus check (Go's
    // crypto/hpke refuses it), a payload of another algorithm's length, and a role and algorithm
    // that do not go together.
    let mut bad_mlkem = vec![0; 1216 + 1312];
    bad_mlkem[..3].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    let bad_mlkem = key(CURVE, X_WING, false, &bad_mlkem);
    assert_eq!(
        nats_nkeys::from_public_key(&bad_mlkem).unwrap_err().kind(),
        ErrorKind::VerifyError
    );
    const ML_DSA_65: u8 = 27;
    let short = key(USER, ML_DSA_65, false, &[7; 1312]);
    assert_eq!(
        nats_nkeys::from_public_key(&short).unwrap_err().kind(),
        ErrorKind::InvalidKeyLength
    );
    for (what, source) in [
        ("ML-DSA curve key", key(CURVE, ML_DSA_44, false, &[7; 1312])),
        (
            "X-Wing user key",
            key(USER, X_WING, false, &[0; 1216 + 1312]),
        ),
    ] {
        let e = nats_nkeys::from_public_key(&source).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm, "{what}: {e}");
    }
}

/// The typed checks, which take full post-quantum public keys under `pq`, say why they cannot
/// here: `PostQuantumNotEnabled` for a full public key without `pq`, `IncorrectKeyType` for
/// another kind.
#[test]
fn the_checks_take_or_refuse_post_quantum_strings_by_name() {
    let s = strings();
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

/// `algorithm` and `prefix` read the encoding, the CRC and the header as Go nkeys v0.5.1's
/// `Algorithm` and `Prefix` do, in every build: a key of any kind but a seed may have a payload
/// of any length, and nothing is trimmed. The expected values were recorded from Go runs on the
/// same strings.
#[test]
fn algorithm_and_prefix_read_the_header_as_go() {
    use nats_nkeys::{algorithm, prefix};

    const ACCOUNT: u8 = 0;
    const SEED: u8 = 18 << 3;
    const ML_DSA_65: u8 = 27;
    const ML_DSA_87: u8 = 29;
    let classical_seed =
        |role: u8, n: usize| frame(&[SEED | (role >> 5), (role & 31) << 3], &vec![0; n]);
    let pq_seed = |role: u8, param: u8, n: usize| {
        let header = [
            SEED | (role >> 5),
            ((role & 0x18) << 3) | 0x1F,
            (param >> 1) & 0x0F,
            (param & 1) << 7,
        ];
        frame(&header, &vec![0; n])
    };
    let good = key(USER, ML_DSA_44, false, &[0; 1312]);
    let long = "A".repeat(4157);
    // The algorithm and prefix byte Go gives, or `None` for neither.
    type Want = Option<(Algorithm, u8)>;
    let cases: Vec<(&str, String, Want)> = vec![
        (
            "ML-DSA-44 public key one byte short",
            key(USER, ML_DSA_44, false, &[0; 1311]),
            Some((Algorithm::MlDsa44, USER)),
        ),
        (
            "ML-DSA-44 public key",
            good.clone(),
            Some((Algorithm::MlDsa44, USER)),
        ),
        (
            "ML-DSA-44 public key without payload",
            key(USER, ML_DSA_44, false, &[]),
            Some((Algorithm::MlDsa44, USER)),
        ),
        (
            "ML-DSA-87 public key of 10 bytes",
            key(ACCOUNT, ML_DSA_87, false, &[0; 10]),
            Some((Algorithm::MlDsa87, ACCOUNT)),
        ),
        (
            "ML-DSA-65 ID one byte short",
            key(USER, ML_DSA_65, true, &[0; 31]),
            Some((Algorithm::MlDsa65, USER)),
        ),
        (
            "ML-DSA-44 private key one byte short",
            key(PRIVATE, ML_DSA_44, false, &[0; 31]),
            Some((Algorithm::MlDsa44, PRIVATE)),
        ),
        (
            "X-Wing public key of 5 bytes",
            key(CURVE, X_WING, false, &[0; 5]),
            Some((Algorithm::XWingMlDsa44, CURVE)),
        ),
        ("X-Wing user key", key(USER, X_WING, false, &[0; 5]), None),
        (
            "ML-DSA-44 curve key",
            key(CURVE, ML_DSA_44, false, &[0; 5]),
            None,
        ),
        (
            "ID-flagged private key",
            key(PRIVATE, ML_DSA_44, true, &[0; 32]),
            None,
        ),
        (
            "ML-DSA-44 seed",
            pq_seed(USER, ML_DSA_44, 32),
            Some((Algorithm::MlDsa44, SEED)),
        ),
        (
            "ML-DSA-44 seed one byte short",
            pq_seed(USER, ML_DSA_44, 31),
            None,
        ),
        (
            "ML-DSA-44 seed one byte long",
            pq_seed(USER, ML_DSA_44, 33),
            None,
        ),
        (
            "X-Wing seed",
            pq_seed(CURVE, X_WING, 32),
            Some((Algorithm::XWingMlDsa44, SEED)),
        ),
        ("ML-DSA-44 curve seed", pq_seed(CURVE, ML_DSA_44, 32), None),
        (
            "Ed25519 seed",
            classical_seed(USER, 32),
            Some((Algorithm::Ed25519, SEED)),
        ),
        (
            "Ed25519 seed one byte short",
            classical_seed(USER, 31),
            None,
        ),
        (
            "X25519 seed",
            classical_seed(CURVE, 32),
            Some((Algorithm::X25519, SEED)),
        ),
        (
            "Ed25519 public key of 5 bytes",
            frame(&[USER], &[0; 5]),
            Some((Algorithm::Ed25519, USER)),
        ),
        (
            "X25519 public key of 5 bytes",
            frame(&[CURVE], &[0; 5]),
            Some((Algorithm::X25519, CURVE)),
        ),
        (
            "32-byte classical private key",
            frame(&[PRIVATE], &[0; 32]),
            Some((Algorithm::X25519, PRIVATE)),
        ),
        (
            "64-byte classical private key",
            frame(&[PRIVATE], &[0; 64]),
            Some((Algorithm::Ed25519, PRIVATE)),
        ),
        (
            "10-byte classical private key",
            frame(&[PRIVATE], &[0; 10]),
            Some((Algorithm::Ed25519, PRIVATE)),
        ),
        ("unknown prefix Z", frame(&[25 << 3], &[0; 32]), None),
        ("low header bits 1", frame(&[USER | 1], &[0; 32]), None),
        (
            "reserved header bits",
            frame(&[USER | 3, 0xE1, 0xA1], &[0; 32]),
            None,
        ),
        (
            "bad second header byte",
            frame(&[USER | 3, 0xC0, 0xA0], &[0; 32]),
            None,
        ),
        (
            "unknown parameter",
            frame(&[USER | 3, 0xE0, 0x00], &[0; 32]),
            None,
        ),
        ("short header", frame(&[USER | 3, 0xE1], &[]), None),
        (
            "seed of an unknown role",
            frame(&[SEED | 7, 0xC0], &[0; 32]),
            None,
        ),
        (
            "seed with unknown header bits",
            frame(&[SEED | (USER >> 5), ((USER & 0x18) << 3) | 0x02], &[0; 32]),
            None,
        ),
        ("one-byte body", frame(&[USER], &[]), None),
        ("empty", String::new(), None),
        ("4,157 characters", long, None),
        ("leading space", format!(" {good}"), None),
        ("lower case", good.to_lowercase(), None),
        ("bad CRC", format!("{}B", &good[..good.len() - 1]), None),
        (
            "ML-DSA-44 ID one byte long",
            key(USER, ML_DSA_44, true, &[8; 33]),
            Some((Algorithm::MlDsa44, USER)),
        ),
        (
            "ML-DSA-44 seed without payload",
            pq_seed(USER, ML_DSA_44, 0),
            None,
        ),
    ];
    let s = strings();
    let mut cases = cases;
    for (name, k, alg, p) in [
        ("seed", &s.mldsa_seed, Algorithm::MlDsa44, SEED),
        ("public key", &s.mldsa_public, Algorithm::MlDsa44, USER),
        ("ID", &s.mldsa_id, Algorithm::MlDsa44, USER),
        ("private key", &s.mldsa_private, Algorithm::MlDsa44, PRIVATE),
        ("X-Wing seed", &s.xwing_seed, Algorithm::XWingMlDsa44, SEED),
        (
            "X-Wing public key",
            &s.xwing_public,
            Algorithm::XWingMlDsa44,
            CURVE,
        ),
        ("X-Wing ID", &s.xwing_id, Algorithm::XWingMlDsa44, CURVE),
    ] {
        cases.push((name, k.clone(), Some((alg, p))));
        cases.push((name, format!(" {k}"), None));
        cases.push((name, format!("{k}\n"), None));
    }
    for (name, s, want) in cases {
        assert_eq!(algorithm(&s), want.map(|(a, _)| a), "{name}");
        assert_eq!(prefix(&s), want.map(|(_, p)| p), "{name}");
    }
    // `is_post_quantum_key` checks the payload length; `algorithm` does not.
    let short = key(USER, ML_DSA_44, false, &[0; 1311]);
    assert!(!is_post_quantum_key(&short));
    assert!(algorithm(&short).is_some_and(|a| a.is_post_quantum()));
}
