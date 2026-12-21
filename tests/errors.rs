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

//! Every refusal: its `ErrorKind`, what its message says, and that the message never contains
//! the key or seed passed in.

use nats_nkeys::error::{Error, ErrorKind};
use nats_nkeys::{
    Algorithm, CurveAlgorithm, KeyPair, KeyPairType, SigningAlgorithm, check_public_key,
    decode_seed, ed25519, from_public_key,
};

// RFC 8032 section 7.1, TEST 1, as a user key, and the same seed as a curve seed.
const USER_SEED: &str = "SUAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YALCA";
const USER_PUBLIC: &str = "UDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUVAL";
const ACCOUNT_PUBLIC: &str = "AA6UAF6D5BBYSWUSW4FKOTI3P26JZGBMZ4XMJFUMYDGVL4JK6RTAZQQS";
// RFC 7748 section 6.1, Alice, as a curve key pair.
const CURVE_SEED: &str = "SXAHOB3NBJZRRJL5HQLMC4SRWJTELX2MF6D6XQEZFKYXP65FDW4SYKQZVQ";
const CURVE_PUBLIC: &str = "XCCSB4AJREYKOVDURN65ZNB665NA3PZ2BUTDQGXU5OSKTDVKTNHGULRF";

/// The message of `err` must not contain `input`, nor any 8 consecutive characters of it.
fn assert_no_echo(err: &Error, input: &str) {
    let msg = err.to_string();
    let debug = format!("{err:?}");
    if input.is_empty() {
        return;
    }
    for text in [&msg, &debug] {
        assert!(!text.contains(input), "message echoes the input: {text}");
        let trimmed = input.trim();
        if trimmed.len() >= 8 {
            for i in 0..=trimmed.len() - 8 {
                if let Some(window) = trimmed.get(i..i + 8) {
                    assert!(
                        !text.contains(window),
                        "message echoes part of the input ({window}): {text}"
                    );
                }
            }
        }
    }
}

/// Runs `f` on `input`, checks the kind and that the message says `says`, and never echoes the
/// input.
#[track_caller]
fn refused<T: std::fmt::Debug>(
    result: Result<T, Error>,
    input: &str,
    kind: ErrorKind,
    says: &str,
) -> Error {
    let err = result.expect_err("expected a refusal");
    assert_eq!(err.kind(), kind, "{err}");
    assert!(
        err.to_string().contains(says),
        "message {:?} does not say {says:?}",
        err.to_string()
    );
    assert_no_echo(&err, input);
    err
}

/// Replaces the character at `i`.
fn with_char(s: &str, i: usize, c: char) -> String {
    let mut v: Vec<char> = s.chars().collect();
    v[i] = c;
    v.into_iter().collect()
}

#[test]
fn curve_seed_to_from_seed() {
    let says = "use XKey::from_seed with the xkeys feature";
    refused(
        KeyPair::from_seed(CURVE_SEED),
        CURVE_SEED,
        ErrorKind::IncorrectKeyType,
        says,
    );
    refused(
        ed25519::KeyPair::from_seed(CURVE_SEED),
        CURVE_SEED,
        ErrorKind::IncorrectKeyType,
        says,
    );
    // The module-level decoder takes every role, curve included.
    let (role, alg, _) = decode_seed(CURVE_SEED).unwrap();
    assert_eq!((role, alg), (23 << 3, Algorithm::X25519));
}

const SIGNING: [SigningAlgorithm; 4] = [
    SigningAlgorithm::Ed25519,
    SigningAlgorithm::MlDsa44,
    SigningAlgorithm::MlDsa65,
    SigningAlgorithm::MlDsa87,
];

/// The curve role given to a signing key pair's constructor: refused with `InvalidAlgorithm`,
/// whatever the algorithm and the build, as Go nkeys main's `checkValidAlgForPrefix` refuses a
/// curve prefix with a signing algorithm with `ErrInvalidAlgorithm`. The role is checked first, so
/// a seed of the wrong length, or an ML-DSA algorithm in a build without `pq`, does not change the
/// verdict. The message points to `XKey`.
#[test]
fn curve_role_to_signing_constructors() {
    let says = "curve keys are XKeys: use XKey::new or XKey::from_raw_seed with the xkeys feature";
    for alg in SIGNING {
        for len in [32, 31] {
            let e = refused(
                KeyPair::from_raw_seed(KeyPairType::Curve, alg, &vec![7; len]),
                "",
                ErrorKind::InvalidAlgorithm,
                says,
            );
            assert!(e.to_string().contains(alg.name()), "{e}");
        }
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        {
            refused(
                KeyPair::new(KeyPairType::Curve, alg),
                "",
                ErrorKind::InvalidAlgorithm,
                says,
            );
            // A role parsed from input reaches `new` as an error, not a panic.
            let parsed: KeyPairType = "curve".parse().unwrap();
            refused(
                KeyPair::new(parsed, alg),
                "",
                ErrorKind::InvalidAlgorithm,
                says,
            );
        }
    }
    refused(
        ed25519::KeyPair::from_raw_seed(KeyPairType::Curve, &[7; 32]),
        "",
        ErrorKind::InvalidAlgorithm,
        says,
    );
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    refused(
        ed25519::KeyPair::new(KeyPairType::Curve),
        "",
        ErrorKind::InvalidAlgorithm,
        says,
    );
}

/// The checks of a raw-seed constructor run in one order in every build: the role, then the
/// seed's length, then whether the build has the algorithm. So `PostQuantumNotEnabled` means only
/// "valid, but not built", and an input that is wrong in every build gets the same kind in every
/// build.
#[test]
fn raw_seed_checks_run_in_one_order_in_every_build() {
    for alg in SIGNING {
        for len in [0, 31, 33, 64] {
            refused(
                KeyPair::from_raw_seed(KeyPairType::User, alg, &vec![1; len]),
                "",
                ErrorKind::InvalidKeyLength,
                &format!("expected a 32-byte seed, got {len} bytes"),
            );
        }
    }
    for alg in [CurveAlgorithm::X25519, CurveAlgorithm::XWingMlDsa44] {
        #[cfg(feature = "xkeys")]
        refused(
            nats_nkeys::XKey::from_raw_seed(alg, &[1; 31]),
            "",
            ErrorKind::InvalidKeyLength,
            "expected a 32-byte seed, got 31 bytes",
        );
        #[cfg(not(feature = "xkeys"))]
        let _ = alg;
    }
}

/// An ML-DSA algorithm, valid but not in a build without `pq`, is refused at run time with
/// `PostQuantumNotEnabled`, naming the feature, by every constructor that takes a signing
/// algorithm; with `pq` it makes the key.
#[test]
fn ml_dsa_needs_pq_in_every_signing_constructor() {
    for alg in [
        SigningAlgorithm::MlDsa44,
        SigningAlgorithm::MlDsa65,
        SigningAlgorithm::MlDsa87,
    ] {
        let raw = KeyPair::from_raw_seed(KeyPairType::User, alg, &[1; 32]);
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        let generated = [
            KeyPair::new(KeyPairType::Account, alg),
            KeyPair::new_user(alg),
            KeyPair::new_account(alg),
            KeyPair::new_operator(alg),
            KeyPair::new_server(alg),
            KeyPair::new_cluster(alg),
        ];
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        let generated: [Result<KeyPair, Error>; 0] = [];
        for result in std::iter::once(raw).chain(generated) {
            #[cfg(feature = "pq")]
            assert_eq!(result.unwrap().algorithm(), alg);
            #[cfg(not(feature = "pq"))]
            refused(
                result,
                "",
                ErrorKind::PostQuantumNotEnabled,
                &format!("{alg} keys need the `pq` feature"),
            );
        }
    }
}

/// X-Wing, valid but not in a build without `xkeys-pq`, is refused at run time with
/// `PostQuantumNotEnabled`, naming the feature, by both curve-key constructors, after the seed's
/// length; with `xkeys-pq` it makes the key. X25519 needs only `xkeys`.
#[cfg(feature = "xkeys")]
#[test]
fn x_wing_needs_xkeys_pq_in_every_curve_constructor() {
    use nats_nkeys::XKey;
    let alg = CurveAlgorithm::XWingMlDsa44;
    let raw = XKey::from_raw_seed(alg, &[1; 32]);
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let generated = [XKey::new(alg)];
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    let generated: [Result<XKey, Error>; 0] = [];
    for result in std::iter::once(raw).chain(generated) {
        #[cfg(feature = "xkeys-pq")]
        assert_eq!(result.unwrap().algorithm(), alg);
        #[cfg(not(feature = "xkeys-pq"))]
        match result {
            Ok(_) => panic!("made an X-Wing key without xkeys-pq"),
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::PostQuantumNotEnabled, "{e}");
                assert!(e.to_string().contains("`xkeys-pq`"), "{e}");
            }
        }
    }
    let x25519 = XKey::from_raw_seed(CurveAlgorithm::X25519, &[1; 32]).unwrap();
    assert_eq!(x25519.algorithm(), CurveAlgorithm::X25519);
    assert_eq!(x25519.id(), x25519.public_key());
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    assert_eq!(
        XKey::new(CurveAlgorithm::X25519).unwrap().algorithm(),
        CurveAlgorithm::X25519
    );
}

/// `Algorithm`, which the decoders report, converts to the constructors' types and back. An
/// algorithm of the other kind is refused with `InvalidAlgorithm`, Go's verdict for it, in every
/// build; so are names of the other kind.
#[test]
fn algorithm_conversions() {
    let all = [
        Algorithm::Ed25519,
        Algorithm::X25519,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::XWingMlDsa44,
    ];
    for alg in all {
        match SigningAlgorithm::try_from(alg) {
            Ok(signing) => {
                assert!(alg.can_verify());
                assert_eq!(Algorithm::from(signing), alg);
                assert_eq!(signing.name(), alg.name());
                assert_eq!(signing.to_string(), alg.to_string());
                assert_eq!(signing.is_post_quantum(), alg.is_post_quantum());
                assert_eq!(alg.name().parse::<SigningAlgorithm>().unwrap(), signing);
                assert!(CurveAlgorithm::try_from(alg).is_err());
            }
            Err(e) => {
                assert!(!alg.can_verify());
                assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm);
                assert_eq!(
                    alg.name().parse::<SigningAlgorithm>().unwrap_err().kind(),
                    ErrorKind::InvalidAlgorithm
                );
                let curve = CurveAlgorithm::try_from(alg).unwrap();
                assert_eq!(Algorithm::from(curve), alg);
                assert_eq!(curve.name(), alg.name());
                assert_eq!(curve.to_string(), alg.to_string());
                assert_eq!(curve.is_post_quantum(), alg.is_post_quantum());
                assert_eq!(alg.name().parse::<CurveAlgorithm>().unwrap(), curve);
            }
        }
    }
    for alg in SIGNING {
        assert_eq!(
            CurveAlgorithm::try_from(Algorithm::from(alg))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAlgorithm
        );
        assert_eq!(
            alg.name().parse::<CurveAlgorithm>().unwrap_err().kind(),
            ErrorKind::InvalidAlgorithm
        );
    }
    // Go's names, exactly, as `Algorithm`'s parser takes them.
    for name in ["ED25519", " ed25519", "unknown", ""] {
        assert!(name.parse::<SigningAlgorithm>().is_err(), "{name:?}");
        assert!(name.parse::<CurveAlgorithm>().is_err(), "{name:?}");
    }
}

#[test]
fn curve_key_to_key_pair_from_public_key() {
    refused(
        KeyPair::from_public_key(CURVE_PUBLIC),
        CURVE_PUBLIC,
        ErrorKind::IncorrectKeyType,
        "use XKey::from_public_key with the xkeys feature",
    );
    // The module-level decoder accepts it, as Go does.
    let (role, alg, _) = from_public_key(CURVE_PUBLIC).unwrap();
    assert_eq!((role, alg), (23 << 3, Algorithm::X25519));
}

#[test]
fn unknown_seed_type_or_prefix() {
    let says = "not a known nkey";
    // A seed whose role byte names no role (B, an unused letter), CRC valid.
    let unknown_role = "SBAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YHZX4";
    // A seed whose role is the seed prefix itself, and one whose role is the private prefix.
    let role_seed = "SSAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YBMJI";
    let role_private = "SPAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YFVZU";
    // 58 characters that are not a seed: the first byte is a user prefix.
    let not_seed_prefix = "UAAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YDTFE";
    for seed in [unknown_role, role_seed, role_private, not_seed_prefix] {
        refused(
            KeyPair::from_seed(seed),
            seed,
            ErrorKind::InvalidPrefix,
            says,
        );
        refused(decode_seed(seed), seed, ErrorKind::InvalidPrefix, says);
    }
    // Public keys with the prefix B (no type), P (private) and S (seed), CRC valid.
    for public in [
        "BDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRVIS2",
        "PDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRV664",
        "SDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUDHO",
    ] {
        refused(
            KeyPair::from_public_key(public),
            public,
            ErrorKind::InvalidPrefix,
            says,
        );
        refused(
            from_public_key(public),
            public,
            ErrorKind::InvalidPrefix,
            says,
        );
    }
    // A role name or byte that names no type.
    refused(
        "module".parse::<KeyPairType>(),
        "module",
        ErrorKind::InvalidPrefix,
        "not a known key pair type",
    );
    refused(
        KeyPairType::try_from(12u8 << 3),
        "",
        ErrorKind::InvalidPrefix,
        "not the prefix of a known key pair type",
    );
    refused(
        KeyPairType::try_from((20u8 << 3) | 1),
        "",
        ErrorKind::InvalidPrefix,
        "not the prefix of a known key pair type",
    );
}

#[test]
fn wrong_length() {
    let says = "whitespace around a key is ignored, whitespace inside it is not";
    for seed in [
        // Whitespace inside the seed is not trimmed: the length is counted after trimming.
        format!("{}\n{}", &USER_SEED[..30], &USER_SEED[30..]),
        format!("{} {}", &USER_SEED[..1], &USER_SEED[1..]),
        USER_SEED[..57].to_owned(),
        format!("{USER_SEED}======"),
        String::new(),
    ] {
        let err = refused(
            KeyPair::from_seed(&seed),
            &seed,
            ErrorKind::InvalidKeyLength,
            says,
        );
        // The message names both seed lengths, and counts characters.
        let expected = format!(
            "not the length of a seed (58 characters, or 61 with `PQ` after the role letter), got \
             {} characters;",
            seed.trim().len()
        );
        assert!(err.to_string().contains(&expected), "{err}");
        refused(decode_seed(&seed), &seed, ErrorKind::InvalidKeyLength, says);
    }
    for public in [
        format!("{}\r\n{}", &USER_PUBLIC[..28], &USER_PUBLIC[28..]),
        format!("{USER_PUBLIC}="),
        USER_PUBLIC[..55].to_owned(),
        // A seed is two characters longer than a public key.
        USER_SEED.to_owned(),
        // 56 characters, 57 bytes: the length is counted in bytes, and the message says both.
        format!("{}\u{e9}", &USER_PUBLIC[..55]),
    ] {
        let err = refused(
            KeyPair::from_public_key(&public),
            &public,
            ErrorKind::InvalidKeyLength,
            says,
        );
        let trimmed = public.trim();
        let (chars, bytes) = (trimmed.chars().count(), trimmed.len());
        let got = if chars == bytes {
            format!("{chars} characters;")
        } else {
            format!("{chars} characters ({bytes} bytes);")
        };
        let expected = format!("not the length of a public key, got {got}");
        assert!(err.to_string().contains(&expected), "{err}");
        refused(
            from_public_key(&public),
            &public,
            ErrorKind::InvalidKeyLength,
            says,
        );
    }
    // A public key passed as a seed.
    refused(
        KeyPair::from_seed(USER_PUBLIC),
        USER_PUBLIC,
        ErrorKind::InvalidKeyLength,
        says,
    );
}

#[test]
fn not_canonical() {
    let says = "not a canonical nkey encoding";
    let seeds = [
        // Lower case.
        USER_SEED.to_lowercase(),
        with_char(USER_SEED, 10, 'x'),
        // Padding in place of a character, and CR or LF in place of one.
        with_char(USER_SEED, 57, '='),
        with_char(USER_SEED, 30, '\n'),
        with_char(USER_SEED, 30, '\r'),
        // Characters outside the alphabet.
        with_char(USER_SEED, 5, '1'),
        with_char(USER_SEED, 5, '0'),
        with_char(USER_SEED, 5, '8'),
        with_char(USER_SEED, 5, ' '),
        // A non-zero unused bit in the last character (CRC unchanged).
        "SUAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YALCB".to_owned(),
        // Non-zero low bits in the role byte, CRC recomputed.
        "SUAZ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YGXTU".to_owned(),
        "SADUZTIITMUP7FW2TW3MGRXMCFHA6W4KGGPTLK5GETNIZ5XNJ64KN67K64".to_owned(),
    ];
    for seed in &seeds {
        refused(
            KeyPair::from_seed(seed),
            seed,
            ErrorKind::CodecFailure,
            says,
        );
        refused(decode_seed(seed), seed, ErrorKind::CodecFailure, says);
    }
    let publics = [
        USER_PUBLIC.to_lowercase(),
        with_char(USER_PUBLIC, 55, '='),
        with_char(USER_PUBLIC, 20, '\n'),
        with_char(USER_PUBLIC, 3, '9'),
        // Non-zero low bits in the prefix byte, CRC recomputed.
        "UHLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRVCEG".to_owned(),
        "OT6FDTMOMIMKDI4NUR7NAARQ6BMAQFXNCO5DGA5MLXVZCFKISCACKCI7".to_owned(),
    ];
    for public in &publics {
        refused(
            KeyPair::from_public_key(public),
            public,
            ErrorKind::CodecFailure,
            says,
        );
        refused(
            from_public_key(public),
            public,
            ErrorKind::CodecFailure,
            says,
        );
    }
}

#[test]
fn checksum_mismatch() {
    let says = "checksum mismatch";
    for seed in [
        "SUAJ2YNRTXX72WTAXKCEA5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YALCA",
        // The CRC stored big-endian.
        "SUAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YAQBM",
    ] {
        refused(
            KeyPair::from_seed(seed),
            seed,
            ErrorKind::ChecksumFailure,
            says,
        );
        refused(decode_seed(seed), seed, ErrorKind::ChecksumFailure, says);
    }
    for public in [
        "UDLVVGABQKYQVN6VJP7NASLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUVAL",
        "UDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUVAA",
        "UDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUC2U",
    ] {
        refused(
            KeyPair::from_public_key(public),
            public,
            ErrorKind::ChecksumFailure,
            says,
        );
        refused(
            from_public_key(public),
            public,
            ErrorKind::ChecksumFailure,
            says,
        );
    }
}

#[test]
fn small_order_or_not_a_point() {
    let says = "not a valid Ed25519 public key";
    for public in [
        // Small-order: the identity, an order-8 point, y = p + 1 non-canonical, sign bit set.
        "UAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABVBG",
        "UATORFMPYKZCPMCFYP2IT4XPTDYNLX5MAXJ4MMZZWE4AFCDNKP6AKIUQ",
        "UDXP77777777777777777777777777777777777777777777777X6LPX",
        "UAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAXFX",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        // Not a curve point.
        "UABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHWN",
        "AADQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB446",
    ] {
        refused(
            KeyPair::from_public_key(public),
            public,
            ErrorKind::VerifyError,
            says,
        );
        refused(
            from_public_key(public),
            public,
            ErrorKind::VerifyError,
            says,
        );
        refused(
            check_public_key(public, KeyPairType::User),
            public,
            ErrorKind::VerifyError,
            says,
        );
    }
    // Neither rule applies to a curve key: the all-zero X25519 key decodes, as in Go. (`seal` and
    // `open` refuse it as a peer, since its X25519 shared secret is all zeros; tests/xkeys.rs.)
    let zero_curve = "XAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAPQN";
    let decoded = from_public_key(zero_curve).expect("curve keys are not checked for order");
    assert_eq!(decoded, (23 << 3, Algorithm::X25519, vec![0; 32]));
}

#[test]
fn wrong_role_in_a_typed_check() {
    let err = refused(
        check_public_key(ACCOUNT_PUBLIC, KeyPairType::User),
        ACCOUNT_PUBLIC,
        ErrorKind::IncorrectKeyType,
        "wrong role: expected user, got account",
    );
    assert_eq!(err.kind(), ErrorKind::IncorrectKeyType);
    refused(
        check_public_key(CURVE_PUBLIC, KeyPairType::Operator),
        CURVE_PUBLIC,
        ErrorKind::IncorrectKeyType,
        "wrong role: expected operator, got curve",
    );
    refused(
        check_public_key(USER_PUBLIC, KeyPairType::Curve),
        USER_PUBLIC,
        ErrorKind::IncorrectKeyType,
        "wrong role: expected curve, got user",
    );
}

#[test]
fn signing_and_verifying_refusals() {
    let verifier = KeyPair::from_public_key(USER_PUBLIC).unwrap();
    refused(
        verifier.sign(b"x"),
        USER_PUBLIC,
        ErrorKind::SignatureError,
        "cannot sign",
    );
    refused(
        verifier.seed(),
        USER_PUBLIC,
        ErrorKind::IncorrectKeyType,
        "no seed",
    );
    let signer = KeyPair::from_seed(USER_SEED).unwrap();
    let sig = signer.sign(b"message").unwrap();
    for bad_len in [0usize, 63, 65] {
        refused(
            signer.verify(b"message", &vec![0; bad_len]),
            USER_SEED,
            ErrorKind::InvalidSignatureLength,
            &format!("expected a 64-byte signature, got {bad_len} bytes"),
        );
    }
    refused(
        signer.verify(b"other message", &sig),
        USER_SEED,
        ErrorKind::VerifyError,
        "the signature does not match",
    );
    refused(
        verifier.verify(b"other message", &sig),
        USER_PUBLIC,
        ErrorKind::VerifyError,
        "the signature does not match",
    );
}
