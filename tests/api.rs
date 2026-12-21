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

//! The public API: the calls existing `nkeys` code makes, the key pair over algorithms, the
//! module-level decoders, the typed checks, and the rules every parse follows.

use curve25519_dalek::scalar::{Scalar, clamp_integer};
use nats_nkeys::error::ErrorKind;
use nats_nkeys::{
    Algorithm, KeyPair, KeyPairType, SigningAlgorithm, check_public_key, decode_seed, ed25519,
    from_public_key, is_valid_public_account_key, is_valid_public_cluster_key,
    is_valid_public_curve_key, is_valid_public_key, is_valid_public_operator_key,
    is_valid_public_server_key, is_valid_public_user_key,
};
use sha2::{Digest, Sha512};

// RFC 8032 section 7.1, TEST 1: seed, public key, and the signature of the empty message.
const RFC8032_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const RFC8032_PUBLIC: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const RFC8032_SIG_EMPTY: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
const USER_SEED: &str = "SUAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YALCA";
const USER_PUBLIC: &str = "UDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUVAL";
const CURVE_PUBLIC: &str = "XCCSB4AJREYKOVDURN65ZNB665NA3PZ2BUTDQGXU5OSKTDVKTNHGULRF";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const ROLES: [(KeyPairType, char, u8); 5] = [
    (KeyPairType::Operator, 'O', 14 << 3),
    (KeyPairType::Account, 'A', 0),
    (KeyPairType::User, 'U', 20 << 3),
    (KeyPairType::Server, 'N', 13 << 3),
    (KeyPairType::Cluster, 'C', 2 << 3),
];

#[test]
fn rfc8032_test_1_round_trip() {
    let kp = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &RFC8032_SEED)
        .unwrap();
    assert_eq!(&*kp.seed().unwrap(), USER_SEED);
    assert_eq!(kp.public_key(), USER_PUBLIC);
    assert_eq!(hex(&kp.sign(b"").unwrap()), RFC8032_SIG_EMPTY);
    assert_eq!(
        from_public_key(USER_PUBLIC).unwrap(),
        (20 << 3, Algorithm::Ed25519, RFC8032_PUBLIC.to_vec())
    );
    assert_eq!(
        decode_seed(USER_SEED).unwrap(),
        (20 << 3, Algorithm::Ed25519, RFC8032_SEED.to_vec())
    );
    let again = KeyPair::from_seed(USER_SEED).unwrap();
    assert_eq!(again.public_key(), USER_PUBLIC);
    assert_eq!(again.key_pair_type(), KeyPairType::User);
}

#[test]
fn every_role_round_trips() {
    for (role, letter, byte) in ROLES {
        let kp =
            KeyPair::from_raw_seed(role.clone(), SigningAlgorithm::Ed25519, &[42; 32]).unwrap();
        let seed = kp.seed().unwrap();
        let public = kp.public_key();
        assert_eq!(seed.len(), 58);
        assert_eq!(public.len(), 56);
        assert!(seed.starts_with(&format!("S{letter}")), "{letter}");
        assert!(public.starts_with(letter));
        let from_seed = KeyPair::from_seed(&seed).unwrap();
        assert_eq!(from_seed.public_key(), public);
        assert_eq!(from_seed.key_pair_type(), role);
        let from_public = KeyPair::from_public_key(&public).unwrap();
        assert_eq!(from_public.key_pair_type(), role);
        assert_eq!(from_public.public_key(), public);
        assert_eq!(
            decode_seed(&seed).unwrap(),
            (byte, Algorithm::Ed25519, vec![42; 32])
        );
        assert_eq!(from_public_key(&public).unwrap().0, byte);
        let sig = kp.sign(b"payload").unwrap();
        from_public.verify(b"payload", &sig).unwrap();
        assert!(check_public_key(&public, role.clone()).is_ok());
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn generated_key_pairs_have_their_role() {
    type Generate = fn(SigningAlgorithm) -> Result<KeyPair, nats_nkeys::error::Error>;
    let cases: [(Generate, KeyPairType, char); 5] = [
        (KeyPair::new_user, KeyPairType::User, 'U'),
        (KeyPair::new_account, KeyPairType::Account, 'A'),
        (KeyPair::new_operator, KeyPairType::Operator, 'O'),
        (KeyPair::new_server, KeyPairType::Server, 'N'),
        (KeyPair::new_cluster, KeyPairType::Cluster, 'C'),
    ];
    for (new, role, letter) in cases {
        let kp = new(SigningAlgorithm::Ed25519).unwrap();
        assert_eq!(kp.key_pair_type(), role);
        assert!(kp.public_key().starts_with(letter));
        assert!(kp.seed().unwrap().starts_with(&format!("S{letter}")));
        let kp2 = KeyPair::new(role.clone(), SigningAlgorithm::Ed25519).unwrap();
        assert_eq!(kp2.key_pair_type(), role);
        assert_ne!(kp.public_key(), kp2.public_key());
    }
}

/// Every constructor makes a key of the algorithm it is given, as Go nkeys main's `CreatePair`,
/// `CreateUser` family and `FromRawSeed` do; with Ed25519, in every build, a 58-character seed and
/// a 56-character public key that is its own ID. `algorithm()` and `id()` are in every build.
#[test]
fn ed25519_constructors_make_ed25519_keys() {
    let mut made = vec![
        KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &[1; 32]).unwrap(),
        KeyPair::from_raw_seed(
            KeyPairType::Account,
            SigningAlgorithm::Ed25519,
            &[2u8; 32][..],
        )
        .unwrap(),
        KeyPair::from_raw_seed(KeyPairType::Server, SigningAlgorithm::Ed25519, &vec![3; 32])
            .unwrap(),
        KeyPair::from_raw_seed(
            KeyPairType::Cluster,
            SigningAlgorithm::Ed25519,
            &zeroize::Zeroizing::new([4; 32]),
        )
        .unwrap(),
    ];
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        type Generate = fn(SigningAlgorithm) -> Result<KeyPair, nats_nkeys::error::Error>;
        let named: [Generate; 5] = [
            KeyPair::new_user,
            KeyPair::new_account,
            KeyPair::new_operator,
            KeyPair::new_server,
            KeyPair::new_cluster,
        ];
        made.extend(
            named
                .iter()
                .map(|new| new(SigningAlgorithm::Ed25519).unwrap()),
        );
        made.push(KeyPair::new(KeyPairType::Operator, SigningAlgorithm::Ed25519).unwrap());
    }
    for kp in made {
        assert!(matches!(kp, KeyPair::Ed25519(_)), "{kp:?}");
        assert_eq!(kp.algorithm(), SigningAlgorithm::Ed25519);
        assert_eq!(kp.id(), kp.public_key());
        let seed = kp.seed().unwrap();
        assert_eq!(seed.len(), 58, "{kp:?}");
        assert!(!nats_nkeys::is_post_quantum_key(&seed), "{kp:?}");
        assert_eq!(kp.public_key().len(), 56, "{kp:?}");
        assert_eq!(kp.sign(b"m").unwrap().len(), ed25519::SIGNATURE_LENGTH);
    }
    // The raw seed is the seed: the same bytes give the same key, whichever way they are passed.
    let a = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &[9; 32]).unwrap();
    let b = ed25519::KeyPair::from_raw_seed(KeyPairType::User, &[9; 32]).unwrap();
    assert_eq!(&*a.seed().unwrap(), &*b.seed().unwrap());
    assert_eq!(
        decode_seed(&a.seed().unwrap()).unwrap(),
        (20 << 3, Algorithm::Ed25519, vec![9; 32])
    );
}

/// A key's algorithm passes on to the keys it issues, as Go's guide has it,
/// `CreateUser(accKP.Algorithm())`: in every build, since `algorithm()` is.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn a_child_key_takes_its_issuer_s_algorithm() {
    let account = KeyPair::new_account(SigningAlgorithm::Ed25519).unwrap();
    let user = KeyPair::new_user(account.algorithm()).unwrap();
    assert_eq!(user.algorithm(), account.algorithm());
    assert_eq!(user.key_pair_type(), KeyPairType::User);
}

#[test]
fn the_wrapper_is_the_ed25519_type() {
    let kp = KeyPair::from_seed(USER_SEED).unwrap();
    let inner = ed25519::KeyPair::from_seed(USER_SEED).unwrap();
    #[allow(unreachable_patterns)]
    match &kp {
        KeyPair::Ed25519(e) => {
            assert_eq!(e.public_key(), inner.public_key());
            assert_eq!(&*e.seed().unwrap(), &*inner.seed().unwrap());
        }
        _ => unreachable!("Ed25519 is the one algorithm"),
    }
    assert_eq!(
        kp.sign(b"m").unwrap(),
        inner.sign(b"m").unwrap(),
        "Ed25519 signatures are deterministic"
    );
    assert_eq!(kp.sign(b"m").unwrap().len(), ed25519::SIGNATURE_LENGTH);
}

#[test]
fn debug_is_redacted() {
    let kp = KeyPair::from_seed(USER_SEED).unwrap();
    for text in [
        format!("{kp:?}"),
        format!("{kp:#?}"),
        format!("{:?}", ed25519::KeyPair::from_seed(USER_SEED).unwrap()),
        format!("{:?}", kp.seed().unwrap()),
    ] {
        assert!(!text.contains(&USER_SEED[..12]), "{text}");
        assert!(!text.contains(&USER_SEED[2..20]), "{text}");
    }
    assert_eq!(format!("{kp:?}"), "KeyPair (User)");
    assert_eq!(
        format!("{:?}", kp.seed().unwrap()),
        "SecretString(<redacted>)"
    );
}

#[test]
fn clones_are_independent_and_equal() {
    let kp = KeyPair::from_seed(USER_SEED).unwrap();
    let copy = kp.clone();
    drop(kp);
    assert_eq!(copy.public_key(), USER_PUBLIC);
    assert_eq!(&*copy.seed().unwrap(), USER_SEED);
    let seed = copy.seed().unwrap();
    let seed_copy = seed.clone();
    drop(seed);
    assert_eq!(&*seed_copy, USER_SEED);
}

#[test]
fn key_pairs_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<KeyPair>();
    assert_send_sync::<ed25519::KeyPair>();
    assert_send_sync::<nats_nkeys::SecretString>();
}

#[test]
fn key_pair_type_from_str_and_byte() {
    for (role, _, byte) in ROLES {
        assert_eq!(KeyPairType::try_from(byte).unwrap(), role);
    }
    assert_eq!(
        KeyPairType::try_from(23u8 << 3).unwrap(),
        KeyPairType::Curve
    );
    for (name, role) in [
        ("SERVER", KeyPairType::Server),
        ("cluster", KeyPairType::Cluster),
        ("Operator", KeyPairType::Operator),
        ("account", KeyPairType::Account),
        ("USER", KeyPairType::User),
        ("curve", KeyPairType::Curve),
    ] {
        assert_eq!(name.parse::<KeyPairType>().unwrap(), role);
    }
    for name in ["", "module", "service", "users", " user"] {
        let err = name.parse::<KeyPairType>().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPrefix);
    }
    // Every byte that is not one of the six prefixes is refused.
    let known = [0u8, 2 << 3, 13 << 3, 14 << 3, 20 << 3, 23 << 3];
    for b in 0..=255u8 {
        assert_eq!(KeyPairType::try_from(b).is_ok(), known.contains(&b), "{b}");
    }
}

#[test]
fn module_level_from_public_key_takes_curve_keys_unchecked() {
    // RFC 7748 Alice's public key.
    let (role, alg, key) = from_public_key(CURVE_PUBLIC).unwrap();
    assert_eq!((role, alg), (23 << 3, Algorithm::X25519));
    assert_eq!(
        hex(&key),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert!(is_valid_public_key(CURVE_PUBLIC));
    assert!(is_valid_public_curve_key(CURVE_PUBLIC));
    assert!(!is_valid_public_user_key(CURVE_PUBLIC));
}

/// Whitespace around a key is ignored, as Go nkeys v0.5.1's `FromSeed`, `FromPublicKey` and
/// `DecodeSeed` ignore it (`bytes.TrimSpace`, `strings.TrimSpace`: Unicode white space), and the
/// key is the one of the canonical string, byte for byte. Whitespace inside a key is refused, and
/// the checks, as Go's `IsValidPublic*Key`, ignore none.
#[test]
fn whitespace_around_a_key_is_ignored() {
    let canonical_seed = KeyPair::from_seed(USER_SEED).unwrap();
    let pads = [
        ("", "\n"),
        ("", "\r\n"),
        ("\n", ""),
        (" ", " "),
        ("\t", "\u{b}\u{c}"),
        // Unicode white space Go's unicode.IsSpace counts too: NEL, NBSP, ideographic space.
        ("\u{85}", "\u{a0}"),
        ("\u{3000}", "\u{2028}"),
    ];
    for (before, after) in pads {
        let seed = format!("{before}{USER_SEED}{after}");
        let kp = KeyPair::from_seed(&seed).unwrap();
        assert_eq!(&*kp.seed().unwrap(), USER_SEED, "{seed:?}");
        assert_eq!(kp.public_key(), USER_PUBLIC);
        assert_eq!(kp.sign(b"m").unwrap(), canonical_seed.sign(b"m").unwrap());
        assert_eq!(
            ed25519::KeyPair::from_seed(&seed).unwrap().public_key(),
            USER_PUBLIC
        );
        assert_eq!(
            decode_seed(&seed).unwrap(),
            (20 << 3, Algorithm::Ed25519, RFC8032_SEED.to_vec())
        );

        let public = format!("{before}{USER_PUBLIC}{after}");
        assert_eq!(
            KeyPair::from_public_key(&public).unwrap().public_key(),
            USER_PUBLIC
        );
        assert_eq!(
            ed25519::KeyPair::from_public_key(&public)
                .unwrap()
                .public_key(),
            USER_PUBLIC
        );
        assert_eq!(
            from_public_key(&public).unwrap(),
            (20 << 3, Algorithm::Ed25519, RFC8032_PUBLIC.to_vec())
        );
        // The checks are Go's IsValidPublic*Key, which trim nothing.
        assert!(!is_valid_public_key(&public));
        assert!(!is_valid_public_user_key(&public));
        assert!(check_public_key(&public, KeyPairType::User).is_err());
    }
    // Inside a key, whitespace is refused, line endings included; so are characters that look
    // blank but are not Unicode white space (zero width space, byte order mark).
    for inside in [
        format!("{}\n{}", &USER_SEED[..30], &USER_SEED[30..]),
        format!("{} {}", &USER_SEED[..2], &USER_SEED[2..]),
        format!("{USER_SEED}\u{200b}"),
        format!("\u{feff}{USER_SEED}"),
    ] {
        assert!(KeyPair::from_seed(&inside).is_err(), "{inside:?}");
        assert!(decode_seed(&inside).is_err(), "{inside:?}");
    }
    for inside in [
        format!("{}\r\n{}", &USER_PUBLIC[..28], &USER_PUBLIC[28..]),
        format!("{}\t{}", &USER_PUBLIC[..1], &USER_PUBLIC[1..]),
    ] {
        assert!(KeyPair::from_public_key(&inside).is_err(), "{inside:?}");
        assert!(from_public_key(&inside).is_err(), "{inside:?}");
    }
    // Only whitespace is not a key.
    assert!(KeyPair::from_seed(" \n ").is_err());
    assert!(from_public_key("\r\n").is_err());
}

#[test]
fn typed_checks() {
    type Check = fn(&str) -> bool;
    let checks: [(Check, KeyPairType); 5] = [
        (is_valid_public_operator_key, KeyPairType::Operator),
        (is_valid_public_account_key, KeyPairType::Account),
        (is_valid_public_user_key, KeyPairType::User),
        (is_valid_public_server_key, KeyPairType::Server),
        (is_valid_public_cluster_key, KeyPairType::Cluster),
    ];
    for (role, _, _) in ROLES {
        let public = KeyPair::from_raw_seed(role.clone(), SigningAlgorithm::Ed25519, &[9; 32])
            .unwrap()
            .public_key();
        assert!(is_valid_public_key(&public));
        assert!(!is_valid_public_curve_key(&public));
        for (check, check_role) in &checks {
            assert_eq!(check(&public), *check_role == role, "{public}");
        }
        // A seed is never a valid public key.
        let seed = KeyPair::from_raw_seed(role, SigningAlgorithm::Ed25519, &[9; 32])
            .unwrap()
            .seed()
            .unwrap();
        assert!(!is_valid_public_key(&seed));
    }
    for bad in [
        "",
        "U",
        USER_SEED,
        &USER_PUBLIC.to_lowercase(),
        &format!("{USER_PUBLIC}\n"),
    ] {
        assert!(!is_valid_public_key(bad));
        assert!(!is_valid_public_user_key(bad));
    }
}

/// Verification keeps Go's acceptance: cofactorless, with a small-order `R` accepted (where
/// `verify_strict` refuses it) and a non-canonical `S` refused.
#[test]
fn verify_is_go_verify_not_verify_strict() {
    let msg = b"small-order R";
    let a = {
        let h = Sha512::digest(RFC8032_SEED);
        let mut lower = [0u8; 32];
        lower.copy_from_slice(&h[..32]);
        Scalar::from_bytes_mod_order(clamp_integer(lower))
    };
    // R is the identity, a small-order point; S = k a, so [S]B = [k]A = R + [k]A.
    let r = {
        let mut r = [0u8; 32];
        r[0] = 1;
        r
    };
    let k = {
        let mut hasher = Sha512::new();
        hasher.update(r);
        hasher.update(RFC8032_PUBLIC);
        hasher.update(msg);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&hasher.finalize());
        Scalar::from_bytes_mod_order_wide(&wide)
    };
    let s = k * a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..].copy_from_slice(s.as_bytes());

    let dalek = ed25519_dalek::VerifyingKey::from_bytes(&RFC8032_PUBLIC).unwrap();
    let dalek_sig = ed25519_dalek::Signature::from_bytes(&sig);
    assert!(
        dalek.verify_strict(msg, &dalek_sig).is_err(),
        "verify_strict refuses a small-order R"
    );
    let kp = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &RFC8032_SEED)
        .unwrap();
    kp.verify(msg, &sig)
        .expect("a small-order R verifies, as in Go");
    KeyPair::from_public_key(USER_PUBLIC)
        .unwrap()
        .verify(msg, &sig)
        .expect("a small-order R verifies, as in Go");
}

/// A signature whose S is not canonical (S + L, the same scalar plus the group order) is
/// refused, as Go's `ed25519.Verify` refuses it, whatever features of ed25519-dalek are on: its
/// `legacy_compatibility` feature, which any crate in a dependent's tree can turn on, makes the
/// library accept such an S. CI runs this test with that feature on too.
#[test]
fn non_canonical_s_is_refused_whatever_dalek_features() {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let signer =
        KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &RFC8032_SEED)
            .unwrap();
    let verifier = KeyPair::from_public_key(USER_PUBLIC).unwrap();
    for msg in [&b""[..], b"m", b"hello nats", &[0u8; 1000]] {
        let good = signer.sign(msg).unwrap();
        let mut s_plus_l = good.clone();
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(s_plus_l[32 + i]) + u16::from(L[i]) + carry;
            s_plus_l[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        // S + L is below 2^253, so only a full canonicity check refuses it.
        assert_eq!(s_plus_l[63] & 0xe0, 0);
        for kp in [&signer, &verifier] {
            kp.verify(msg, &good).unwrap();
            let err = kp.verify(msg, &s_plus_l).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::VerifyError, "{err}");
        }
    }
}

/// Every single-character substitution of a valid key is refused: the CRC catches it, or the
/// character's unused bits do (where Go accepts three per seed).
#[test]
fn every_single_character_substitution_is_refused() {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let kp = KeyPair::from_raw_seed(KeyPairType::Account, SigningAlgorithm::Ed25519, &[0x5a; 32])
        .unwrap();
    let seed = kp.seed().unwrap().to_string();
    let public = kp.public_key();
    for (key, is_seed) in [
        (seed.as_str(), true),
        (public.as_str(), false),
        (USER_SEED, true),
    ] {
        for i in 0..key.len() {
            for &c in ALPHABET {
                if key.as_bytes()[i] == c {
                    continue;
                }
                let mut bytes = key.as_bytes().to_vec();
                bytes[i] = c;
                let changed = String::from_utf8(bytes).unwrap();
                if is_seed {
                    assert!(KeyPair::from_seed(&changed).is_err(), "{i} {}", c as char);
                    assert!(decode_seed(&changed).is_err());
                } else {
                    assert!(from_public_key(&changed).is_err(), "{i} {}", c as char);
                }
            }
        }
    }
}

/// No input panics: every length up to 64, filled from the alphabet, other ASCII and bytes
/// that are not ASCII.
#[test]
fn no_input_panics() {
    let fills = ["A", "7", "a", "=", "\n", "\u{e9}", "\0", "Z2"];
    for len in 0..=64 {
        for fill in fills {
            let s: String = fill.repeat(len);
            let _ = KeyPair::from_seed(&s);
            let _ = KeyPair::from_public_key(&s);
            let _ = from_public_key(&s);
            let _ = decode_seed(&s);
            let _ = is_valid_public_key(&s);
            let _ = s.parse::<KeyPairType>();
        }
    }
}
