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

//! The post-quantum API's refusals and round trips, beyond Go's vectors: roles and algorithms,
//! curve keys kept out of `KeyPair`, IDs against public keys, credentials and key files holding
//! post-quantum keys, and what `Debug` shows.

#![cfg(feature = "pq")]

use std::str::FromStr;

use nats_nkeys::error::ErrorKind;
use nats_nkeys::{
    Algorithm, KeyKind, KeyPair, KeyPairType, SigningAlgorithm, check_id, check_public_key,
    decode_key, encode_public_key, encode_seed, id_from_public_key, is_valid_account_id,
    is_valid_id, is_valid_public_key, is_valid_public_user_key, is_valid_user_id,
    match_public_key_to_id, parse_decorated_nkey, parse_decorated_user_nkey, parse_key_file,
};

const MLDSA: [SigningAlgorithm; 3] = [
    SigningAlgorithm::MlDsa44,
    SigningAlgorithm::MlDsa65,
    SigningAlgorithm::MlDsa87,
];
const SIGNING_ROLES: [KeyPairType; 5] = [
    KeyPairType::Operator,
    KeyPairType::Account,
    KeyPairType::User,
    KeyPairType::Server,
    KeyPairType::Cluster,
];

#[test]
fn algorithm_names_round_trip() {
    for alg in [
        Algorithm::Ed25519,
        Algorithm::X25519,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::XWingMlDsa44,
    ] {
        assert_eq!(Algorithm::from_str(alg.name()).unwrap(), alg);
        assert_eq!(alg.to_string(), alg.name());
        assert_eq!(
            alg.is_post_quantum(),
            !matches!(alg, Algorithm::Ed25519 | Algorithm::X25519)
        );
    }
    assert_eq!(
        Algorithm::from_str("ML-DSA-44").unwrap_err().kind(),
        ErrorKind::InvalidAlgorithm
    );
}

/// Every ML-DSA algorithm with every signing role: generated, through its seed string and its
/// public key and back, with the string lengths Go's format gives.
#[test]
fn every_role_and_algorithm_round_trips() {
    for alg in MLDSA {
        let (public_len, id_len) = match alg {
            SigningAlgorithm::MlDsa44 => (2108, 60),
            SigningAlgorithm::MlDsa65 => (3132, 85),
            _ => (4156, 111),
        };
        for role in SIGNING_ROLES {
            let kp = KeyPair::new(role.clone(), alg).unwrap();
            assert!(matches!(kp, KeyPair::MlDsa(_)));
            assert_eq!(kp.algorithm(), alg);
            assert_eq!(kp.key_pair_type(), role);
            let seed = kp.seed().unwrap();
            assert_eq!(seed.len(), 61);
            let public = kp.public_key();
            assert_eq!(public.len(), public_len);
            assert_eq!(&public[1..3], "PQ");
            let id = kp.id();
            assert_eq!(id.len(), id_len);
            assert_eq!(id_from_public_key(&public).unwrap(), id);
            check_public_key(&public, role.clone()).unwrap();
            check_id(&id, role.clone()).unwrap();

            let back = KeyPair::from_seed(&seed).unwrap();
            assert_eq!(back.public_key(), public);
            let sig = back.sign(b"round trip").unwrap();
            KeyPair::from_public_key(&public)
                .unwrap()
                .verify(b"round trip", &sig)
                .unwrap();
        }
    }
}

/// The role-named constructors make the algorithm they are given, ML-DSA included, as Go nkeys
/// main's `CreateUser(alg)` family does; and a child key can take its issuer's algorithm.
#[test]
fn role_named_constructors_take_the_algorithm() {
    type Generate = fn(SigningAlgorithm) -> Result<KeyPair, nats_nkeys::error::Error>;
    let named: [(Generate, KeyPairType); 5] = [
        (KeyPair::new_user, KeyPairType::User),
        (KeyPair::new_account, KeyPairType::Account),
        (KeyPair::new_operator, KeyPairType::Operator),
        (KeyPair::new_server, KeyPairType::Server),
        (KeyPair::new_cluster, KeyPairType::Cluster),
    ];
    for alg in MLDSA.into_iter().chain([SigningAlgorithm::Ed25519]) {
        for (new, role) in &named {
            let kp = new(alg).unwrap();
            assert_eq!(kp.algorithm(), alg);
            assert_eq!(&kp.key_pair_type(), role);
        }
    }
    let account = KeyPair::new_account(SigningAlgorithm::MlDsa65).unwrap();
    let user = KeyPair::new_user(account.algorithm()).unwrap();
    assert_eq!(user.algorithm(), SigningAlgorithm::MlDsa65);
    assert!(user.id().starts_with("UPQ3"));
}

/// The concrete ML-DSA type takes the signing algorithm too, and refuses Ed25519 and the curve
/// role with `InvalidAlgorithm`, as before.
#[test]
fn the_concrete_ml_dsa_type_takes_a_signing_algorithm() {
    for alg in MLDSA {
        let kp =
            nats_nkeys::mldsa::KeyPair::from_raw_seed(KeyPairType::User, alg, &[3; 32]).unwrap();
        assert_eq!(kp.algorithm(), alg);
        // The seed goes in as `KeyPair::from_raw_seed` takes it: a wiped buffer, a slice, a Vec.
        let seed = zeroize::Zeroizing::new([3u8; 32]);
        for again in [
            nats_nkeys::mldsa::KeyPair::from_raw_seed(KeyPairType::User, alg, &seed),
            nats_nkeys::mldsa::KeyPair::from_raw_seed(KeyPairType::User, alg, &seed[..]),
            nats_nkeys::mldsa::KeyPair::from_raw_seed(KeyPairType::User, alg, &seed.to_vec()),
        ] {
            assert_eq!(&*again.unwrap().seed().unwrap(), &*kp.seed().unwrap());
        }
        let e = nats_nkeys::mldsa::KeyPair::from_raw_seed(KeyPairType::User, alg, &[3; 31])
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKeyLength);
        assert_eq!(
            &*KeyPair::from_raw_seed(KeyPairType::User, alg, &[3; 32])
                .unwrap()
                .seed()
                .unwrap(),
            &*kp.seed().unwrap()
        );
        let e = nats_nkeys::mldsa::KeyPair::new(KeyPairType::Curve, alg).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm);
    }
    let e =
        nats_nkeys::mldsa::KeyPair::new(KeyPairType::User, SigningAlgorithm::Ed25519).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm);
}

#[test]
fn roles_and_algorithms_that_do_not_go_together() {
    for alg in MLDSA.into_iter().chain([SigningAlgorithm::Ed25519]) {
        let e = KeyPair::from_raw_seed(KeyPairType::Curve, alg, &[0; 32]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm, "{alg}");
        let e = KeyPair::new(KeyPairType::Curve, alg).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm, "{alg}");
        assert_eq!(
            encode_seed(KeyPairType::Curve, alg.into(), &[0; 32])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAlgorithm
        );
    }
    // A curve algorithm cannot be given to a KeyPair's constructor: it is not a SigningAlgorithm,
    // and converting one is refused as Go refuses a curve algorithm for a signing role.
    for alg in [Algorithm::X25519, Algorithm::XWingMlDsa44] {
        let e = SigningAlgorithm::try_from(alg).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm, "{alg}");
        for role in SIGNING_ROLES {
            let e = encode_seed(role.clone(), alg, &[0; 32]).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidAlgorithm, "{alg}");
        }
    }
    for len in [0, 31, 33] {
        let e = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa44, &vec![0; len])
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKeyLength);
        let e = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &vec![0; len])
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKeyLength);
        let e = encode_seed(KeyPairType::User, Algorithm::MlDsa44, &vec![0; len]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKeyLength);
    }
    let e = encode_public_key(KeyPairType::User, Algorithm::MlDsa44, &[0; 1311]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidKeyLength);
}

/// X-Wing curve seeds and public keys, which only an `XKey` can hold, are refused by `KeyPair`
/// and decode as curve keys.
#[test]
fn curve_keys_stay_out_of_key_pairs() {
    let seed = encode_seed(KeyPairType::Curve, Algorithm::XWingMlDsa44, &[1; 32]).unwrap();
    assert!(seed.starts_with("SXPQW"));
    assert_eq!(
        KeyPair::from_seed(&seed).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    let public = encode_public_key(
        KeyPairType::Curve,
        Algorithm::XWingMlDsa44,
        &vec![0; 1216 + 1312],
    )
    .unwrap();
    assert_eq!(public.len(), 4053);
    assert_eq!(
        KeyPair::from_public_key(&public).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    // An all-zero X-Wing key passes the ML-KEM modulus check, so it is a valid curve key.
    assert!(is_valid_public_key(&public));
    check_public_key(&public, KeyPairType::Curve).unwrap();
    let id = id_from_public_key(&public).unwrap();
    assert_eq!(id.len(), 60);
    assert!(id.starts_with("XPQW"));
    check_id(&id, KeyPairType::Curve).unwrap();

    // One coefficient of q = 3329 (0xD01) fails the check.
    let mut bad = vec![0u8; 1216 + 1312];
    bad[0] = 0x01;
    bad[1] = 0x0D;
    let bad = encode_public_key(KeyPairType::Curve, Algorithm::XWingMlDsa44, &bad).unwrap();
    assert!(!is_valid_public_key(&bad));
    assert_eq!(
        check_public_key(&bad, KeyPairType::Curve)
            .unwrap_err()
            .kind(),
        ErrorKind::VerifyError
    );
    assert!(id_from_public_key(&bad).is_err());
    // decode_key does not look at the key material.
    assert_eq!(decode_key(&bad).unwrap().kind(), KeyKind::PublicKey);
}

#[test]
fn ids_and_public_keys() {
    let a = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa44, &[1; 32]).unwrap();
    let b = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa44, &[2; 32]).unwrap();
    match_public_key_to_id(&a.public_key(), &a.id()).unwrap();
    assert_eq!(
        match_public_key_to_id(&a.public_key(), &b.id())
            .unwrap_err()
            .kind(),
        ErrorKind::KeyIdMismatch
    );
    // An ID is not a public key, and a full public key is not an ID.
    assert_eq!(
        match_public_key_to_id(&a.id(), &a.id()).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    assert_eq!(
        match_public_key_to_id(&a.public_key(), &a.public_key())
            .unwrap_err()
            .kind(),
        ErrorKind::IncorrectKeyType
    );
    assert!(!is_valid_public_key(&a.id()));
    assert!(!is_valid_public_user_key(&a.id()));
    assert!(is_valid_public_user_key(&a.public_key()));
    assert!(is_valid_user_id(&a.id()));
    assert!(!is_valid_account_id(&a.id()));
    assert_eq!(
        check_id(&a.id(), KeyPairType::Account).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    assert_eq!(
        check_public_key(&a.public_key(), KeyPairType::Server)
            .unwrap_err()
            .kind(),
        ErrorKind::IncorrectKeyType
    );

    // An Ed25519 public key is its own ID.
    let ed =
        KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &[3; 32]).unwrap();
    assert!(is_valid_id(&ed.public_key()));
    assert_eq!(
        id_from_public_key(&ed.public_key()).unwrap(),
        ed.public_key()
    );
    match_public_key_to_id(&ed.public_key(), &ed.public_key()).unwrap();
    assert!(decode_key(&ed.public_key()).unwrap().is_id());
    // Seeds and private keys are not IDs.
    assert!(!is_valid_id(&ed.seed().unwrap()));
    assert!(!is_valid_id(&a.seed().unwrap()));
}

/// Strict parsing holds for post-quantum strings: whitespace around a key is ignored, as Go
/// nkeys v0.5.1 ignores it, and nothing else is: no whitespace inside, no lower case. The checks
/// ignore nothing, as Go's `IsValidPublic*Key` do not.
#[test]
fn post_quantum_strings_are_strict() {
    let kp =
        KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa65, &[5; 32]).unwrap();
    let seed = kp.seed().unwrap().to_string();
    let public = kp.public_key();
    for padded in [
        format!("{seed}\n"),
        format!(" {seed}"),
        format!("\t{seed}\r\n"),
    ] {
        assert_eq!(&*KeyPair::from_seed(&padded).unwrap().seed().unwrap(), seed);
        assert_eq!(decode_key(&padded).unwrap().payload(), &[5; 32]);
    }
    for bad in [
        format!("{}\n{}", &seed[..30], &seed[30..]),
        seed.to_lowercase(),
        format!("{}{}", &seed[..60], "A"),
    ] {
        assert!(KeyPair::from_seed(&bad).is_err());
        assert!(decode_key(&bad).is_err());
    }
    let padded = format!("{public}\n");
    assert_eq!(
        KeyPair::from_public_key(&padded).unwrap().public_key(),
        public
    );
    assert!(!is_valid_public_key(&padded));
    for bad in [
        format!("{}\n{}", &public[..100], &public[100..]),
        public.to_lowercase(),
    ] {
        assert!(KeyPair::from_public_key(&bad).is_err());
        assert!(!is_valid_public_key(&bad));
    }
    let mut flipped = public.into_bytes();
    let last = flipped.len() - 1;
    flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).unwrap();
    assert!(KeyPair::from_public_key(&flipped).is_err());
}

#[test]
fn credentials_and_key_files_hold_post_quantum_seeds() {
    let kp =
        KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa44, &[7; 32]).unwrap();
    let seed = kp.seed().unwrap();
    let creds = format!(
        "-----BEGIN NATS USER JWT-----\neyJ0eXAi.eyJqdGki.c_XQT04w\n------END NATS USER JWT------\n\n\
         -----BEGIN USER NKEY SEED-----\n{}\n------END USER NKEY SEED------\n",
        &*seed
    );
    let user = parse_decorated_user_nkey(&creds).unwrap();
    assert_eq!(user.public_key(), kp.public_key());
    assert_eq!(parse_decorated_nkey(&creds).unwrap().id(), kp.id());
    assert_eq!(
        nats_nkeys::parse_decorated_jwt(&creds).unwrap(),
        "eyJ0eXAi.eyJqdGki.c_XQT04w"
    );
    // A seed where the JWT should be is never handed out as the JWT.
    let seed_first = format!(
        "-----BEGIN NATS USER JWT-----\n{}\n------END NATS USER JWT------\n",
        &*seed
    );
    assert!(nats_nkeys::parse_decorated_jwt(&seed_first).is_err());

    let file = format!("# a key\r\n{}\r\n", &*seed);
    assert_eq!(parse_key_file(&file).unwrap(), &*seed);
    let file = format!("{}\n", kp.public_key());
    assert_eq!(parse_key_file(&file).unwrap(), kp.public_key());
}

#[test]
fn debug_shows_no_secret() {
    let kp =
        KeyPair::from_raw_seed(KeyPairType::Server, SigningAlgorithm::MlDsa87, &[8; 32]).unwrap();
    let seed = kp.seed().unwrap();
    let shown = format!("{kp:?}");
    assert_eq!(shown, "KeyPair (Server, ml-dsa-87)");
    let decoded = decode_key(&seed).unwrap();
    let shown = format!("{decoded:?}");
    assert!(
        shown.contains("Seed") && !shown.contains("payload"),
        "{shown}"
    );
}

/// `sign_with_randomness` with the caller's 32 bytes: all zero is the deterministic variant, the
/// same signature each time; other bytes give other signatures; every one verifies.
#[test]
fn signing_with_given_randomness() {
    let kp =
        KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa44, &[4; 32]).unwrap();
    let KeyPair::MlDsa(m) = &kp else {
        panic!("an ML-DSA key pair")
    };
    let ctx = nats_nkeys::CONTEXT_CLIENT_AUTH_NONCE_V1;
    let zero = m.sign_with_randomness(b"nonce", ctx, &[0; 32]).unwrap();
    assert_eq!(
        zero,
        m.sign_with_randomness(b"nonce", ctx, &[0; 32]).unwrap()
    );
    let other = m.sign_with_randomness(b"nonce", ctx, &[1; 32]).unwrap();
    assert_ne!(zero, other);
    let verifier = KeyPair::from_public_key(&kp.public_key()).unwrap();
    for sig in [&zero, &other] {
        verifier.verify_with_context(b"nonce", sig, ctx).unwrap();
    }
    assert_eq!(
        m.sign_with_randomness(b"nonce", &[0; 256], &[0; 32])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidContext
    );
    let KeyPair::MlDsa(public) = &verifier else {
        panic!("an ML-DSA key pair")
    };
    assert_eq!(
        public
            .sign_with_randomness(b"nonce", ctx, &[0; 32])
            .unwrap_err()
            .kind(),
        ErrorKind::SignatureError
    );
}
