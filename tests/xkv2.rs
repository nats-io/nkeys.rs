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

//! X-Wing curve keys and the xkv2 sealed format, under `xkeys-pq`: Go nkeys' curve key vectors
//! and its two-party xkv2 and xkv1 decryptions (`tests/data/go-pq-vectors.json`), round trips,
//! the refusals of low-order X25519 parts, tampering, and mixing the two algorithms.

#![cfg(feature = "xkeys-pq")]

use nats_nkeys::error::ErrorKind;
use nats_nkeys::{
    Algorithm, CurveAlgorithm, KeyKind, KeyPairType, SigningAlgorithm, XKey, decode_key,
    encode_public_key,
};
use serde_json::Value;

const GO_PQ_VECTORS: &str = include_str!("data/go-pq-vectors.json");

fn vectors() -> Value {
    serde_json::from_str(GO_PQ_VECTORS).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn s<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field].as_str().unwrap()
}

fn xwing(seed: u8) -> XKey {
    XKey::from_raw_seed(CurveAlgorithm::XWingMlDsa44, &[seed; 32]).unwrap()
}

fn public_of(key: &XKey) -> XKey {
    XKey::from_public_key(&key.public_key()).unwrap()
}

/// The two curve key vectors: seed, public key, ID and private key, from the seed string and
/// from the raw seed.
#[test]
fn curve_key_vectors() {
    let v = vectors();
    let mut seen = 0;
    for vec in v["vectors"].as_array().unwrap() {
        if s(vec, "role") != "curve" {
            continue;
        }
        seen += 1;
        let alg: CurveAlgorithm = s(vec, "alg").parse().unwrap();
        let raw = unhex(s(vec, "raw_seed_hex"));
        for key in [
            XKey::from_seed(s(vec, "seed")).unwrap(),
            XKey::from_raw_seed(alg, &raw).unwrap(),
        ] {
            assert_eq!(key.algorithm(), alg);
            assert_eq!(&*key.seed().unwrap(), s(vec, "seed"));
            assert_eq!(key.public_key(), s(vec, "public_key"));
            assert_eq!(key.id(), s(vec, "id"));
            assert_eq!(&*key.private_key().unwrap(), s(vec, "private_key"));
        }
        let public = XKey::from_public_key(s(vec, "public_key")).unwrap();
        assert_eq!(public.algorithm(), alg);
        assert_eq!(public.id(), s(vec, "id"));
        assert_eq!(
            public.seed().unwrap_err().kind(),
            ErrorKind::IncorrectKeyType
        );
        assert_eq!(
            nats_nkeys::id_from_public_key(s(vec, "public_key")).unwrap(),
            s(vec, "id")
        );
    }
    assert_eq!(seen, 2);
}

/// Go's two-party decryptions: the recipient opens Go's ciphertext from the sender.
#[test]
fn go_two_party_decryptions() {
    let v = vectors();
    let list = v["xkey_vectors"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    for vec in list {
        let name = s(vec, "name");
        let alg: CurveAlgorithm = s(vec, "alg").parse().unwrap();
        let sender = XKey::from_raw_seed(alg, &unhex(s(vec, "sender_raw_seed_hex"))).unwrap();
        let recipient = XKey::from_raw_seed(alg, &unhex(s(vec, "recipient_raw_seed_hex"))).unwrap();
        assert_eq!(sender.public_key(), s(vec, "sender_public_key"), "{name}");
        assert_eq!(sender.id(), s(vec, "sender_id"), "{name}");
        assert_eq!(
            recipient.public_key(),
            s(vec, "recipient_public_key"),
            "{name}"
        );
        assert_eq!(recipient.id(), s(vec, "recipient_id"), "{name}");

        let ct = unhex(s(vec, "ciphertext_hex"));
        assert_eq!(&ct[..4], s(vec, "version").as_bytes(), "{name}");
        let from = XKey::from_public_key(s(vec, "sender_public_key")).unwrap();
        let pt = recipient.open(&ct, &from).unwrap();
        assert_eq!(pt, unhex(s(vec, "plaintext_hex")), "{name}");

        // Opened as from another sender it does not open. An xkv2 sender cannot open its own
        // message either; an xkv1 box is symmetric, so its sender can.
        let stranger = XKey::from_raw_seed(alg, &[0x5a; 32]).unwrap();
        assert!(
            recipient.open(&ct, &public_of(&stranger)).is_err(),
            "{name}"
        );
        if alg == CurveAlgorithm::XWingMlDsa44 {
            assert!(sender.open(&ct, &public_of(&recipient)).is_err(), "{name}");
        }
    }
}

#[test]
fn round_trips_both_ways() {
    let a = xwing(1);
    let b = xwing(2);
    for pt in [&b""[..], b"x", &[7u8; 1000][..], &vec![0xabu8; 70_000][..]] {
        let ct = a.seal(pt, &public_of(&b)).unwrap();
        assert_eq!(ct.len(), pt.len() + 3560);
        assert_eq!(&ct[..4], b"xkv2");
        assert_eq!(b.open(&ct, &public_of(&a)).unwrap(), pt);
        let back = b.seal(pt, &public_of(&a)).unwrap();
        assert_eq!(a.open(&back, &public_of(&b)).unwrap(), pt);
        // A key seals to itself too.
        let me = a.seal(pt, &a).unwrap();
        assert_eq!(a.open(&me, &a).unwrap(), pt);
    }
    // Random seals differ.
    let one = a.seal(b"same", &b).unwrap();
    let two = a.seal(b"same", &b).unwrap();
    assert_ne!(one, two);
}

#[test]
fn seal_with_randomness_is_deterministic() {
    let a = xwing(3);
    let b = xwing(4);
    let randomness = [0x11u8; 64];
    let one = a.seal_with_randomness(b"fixed", &b, &randomness).unwrap();
    let two = a.seal_with_randomness(b"fixed", &b, &randomness).unwrap();
    assert_eq!(one, two);
    assert_eq!(b.open(&one, &a).unwrap(), b"fixed");
    let other = a.seal_with_randomness(b"fixed", &b, &[0x12u8; 64]).unwrap();
    assert_ne!(one, other);
}

/// Every byte of a sealed message matters: a flipped bit anywhere, a truncation or an extra byte
/// makes `open` fail.
#[test]
fn tampering_is_refused() {
    let a = xwing(5);
    let b = xwing(6);
    let ct = a.seal_with_randomness(b"tamper", &b, &[0x33; 64]).unwrap();
    let positions = [
        0,
        3,
        4,
        100,
        1087 + 4,
        1119 + 4,
        1124,
        1124 + 2419,
        ct.len() - 17,
        ct.len() - 1,
    ];
    for &i in &positions {
        let mut bad = ct.clone();
        bad[i] ^= 0x01;
        assert!(b.open(&bad, &a).is_err(), "bit flip at {i}");
    }
    for len in [0, 3, 4, 1124, 3559, ct.len() - 1] {
        let e = b.open(&ct[..len], &a).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                ErrorKind::InvalidPayload | ErrorKind::InvalidPrefix
            ),
            "truncated to {len}: {e}"
        );
    }
    let mut longer = ct.clone();
    longer.push(0);
    assert_eq!(
        b.open(&longer, &a).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );
    let mut v1 = ct.clone();
    v1[3] = b'1';
    assert_eq!(
        b.open(&v1, &a).unwrap_err().kind(),
        ErrorKind::InvalidPrefix
    );
    assert_eq!(b.open(&ct, &a).unwrap(), b"tamper");
}

/// As in Go, `seal` refuses a recipient whose X25519 part is low-order, and `open` refuses an
/// encapsulation whose X25519 part is.
#[test]
fn low_order_x25519_parts_are_refused() {
    let a = xwing(7);
    let b = xwing(8);
    let raw = decode_key(&b.public_key()).unwrap();
    for low in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        let mut key = raw.payload().to_vec();
        key[1184..1216].copy_from_slice(&low);
        let text = encode_public_key(KeyPairType::Curve, Algorithm::XWingMlDsa44, &key).unwrap();
        // Any 32 bytes are a valid X25519 part, as in Go.
        let recipient = XKey::from_public_key(&text).unwrap();
        assert_eq!(
            a.seal(b"x", &recipient).unwrap_err().kind(),
            ErrorKind::InvalidPeerKey
        );
        assert_eq!(
            a.seal_with_randomness(b"x", &recipient, &[1; 64])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidPeerKey
        );
    }

    let mut ct = a.seal_with_randomness(b"x", &b, &[9; 64]).unwrap();
    ct[4 + 1088..4 + 1120].fill(0);
    assert_eq!(
        b.open(&ct, &a).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );
}

/// Unlike an xkv1 box, an xkv2 message does not reflect: a message R sealed to S does not open
/// at R with S as the sender.
#[test]
fn xkv2_messages_do_not_reflect() {
    let (r, s) = (xwing(0x33), xwing(0x44));
    let sealed = r.seal(b"not reflected", &public_of(&s)).unwrap();
    assert_eq!(s.open(&sealed, &public_of(&r)).unwrap(), b"not reflected");
    assert_eq!(
        r.open(&sealed, &public_of(&s)).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );
}

#[test]
fn algorithms_do_not_mix() {
    let pq = xwing(9);
    let classic = XKey::from_raw_seed(CurveAlgorithm::X25519, &[9; 32]).unwrap();
    assert_eq!(classic.algorithm(), CurveAlgorithm::X25519);
    assert_eq!(classic.id(), classic.public_key());
    assert_eq!(
        pq.seal(b"x", &classic).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    assert_eq!(
        classic.seal(b"x", &pq).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    let v1 = classic.seal(b"x", &classic).unwrap();
    assert_eq!(
        classic.open(&v1, &pq).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    // As in Go nkeys v0.5.1, a sender of the other algorithm is refused only after the length
    // and the version: an X-Wing key refuses a short input or an xkv1 message from an X25519
    // sender as it refuses them from any sender.
    let v2 = pq.seal(b"x", &pq).unwrap();
    assert_eq!(
        pq.open(&v2, &classic).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    for (input, kind) in [
        (&v2[..3], ErrorKind::InvalidPayload),
        (&v2[..3559], ErrorKind::InvalidPayload),
        (&v1[..], ErrorKind::InvalidPrefix),
    ] {
        assert_eq!(pq.open(input, &classic).unwrap_err().kind(), kind);
        assert_eq!(pq.open(input, &pq).unwrap_err().kind(), kind);
    }
    // An xkv2 message is not an xkv1 one, and the reverse; as in Go, the version is checked
    // before the sender.
    assert_eq!(
        classic.open(&v2, &classic).unwrap_err().kind(),
        ErrorKind::InvalidPrefix
    );
    assert_eq!(
        classic.open(&v2, &pq).unwrap_err().kind(),
        ErrorKind::InvalidPrefix
    );
    let mut padded = v1.clone();
    padded.resize(4000, 0);
    assert_eq!(
        pq.open(&padded, &pq).unwrap_err().kind(),
        ErrorKind::InvalidPrefix
    );
    assert_eq!(
        pq.seal_with_nonce(b"x", &pq, [0; 24]).unwrap_err().kind(),
        ErrorKind::InvalidAlgorithm
    );
    assert_eq!(
        classic
            .seal_with_randomness(b"x", &classic, &[0; 64])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidAlgorithm
    );
}

#[test]
fn constructors_and_refusals() {
    let generated = XKey::new(CurveAlgorithm::XWingMlDsa44).unwrap();
    assert_eq!(generated.algorithm(), CurveAlgorithm::XWingMlDsa44);
    let seed = generated.seed().unwrap();
    assert!(seed.starts_with("SXPQW"));
    assert_eq!(
        XKey::from_seed(&seed).unwrap().public_key(),
        generated.public_key()
    );
    assert_eq!(
        XKey::new(CurveAlgorithm::X25519).unwrap().algorithm(),
        CurveAlgorithm::X25519
    );
    // A signing algorithm cannot be given to an XKey's constructor: it is not a CurveAlgorithm,
    // and converting one is refused as Go refuses a signing algorithm for the curve role.
    for alg in [Algorithm::Ed25519, Algorithm::MlDsa44] {
        assert_eq!(
            CurveAlgorithm::try_from(alg).unwrap_err().kind(),
            ErrorKind::InvalidAlgorithm
        );
    }
    assert_eq!(
        XKey::from_raw_seed(CurveAlgorithm::XWingMlDsa44, &[0; 31])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidKeyLength
    );

    // An ML-DSA seed or public key is not a curve key; a curve ID is not a public key.
    let user =
        nats_nkeys::KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::MlDsa44, &[1; 32])
            .unwrap();
    assert_eq!(
        XKey::from_seed(&user.seed().unwrap()).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    assert_eq!(
        XKey::from_public_key(&user.public_key())
            .unwrap_err()
            .kind(),
        ErrorKind::IncorrectKeyType
    );
    assert_eq!(
        XKey::from_public_key(&generated.id()).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
    assert_eq!(decode_key(&generated.id()).unwrap().kind(), KeyKind::Id);

    // A public-only key cannot seal or open.
    let public = public_of(&generated);
    assert_eq!(
        public.seal(b"x", &generated).unwrap_err().kind(),
        ErrorKind::SignatureError
    );
    assert_eq!(
        public
            .open(&generated.seal(b"x", &generated).unwrap(), &generated)
            .unwrap_err()
            .kind(),
        ErrorKind::SignatureError
    );
    // Whatever the peer and the input, as Go's public-only key refuses `Seal` and `Open`
    // (`ErrCannotSeal`, `ErrCannotOpen`) before it reads them: an X25519 peer, which a full
    // X-Wing key refuses with `IncorrectKeyType`, does not change the error.
    let classic = XKey::from_public_key(
        &XKey::from_raw_seed(CurveAlgorithm::X25519, &[9; 32])
            .unwrap()
            .public_key(),
    )
    .unwrap();
    for e in [
        public.seal(b"x", &classic).unwrap_err(),
        public
            .seal_with_randomness(b"x", &classic, &[7; 64])
            .unwrap_err(),
        public.open(b"", &classic).unwrap_err(),
        public
            .open(&generated.seal(b"x", &generated).unwrap(), &classic)
            .unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::SignatureError, "{e}");
    }
    for e in [
        generated.seal(b"x", &classic).unwrap_err(),
        generated
            .seal_with_randomness(b"x", &classic, &[7; 64])
            .unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::IncorrectKeyType, "{e}");
    }

    // An X-Wing public key whose ML-KEM part fails the modulus check is refused.
    let mut bad = decode_key(&generated.public_key())
        .unwrap()
        .payload()
        .to_vec();
    bad[0] = 0xff;
    bad[1] = 0x0f;
    let bad = encode_public_key(KeyPairType::Curve, Algorithm::XWingMlDsa44, &bad).unwrap();
    assert_eq!(
        XKey::from_public_key(&bad).unwrap_err().kind(),
        ErrorKind::VerifyError
    );
    assert_eq!(format!("{generated:?}"), "XKey");
}
