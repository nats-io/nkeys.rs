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

//! The crate against Go nkeys' post-quantum test vectors, `tests/data/go-pq-vectors.json`
//! (`testvectors/nkeys_pq_vectors.json` of Go nkeys v0.5.1): key strings of every algorithm,
//! IDs, private keys, deterministic signatures with and without a context, and the invalid
//! inputs. `tests/xkv2.rs` runs the file's two-party xkv2 and xkv1 decryptions.

#![cfg(feature = "pq")]

use std::str::FromStr;

use nats_nkeys::error::ErrorKind;
use nats_nkeys::{
    Algorithm, CONTEXT_CLIENT_AUTH_NONCE_V1, CONTEXT_LEAF_AUTH_NONCE_V1,
    CONTEXT_PROXY_AUTH_NONCE_V1, KeyKind, KeyPair, KeyPairType, MAX_CONTEXT_LENGTH,
    SigningAlgorithm, check_id, check_public_key, decode_key, encode_public_key, encode_seed,
    id_from_public_key, is_valid_id, is_valid_public_key, match_public_key_to_id,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const GO_PQ_VECTORS: &str = include_str!("data/go-pq-vectors.json");
/// The sha256 of the vendored file, as `tests/data/README.md` records it.
const GO_PQ_VECTORS_SHA256: &str =
    "4c6b2619d9b4981776a23177732707e8b99470af8aa188604b977be5c54bfa32";

fn vectors() -> Value {
    serde_json::from_str(GO_PQ_VECTORS).expect("the vendored vectors are JSON")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn str_of<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is a string"))
}

/// The vendored file is the one its provenance note names.
#[test]
fn vendored_file_matches_its_provenance_note() {
    let digest = Sha256::digest(GO_PQ_VECTORS.as_bytes());
    assert_eq!(hex(&digest), GO_PQ_VECTORS_SHA256);
    let readme = include_str!("data/README.md");
    assert!(
        readme.contains(GO_PQ_VECTORS_SHA256),
        "tests/data/README.md records the digest"
    );
}

/// Seeds, public keys, IDs and private keys of every vector decode to the vector's bytes, and
/// encode back to the vector's strings.
#[test]
fn key_strings() {
    let v = vectors();
    let list = v["vectors"].as_array().unwrap();
    assert_eq!(list.len(), 10);
    for vec in list {
        let name = str_of(vec, "name");
        let role = KeyPairType::from_str(str_of(vec, "role")).unwrap();
        let alg = Algorithm::from_str(str_of(vec, "alg")).unwrap();
        let raw_seed = unhex(str_of(vec, "raw_seed_hex"));
        let raw_public = unhex(str_of(vec, "raw_public_key_hex"));

        let seed = decode_key(str_of(vec, "seed")).unwrap();
        assert_eq!(seed.kind(), KeyKind::Seed, "{name}");
        assert_eq!(seed.role(), Some(role.clone()), "{name}");
        assert_eq!(seed.algorithm(), alg, "{name}");
        assert_eq!(seed.payload(), &raw_seed[..], "{name}");
        assert_eq!(
            &*encode_seed(role.clone(), alg, &raw_seed).unwrap(),
            str_of(vec, "seed"),
            "{name}"
        );

        let public = decode_key(str_of(vec, "public_key")).unwrap();
        assert_eq!(public.kind(), KeyKind::PublicKey, "{name}");
        assert_eq!(public.role(), Some(role.clone()), "{name}");
        assert_eq!(public.algorithm(), alg, "{name}");
        assert_eq!(public.payload(), &raw_public[..], "{name}");
        assert_eq!(
            encode_public_key(role.clone(), alg, &raw_public).unwrap(),
            str_of(vec, "public_key"),
            "{name}"
        );
        assert!(is_valid_public_key(str_of(vec, "public_key")), "{name}");
        check_public_key(str_of(vec, "public_key"), role.clone()).unwrap();

        let id = decode_key(str_of(vec, "id")).unwrap();
        let want_kind = if alg.is_post_quantum() {
            KeyKind::Id
        } else {
            KeyKind::PublicKey
        };
        assert_eq!(id.kind(), want_kind, "{name}");
        assert!(id.is_id(), "{name}");
        assert_eq!(
            id.payload(),
            &unhex(str_of(vec, "id_digest_hex"))[..],
            "{name}"
        );
        assert_eq!(
            id_from_public_key(str_of(vec, "public_key")).unwrap(),
            str_of(vec, "id"),
            "{name}"
        );
        match_public_key_to_id(str_of(vec, "public_key"), str_of(vec, "id")).unwrap();
        assert!(is_valid_id(str_of(vec, "id")), "{name}");
        check_id(str_of(vec, "id"), role.clone()).unwrap();
        // The ID header is the public-key header with the ID bit (bit 3 of byte 2) set, or the
        // role byte alone for a classical key.
        let header = unhex(str_of(vec, "id_header_hex"));
        assert_eq!(header.len(), if alg.is_post_quantum() { 3 } else { 1 });

        let private = decode_key(str_of(vec, "private_key")).unwrap();
        assert_eq!(private.kind(), KeyKind::PrivateKey, "{name}");
        assert_eq!(private.role(), None, "{name}");
        assert_eq!(private.algorithm(), alg, "{name}");
        let want_private = if alg == Algorithm::Ed25519 {
            [raw_seed.clone(), raw_public.clone()].concat()
        } else {
            raw_seed.clone()
        };
        assert_eq!(private.payload(), &want_private[..], "{name}");
    }
}

/// Every signing key pair: from the seed string and from the raw seed, the same public key and
/// ID; the deterministic signature of the vector's message, byte for byte; and a hedged
/// signature that verifies.
#[test]
fn signing_key_pairs_and_deterministic_signatures() {
    let v = vectors();
    let mut signing = 0;
    for vec in v["vectors"].as_array().unwrap() {
        let name = str_of(vec, "name");
        let role = KeyPairType::from_str(str_of(vec, "role")).unwrap();
        if matches!(role, KeyPairType::Curve) {
            continue;
        }
        let alg = SigningAlgorithm::from_str(str_of(vec, "alg")).unwrap();
        signing += 1;
        let raw_seed = unhex(str_of(vec, "raw_seed_hex"));
        let kp = KeyPair::from_seed(str_of(vec, "seed")).unwrap();
        let from_raw = KeyPair::from_raw_seed(role.clone(), alg, &raw_seed).unwrap();
        for kp in [&kp, &from_raw] {
            assert_eq!(kp.public_key(), str_of(vec, "public_key"), "{name}");
            assert_eq!(kp.id(), str_of(vec, "id"), "{name}");
            assert_eq!(kp.algorithm(), alg, "{name}");
            assert_eq!(kp.key_pair_type(), role, "{name}");
            assert_eq!(&*kp.seed().unwrap(), str_of(vec, "seed"), "{name}");
        }

        assert_eq!(str_of(vec, "signature_mode"), "deterministic-kat");
        let msg = unhex(str_of(vec, "message_hex"));
        let want = unhex(str_of(vec, "signature_hex"));
        let sig = match &kp {
            KeyPair::MlDsa(m) => m.sign_with_randomness(&msg, b"", &[0; 32]).unwrap(),
            KeyPair::Ed25519(e) => e.sign(&msg).unwrap(),
            _ => unreachable!("a signing key pair"),
        };
        assert_eq!(hex(&sig), hex(&want), "{name}");

        let verifier = KeyPair::from_public_key(str_of(vec, "public_key")).unwrap();
        assert_eq!(verifier.algorithm(), alg, "{name}");
        assert_eq!(verifier.id(), str_of(vec, "id"), "{name}");
        verifier.verify(&msg, &want).unwrap();
        verifier.verify_with_context(&msg, &want, b"").unwrap();
        assert!(verifier.seed().is_err(), "{name}");
        assert_eq!(
            verifier.sign(&msg).unwrap_err().kind(),
            ErrorKind::SignatureError,
            "{name}"
        );

        // The runtime signature: hedged for ML-DSA, so two differ; both verify.
        let a = kp.sign(&msg).unwrap();
        let b = kp.sign(&msg).unwrap();
        if alg.is_post_quantum() {
            assert_ne!(a, b, "{name}: hedged signatures differ");
        }
        verifier.verify(&msg, &a).unwrap();
        verifier.verify(&msg, &b).unwrap();

        let mut bad = want.clone();
        bad[0] ^= 1;
        assert_eq!(
            verifier.verify(&msg, &bad).unwrap_err().kind(),
            ErrorKind::VerifyError
        );
        assert_eq!(
            verifier.verify(&msg, &want[1..]).unwrap_err().kind(),
            ErrorKind::InvalidSignatureLength
        );
    }
    assert_eq!(signing, 8);
}

/// The context KATs: the deterministic signature under each NATS context, byte for byte,
/// which verifies under its context only.
#[test]
fn context_vectors() {
    let v = vectors();
    let list = v["context_vectors"].as_array().unwrap();
    assert_eq!(list.len(), 4);
    let contexts = [
        CONTEXT_CLIENT_AUTH_NONCE_V1,
        CONTEXT_LEAF_AUTH_NONCE_V1,
        CONTEXT_PROXY_AUTH_NONCE_V1,
    ];
    for vec in list {
        let name = str_of(vec, "name");
        let context = str_of(vec, "context").as_bytes();
        let constant = *contexts
            .iter()
            .find(|c| **c == context)
            .unwrap_or_else(|| panic!("{name}: the context is one of Go's constants"));
        let alg = SigningAlgorithm::from_str(str_of(vec, "alg")).unwrap();
        let public = str_of(vec, "public_key");
        let role = decode_key(public).unwrap().role().unwrap();
        let kp = KeyPair::from_raw_seed(role, alg, &unhex(str_of(vec, "raw_seed_hex"))).unwrap();
        assert_eq!(kp.public_key(), public, "{name}");

        let msg = unhex(str_of(vec, "message_hex"));
        let want = unhex(str_of(vec, "signature_hex"));
        let KeyPair::MlDsa(m) = &kp else {
            panic!("{name}: an ML-DSA key pair")
        };
        assert_eq!(
            hex(&m.sign_with_randomness(&msg, context, &[0; 32]).unwrap()),
            hex(&want),
            "{name}"
        );

        let verifier = KeyPair::from_public_key(public).unwrap();
        verifier.verify_with_context(&msg, &want, context).unwrap();
        assert_eq!(
            verifier.verify(&msg, &want).unwrap_err().kind(),
            ErrorKind::VerifyError,
            "{name}: not under the empty context"
        );
        for other in contexts.iter().filter(|c| **c != constant) {
            assert!(verifier.verify_with_context(&msg, &want, other).is_err());
        }

        let hedged = kp.sign_with_context(&msg, context).unwrap();
        verifier
            .verify_with_context(&msg, &hedged, context)
            .unwrap();
    }
}

/// The context rules: at most 255 bytes, and none on Ed25519.
#[test]
fn context_rules() {
    let v = vectors();
    let mldsa = &v["vectors"][3];
    let ed = &v["vectors"][0];
    assert_eq!(str_of(mldsa, "alg"), "ml-dsa-44");
    assert_eq!(str_of(ed, "alg"), "ed25519");
    let mldsa = KeyPair::from_seed(str_of(mldsa, "seed")).unwrap();
    let ed = KeyPair::from_seed(str_of(ed, "seed")).unwrap();

    let max = vec![b'c'; MAX_CONTEXT_LENGTH];
    let over = vec![b'c'; MAX_CONTEXT_LENGTH + 1];
    let sig = mldsa.sign_with_context(b"m", &max).unwrap();
    mldsa.verify_with_context(b"m", &sig, &max).unwrap();
    for kp in [&mldsa, &ed] {
        assert_eq!(
            kp.sign_with_context(b"m", &over).unwrap_err().kind(),
            ErrorKind::InvalidContext
        );
        assert_eq!(
            kp.verify_with_context(b"m", &sig, &over)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidContext
        );
    }

    let ed_sig = ed.sign_with_context(b"m", b"").unwrap();
    assert_eq!(ed_sig, ed.sign(b"m").unwrap());
    ed.verify_with_context(b"m", &ed_sig, b"").unwrap();
    assert_eq!(
        ed.sign_with_context(b"m", CONTEXT_CLIENT_AUTH_NONCE_V1)
            .unwrap_err()
            .kind(),
        ErrorKind::ContextNotSupported
    );
    assert_eq!(
        ed.verify_with_context(b"m", &ed_sig, CONTEXT_CLIENT_AUTH_NONCE_V1)
            .unwrap_err()
            .kind(),
        ErrorKind::ContextNotSupported
    );
    let ed_public = KeyPair::from_public_key(&ed.public_key()).unwrap();
    assert_eq!(
        ed_public
            .verify_with_context(b"m", &ed_sig, CONTEXT_PROXY_AUTH_NONCE_V1)
            .unwrap_err()
            .kind(),
        ErrorKind::ContextNotSupported
    );
}

/// The invalid inputs: each is refused by every function that takes its kind.
#[test]
fn invalid_inputs() {
    let v = vectors();
    let list = v["invalid"].as_array().unwrap();
    assert_eq!(list.len(), 11);
    for case in list {
        let name = str_of(case, "name");
        let input = str_of(case, "input");
        match str_of(case, "kind") {
            "public_key" => {
                assert!(KeyPair::from_public_key(input).is_err(), "{name}");
                assert!(!is_valid_public_key(input), "{name}");
                assert!(id_from_public_key(input).is_err(), "{name}");
            }
            "id" => {
                assert!(!is_valid_id(input), "{name}");
                assert!(check_id(input, KeyPairType::User).is_err(), "{name}");
            }
            "seed" => {
                assert!(KeyPair::from_seed(input).is_err(), "{name}");
                assert!(decode_key(input).is_err(), "{name}");
            }
            other => panic!("{name}: unknown kind {other}"),
        }
    }

    // The two that name the error Go returns.
    let id = str_of(&list[0], "input");
    assert_eq!(
        KeyPair::from_public_key(id).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType,
        "a PQ ID is not a public key"
    );
    let public = str_of(&list[1], "input");
    assert!(is_valid_public_key(public));
    assert_eq!(
        check_id(public, KeyPairType::User).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType,
        "a full PQ public key is not an ID"
    );
}
