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

//! The crate against the `nkeys` crate, version 0.4.5, the one its users move from: the same
//! seeds, public keys and signatures for random keys, sealed payloads opened by the other in both
//! directions, and every parse on which the two disagree in a known class.
//!
//! The module-level `from_public_key` and `decode_seed` return the algorithm and a `Vec<u8>`, as
//! Go nkeys main's `FromPublicKey` and `DecodeSeed` do, where the `nkeys` crate's return a
//! `[u8; 32]`: an Ed25519 or X25519 result is compared as the prefix byte and a `[u8; 32]`, and a
//! post-quantum one, which the `nkeys` crate cannot give, is counted apart (`POST_QUANTUM`).

use std::collections::BTreeMap;

use nats_nkeys::error::Error;
use nats_nkeys::{Algorithm, KeyPair, KeyPairType, SigningAlgorithm};
use sha2::{Digest, Sha256};
use wasmcloud_nkeys as wc;

/// A deterministic byte stream: SHA-256 of a label and a counter.
struct Stream {
    label: &'static str,
    n: u64,
}

impl Stream {
    fn new(label: &'static str) -> Self {
        Stream { label, n: 0 }
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.label.as_bytes());
        h.update(self.n.to_be_bytes());
        self.n += 1;
        h.finalize().into()
    }
}

/// An Ed25519 result of the module-level decoders, as the `nkeys` crate's decoders give it.
fn ed25519((prefix, alg, key): (u8, Algorithm, Vec<u8>)) -> (u8, [u8; 32]) {
    assert_eq!(alg, Algorithm::Ed25519);
    (
        prefix,
        key.try_into().expect("an Ed25519 key or seed is 32 bytes"),
    )
}

const ROLES: [(KeyPairType, wc::KeyPairType); 5] = [
    (KeyPairType::Operator, wc::KeyPairType::Operator),
    (KeyPairType::Account, wc::KeyPairType::Account),
    (KeyPairType::User, wc::KeyPairType::User),
    (KeyPairType::Server, wc::KeyPairType::Server),
    (KeyPairType::Cluster, wc::KeyPairType::Cluster),
];

#[test]
fn random_ed25519_keys_are_identical() {
    let mut s = Stream::new("differential ed25519");
    let messages: Vec<Vec<u8>> = vec![
        vec![],
        b"hello nats".to_vec(),
        s.bytes32().to_vec(),
        s.bytes32().repeat(40),
    ];
    for i in 0..2000 {
        let (ours_role, wc_role) = &ROLES[i % ROLES.len()];
        let raw = s.bytes32();
        let ours =
            KeyPair::from_raw_seed(ours_role.clone(), SigningAlgorithm::Ed25519, &raw).unwrap();
        let theirs = wc::KeyPair::new_from_raw(wc_role.clone(), raw).unwrap();
        let seed = ours.seed().unwrap();
        assert_eq!(&*seed, theirs.seed().unwrap());
        assert_eq!(ours.public_key(), theirs.public_key());
        // Each parses the other's strings to the same key pair.
        let theirs_again = wc::KeyPair::from_seed(&seed).unwrap();
        let ours_again = KeyPair::from_seed(&theirs.seed().unwrap()).unwrap();
        assert_eq!(ours_again.public_key(), theirs_again.public_key());
        let ours_public = KeyPair::from_public_key(&theirs.public_key()).unwrap();
        let theirs_public = wc::KeyPair::from_public_key(&ours.public_key()).unwrap();
        for m in &messages {
            let sig = ours.sign(m).unwrap();
            assert_eq!(sig, theirs.sign(m).unwrap());
            theirs_public.verify(m, &sig).unwrap();
            ours_public.verify(m, &theirs.sign(m).unwrap()).unwrap();
        }
        assert_eq!(
            ed25519(nats_nkeys::decode_seed(&seed).unwrap()),
            wc::decode_seed(&seed).unwrap()
        );
        assert_eq!(
            ed25519(nats_nkeys::from_public_key(&ours.public_key()).unwrap()),
            wc::from_public_key(&ours.public_key()).unwrap()
        );
    }
}

// The `nkeys` crate has no `seal` on any wasm32 target.
#[cfg(all(feature = "xkeys", not(target_arch = "wasm32")))]
#[test]
fn random_curve_keys_seal_and_open_both_ways() {
    use nats_nkeys::{CurveAlgorithm, XKey};
    let mut s = Stream::new("differential curve");
    let mut previous: Option<(XKey, wc::XKey)> = None;
    for i in 0..1000 {
        let raw = s.bytes32();
        let ours = XKey::from_raw_seed(CurveAlgorithm::X25519, &raw).unwrap();
        let theirs = wc::XKey::new_from_raw(raw);
        assert_eq!(&*ours.seed().unwrap(), theirs.seed().unwrap());
        assert_eq!(ours.public_key(), theirs.public_key());
        assert_eq!(&*ours.private_key().unwrap(), theirs.private_key().unwrap());
        if let Some((ours_peer, theirs_peer)) = &previous {
            let msg = s.bytes32().repeat(i % 7);
            // Ours seals, theirs opens, and the reverse; and the same nonce gives the same bytes.
            let to_theirs = wc::XKey::from_public_key(&ours.public_key()).unwrap();
            let to_ours = XKey::from_public_key(&theirs_peer.public_key()).unwrap();
            let sealed = ours.seal(&msg, &to_ours).unwrap();
            assert_eq!(theirs_peer.open(&sealed, &to_theirs).unwrap(), msg);
            let back = theirs_peer.seal(&msg, &to_theirs).unwrap();
            assert_eq!(ours.open(&back, &to_ours).unwrap(), msg);
            let nonce: [u8; 24] = s.bytes32()[..24].try_into().unwrap();
            let ours_fixed = ours.seal_with_nonce(&msg, &to_ours, nonce).unwrap();
            let theirs_fixed = theirs
                .seal_with_nonce(
                    &msg,
                    &wc::XKey::from_public_key(&ours_peer.public_key()).unwrap(),
                    crypto_box::Nonce::from(nonce),
                )
                .unwrap();
            assert_eq!(ours_fixed, theirs_fixed);
        }
        previous = Some((ours, theirs));
    }
}

/// Where the boxes differ: a peer whose shared secret depends on more than the secret scalar
/// modulo the group order, such as a point on the twist. The `nkeys` crate uses crypto_box 0.9.1
/// as it is, which reduces the secret scalar; this crate does not, and matches Go (tests/xkeys.rs
/// checks Go's bytes). For a peer in the prime-order subgroup, as every key made from a seed is,
/// the reduction changes nothing, so the boxes are the same.
///
/// And the 14 low-order peer encodings of the Go vectors, whose X25519 shared secret is all
/// zeros: the two crates differ for these peers, since this crate refuses them with
/// `InvalidPeerKey`, the check of RFC 7748 section 6.1.
#[cfg(all(feature = "xkeys", not(target_arch = "wasm32")))]
#[test]
fn boxes_differ_for_a_peer_on_the_twist_and_low_order_peers_are_refused() {
    use nats_nkeys::error::ErrorKind;
    use nats_nkeys::{CurveAlgorithm, XKey};
    let raw = Stream::new("differential twist").bytes32();
    let ours = XKey::from_raw_seed(CurveAlgorithm::X25519, &raw).unwrap();
    let theirs = wc::XKey::new_from_raw(raw);
    let seal_both = |peer: &str| {
        let a = ours.seal_with_nonce(b"m", &XKey::from_public_key(peer).unwrap(), [1; 24]);
        let b = theirs
            .seal_with_nonce(
                b"m",
                &wc::XKey::from_public_key(peer).unwrap(),
                crypto_box::Nonce::from([1u8; 24]),
            )
            .unwrap();
        (a, b)
    };
    // A point on the twist (from tests/xkeys.rs), and a key made from a seed.
    for (peer, differs) in [
        (
            "XC7J2O54GN3CXOQL6WPEQDNFFSQSELXN7FWVFHOCQNJ6KJJADSNSYIJ5".to_owned(),
            true,
        ),
        (ours.public_key(), false),
    ] {
        let (a, b) = seal_both(&peer);
        assert_eq!(a.unwrap() != b, differs, "{peer}");
    }
    let go: serde_json::Value = serde_json::from_str(include_str!("data/go-vectors.json")).unwrap();
    let mut differ = 0;
    for p in go["peers"].as_array().unwrap() {
        if p["class"] != "low-order-peer" {
            continue;
        }
        let peer = p["peer"].as_str().unwrap();
        let (a, _) = seal_both(peer);
        assert_eq!(a.unwrap_err().kind(), ErrorKind::InvalidPeerKey, "{peer}");
        differ += 1;
    }
    assert_eq!(differ, 14);
}

/// Base32 without padding, decoded leniently (unused bits ignored), then the CRC checked: the
/// framed bytes of an nkey string, whatever their prefix, or `None`.
fn framed(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5 | u32::from(v)) & 0xFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    let n = out.len().checked_sub(2)?;
    let mut crc: u16 = 0;
    for &b in &out[..n] {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                crc << 1 ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    (out[n..] == crc.to_le_bytes()).then(|| out[..n].to_vec())
}

/// Go nkeys' small-order list, compared with the sign bit ignored.
fn is_small_order(key: &[u8]) -> bool {
    let mut list: Vec<[u8; 32]> = vec![[0; 32], [0; 32]];
    list[1][0] = 1;
    for h in [
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
        }
        list.push(k);
    }
    list.iter()
        .any(|bad| key[..31] == bad[..31] && key[31] & 0x7f == bad[31])
}

const ED25519_ROLES: [u8; 5] = [14 << 3, 0, 20 << 3, 13 << 3, 2 << 3];
const CURVE: u8 = 23 << 3;
const MODULE_OR_SERVICE: [u8; 2] = [12 << 3, 21 << 3];

/// What kind of input this is, from the input itself: its role or prefix, its low bits, and, for
/// an Ed25519 public key, whether it is small-order or a curve point at all, each checked here
/// without the crate. `None` for an input that is none of the kinds the two crates treat
/// differently.
fn kind_of(input: &str) -> Option<&'static str> {
    let raw = framed(input)?;
    match raw.len() {
        33 => {
            let (prefix, key) = (raw[0], &raw[1..]);
            Some(if prefix & 7 != 0 {
                "prefix with low bits"
            } else if MODULE_OR_SERVICE.contains(&prefix) {
                "M or V key"
            } else if prefix == CURVE {
                "curve key"
            } else if ED25519_ROLES.contains(&prefix) {
                if is_small_order(key) {
                    "small-order key"
                } else if curve25519_dalek::edwards::CompressedEdwardsY(key.try_into().unwrap())
                    .decompress()
                    .is_none()
                {
                    "not a curve point"
                } else {
                    return None;
                }
            } else {
                "unknown prefix"
            })
        }
        34 if raw[0] & 0xf8 == 18 << 3 => {
            let role = (raw[0] & 7) << 5 | raw[1] >> 3;
            Some(if raw[1] & 7 != 0 {
                "seed role with low bits"
            } else if MODULE_OR_SERVICE.contains(&role) {
                "M or V seed"
            } else if role == CURVE {
                "curve seed"
            } else if ED25519_ROLES.contains(&role) {
                return None;
            } else {
                "seed of an unknown role"
            })
        }
        _ => None,
    }
}

/// Every (operation, kind) on which the crate refuses what the `nkeys` crate accepts, why, and
/// how many inputs of the deterministic corpus fall in it.
const EXPECTED: &[(&str, &str, usize)] = &[
    // A curve seed or key read as Ed25519, the bug of nats.rs#1368 from both sides.
    ("KeyPair::from_seed", "curve seed", 210),
    ("KeyPair::from_public_key", "curve key", 114),
    // Small-order Ed25519 keys, refused by Go since v0.4.17.
    ("KeyPair::from_public_key", "small-order key", 47),
    ("from_public_key", "small-order key", 47),
    // Keys that are not curve points: the `nkeys` crate checks points only in KeyPair.
    ("from_public_key", "not a curve point", 4),
    // The M and V roles only the `nkeys` crate has.
    ("KeyPair::from_seed", "M or V seed", 2),
    ("KeyPair::from_public_key", "M or V key", 2),
    ("from_public_key", "M or V key", 2),
    ("decode_seed", "M or V seed", 2),
    // Seeds whose role byte names no role, which the `nkeys` crate loads as Operator.
    ("KeyPair::from_seed", "seed of an unknown role", 5),
    ("decode_seed", "seed of an unknown role", 5),
    // Non-zero low bits in a seed's role byte, which the `nkeys` crate masks.
    ("KeyPair::from_seed", "seed role with low bits", 6),
    ("decode_seed", "seed role with low bits", 6),
];

/// How many inputs of the deterministic corpus each operation accepts, where the `nkeys` crate
/// refuses them, because they have whitespace around the key: the crate trims it, as Go nkeys
/// v0.5.1 does, and gives what both crates give for the trimmed key.
/// `from_public_key` takes two more than `KeyPair::from_public_key`: the curve peers with a line
/// ending after them, which `KeyPair` refuses as curve keys.
const EXPECTED_TRIMMED: &[(&str, usize)] = &[
    ("KeyPair::from_seed", 8),
    ("KeyPair::from_public_key", 8),
    ("from_public_key", 10),
    ("decode_seed", 8),
];

/// How many of the corpus's post-quantum strings, Go's post-quantum vectors, each operation
/// accepts, where the `nkeys` crate, which has no post-quantum keys, refuses them all: the eight
/// seeds in `decode_seed` and the eight public keys in `from_public_key`, which decode every
/// algorithm in every build; and the seven ML-DSA seeds and keys in `KeyPair`'s constructors,
/// with `pq`.
fn expected_post_quantum() -> [(&'static str, usize); 4] {
    let ml_dsa = if cfg!(feature = "pq") { 7 } else { 0 };
    [
        ("KeyPair::from_seed", ml_dsa),
        ("KeyPair::from_public_key", ml_dsa),
        ("from_public_key", 8),
        ("decode_seed", 8),
    ]
}

/// What the crate's result begins with when it is a post-quantum key, which the `nkeys` crate
/// never gives.
const POST_QUANTUM: &str = "post-quantum";

/// A key pair as the comparison reads it: an Ed25519 one by its public key, which the `nkeys`
/// crate gives too, a post-quantum one by its algorithm.
fn key_pair(kp: &KeyPair) -> String {
    match kp.algorithm() {
        SigningAlgorithm::Ed25519 => kp.public_key(),
        alg => format!("{POST_QUANTUM} {alg}"),
    }
}

/// A result of the module-level decoders as the comparison reads it: an Ed25519 or X25519 key or
/// seed as the prefix byte and a `[u8; 32]`, formatted as the `nkeys` crate's result is, and a
/// post-quantum one by its algorithm.
fn decoded((prefix, alg, key): (u8, Algorithm, Vec<u8>)) -> String {
    match <[u8; 32]>::try_from(key) {
        Ok(key) if !alg.is_post_quantum() => format!("{prefix} {key:?}"),
        _ => format!("{POST_QUANTUM} {alg}"),
    }
}

/// The four parses both crates have, for one input: the operation, the crate's result and the
/// `nkeys` crate's.
fn parses(input: &str) -> [(&'static str, Result<String, Error>, Option<String>); 4] {
    [
        (
            "KeyPair::from_seed",
            KeyPair::from_seed(input).map(|k| key_pair(&k)),
            wc::KeyPair::from_seed(input).map(|k| k.public_key()).ok(),
        ),
        (
            "KeyPair::from_public_key",
            KeyPair::from_public_key(input).map(|k| key_pair(&k)),
            wc::KeyPair::from_public_key(input)
                .map(|k| k.public_key())
                .ok(),
        ),
        (
            "from_public_key",
            nats_nkeys::from_public_key(input).map(decoded),
            wc::from_public_key(input)
                .map(|(r, k)| format!("{r} {k:?}"))
                .ok(),
        ),
        (
            "decode_seed",
            nats_nkeys::decode_seed(input).map(decoded),
            wc::decode_seed(input)
                .map(|(r, k)| format!("{r} {k:?}"))
                .ok(),
        ),
    ]
}

fn inputs() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("data/nkeys-vectors.json")).unwrap();
    for c in spec["cases"].as_array().unwrap() {
        if let Some(text) = c["input"]["text"].as_str() {
            out.push((
                format!("spec {}", c["id"].as_str().unwrap()),
                text.to_owned(),
            ));
        }
    }
    let go: serde_json::Value = serde_json::from_str(include_str!("data/go-vectors.json")).unwrap();
    for c in go["parse"].as_array().unwrap() {
        let hex = c["input_hex"].as_str().unwrap();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        if let Ok(text) = String::from_utf8(bytes) {
            out.push((format!("go {}", c["id"].as_str().unwrap()), text));
        }
    }
    // The Ed25519 edge vectors' keys as nkeys: small-order and mixed-order keys among them.
    for v in go["verify"].as_array().unwrap() {
        out.push((
            format!(
                "edge {} {}",
                v["source"].as_str().unwrap(),
                v["id"].as_str().unwrap()
            ),
            v["encoded"].as_str().unwrap().to_owned(),
        ));
    }
    for p in go["peers"].as_array().unwrap() {
        out.push((
            format!("go peer {}", p["id"].as_str().unwrap()),
            p["peer"].as_str().unwrap().to_owned(),
        ));
    }
    // Go's post-quantum vectors: the seed, full public key, ID and private key of each
    // post-quantum key.
    let go_pq: serde_json::Value =
        serde_json::from_str(include_str!("data/go-pq-vectors.json")).unwrap();
    for v in go_pq["vectors"].as_array().unwrap() {
        if matches!(v["alg"].as_str().unwrap(), "ed25519" | "x25519") {
            continue;
        }
        for field in ["seed", "public_key", "id", "private_key"] {
            out.push((
                format!("go pq {} {field}", v["name"].as_str().unwrap()),
                v[field].as_str().unwrap().to_owned(),
            ));
        }
    }
    // Keys of the roles only the `nkeys` crate has, M (module) and V (service).
    let mut s = Stream::new("differential parse");
    for role in [wc::KeyPairType::Module, wc::KeyPairType::Service] {
        let kp = wc::KeyPair::new_from_raw(role.clone(), s.bytes32()).unwrap();
        out.push((format!("{role:?} seed"), kp.seed().unwrap()));
        out.push((format!("{role:?} public"), kp.public_key()));
    }
    // Random keys of every role, curve included, and every single-character change to some of
    // them.
    for i in 0..200 {
        let raw = s.bytes32();
        let (role, _) = &ROLES[i % ROLES.len()];
        let kp = KeyPair::from_raw_seed(role.clone(), SigningAlgorithm::Ed25519, &raw).unwrap();
        let seed = kp.seed().unwrap().to_string();
        let public = kp.public_key();
        let curve = wc::XKey::new_from_raw(raw);
        out.push((format!("random seed {i}"), seed.clone()));
        out.push((format!("random public {i}"), public.clone()));
        out.push((format!("random curve seed {i}"), curve.seed().unwrap()));
        out.push((format!("random curve public {i}"), curve.public_key()));
        if i < 20 {
            for key in [seed, public] {
                for pos in 0..key.len() {
                    for c in "AQ7Z2".chars() {
                        let mut changed: Vec<char> = key.chars().collect();
                        if changed[pos] == c {
                            continue;
                        }
                        changed[pos] = c;
                        out.push((
                            format!("mutation {i} {pos} {c}"),
                            changed.into_iter().collect(),
                        ));
                    }
                }
            }
        }
    }
    out
}

#[test]
fn every_parse_disagreement_is_in_a_known_class() {
    let mut agree = 0;
    let mut classes: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut trimmed: BTreeMap<&str, usize> = BTreeMap::new();
    let mut post_quantum: BTreeMap<&str, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for (name, input) in inputs() {
        let on_trimmed = parses(input.trim());
        for (i, (op, ours, theirs)) in parses(&input).into_iter().enumerate() {
            match (ours, theirs) {
                (Ok(a), Some(b)) if a == b => agree += 1,
                (Ok(a), Some(b)) => {
                    failures.push(format!("{name}: {op} gives {a}, nkeys 0.4.5 {b}"))
                }
                (Err(_), None) => agree += 1,
                // Whitespace around the key, which the crate trims and the `nkeys` crate does not:
                // the crate gives what both give for the trimmed key.
                (Ok(a), None)
                    if input.trim() != input
                        && on_trimmed[i].1.as_ref().ok() == Some(&a)
                        && on_trimmed[i].2.as_ref() == Some(&a) =>
                {
                    *trimmed.entry(op).or_insert(0) += 1
                }
                // A post-quantum key, which the `nkeys` crate cannot read.
                (Ok(a), None) if a.starts_with(POST_QUANTUM) => {
                    *post_quantum.entry(op).or_insert(0) += 1
                }
                (Ok(_), None) => {
                    failures.push(format!("{name}: {op} accepts what nkeys 0.4.5 refuses"))
                }
                (Err(e), Some(_)) => match kind_of(&input) {
                    Some(kind) if EXPECTED.iter().any(|(o, k, _)| *o == op && *k == kind) => {
                        *classes.entry((op, kind)).or_insert(0) += 1
                    }
                    kind => failures.push(format!(
                        "{name}: {op} refuses ({e}) what nkeys 0.4.5 accepts; the input is {}",
                        kind.unwrap_or("of no kind the crates treat differently")
                    )),
                },
            }
        }
    }
    println!("parse: {agree} results agree with nkeys 0.4.5; disagreements by kind:");
    for ((op, kind), n) in &classes {
        println!("{n:6}  {op}: {kind}");
    }
    for (op, n) in &trimmed {
        println!("{n:6}  {op}: accepted after trimming the whitespace around the key");
    }
    for (op, n) in &post_quantum {
        println!("{n:6}  {op}: accepted a post-quantum key");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for (op, n) in expected_post_quantum() {
        assert_eq!(
            post_quantum.get(op).copied().unwrap_or(0),
            n,
            "{op}: post-quantum keys"
        );
    }
    for (op, n) in EXPECTED_TRIMMED {
        assert_eq!(
            trimmed.get(op).copied().unwrap_or(0),
            *n,
            "{op}: whitespace around the key"
        );
    }
    // The corpus is deterministic, so each count is exact.
    for (op, kind, n) in EXPECTED {
        assert_eq!(
            classes.get(&(*op, *kind)).copied().unwrap_or(0),
            *n,
            "{op}: {kind}"
        );
    }
    assert_eq!(classes.len(), EXPECTED.len());
}
