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

//! The crate against Go nkeys' own results, written by `govectors/` into
//! `tests/data/go-vectors.json`: keys, signatures, sealed payloads, parsing, malformed curve
//! peers, and the Ed25519 edge vectors.
//!
//! Where Go accepts an input that the crate refuses, the case's class must be one of
//! [`DELIBERATE`]; within a listed class the crate refuses everything Go accepts; and every class
//! listed there must still show such a case, so the list only shrinks. [`DELIBERATE_PEERS`] lists
//! the one class where Go seals to and opens from a peer that the crate decodes but refuses in
//! `seal` and `open`. The crate never accepts
//! what Go refuses, and where both accept, the results are the same.
//!
//! `NATS_NKEYS_GO_VECTORS`, if set, names another file to read instead of the committed one; the
//! scheduled drift check uses it to run these tests against vectors written with a newer Go
//! nkeys.

use std::collections::{BTreeMap, BTreeSet};

use nats_nkeys::{KeyPair, KeyPairType, decode_seed, from_public_key};
use serde_json::Value;

const GO_VECTORS: &str = include_str!("data/go-vectors.json");

/// What Go nkeys accepts and this crate refuses, by class, and why.
const DELIBERATE: &[(&str, &str)] = &[
    (
        "crlf",
        "Go's base32 drops CR and LF anywhere; the crate accepts only the canonical string",
    ),
    (
        "dangling",
        "Go's base32 ignores a final group of 1, 3 or 6 characters",
    ),
    (
        "trailing-bits",
        "Go's base32 ignores the unused bits of the last character",
    ),
    (
        "role-low-bits",
        "Go's DecodeSeed masks the low bits of the seed's role byte",
    ),
    (
        "prefix-low-bits",
        "Go's Decode masks the low bits of the prefix byte (IsValidPublicCurveKey)",
    ),
    (
        "ff-tail",
        "Go's base32 takes byte 0xff for padding and ignores what follows it",
    ),
    (
        "not-a-point",
        "the crate refuses an Ed25519 key that is not a curve point when it is parsed; Go fails it at verify",
    ),
    (
        "short-curve-payload",
        "Go's IsValidPublicCurveKey checks no payload length",
    ),
];

/// What Go nkeys, at the version the vectors record, does with a curve peer and this crate
/// refuses, by class, and why. The one class here is newer than the version the vectors pin; it
/// goes when a Go nkeys release makes the same check (nats-io/nkeys#101 does, through Go's
/// `crypto/ecdh`).
const DELIBERATE_PEERS: &[(&str, &str)] = &[(
    "low-order-peer",
    "the crate's seal and open refuse a peer whose X25519 shared secret is all zeros (RFC 7748 section 6.1); Go nkeys v0.4.18 seals to and opens from it",
)];

fn go() -> Value {
    let text = match std::env::var_os("NATS_NKEYS_GO_VECTORS") {
        Some(path) => std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("NATS_NKEYS_GO_VECTORS={}: {e}", path.to_string_lossy())),
        None => GO_VECTORS.to_owned(),
    };
    serde_json::from_str(&text).expect("the Go vectors are JSON")
}

/// The Go nkeys version the vectors were written with.
fn go_nkeys(go: &Value) -> &str {
    go["go_nkeys"].as_str().unwrap_or("unknown")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

/// Go's name for a role (`PrefixByte.String()`) as the crate's prefix byte.
fn role_byte(name: &str) -> u8 {
    match name {
        "operator" => 14 << 3,
        "account" => 0,
        "user" => 20 << 3,
        "server" => 13 << 3,
        "cluster" => 2 << 3,
        "x25519" => 23 << 3,
        other => panic!("unknown role {other}"),
    }
}

fn role_type(name: &str) -> KeyPairType {
    KeyPairType::try_from(role_byte(name)).unwrap()
}

#[test]
fn ed25519_keys_and_signatures() {
    let go = go();
    let keys = go["ed25519"].as_array().unwrap();
    let mut signatures = 0;
    for k in keys {
        let raw: [u8; 32] = unhex(str_of(k, "raw")).try_into().unwrap();
        let kp = KeyPair::new_from_raw(role_type(str_of(k, "role")), raw).unwrap();
        assert_eq!(&*kp.seed().unwrap(), str_of(k, "seed"));
        assert_eq!(kp.public_key(), str_of(k, "public_key"));
        let from_seed = KeyPair::from_seed(str_of(k, "seed")).unwrap();
        let verifier = KeyPair::from_public_key(str_of(k, "public_key")).unwrap();
        for s in k["signatures"].as_array().unwrap() {
            let msg = unhex(str_of(s, "message"));
            let sig = str_of(s, "signature");
            assert_eq!(hex(&kp.sign(&msg).unwrap()), sig);
            assert_eq!(hex(&from_seed.sign(&msg).unwrap()), sig);
            verifier.verify(&msg, &unhex(sig)).unwrap();
            signatures += 1;
        }
    }
    assert_eq!(keys.len(), 15);
    assert_eq!(signatures, 15 * 7);
}

#[cfg(feature = "xkeys")]
#[test]
fn curve_keys_and_sealed_payloads() {
    use nats_nkeys::XKey;
    let go = go();
    let curves: Vec<XKey> = go["curve"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let raw: [u8; 32] = unhex(str_of(c, "raw")).try_into().unwrap();
            let x = XKey::new_from_raw(raw);
            assert_eq!(&*x.seed().unwrap(), str_of(c, "seed"));
            assert_eq!(x.public_key(), str_of(c, "public_key"));
            assert_eq!(&*x.private_key().unwrap(), str_of(c, "private_key"));
            assert_eq!(
                XKey::from_seed(str_of(c, "seed")).unwrap().public_key(),
                x.public_key()
            );
            x
        })
        .collect();
    let public = |i: usize| XKey::from_public_key(&curves[i].public_key()).unwrap();
    for s in go["seals"].as_array().unwrap() {
        let (from, to) = (
            s["sender"].as_u64().unwrap() as usize,
            s["recipient"].as_u64().unwrap() as usize,
        );
        let nonce: [u8; 24] = unhex(str_of(s, "nonce")).try_into().unwrap();
        let msg = unhex(str_of(s, "message"));
        let sealed = curves[from]
            .seal_with_nonce(&msg, &public(to), nonce)
            .unwrap();
        assert_eq!(hex(&sealed), str_of(s, "sealed"));
        assert_eq!(
            curves[to]
                .open(&unhex(str_of(s, "sealed")), &public(from))
                .unwrap(),
            msg
        );
    }
}

/// A Go result and the crate's for one operation on one input: `None` for a refusal, else the
/// result as text to compare.
struct Pair {
    op: &'static str,
    go: Option<String>,
    ours: Option<String>,
}

fn go_result(v: &Value, fields: &[&str]) -> Option<String> {
    if v["ok"] != true {
        return None;
    }
    Some(
        fields
            .iter()
            .map(|f| v[*f].as_str().unwrap_or("").to_owned())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn bool_result(b: bool) -> Option<String> {
    b.then(String::new)
}

fn ours_from_seed(input: &str) -> Option<String> {
    if let Ok(kp) = KeyPair::from_seed(input) {
        return Some(kp.public_key());
    }
    #[cfg(feature = "xkeys")]
    if let Ok(x) = nats_nkeys::XKey::from_seed(input) {
        return Some(x.public_key());
    }
    None
}

#[test]
fn parsing_agrees_with_go_but_for_the_deliberate_classes() {
    let go = go();
    let deliberate: BTreeMap<&str, &str> = DELIBERATE.iter().copied().collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut failures = Vec::new();
    let mut agree = 0;
    let mut differ = BTreeMap::new();
    for case in go["parse"].as_array().unwrap() {
        let id = str_of(case, "id");
        let class = str_of(case, "class");
        let bytes = unhex(str_of(case, "input_hex"));
        let Ok(input) = std::str::from_utf8(&bytes) else {
            // Bytes that are not UTF-8 cannot reach the crate's &str API at all.
            let go_accepts = case["from_seed"]["ok"] == true || case["decode_seed"]["ok"] == true;
            if go_accepts {
                if deliberate.contains_key(class) {
                    seen.insert(deliberate.get_key_value(class).unwrap().0);
                    *differ.entry(class.to_owned()).or_insert(0) += 1;
                } else {
                    failures.push(format!(
                        "{id}: Go accepts bytes that are not UTF-8, class {class} not listed"
                    ));
                }
            } else {
                agree += 1;
            }
            continue;
        };
        let decoded_public = from_public_key(input).ok();
        let decoded_seed = decode_seed(input).ok();
        let fpk = &case["from_public_key"];
        let mut pairs = vec![
            Pair {
                op: "from_public_key",
                go: go_result(fpk, &["public_key", "key"]),
                ours: decoded_public.map(|(_, key)| format!("{input} {}", hex(&key))),
            },
            Pair {
                op: "from_public_key role",
                go: fpk["ok"]
                    .as_bool()
                    .unwrap()
                    .then(|| role_byte(str_of(fpk, "role")).to_string()),
                ours: decoded_public.map(|(role, _)| role.to_string()),
            },
            Pair {
                op: "decode_seed",
                go: (case["decode_seed"]["ok"] == true).then(|| {
                    format!(
                        "{} {}",
                        role_byte(str_of(&case["decode_seed"], "role")),
                        str_of(&case["decode_seed"], "key")
                    )
                }),
                ours: decoded_seed.map(|(role, key)| format!("{role} {}", hex(&key))),
            },
        ];
        // A curve seed gives a key pair only through XKey, under the xkeys feature.
        if class != "curve-seed" || cfg!(feature = "xkeys") {
            pairs.push(Pair {
                op: "from_seed",
                go: go_result(&case["from_seed"], &["public_key"]),
                ours: ours_from_seed(input),
            });
        }
        for (op, field, role) in [
            ("is_valid_public_key", "is_valid_public_key", None),
            (
                "is_valid_public_user_key",
                "is_valid_public_user_key",
                Some(KeyPairType::User),
            ),
            (
                "is_valid_public_account_key",
                "is_valid_public_account_key",
                Some(KeyPairType::Account),
            ),
            (
                "is_valid_public_server_key",
                "is_valid_public_server_key",
                Some(KeyPairType::Server),
            ),
            (
                "is_valid_public_cluster_key",
                "is_valid_public_cluster_key",
                Some(KeyPairType::Cluster),
            ),
            (
                "is_valid_public_operator_key",
                "is_valid_public_operator_key",
                Some(KeyPairType::Operator),
            ),
            (
                "is_valid_public_curve_key",
                "is_valid_public_curve_key",
                Some(KeyPairType::Curve),
            ),
        ] {
            let ours = match role {
                None => nats_nkeys::is_valid_public_key(input),
                Some(r) => nats_nkeys::check_public_key(input, r).is_ok(),
            };
            pairs.push(Pair {
                op,
                go: bool_result(case[field] == true),
                ours: bool_result(ours),
            });
        }
        let mut case_differs = false;
        let in_deliberate_class = deliberate.contains_key(class);
        for p in &pairs {
            match (&p.go, &p.ours) {
                // Within a deliberate class, the crate refuses everything Go accepts.
                (Some(_), Some(_)) if in_deliberate_class => failures.push(format!(
                    "{id}: {} accepts a {class} input, which the crate refuses by design",
                    p.op
                )),
                (Some(g), Some(o)) if g != o => {
                    failures.push(format!("{id}: {} gives {o:?}, Go {g:?}", p.op))
                }
                (None, Some(_)) => failures.push(format!("{id}: {} accepts what Go refuses", p.op)),
                (Some(_), None) => {
                    case_differs = true;
                    match deliberate.get_key_value(class) {
                        Some((k, _)) => {
                            seen.insert(k);
                        }
                        None => failures.push(format!(
                            "{id}: {} refuses what Go accepts, class {class} not listed",
                            p.op
                        )),
                    }
                }
                _ => {}
            }
        }
        if case_differs {
            *differ.entry(class.to_owned()).or_insert(0) += 1;
        } else {
            agree += 1;
        }
    }
    for (class, why) in DELIBERATE {
        if !seen.contains(class) {
            failures.push(format!(
                "deliberate class {class} ({why}) has no case where Go and the crate differ"
            ));
        }
    }
    println!("parse: {agree} cases agree with Go; deliberate differences by class: {differ:?}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Malformed curve peers: Go nkeys, at the version the vectors record, refuses each in `Seal` and
/// `Open`, but for the deliberate classes, which it accepts; the crate refuses every one of them.
/// Low-order peers: the crate decodes them, as Go does, and refuses them in `seal` and `open`,
/// where Go nkeys v0.4.18 accepts them ([`DELIBERATE_PEERS`]).
#[test]
fn malformed_curve_peers() {
    let go = go();
    let mut refused_by_both = 0;
    let mut low_order = 0;
    for p in go["peers"].as_array().unwrap() {
        let id = str_of(p, "id");
        let class = str_of(p, "class");
        let peer = str_of(p, "peer");
        if class == "low-order-peer" {
            // While the class is listed, Go seals and opens; once a Go release makes the check,
            // removing the entry is the whole change, and Go must refuse both.
            if let Some((_, why)) = DELIBERATE_PEERS.iter().find(|(c, _)| *c == class) {
                assert!(
                    p["seal_ok"] == true && p["open_ok"] == true,
                    "{id}: Go nkeys {} refuses it, so class {class} ({why}) can go",
                    go_nkeys(&go)
                );
            } else {
                assert!(
                    p["seal_ok"] != true && p["open_ok"] != true,
                    "{id}: Go nkeys {} accepts it, but class {class} is not listed",
                    go_nkeys(&go)
                );
            }
            assert!(p["is_valid_public_curve_key"] == true, "{id}");
            #[cfg(feature = "xkeys")]
            low_order_peer_is_refused(&go, peer);
            #[cfg(not(feature = "xkeys"))]
            assert!(nats_nkeys::is_valid_public_curve_key(peer), "{id}");
            low_order += 1;
            continue;
        }
        #[cfg(feature = "xkeys")]
        let ours = nats_nkeys::XKey::from_public_key(peer).is_ok();
        #[cfg(not(feature = "xkeys"))]
        let ours = nats_nkeys::is_valid_public_curve_key(peer);
        let go_accepts = p["seal_ok"] == true;
        assert_eq!(
            go_accepts,
            p["open_ok"] == true,
            "{id}: Go nkeys {}'s Seal and Open agree",
            go_nkeys(&go)
        );
        assert_eq!(go_accepts, p["is_valid_public_curve_key"] == true, "{id}");
        if class == "canonical" {
            assert!(go_accepts && ours, "{id}");
        } else if go_accepts {
            assert!(!ours, "{id}: the crate accepts a non-canonical peer");
            assert!(
                DELIBERATE.iter().any(|(c, _)| *c == class),
                "{id}: class {class} not listed"
            );
        } else {
            assert!(!ours, "{id}: the crate accepts what Go refuses");
            refused_by_both += 1;
        }
    }
    assert!(refused_by_both >= 10);
    assert_eq!(low_order, 14, "every low-order peer encoding is recorded");
}

/// The crate decodes a low-order peer, and its `seal` and `open` refuse it with
/// `InvalidPeerKey`: the shared secret with every key is all zeros.
#[cfg(feature = "xkeys")]
fn low_order_peer_is_refused(go: &Value, peer: &str) {
    use nats_nkeys::XKey;
    use nats_nkeys::error::ErrorKind;
    let peer = XKey::from_public_key(peer).expect("a low-order peer decodes");
    for c in go["curve"].as_array().unwrap() {
        let me = XKey::from_seed(str_of(c, "seed")).unwrap();
        let sealed = me.seal_with_nonce(b"x", &peer, [0; 24]);
        assert_eq!(sealed.unwrap_err().kind(), ErrorKind::InvalidPeerKey);
        let mut input = b"xkv1".to_vec();
        input.extend_from_slice(&[0; 24 + 17]);
        assert_eq!(
            me.open(&input, &peer).unwrap_err().kind(),
            ErrorKind::InvalidPeerKey
        );
    }
}

/// The ed25519-speccheck cases the crate accepts: the cofactorless rule, with small-order keys
/// refused when parsed. Case 2 has a small-order R (accepted, as by Go), case 3 a mixed-order
/// key; 0, 1 and 11 have small-order keys; 4 to 10 need a cofactored check, a non-canonical S or
/// a non-canonical R to pass, or have a small-order key.
const SPECCHECK_ACCEPTED: [&str; 2] = ["2", "3"];

/// What the crate must say on a Wycheproof case, from the case's result and flags: valid cases
/// verify, invalid ones do not, and of the acceptable ones, a small-order key is refused (as Go
/// nkeys refuses it) and a mixed-order key is accepted (as the cofactorless rule accepts it).
fn wycheproof_expected(result: &str, flags: &[&str]) -> bool {
    match (result, flags) {
        ("valid", _) => true,
        ("invalid", _) => false,
        ("acceptable", ["SmallOrderPublicKey"]) => false,
        ("acceptable", ["MixedOrderPublicKey"]) => true,
        other => panic!("no expectation for Wycheproof {other:?}"),
    }
}

/// The ed25519-speccheck, Wycheproof and crafted cases: the crate's verdict (parse the key as an nkey,
/// then verify) against the vectors' own expectations, Go nkeys' verdict and Go's
/// crypto/ed25519's. The crate and Go nkeys give the same verdict on every case.
#[test]
fn ed25519_edge_vectors() {
    let go = go();
    let wycheproof: Value =
        serde_json::from_str(include_str!("data/ed25519/wycheproof-ed25519_test.json")).unwrap();
    let mut flags: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for g in wycheproof["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            flags.insert(
                t["tcId"].to_string(),
                (
                    t["result"].as_str().unwrap().to_owned(),
                    t["flags"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|f| f.as_str().unwrap().to_owned())
                        .collect(),
                ),
            );
        }
    }
    let mut table: BTreeMap<String, usize> = BTreeMap::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for v in go["verify"].as_array().unwrap() {
        let source = str_of(v, "source");
        let id = str_of(v, "id");
        let msg = unhex(str_of(v, "message"));
        let sig = unhex(str_of(v, "signature"));
        let parsed = KeyPair::from_public_key(str_of(v, "encoded"));
        let ours_key = parsed.is_ok();
        let ours = parsed.is_ok_and(|kp| kp.verify(&msg, &sig).is_ok());
        let go_nkeys = v["go_nkeys_from_public_key"] == true && v["go_nkeys_verify"] == true;
        let go_crypto = v["go_crypto_ed25519_verify"] == true;
        let expected = match source {
            "ed25519-speccheck" => SPECCHECK_ACCEPTED.contains(&id),
            "wycheproof" => {
                let (result, f) = &flags[id];
                assert_eq!(str_of(v, "expected"), result, "wycheproof {id}");
                let f: Vec<&str> = f.iter().map(String::as_str).collect();
                wycheproof_expected(result, &f)
            }
            // The identity in encodings some libraries refuse: a small-order key, refused when
            // parsed, as Go nkeys refuses it.
            "crafted" => false,
            other => panic!("unknown source {other}"),
        };
        *counts.entry(source).or_insert(0) += 1;
        if ours != expected {
            failures.push(format!(
                "{source} {id}: crate {}, expected {}",
                verdict(ours),
                verdict(expected)
            ));
        }
        let key_note = match (ours_key, v["go_nkeys_from_public_key"] == true) {
            (true, true) => "key parsed by both",
            (false, false) => "key refused by both",
            (false, true) => "key refused by the crate only",
            (true, false) => "key refused by Go only",
        };
        *table
            .entry(format!(
                "{source}: crate {}, Go nkeys {}, Go crypto/ed25519 {}; {key_note}",
                verdict(ours),
                verdict(go_nkeys),
                verdict(go_crypto)
            ))
            .or_insert(0) += 1;
        if ours != go_nkeys {
            failures.push(format!(
                "{source} {id}: crate {}, Go nkeys {}",
                verdict(ours),
                verdict(go_nkeys)
            ));
        }
        if v["go_nkeys_from_public_key"] != true && ours_key {
            failures.push(format!(
                "{source} {id}: the crate parses a key Go nkeys refuses"
            ));
        }
    }
    for (row, n) in &table {
        println!("{n:4}  {row}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(counts["ed25519-speccheck"], 12);
    assert_eq!(counts["wycheproof"], 210);
    assert_eq!(counts["crafted"], 3);
}

fn verdict(b: bool) -> &'static str {
    if b { "accepts" } else { "refuses" }
}
