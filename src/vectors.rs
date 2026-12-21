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

//! The NATS nkeys conformance vectors, run under the harness contract of their README
//! (`tests/data/README.md` says where the vendored copy comes from).
//!
//! The harness lives inside the crate, not in `tests/`, because four of the seven operations
//! are not public API here and are run against the codec core directly:
//!
//! | Operation | Run through |
//! |---|---|
//! | `decode_public_key` | `from_public_key` (bytes or text); text cases also through the `&str` API, `KeyPair::from_public_key`, and with `xkeys` `XKey::from_public_key` |
//! | `decode_seed` | `decode_seed` (bytes or text); text cases also through the `&str` API |
//! | `key_pair_from_seed` | `KeyPair::from_seed`; curve seeds through `XKey::from_seed` with `xkeys`, and not offered without it |
//! | `encode_public_key` | the core's `encode_public_key` |
//! | `encode_seed` | the core's `encode_seed` |
//! | `decode_typed`, `encode_typed` | the core's base32 and CRC, framed by [`typed_decode`] and [`typed_encode`] below |
//!
//! The specification is the classical one: its `decode_public_key` and `decode_seed` accept
//! Ed25519 and X25519 keys only. The module-level `from_public_key` and `decode_seed` also take
//! post-quantum keys, as Go nkeys main's `FromPublicKey` and `DecodeSeed` do; the harness refuses
//! what they give for any other algorithm (`classical`), as the conformance kit's Go check does,
//! so every case keeps its verdict.
//!
//! The deviation list is `tests/data/deviations.txt` and the not-offered list
//! `tests/data/not-offered.txt`, with `tests/data/not-offered-without-xkeys.txt` added when the
//! crate is built without `xkeys`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::codec::{self, KeyPairType};
use crate::error::{Error, ErrorKind};
use crate::{Algorithm, KeyPair, decode_public_key_bytes, decode_seed_bytes};

const VECTORS: &str = include_str!("../tests/data/nkeys-vectors.json");
const PROVENANCE: &str = include_str!("../tests/data/README.md");
const DEVIATIONS: &str = include_str!("../tests/data/deviations.txt");
const NOT_OFFERED_ALWAYS: &str = include_str!("../tests/data/not-offered.txt");
#[cfg(not(feature = "xkeys"))]
const NOT_OFFERED_WITHOUT_XKEYS: &str = include_str!("../tests/data/not-offered-without-xkeys.txt");

/// The not-offered list for this build.
fn not_offered() -> String {
    #[cfg(feature = "xkeys")]
    let list = NOT_OFFERED_ALWAYS.to_owned();
    #[cfg(not(feature = "xkeys"))]
    let list = format!("{NOT_OFFERED_ALWAYS}\n{NOT_OFFERED_WITHOUT_XKEYS}");
    list
}

/// What running one case gave.
#[derive(Debug, PartialEq)]
enum Outcome {
    Reject,
    /// An accepted decode or key pair: role letter, role byte, key hex, and for a key pair the
    /// algorithm and the public key as text and hex.
    Decoded {
        letter: char,
        byte: u8,
        key: String,
        pair: Option<(String, String, String)>,
    },
    /// An accepted encode: role letter, role byte, output.
    Encoded {
        letter: char,
        byte: u8,
        output: String,
    },
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The letter of a prefix byte: the base32 symbol of its top five bits.
fn letter_of(byte: u8) -> char {
    let v = byte >> 3;
    if v < 26 {
        char::from(b'A' + v)
    } else {
        char::from(b'2' + v - 26)
    }
}

/// The prefix byte a case's `prefix` letter stands for: the letter's index in the alphabet,
/// shifted left by three.
fn byte_of_letter(letter: &str) -> u8 {
    let c = letter.as_bytes()[0];
    let v = if c.is_ascii_uppercase() {
        c - b'A'
    } else {
        c - b'2' + 26
    };
    v << 3
}

/// The specification's `decodeTyped`, framed here from the core's base32 and CRC: the decoded bytes
/// must be the exact prefix byte, a payload and the little-endian CRC of both.
fn typed_decode(prefix: u8, input: &[u8]) -> Option<Vec<u8>> {
    let mut raw = vec![0u8; input.len() * 5 / 8];
    codec::b32_decode(input, &mut raw).ok()?;
    if raw.len() < 3 {
        return None;
    }
    let n = raw.len();
    let crc = codec::crc16(&raw[..n - 2]);
    if raw[n - 2..] != crc.to_le_bytes() || raw[0] != prefix {
        return None;
    }
    Some(raw[1..n - 2].to_vec())
}

/// The specification's `encodeTyped`, framed here from the core's base32 and CRC.
fn typed_encode(prefix: u8, payload: &[u8]) -> String {
    let mut raw = vec![prefix];
    raw.extend_from_slice(payload);
    let crc = codec::crc16(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    let mut out = vec![0u8; (raw.len() * 8).div_ceil(5)];
    codec::b32_encode(&raw, &mut out);
    String::from_utf8(out).expect("base32 is ASCII")
}

/// What a module-level decoder gives, as the classical specification reads it: the prefix byte
/// and the key bytes of an Ed25519 or X25519 key, and `None`, a refusal, for any other algorithm
/// or an error.
fn classical(result: Result<(u8, Algorithm, Vec<u8>), Error>) -> Option<(u8, Vec<u8>)> {
    match result {
        Ok((byte, Algorithm::Ed25519 | Algorithm::X25519, key)) => Some((byte, key)),
        _ => None,
    }
}

fn decoded(byte: u8, key: &[u8]) -> Outcome {
    Outcome::Decoded {
        letter: letter_of(byte),
        byte,
        key: hex(key),
        pair: None,
    }
}

/// Runs one case. `Err` is a crash or a disagreement between two paths of the crate, which
/// fails the run whatever the lists say.
///
/// A case with text runs through the public API, which trims the whitespace around a key as Go
/// nkeys does, and its outcome is the API's; the codec core, which reads the canonical
/// string only, must give the same on the trimmed text. A case without text (bytes that are not
/// UTF-8, which the API cannot take) runs through the core alone.
fn run(case: &Value) -> Result<Outcome, String> {
    let op = case["operation"].as_str().unwrap();
    let input = unhex(case["input"]["hex"].as_str().unwrap());
    let text = case["input"]["text"].as_str();
    // The bytes the core reads: the text without the whitespace around it, else the input.
    let core_input = text.map_or(&input[..], |t| crate::trim_key(t).as_bytes());
    let outcome = match op {
        "decode_public_key" => {
            let by_bytes = decode_public_key_bytes(core_input);
            if let Some(text) = text {
                let by_text = classical(crate::from_public_key(text));
                if by_text
                    != by_bytes
                        .as_ref()
                        .ok()
                        .map(|(byte, key)| (*byte, key.to_vec()))
                {
                    return Err(
                        "from_public_key disagrees with the core on the trimmed text".into(),
                    );
                }
                let canonical = crate::trim_key(text);
                // KeyPair::from_public_key gives the same key for an Ed25519 role, refuses a
                // curve key with IncorrectKeyType, and refuses anything else as the module-level
                // decoder does.
                let curve = codec::PREFIX_BYTE_CURVE;
                let agrees = match (&by_bytes, KeyPair::from_public_key(text)) {
                    (Ok((byte, _)), Err(e)) if *byte == curve => {
                        e.kind() == ErrorKind::IncorrectKeyType
                    }
                    (Ok((byte, _)), Ok(kp)) if *byte != curve => {
                        kp.public_key() == canonical
                            && codec::prefix_byte(&kp.key_pair_type()) == *byte
                    }
                    (Err(a), Err(b)) => a.kind() == b.kind(),
                    _ => false,
                };
                if !agrees {
                    return Err("KeyPair::from_public_key disagrees with from_public_key".into());
                }
                // XKey::from_public_key is the mirror image: the same key for a curve key, an
                // Ed25519 key refused with IncorrectKeyType.
                #[cfg(feature = "xkeys")]
                {
                    let agrees = match (&by_bytes, crate::XKey::from_public_key(text)) {
                        (Ok((byte, _)), Ok(x)) if *byte == curve => x.public_key() == canonical,
                        (Ok((byte, _)), Err(e)) if *byte != curve => {
                            e.kind() == ErrorKind::IncorrectKeyType
                        }
                        // The module-level decoder also refuses Ed25519 keys that are small-order
                        // or not curve points; XKey refuses every Ed25519 key by its role first,
                        // so those give IncorrectKeyType, and every other refusal the same kind.
                        (Err(a), Err(b)) => {
                            let mut key = [0u8; 32];
                            match codec::decode_public_key_format(core_input, &mut key) {
                                Ok(role) if codec::is_ed25519_role(&role) => {
                                    b.kind() == ErrorKind::IncorrectKeyType
                                }
                                _ => a.kind() == b.kind(),
                            }
                        }
                        _ => false,
                    };
                    if !agrees {
                        return Err("XKey::from_public_key disagrees with from_public_key".into());
                    }
                }
            }
            match by_bytes {
                Ok((byte, key)) => decoded(byte, &key),
                Err(_) => Outcome::Reject,
            }
        }
        "decode_seed" => {
            let by_bytes = decode_seed_bytes(core_input);
            if let Some(text) = text
                && classical(crate::decode_seed(text))
                    != by_bytes
                        .as_ref()
                        .ok()
                        .map(|(byte, _, seed)| (*byte, seed.clone()))
            {
                return Err("decode_seed disagrees with the core on the trimmed text".into());
            }
            match by_bytes {
                Ok((byte, _, seed)) => decoded(byte, &seed),
                Err(_) => Outcome::Reject,
            }
        }
        "key_pair_from_seed" => {
            let text = text.ok_or("key_pair_from_seed needs text")?;
            match KeyPair::from_seed(text) {
                // A curve seed: an XKey, under the xkeys feature.
                #[cfg(feature = "xkeys")]
                Err(e) if e.kind() == ErrorKind::IncorrectKeyType => curve_key_pair(text)?,
                Ok(kp) => {
                    #[cfg(feature = "xkeys")]
                    if !matches!(
                        crate::XKey::from_seed(text),
                        Err(e) if e.kind() == ErrorKind::IncorrectKeyType
                    ) {
                        return Err("XKey::from_seed does not refuse an Ed25519 seed".into());
                    }
                    let seed = kp.seed().map_err(|e| e.to_string())?;
                    let (byte, alg, raw_seed) =
                        crate::decode_seed(&seed).map_err(|e| e.to_string())?;
                    if seed.as_str() != crate::trim_key(text) {
                        return Err("seed() does not give back the seed".into());
                    }
                    let public = kp.public_key();
                    let (public_byte, public_alg, public_raw) =
                        crate::from_public_key(&public).map_err(|e| e.to_string())?;
                    if public_byte != byte {
                        return Err("public key role differs from seed role".into());
                    }
                    if (alg, public_alg) != (Algorithm::Ed25519, Algorithm::Ed25519) {
                        return Err(
                            "an Ed25519 key pair's seed or key decodes as another algorithm".into(),
                        );
                    }
                    if kp.key_pair_type() != KeyPairType::try_from(byte).unwrap() {
                        return Err("key_pair_type differs from the seed's role".into());
                    }
                    Outcome::Decoded {
                        letter: letter_of(byte),
                        byte,
                        key: hex(&raw_seed),
                        pair: Some(("ed25519".into(), public, hex(&public_raw))),
                    }
                }
                Err(_) => Outcome::Reject,
            }
        }
        "encode_public_key" | "encode_seed" => {
            let prefix = byte_of_letter(case["prefix"].as_str().unwrap());
            let role = codec::role_of_prefix_byte(prefix)
                .ok_or("not offered: the encoder takes a role")?;
            let key: [u8; 32] = input
                .as_slice()
                .try_into()
                .map_err(|_| "not offered: the encoder takes 32 bytes")?;
            let output = if op == "encode_public_key" {
                let mut out = [0u8; codec::ENCODED_PUBLIC_KEY_LEN];
                codec::encode_public_key(&role, &key, &mut out);
                String::from_utf8(out.to_vec()).unwrap()
            } else {
                let mut raw = [0u8; codec::RAW_SEED_LEN];
                let mut out = [0u8; codec::ENCODED_SEED_LEN];
                codec::encode_seed(&role, &key, &mut raw, &mut out);
                String::from_utf8(out.to_vec()).unwrap()
            };
            Outcome::Encoded {
                letter: letter_of(prefix),
                byte: prefix,
                output,
            }
        }
        "decode_typed" => {
            let prefix = byte_of_letter(case["prefix"].as_str().unwrap());
            match typed_decode(prefix, &input) {
                Some(payload) => decoded(prefix, &payload),
                None => Outcome::Reject,
            }
        }
        "encode_typed" => {
            let prefix = byte_of_letter(case["prefix"].as_str().unwrap());
            Outcome::Encoded {
                letter: letter_of(prefix),
                byte: prefix,
                output: typed_encode(prefix, &input),
            }
        }
        // An operation added in a later minor release of the vectors: not offered until the
        // harness learns it. Listing it in not-offered.txt skips its cases; unlisted, they fail
        // the run (contract rule 8).
        other => return Err(format!("not offered: unknown operation {other}")),
    };
    Ok(outcome)
}

/// The outcome of `key_pair_from_seed` for a curve seed, through `XKey`.
#[cfg(feature = "xkeys")]
fn curve_key_pair(text: &str) -> Result<Outcome, String> {
    let x = crate::XKey::from_seed(text).map_err(|e| format!("XKey::from_seed: {e}"))?;
    let seed = x.seed().map_err(|e| e.to_string())?;
    if seed.as_str() != crate::trim_key(text) {
        return Err("XKey::seed() does not give back the seed".into());
    }
    let (byte, alg, raw_seed) = crate::decode_seed(&seed).map_err(|e| e.to_string())?;
    let public = x.public_key();
    let (public_byte, public_alg, public_raw) =
        crate::from_public_key(&public).map_err(|e| e.to_string())?;
    if public_byte != byte || x.key_pair_type() != KeyPairType::Curve {
        return Err("XKey's role is not curve".into());
    }
    if (alg, public_alg) != (Algorithm::X25519, Algorithm::X25519) {
        return Err("an X25519 key's seed or key decodes as another algorithm".into());
    }
    Ok(Outcome::Decoded {
        letter: letter_of(byte),
        byte,
        key: hex(&raw_seed),
        pair: Some(("x25519".into(), public, hex(&public_raw))),
    })
}

/// What the specification says the case gives.
fn expected(case: &Value) -> Outcome {
    if case["verdict"] == "reject" {
        return Outcome::Reject;
    }
    let letter = case["role"]["letter"]
        .as_str()
        .unwrap()
        .chars()
        .next()
        .unwrap();
    let byte = unhex(case["role"]["byte"].as_str().unwrap())[0];
    if let Some(output) = case.get("output") {
        return Outcome::Encoded {
            letter,
            byte,
            output: output.as_str().unwrap().to_owned(),
        };
    }
    let pair = case.get("algorithm").map(|alg| {
        (
            alg.as_str().unwrap().to_owned(),
            case["public_key"]["text"].as_str().unwrap().to_owned(),
            case["public_key"]["key"].as_str().unwrap().to_owned(),
        )
    });
    Outcome::Decoded {
        letter,
        byte,
        key: case["key"].as_str().unwrap().to_owned(),
        pair,
    }
}

fn list(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn vendored_file_matches_its_provenance_note() {
    let digest = hex(&Sha256::digest(VECTORS.as_bytes()));
    assert!(
        PROVENANCE.contains(&digest),
        "tests/data/nkeys-vectors.json has sha256 {digest}, not the one in tests/data/README.md"
    );
}

/// The outcome of a run under the harness contract.
#[derive(Debug, Default)]
struct Report {
    cases: usize,
    agreed: usize,
    deviated: BTreeMap<String, String>,
    skipped: Vec<String>,
    failures: Vec<String>,
}

/// Runs every case of `vectors` under the harness contract, with the given deviation and
/// not-offered lists.
fn check(vectors: &str, deviations: &str, not_offered: &str) -> Report {
    let file: Value = serde_json::from_str(vectors).expect("the vectors file is JSON");
    assert_eq!(file["schema_version"], 1, "unknown schema_version");

    let names = |field: &str| -> BTreeSet<String> {
        file[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };
    let operations = names("operations");
    let tags = names("tags");
    let cases = file["cases"].as_array().unwrap();
    let ids: BTreeSet<String> = cases
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids.len(), cases.len(), "duplicate case ids");

    let deviations = list(deviations);
    let not_offered = list(not_offered);
    let mut report = Report {
        cases: cases.len(),
        ..Report::default()
    };
    let failures = &mut report.failures;

    // Rules 6 and 8: every entry names something in the file, and no entry is on both lists.
    for entry in &deviations {
        if !tags.contains(entry) && !ids.contains(entry) {
            failures.push(format!(
                "deviation entry {entry} is neither a tag nor a case id"
            ));
        }
        if not_offered.contains(entry) {
            failures.push(format!("{entry} is on both lists"));
        }
    }
    for entry in &not_offered {
        if !operations.contains(entry) && !ids.contains(entry) {
            failures.push(format!(
                "not-offered entry {entry} is neither an operation nor a case id"
            ));
        }
    }

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let op = case["operation"].as_str().unwrap();
        let case_tags: Vec<&str> = case["tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        let listed = deviations.contains(id) || case_tags.iter().any(|t| deviations.contains(*t));
        let is_not_offered = not_offered.contains(id) || not_offered.contains(op);

        // Rule 5: a crash fails the run, listed or not.
        let got = match std::panic::catch_unwind(|| run(case)) {
            Ok(r) => r,
            Err(_) => {
                failures.push(format!("{id}: panicked"));
                continue;
            }
        };

        if is_not_offered {
            // Rule 8: a listed case the port does offer fails the run.
            match got {
                Err(e) if e.starts_with("not offered") => report.skipped.push(id.to_owned()),
                Err(e) => failures.push(format!("{id}: {e}")),
                // Without xkeys, KeyPair::from_seed runs every seed but offers only Ed25519
                // seeds: a curve seed must be refused, which is checked here instead of by
                // verdict. With xkeys every seed is offered (curve seeds through XKey), so a
                // listed key_pair_from_seed case falls to the arm below and fails the run.
                #[cfg(not(feature = "xkeys"))]
                Ok(_) if op == "key_pair_from_seed" => {
                    match KeyPair::from_seed(case["input"]["text"].as_str().unwrap()) {
                        Err(e) if e.kind() == ErrorKind::IncorrectKeyType => {
                            report.skipped.push(id.to_owned())
                        }
                        _ => failures.push(format!(
                            "{id}: on the not-offered list, but KeyPair::from_seed does not \
                             refuse it as a curve seed"
                        )),
                    }
                }
                Ok(_) => failures.push(format!("{id}: on the not-offered list, but offered")),
            }
            continue;
        }

        // Rule 8: a case the port cannot run, not on the list, fails the run; so does any other
        // error.
        let got = match got {
            Ok(outcome) => outcome,
            Err(e) => {
                failures.push(format!("{id}: {e}"));
                continue;
            }
        };
        let want = expected(case);
        let agrees = got == want;
        match (agrees, listed) {
            (true, false) => report.agreed += 1,
            (false, true) => {
                report.deviated.insert(id.to_owned(), format!("{got:?}"));
            }
            // Rule 3.
            (false, false) => failures.push(format!("{id}: expected {want:?}, got {got:?}")),
            // Rule 4: a listed case that agrees fails the run, so the list only shrinks.
            (true, true) => failures.push(format!(
                "{id}: on the deviation list, but agrees with the specification"
            )),
        }
    }
    report
}

#[test]
fn spec_vectors() {
    let report = check(VECTORS, DEVIATIONS, &not_offered());
    println!(
        "spec vectors: {} cases, {} agree, {} deviate (listed), {} not offered",
        report.cases,
        report.agreed,
        report.deviated.len(),
        report.skipped.len()
    );
    for (id, got) in &report.deviated {
        println!("  deviation {id}: {got}");
    }
    for id in &report.skipped {
        println!("  not offered {id}");
    }
    assert!(
        report.failures.is_empty(),
        "{} vector failures:\n{}",
        report.failures.len(),
        report.failures.join("\n")
    );
    assert_eq!(
        report.agreed + report.deviated.len() + report.skipped.len(),
        report.cases
    );
}

/// The vendored vectors with one more operation, as a later minor release could add, and one
/// case that uses it.
fn vectors_with_a_new_operation() -> String {
    let mut file: Value = serde_json::from_str(VECTORS).unwrap();
    file["operations"]
        .as_array_mut()
        .unwrap()
        .push("decode_frobnicated".into());
    file["cases"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "frobnicated/valid/one",
            "operation": "decode_frobnicated",
            "input": {"hex": "41", "text": "A"},
            "verdict": "accept",
            "tags": [],
            "note": "an operation the harness does not know"
        }));
    file.to_string()
}

#[test]
fn an_unknown_operation_on_the_not_offered_list_is_skipped() {
    let not_offered = format!("{}\ndecode_frobnicated\n", not_offered());
    let report = check(&vectors_with_a_new_operation(), DEVIATIONS, &not_offered);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(
        report
            .skipped
            .iter()
            .any(|id| id == "frobnicated/valid/one")
    );
    assert_eq!(
        report.agreed + report.deviated.len() + report.skipped.len(),
        report.cases
    );
}

#[test]
fn an_unknown_operation_not_on_the_list_fails_the_run() {
    let report = check(&vectors_with_a_new_operation(), DEVIATIONS, &not_offered());
    assert_eq!(
        report.failures,
        ["frobnicated/valid/one: not offered: unknown operation decode_frobnicated"]
    );
}

/// A key pair case on the not-offered list that the crate does offer fails the run: an Ed25519
/// seed always, and with `xkeys` a curve seed too.
#[test]
fn an_offered_key_pair_case_on_the_not_offered_list_fails_the_run() {
    let not_offered = format!("{}\npair/valid/rfc8032-test-1\n", not_offered());
    let report = check(VECTORS, DEVIATIONS, &not_offered);
    let expected = if cfg!(feature = "xkeys") {
        "pair/valid/rfc8032-test-1: on the not-offered list, but offered"
    } else {
        "pair/valid/rfc8032-test-1: on the not-offered list, but KeyPair::from_seed does not \
         refuse it as a curve seed"
    };
    assert_eq!(report.failures, [expected]);
}

#[cfg(feature = "xkeys")]
#[test]
fn with_xkeys_a_curve_key_pair_on_the_not_offered_list_fails_the_run() {
    let not_offered = format!("{}\npair/valid/rfc7748-alice\n", not_offered());
    let report = check(VECTORS, DEVIATIONS, &not_offered);
    assert_eq!(
        report.failures,
        ["pair/valid/rfc7748-alice: on the not-offered list, but offered"]
    );
}
