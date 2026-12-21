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

//! Seed parsing on any input: no panic, and an accepted seed is its own canonical string.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nats_nkeys::{Algorithm, KeyKind, KeyPair, KeyPairType, XKey};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let decoded = nats_nkeys::decode_seed(s);
    // Whitespace around a seed is ignored, as Go's FromSeed and DecodeSeed ignore it, and the
    // seed is the trimmed string's.
    let t = s.trim();
    assert_eq!(
        decoded.as_ref().ok(),
        nats_nkeys::decode_seed(t).as_ref().ok()
    );
    // `decode_seed` takes a seed of every algorithm, as Go nkeys main's `DecodeSeed` does, and
    // gives what `decode_key` reads from the same string: the seed's role, algorithm and bytes.
    let as_seed = nats_nkeys::decode_key(t)
        .ok()
        .filter(|d| d.kind() == KeyKind::Seed);
    match (&decoded, &as_seed) {
        (Ok((prefix, alg, seed)), Some(d)) => {
            assert_eq!(KeyPairType::try_from(*prefix).ok(), d.role());
            assert_eq!(*alg, d.algorithm());
            assert_eq!(&seed[..], d.payload());
        }
        (Err(_), None) => {}
        _ => panic!("decode_seed and decode_key disagree on a seed"),
    }
    // A seed a constructor accepts is one `decode_key` reads as a seed of the same role and
    // algorithm, and `decode_seed` gives that algorithm.
    let seed_of = |role: KeyPairType, alg: Algorithm| {
        let d = nats_nkeys::decode_key(s).unwrap();
        assert_eq!(d.kind(), KeyKind::Seed);
        assert_eq!(d.role(), Some(role));
        assert_eq!(d.algorithm(), alg);
        assert_eq!(decoded.as_ref().ok().map(|(_, a, _)| *a), Some(alg));
        assert_eq!(nats_nkeys::is_post_quantum_key(s), alg.is_post_quantum());
    };
    if let Ok(kp) = KeyPair::from_seed(s) {
        assert_eq!(&*kp.seed().unwrap(), t);
        assert_ne!(kp.key_pair_type(), KeyPairType::Curve);
        seed_of(kp.key_pair_type(), kp.algorithm().into());
    }
    if let Ok(x) = XKey::from_seed(s) {
        assert_eq!(&*x.seed().unwrap(), t);
        seed_of(x.key_pair_type(), x.algorithm().into());
    }
    let _ = nats_nkeys::parse_key_file(s);
});
