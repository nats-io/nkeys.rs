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
use nats_nkeys::{KeyPair, KeyPairType, XKey};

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
    if let Ok(kp) = KeyPair::from_seed(s) {
        assert_eq!(&*kp.seed().unwrap(), t);
        assert_ne!(kp.key_pair_type(), KeyPairType::Curve);
        assert!(decoded.is_ok());
    }
    if let Ok(x) = XKey::from_seed(s) {
        assert_eq!(&*x.seed().unwrap(), t);
        assert!(decoded.is_ok());
    }
    let _ = nats_nkeys::parse_key_file(s);
});
