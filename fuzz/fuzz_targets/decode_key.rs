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

//! Decoding any input as a key string of any kind and algorithm (`decode_key`), and loading it
//! with the constructors: no panic; an accepted string is its own canonical encoding; and every
//! constructor that accepts it gives it back.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nats_nkeys::{KeyKind, KeyPair, KeyPairType, XKey};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let decoded = nats_nkeys::decode_key(s);
    if let Ok(d) = &decoded {
        let role = d.role();
        match d.kind() {
            KeyKind::Seed => {
                let role = role.unwrap();
                assert_eq!(
                    &*nats_nkeys::encode_seed(role.clone(), d.algorithm(), d.payload()).unwrap(),
                    s
                );
                if role == KeyPairType::Curve {
                    assert_eq!(&*XKey::from_seed(s).unwrap().seed().unwrap(), s);
                } else {
                    assert_eq!(&*KeyPair::from_seed(s).unwrap().seed().unwrap(), s);
                }
            }
            KeyKind::PublicKey => {
                let role = role.unwrap();
                assert_eq!(
                    nats_nkeys::encode_public_key(role, d.algorithm(), d.payload()).unwrap(),
                    s
                );
            }
            KeyKind::Id => assert!(d.is_id()),
            KeyKind::PrivateKey => assert!(role.is_none()),
            _ => {}
        }
    }
    // Loading succeeds only for strings decode_key accepts, and gives the same string back.
    if let Ok(kp) = KeyPair::from_public_key(s) {
        assert!(decoded.is_ok());
        assert_eq!(kp.public_key(), s);
        assert_eq!(nats_nkeys::id_from_public_key(s).unwrap(), kp.id());
        nats_nkeys::match_public_key_to_id(s, &kp.id()).unwrap();
    }
    if let Ok(x) = XKey::from_public_key(s) {
        assert!(decoded.is_ok());
        assert_eq!(x.public_key(), s);
        assert_eq!(nats_nkeys::id_from_public_key(s).unwrap(), x.id());
    }
    if let Ok(kp) = KeyPair::from_seed(s) {
        assert_eq!(&*kp.seed().unwrap(), s);
    }
    let _ = nats_nkeys::is_valid_public_key(s);
    let _ = nats_nkeys::is_valid_id(s);
    let _ = nats_nkeys::id_from_public_key(s);
    let _ = nats_nkeys::parse_key_file(s);
});
