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

//! Public-key parsing on any input: no panic, and an accepted key is its own canonical string.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nats_nkeys::{KeyPair, KeyPairType, XKey};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let decoded = nats_nkeys::from_public_key(s);
    if let Ok(kp) = KeyPair::from_public_key(s) {
        assert_eq!(kp.public_key(), s);
        assert!(decoded.is_ok());
        assert_ne!(kp.key_pair_type(), KeyPairType::Curve);
    }
    if let Ok(x) = XKey::from_public_key(s) {
        assert_eq!(x.public_key(), s);
        assert!(decoded.is_ok());
    }
    // A decoded key's role is the one the typed check accepts, and no other.
    if let Ok((prefix, _)) = decoded {
        let role = KeyPairType::try_from(prefix).unwrap();
        assert!(nats_nkeys::check_public_key(s, role.clone()).is_ok());
        let other = if role == KeyPairType::User {
            KeyPairType::Account
        } else {
            KeyPairType::User
        };
        assert!(nats_nkeys::check_public_key(s, other).is_err());
    } else {
        assert!(!nats_nkeys::is_valid_public_user_key(s));
        assert!(!nats_nkeys::is_valid_public_curve_key(s));
    }
});
