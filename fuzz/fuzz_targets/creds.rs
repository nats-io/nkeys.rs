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

//! The credentials parsers on any input: no panic, and the JWT is never text holding a seed.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(jwt) = nats_nkeys::parse_decorated_jwt(s) {
        assert!(!jwt.is_empty());
        for line in jwt.lines() {
            assert!(nats_nkeys::decode_seed(line.trim()).is_err());
        }
    }
    let _ = nats_nkeys::parse_decorated_nkey(s);
    if let Ok(user) = nats_nkeys::parse_decorated_user_nkey(s) {
        assert_eq!(user.key_pair_type(), nats_nkeys::KeyPairType::User);
    }
    if let Ok(key) = nats_nkeys::parse_key_file(s) {
        assert!(nats_nkeys::decode_seed(key).is_ok() || nats_nkeys::from_public_key(key).is_ok());
    }
});
