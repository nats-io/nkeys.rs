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
use nats_nkeys::{Algorithm, KeyKind, KeyPair, KeyPairType, XKey};

fn other_role(role: &KeyPairType) -> KeyPairType {
    if *role == KeyPairType::User {
        KeyPairType::Account
    } else {
        KeyPairType::User
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let decoded = nats_nkeys::from_public_key(s);
    // Whitespace around a key is ignored, as Go's FromPublicKey ignores it, and the key is the
    // trimmed string's; the typed checks trim nothing, as Go's IsValidPublic*Key do not.
    let t = s.trim();
    assert_eq!(
        decoded.as_ref().ok(),
        nats_nkeys::from_public_key(t).as_ref().ok()
    );
    // A key a constructor accepts is one `decode_key` reads as a public key of the same role and
    // algorithm, and `from_public_key`, which takes every algorithm in every build, as Go nkeys
    // main's `FromPublicKey` does, gives that algorithm and the same key bytes.
    let key_of = |role: KeyPairType, alg: Algorithm| {
        let d = nats_nkeys::decode_key(s).unwrap();
        assert_eq!(d.kind(), KeyKind::PublicKey);
        assert_eq!(d.role(), Some(role));
        assert_eq!(d.algorithm(), alg);
        let (_, got, key) = decoded.as_ref().unwrap();
        assert_eq!((*got, &key[..]), (alg, d.payload()));
        assert_eq!(nats_nkeys::is_post_quantum_key(s), alg.is_post_quantum());
    };
    if let Ok(kp) = KeyPair::from_public_key(s) {
        assert_eq!(kp.public_key(), t);
        assert_ne!(kp.key_pair_type(), KeyPairType::Curve);
        key_of(kp.key_pair_type(), kp.algorithm().into());
    }
    if let Ok(x) = XKey::from_public_key(s) {
        assert_eq!(x.public_key(), t);
        key_of(x.key_pair_type(), x.algorithm().into());
    }
    if t != s {
        assert!(!nats_nkeys::is_valid_public_key(s));
    }
    // A decoded key's role is the one the typed check accepts, and no other. A post-quantum
    // public key that `from_public_key` refuses, whose key material does not parse, is refused by
    // the typed check of any other role (its own role's check also checks the key material); any
    // other string by every check.
    let pq_public = nats_nkeys::decode_key(t)
        .ok()
        .filter(|d| d.kind() == KeyKind::PublicKey && d.algorithm().is_post_quantum());
    if let Ok((prefix, _, _)) = decoded {
        let role = KeyPairType::try_from(prefix).unwrap();
        assert!(nats_nkeys::check_public_key(t, role.clone()).is_ok());
        assert!(nats_nkeys::check_public_key(t, other_role(&role)).is_err());
    } else if let Some(d) = pq_public {
        let role = d.role().unwrap();
        assert!(nats_nkeys::check_public_key(t, other_role(&role)).is_err());
    } else {
        assert!(!nats_nkeys::is_valid_public_user_key(s));
        assert!(!nats_nkeys::is_valid_public_curve_key(s));
    }
});
