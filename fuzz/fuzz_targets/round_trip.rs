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

//! Round trips from fuzzed key material: a key pair's seed and public key parse back to the same
//! key, its signatures verify, and a box seals and opens.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nats_nkeys::{CurveAlgorithm, KeyPair, KeyPairType, SigningAlgorithm, XKey};

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 24 + 1 {
        return;
    }
    let raw: [u8; 32] = data[..32].try_into().unwrap();
    let nonce: [u8; 24] = data[32..56].try_into().unwrap();
    let role = [
        KeyPairType::Operator,
        KeyPairType::Account,
        KeyPairType::User,
        KeyPairType::Server,
        KeyPairType::Cluster,
    ][usize::from(data[56]) % 5]
        .clone();
    let msg = &data[57..];

    let kp = KeyPair::from_raw_seed(role, SigningAlgorithm::Ed25519, &raw).unwrap();
    let seed = kp.seed().unwrap();
    let again = KeyPair::from_seed(&seed).unwrap();
    assert_eq!(again.public_key(), kp.public_key());
    let verifier = KeyPair::from_public_key(&kp.public_key()).unwrap();
    let sig = kp.sign(msg).unwrap();
    verifier.verify(msg, &sig).unwrap();
    assert_eq!(nats_nkeys::decode_seed(&seed).unwrap().2, raw);

    let a = XKey::from_raw_seed(CurveAlgorithm::X25519, &raw).unwrap();
    let b = XKey::from_raw_seed(CurveAlgorithm::X25519, &nonce[..].repeat(2)[..32]).unwrap();
    let a_public = XKey::from_public_key(&a.public_key()).unwrap();
    let b_public = XKey::from_public_key(&b.public_key()).unwrap();
    let sealed = a.seal_with_nonce(msg, &b_public, nonce).unwrap();
    assert_eq!(b.open(&sealed, &a_public).unwrap(), msg);
    assert_eq!(
        XKey::from_seed(&a.seed().unwrap()).unwrap().public_key(),
        a.public_key()
    );
});
