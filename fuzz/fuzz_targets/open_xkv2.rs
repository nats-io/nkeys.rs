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

//! Opening any input as an xkv2 sealed message with X-Wing keys: no panic. The input is also
//! put behind the version and padded to the shortest sealed length, so the X-Wing
//! decapsulation and the AEAD are reached, and spliced over a real sealed message, so the inner
//! signature check is too when the input leaves the AEAD intact.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nats_nkeys::{CurveAlgorithm, XKey};

struct Keys {
    receiver: XKey,
    sender: XKey,
    sealed: Vec<u8>,
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let receiver = XKey::from_raw_seed(CurveAlgorithm::XWingMlDsa44, &[1; 32]).unwrap();
        let sender_key = XKey::from_raw_seed(CurveAlgorithm::XWingMlDsa44, &[2; 32]).unwrap();
        let sender = XKey::from_public_key(&sender_key.public_key()).unwrap();
        let sealed = sender_key
            .seal_with_randomness(b"fuzz", &receiver, &[3; 64])
            .unwrap();
        Keys {
            receiver,
            sender,
            sealed,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let k = keys();
    let _ = k.receiver.open(data, &k.sender);
    let mut versioned = b"xkv2".to_vec();
    versioned.extend_from_slice(data);
    versioned.resize(versioned.len().max(3560), 0);
    let _ = k.receiver.open(&versioned, &k.sender);
    // The input written over the real message from a position it chooses.
    if let Some((&at, rest)) = data.split_first() {
        let mut spliced = k.sealed.clone();
        let start = (usize::from(at) * 16).min(spliced.len());
        let end = (start + rest.len()).min(spliced.len());
        spliced[start..end].copy_from_slice(&rest[..end - start]);
        let opened = k.receiver.open(&spliced, &k.sender);
        if spliced == k.sealed {
            assert_eq!(opened.unwrap(), b"fuzz");
        }
    }
});
