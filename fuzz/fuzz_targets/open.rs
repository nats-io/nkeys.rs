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

//! Opening any input as a sealed message: no panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nats_nkeys::XKey;

fuzz_target!(|data: &[u8]| {
    let receiver = XKey::new_from_raw([1; 32]);
    let sender = XKey::from_public_key(&XKey::new_from_raw([2; 32]).public_key()).unwrap();
    let _ = receiver.open(data, &sender);
    // Also behind a valid version prefix, so the box itself is reached.
    let mut versioned = b"xkv1".to_vec();
    versioned.extend_from_slice(data);
    let _ = receiver.open(&versioned, &sender);
});
