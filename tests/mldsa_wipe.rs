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

//! An ML-DSA key pair leaves no copy of its secrets in freed memory: not its seed, in any of the
//! buffers its seed string is built in, and not libcrux's expanded signing key, which it keeps on
//! the heap.
//!
//! The test installs a global allocator that, while it watches, looks through every block as it
//! is freed. The expanded signing key starts with the 32-byte seed rho, which the public key
//! starts with too; a freed block of the signing key's size that starts with rho is an unwiped
//! signing key. This needs unsafe code, which this test alone allows; the library forbids it.

#![cfg(feature = "pq")]
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use nats_nkeys::{KeyPair, KeyPairType, SigningAlgorithm};

const SEED: [u8; 32] = *b"an ML-DSA seed for the wipe test";

static WATCHING: AtomicBool = AtomicBool::new(false);
/// The signing key's size and its first 32 bytes, rho, while watching.
static SIGNING_KEY: Mutex<(usize, [u8; 32])> = Mutex::new((0, [0; 32]));
static FREED_WITH_SEED: AtomicUsize = AtomicUsize::new(0);
static FREED_SIGNING_KEYS: AtomicUsize = AtomicUsize::new(0);
static FREED_UNWIPED_SIGNING_KEYS: AtomicUsize = AtomicUsize::new(0);

struct Watch;

// SAFETY: every call is passed to the system allocator unchanged. `dealloc` reads the block it
// is given before freeing it; the block is `layout.size()` bytes, allocated by `alloc` and not
// yet freed, as `GlobalAlloc` guarantees. `realloc` is the trait's default, which allocates,
// copies and calls `dealloc` on the old block, so moved blocks are inspected too. The mutex is
// only taken with `try_lock`, so `dealloc` never waits on it.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(SeqCst) && layout.size() >= SEED.len() {
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(SEED.len()).any(|w| w == SEED) {
                FREED_WITH_SEED.fetch_add(1, SeqCst);
            }
            if let Ok(guard) = SIGNING_KEY.try_lock() {
                let (size, rho) = *guard;
                if layout.size() == size {
                    FREED_SIGNING_KEYS.fetch_add(1, SeqCst);
                    if block[..32] == rho {
                        FREED_UNWIPED_SIGNING_KEYS.fetch_add(1, SeqCst);
                    }
                }
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

#[test]
fn key_pairs_leave_no_secret_in_freed_memory() {
    for (alg, signing_key_size) in [
        (SigningAlgorithm::MlDsa44, 2560),
        (SigningAlgorithm::MlDsa65, 4032),
        (SigningAlgorithm::MlDsa87, 4896),
    ] {
        let probe = KeyPair::from_raw_seed(KeyPairType::User, alg, &SEED).unwrap();
        let KeyPair::MlDsa(m) = &probe else {
            panic!("an ML-DSA key pair")
        };
        let rho: [u8; 32] = m.public_key_bytes()[..32].try_into().unwrap();
        let public = probe.public_key();
        drop(probe);
        *SIGNING_KEY.lock().unwrap() = (signing_key_size, rho);
        FREED_SIGNING_KEYS.store(0, SeqCst);

        WATCHING.store(true, SeqCst);
        let kp = KeyPair::from_raw_seed(KeyPairType::User, alg, &SEED).unwrap();
        let seed = kp.seed().unwrap();
        let again = KeyPair::from_seed(&seed).unwrap();
        let clone = again.clone();
        let sig = clone.sign(b"wipe").unwrap();
        drop((kp, seed, again, clone));
        WATCHING.store(false, SeqCst);

        KeyPair::from_public_key(&public)
            .unwrap()
            .verify(b"wipe", &sig)
            .unwrap();
        assert_eq!(
            FREED_SIGNING_KEYS.load(SeqCst),
            3,
            "{alg}: three key pairs, three signing keys freed"
        );
    }
    assert_eq!(
        FREED_WITH_SEED.load(SeqCst),
        0,
        "blocks holding the seed were freed without being wiped"
    );
    assert_eq!(
        FREED_UNWIPED_SIGNING_KEYS.load(SeqCst),
        0,
        "signing keys were freed without being wiped"
    );
}
