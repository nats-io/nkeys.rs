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

//! `read_key_file` leaves no copy of a key file in freed memory, even reading from a FIFO, whose
//! size is not known in advance, so the buffer grows many times.
//!
//! The test installs a global allocator that, while it watches, looks through every block as it
//! is freed and counts those that still hold the seed. This needs unsafe code, which this test
//! alone allows; the library forbids it.

#![cfg(unix)]
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const SEED: &[u8; 58] = b"SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI";
const PADDING: &[u8] = b"# a comment line, to make the file grow past its buffer\n";

static WATCHING: AtomicBool = AtomicBool::new(false);
static FREED_WITH_SEED: AtomicUsize = AtomicUsize::new(0);

struct Watch;

// SAFETY: every call is passed to the system allocator unchanged. `dealloc` reads the block it
// is given before freeing it; the block is `layout.size()` bytes, allocated by `alloc` and not
// yet freed, as `GlobalAlloc` guarantees. `realloc` is the trait's default, which allocates,
// copies and calls `dealloc` on the old block, so moved blocks are inspected too.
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
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

#[test]
fn reading_a_fifo_leaves_no_copy_in_freed_memory() {
    let dir = std::env::temp_dir().join(format!("nats-nkeys-fifo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("user.nk");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(status.success());

    // The writer writes only from static data, so no heap block of its own holds the seed.
    let writer_path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(writer_path)
            .unwrap();
        f.write_all(b"# key\r\n").unwrap();
        f.write_all(SEED).unwrap();
        f.write_all(b"\r\n").unwrap();
        // About 230 KiB after the seed: the buffer holding it doubles a dozen times.
        for _ in 0..4096 {
            f.write_all(PADDING).unwrap();
        }
    });

    WATCHING.store(true, SeqCst);
    let key = nats_nkeys::read_key_file(&fifo).unwrap();
    assert_eq!(key.as_bytes(), SEED);
    drop(key);
    WATCHING.store(false, SeqCst);
    writer.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();

    assert_eq!(
        FREED_WITH_SEED.load(SeqCst),
        0,
        "blocks holding the seed were freed without being wiped"
    );
}
