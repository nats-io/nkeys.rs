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

//! A string holding a secret, wiped when it is dropped.

use core::fmt;
use core::ops::Deref;

use zeroize::Zeroize;

/// A string holding a secret, such as an encoded seed: wiped when dropped, and redacted by
/// `Debug`.
///
/// It dereferences to `&str`, so it can be passed wherever a `&str` is expected, as in
/// `KeyPair::from_seed(&seed)`. It deliberately has no `Display`, so it is not printed or
/// turned into a `String` by accident; `seed.to_string()` copies the secret into an ordinary
/// `String`, which is not wiped.
///
/// Every clone is a separate allocation, wiped when that clone is dropped.
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    /// Takes ownership of `s`. Its buffer is wiped when the `SecretString` is dropped.
    pub(crate) fn new(s: String) -> Self {
        SecretString(s)
    }

    /// The secret as a `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // Writes zeros over the whole buffer, capacity included, then clears the string.
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// Builds a [`SecretString`] from ASCII bytes the core wrote into a buffer the caller wipes.
/// The string is allocated at exactly its length, so it is never reallocated and no stray copy
/// is left behind.
pub(crate) fn secret_from_ascii(bytes: &[u8]) -> SecretString {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        // The core writes only `A-Z2-7`.
        s.push(char::from(b));
    }
    SecretString::new(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = secret_from_ascii(b"SUAJ2YNRTXX72WTAXKCE");
        assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
        assert!(!format!("{s:?}").contains("SUAJ"));
    }

    #[test]
    fn derefs_to_the_secret() {
        let s = secret_from_ascii(b"SUAJ");
        assert_eq!(&*s, "SUAJ");
        assert_eq!(s.as_str(), "SUAJ");
        assert_eq!(s.as_ref() as &str, "SUAJ");
        assert_eq!(s.len(), 4);
        let c = s.clone();
        assert_eq!(&*c, "SUAJ");
    }

    #[test]
    fn exact_capacity() {
        let s = secret_from_ascii(&[b'A'; 58]);
        assert_eq!(s.0.capacity(), 58);
    }
}
