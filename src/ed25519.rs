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

//! Ed25519 key pairs: the operator, account, user, server and cluster keys of NATS.
//!
//! [`KeyPair`] here is the concrete Ed25519 type. The crate's top-level
//! [`KeyPair`](crate::KeyPair) wraps it, so most code uses that one; this module is for code
//! that needs to know it holds an Ed25519 key.
//!
//! A key pair never holds a curve (`X`) key: every constructor refuses one, and the refusal is
//! decided by the codec core before the signature library is called.

use core::fmt;

use curve25519_dalek::Scalar;
use ed25519_dalek::VerifyingKey;
use zeroize::Zeroizing;

use crate::backend::{self, SecretKey};

use crate::codec::{self, KeyPairType};
use crate::error::Error;
use crate::secret::{SecretString, secret_from_ascii};
use crate::{Result, err};

/// The length of an Ed25519 signature in bytes.
pub const SIGNATURE_LENGTH: usize = 64;

/// An Ed25519 key pair with its role, or the public half alone.
///
/// A key pair built from a seed, or generated, can sign; one built from a public key can only
/// verify. With ed25519-dalek, the default, the key pair owns one copy of the seed, inside
/// ed25519-dalek's signing key, wiped when the key pair, or any clone of it, is dropped. With
/// the `aws-lc` or `fips` feature it owns two: its own, wiped on drop, which [`seed`](Self::seed)
/// encodes, and AWS-LC's, inside AWS-LC's key object, which clones share and AWS-LC wipes when
/// it frees the object. Moves and construction can leave unwiped copies on the stack
/// ([`docs/secrets.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/secrets.md) lists them).
/// `Debug` shows only the role.
#[derive(Clone)]
pub struct KeyPair {
    kp_type: KeyPairType,
    signing_key: Option<SecretKey>,
    public_key: VerifyingKey,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair ({:?})", self.kp_type)
    }
}

impl KeyPair {
    /// Generates a key pair of the given role from the operating system's random number
    /// generator.
    ///
    /// Refuses [`KeyPairType::Curve`] with [`IncorrectKeyType`](crate::error::ErrorKind):
    /// curve keys are `XKey`s. Fails with
    /// [`SignatureError`](crate::error::ErrorKind) if the random number generator fails, or,
    /// with the `aws-lc` or `fips` feature, if AWS-LC fails internally to build the key.
    ///
    /// Not available on wasm32-unknown-unknown, which has no random number generator; use
    /// [`new_from_raw`](Self::new_from_raw) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new(kp_type: KeyPairType) -> Result<KeyPair> {
        codec::check_ed25519_role(&kp_type).map_err(|_| curve_refused())?;
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| {
            err!(
                SignatureError,
                "the operating system's random number generator failed"
            )
        })?;
        Self::from_checked_seed(kp_type, &seed)
    }

    /// Builds a key pair of the given role from 32 bytes used as the Ed25519 seed.
    ///
    /// The bytes must come from a cryptographically secure random source. Refuses
    /// [`KeyPairType::Curve`] with [`IncorrectKeyType`](crate::error::ErrorKind): curve keys
    /// are `XKey`s. With the `aws-lc` or `fips` feature, fails with
    /// [`SignatureError`](crate::error::ErrorKind) if AWS-LC fails internally to build the key.
    pub fn new_from_raw(kp_type: KeyPairType, random_bytes: [u8; 32]) -> Result<KeyPair> {
        let seed = Zeroizing::new(random_bytes);
        codec::check_ed25519_role(&kp_type).map_err(|_| curve_refused())?;
        Self::from_checked_seed(kp_type, &seed)
    }

    /// Generates a user key pair, whose seed starts `SU` and public key `U`.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails, or, with the `aws-lc` or
    /// `fips` feature, if AWS-LC fails internally to build the key.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_user() -> KeyPair {
        Self::generate(KeyPairType::User)
    }

    /// Generates an account key pair, whose seed starts `SA` and public key `A`.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails, or, with the `aws-lc` or
    /// `fips` feature, if AWS-LC fails internally to build the key.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_account() -> KeyPair {
        Self::generate(KeyPairType::Account)
    }

    /// Generates an operator key pair, whose seed starts `SO` and public key `O`.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails, or, with the `aws-lc` or
    /// `fips` feature, if AWS-LC fails internally to build the key.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_operator() -> KeyPair {
        Self::generate(KeyPairType::Operator)
    }

    /// Generates a cluster key pair, whose seed starts `SC` and public key `C`.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails, or, with the `aws-lc` or
    /// `fips` feature, if AWS-LC fails internally to build the key.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_cluster() -> KeyPair {
        Self::generate(KeyPairType::Cluster)
    }

    /// Generates a server key pair, whose seed starts `SN` and public key `N`.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails, or, with the `aws-lc` or
    /// `fips` feature, if AWS-LC fails internally to build the key.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_server() -> KeyPair {
        Self::generate(KeyPairType::Server)
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn generate(kp_type: KeyPairType) -> KeyPair {
        match Self::new(kp_type) {
            Ok(kp) => kp,
            Err(e) => panic!("nkeys: cannot generate a key pair: {e}"),
        }
    }

    /// Builds a key pair from an encoded seed, such as `SUAM…`.
    ///
    /// Whitespace around the seed is ignored, as Go nkeys' `FromSeed` ignores it; what is left
    /// must be the canonical encoding: exactly 58 characters, upper case, no padding and no
    /// whitespace inside. Refuses a curve seed (`SX…`) with
    /// [`IncorrectKeyType`](crate::error::ErrorKind): use `XKey::from_seed` under the `xkeys`
    /// feature.
    pub fn from_seed(source: &str) -> Result<KeyPair> {
        let source = crate::trim_key(source);
        let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
        let kp_type = codec::decode_ed25519_seed(source.as_bytes(), &mut raw)
            .map_err(|e| crate::seed_error(e, source.len()))?;
        Self::from_checked_seed(kp_type, seed_part(&raw))
    }

    /// Builds a public-only key pair from an encoded public key, such as `UAB3…`, which can
    /// verify signatures but not sign.
    ///
    /// Whitespace around the key is ignored, as Go nkeys' `FromPublicKey` ignores it; what is
    /// left must be the canonical encoding. Refuses a curve key (`X…`) with
    /// [`IncorrectKeyType`](crate::error::ErrorKind), and an Ed25519 key that is small-order or
    /// not a curve point with [`VerifyError`](crate::error::ErrorKind).
    pub fn from_public_key(source: &str) -> Result<KeyPair> {
        let source = crate::trim_key(source);
        let mut key = [0u8; 32];
        let kp_type = codec::decode_ed25519_public_key(source.as_bytes(), &mut key)
            .map_err(|e| crate::public_key_error(e, source.len()))?;
        let public_key = parse_verifying_key(&key)?;
        Ok(KeyPair {
            kp_type,
            signing_key: None,
            public_key,
        })
    }

    /// The encoded public key, such as `UAB3…`.
    pub fn public_key(&self) -> String {
        let mut out = [0u8; codec::ENCODED_PUBLIC_KEY_LEN];
        codec::encode_public_key(&self.kp_type, self.public_key.as_bytes(), &mut out);
        out.iter().map(|&b| char::from(b)).collect()
    }

    /// Signs `input`, returning the 64-byte Ed25519 signature (RFC 8032, deterministic).
    ///
    /// Fails with [`SignatureError`](crate::error::ErrorKind) if the key pair has no seed, or,
    /// with the `aws-lc` or `fips` feature, if AWS-LC fails internally.
    pub fn sign(&self, input: &[u8]) -> Result<Vec<u8>> {
        match &self.signing_key {
            Some(signing_key) => Ok(signing_key.sign(input)?.to_vec()),
            None => Err(err!(
                SignatureError,
                "this key pair has only a public key and cannot sign"
            )),
        }
    }

    /// Verifies that `sig` is a valid signature of `input` by this key pair's public key.
    ///
    /// Acceptance is Go's `ed25519.Verify`: the cofactorless check (ed25519-dalek's `verify`,
    /// not `verify_strict`, or AWS-LC's with the `aws-lc` or `fips` feature), so a small-order
    /// `R` is accepted, and an `S` that is not canonical (not below the group order) is
    /// refused. That `S` check is made here, before either library is called, so it holds even
    /// if some crate in the build turns on ed25519-dalek's `legacy_compatibility` feature,
    /// which relaxes the library's own check.
    /// Fails with [`InvalidSignatureLength`](crate::error::ErrorKind) if `sig` is not 64 bytes
    /// and [`VerifyError`](crate::error::ErrorKind) if it does not verify.
    pub fn verify(&self, input: &[u8], sig: &[u8]) -> Result<()> {
        let sig: &[u8; SIGNATURE_LENGTH] = sig.try_into().map_err(|_| {
            err!(
                InvalidSignatureLength,
                "expected a {SIGNATURE_LENGTH}-byte signature, got {} bytes",
                sig.len()
            )
        })?;
        if !has_canonical_s(sig) {
            return Err(err!(
                VerifyError,
                "the signature does not match: its S is not a canonical scalar"
            ));
        }
        if backend::verify(&self.public_key, input, sig) {
            Ok(())
        } else {
            Err(err!(VerifyError, "the signature does not match"))
        }
    }

    /// The encoded seed, such as `SUAM…`, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](crate::error::ErrorKind) if the key pair has only a
    /// public key.
    pub fn seed(&self) -> Result<SecretString> {
        let Some(signing_key) = &self.signing_key else {
            return Err(err!(IncorrectKeyType, "this key pair has no seed"));
        };
        let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
        let mut out = Zeroizing::new([0u8; codec::ENCODED_SEED_LEN]);
        codec::encode_seed(&self.kp_type, signing_key.seed(), &mut raw, &mut out);
        Ok(secret_from_ascii(&out[..]))
    }

    /// The role of this key pair.
    pub fn key_pair_type(&self) -> KeyPairType {
        self.kp_type.clone()
    }

    /// Builds the key pair from a seed whose role has passed the core's Ed25519 role check.
    fn from_checked_seed(kp_type: KeyPairType, seed: &[u8; 32]) -> Result<KeyPair> {
        let signing_key = SecretKey::from_seed(seed)?;
        let public_key = signing_key.verifying_key()?;
        Ok(KeyPair {
            kp_type,
            public_key,
            signing_key: Some(signing_key),
        })
    }
}

/// Whether the `S` half of a signature, bytes 32..64, is a canonical scalar: below the group
/// order. Go's `ed25519.Verify` refuses any other `S`.
pub(crate) fn has_canonical_s(sig: &[u8; SIGNATURE_LENGTH]) -> bool {
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    Option::<Scalar>::from(Scalar::from_canonical_bytes(s)).is_some()
}

/// The seed bytes of a decoded seed, `raw[2..34]`, borrowed rather than copied.
fn seed_part(raw: &[u8; codec::RAW_SEED_LEN]) -> &[u8; 32] {
    raw[2..34]
        .try_into()
        .expect("a 36-byte array has a 32-byte range at 2..34")
}

/// The Ed25519 checks the core leaves to the signature library: the bytes must decompress to a
/// curve point, and that point must not be of small order. The core has already refused the
/// small-order encodings Go lists, so `is_weak` refuses nothing more today; it stays as the
/// library's own statement of the same rule.
pub(crate) fn parse_verifying_key(key: &[u8; 32]) -> Result<VerifyingKey> {
    match VerifyingKey::from_bytes(key) {
        Ok(vk) if !vk.is_weak() => Ok(vk),
        _ => Err(invalid_ed25519_key()),
    }
}

pub(crate) fn invalid_ed25519_key() -> Error {
    err!(
        VerifyError,
        "not a valid Ed25519 public key: it is a small-order point or not a curve point"
    )
}

fn curve_refused() -> Error {
    err!(
        IncorrectKeyType,
        "expected an Ed25519 role, got curve; curve keys are XKeys: use XKey::new or \
         XKey::new_from_raw with the xkeys feature"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // That the backend's copy of the seed wipes itself on drop is checked on the backend's own
    // field, in `backend::tests::backend_seed_wipes_on_drop`.

    #[test]
    fn sign_and_verify_go_through_the_backend() {
        use crate::backend::calls::{SIGN, VERIFY};
        let get = |c: &'static std::thread::LocalKey<core::cell::Cell<usize>>| c.with(|c| c.get());
        let kp = KeyPair::new_from_raw(KeyPairType::User, [3; 32]).unwrap();
        let (signs, verifies) = (get(&SIGN), get(&VERIFY));
        let sig = kp.sign(b"routed").unwrap();
        assert_eq!(get(&SIGN), signs + 1);
        kp.verify(b"routed", &sig).unwrap();
        assert_eq!(get(&VERIFY), verifies + 1);
        // A public-only key pair verifies through the backend too; a non-canonical `S` is
        // refused before it.
        let public = KeyPair::from_public_key(&kp.public_key()).unwrap();
        public.verify(b"routed", &sig).unwrap();
        assert_eq!(get(&VERIFY), verifies + 2);
        let mut high_s = [0u8; 64];
        high_s[63] = 0xff;
        assert!(public.verify(b"routed", &high_s).is_err());
        assert_eq!(get(&VERIFY), verifies + 2);
    }

    #[test]
    fn is_weak_refuses_every_small_order_point() {
        // The core's list goes first; check the library's own rule independently of it.
        let identity = {
            let mut k = [0u8; 32];
            k[0] = 1;
            k
        };
        assert!(parse_verifying_key(&identity).is_err());
        let order_8 = [
            38, 232, 149, 143, 194, 178, 39, 176, 69, 195, 244, 137, 242, 239, 152, 240, 213, 223,
            172, 5, 211, 198, 51, 57, 177, 56, 2, 136, 109, 83, 252, 5,
        ];
        assert!(VerifyingKey::from_bytes(&order_8).unwrap().is_weak());
        assert!(parse_verifying_key(&order_8).is_err());
    }
}
