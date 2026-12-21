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

//! The Ed25519 signing backend: ed25519-dalek by default, aws-lc-rs with the `aws-lc` or `fips`
//! feature (on every target but wasm32, where aws-lc-rs is not built and dalek is used).
//!
//! Exactly one backend signs and verifies in a build. Key parsing (the curve-point and
//! small-order checks) and the canonical-`S` check stay in front of either, in
//! [`crate::ed25519`], so both backends refuse the same keys and signatures.

#[cfg(not(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32"))))]
pub(crate) use dalek::*;

#[cfg(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32")))]
pub(crate) use aws_lc::*;

/// Counts of the backend's sign and verify calls on this thread, so tests can show that the
/// key pair goes through the backend.
#[cfg(test)]
pub(crate) mod calls {
    use core::cell::Cell;

    thread_local! {
        pub(crate) static SIGN: Cell<usize> = const { Cell::new(0) };
        pub(crate) static VERIFY: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn count(counter: &'static std::thread::LocalKey<Cell<usize>>) {
        counter.with(|c| c.set(c.get() + 1));
    }
}

#[cfg(not(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32"))))]
mod dalek {
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

    use crate::Result;

    /// The backend's name, for tests and the docs.
    #[allow(dead_code)]
    pub(crate) const NAME: &str = "ed25519-dalek";

    /// A secret key: ed25519-dalek's signing key, which holds the one copy of the seed and wipes
    /// it on drop (its `zeroize` feature), clones included.
    #[derive(Clone)]
    pub(crate) struct SecretKey(pub(super) SigningKey);

    impl SecretKey {
        pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self> {
            Ok(SecretKey(SigningKey::from_bytes(seed)))
        }

        pub(crate) fn seed(&self) -> &[u8; 32] {
            self.0.as_bytes()
        }

        pub(crate) fn verifying_key(&self) -> Result<VerifyingKey> {
            Ok(self.0.verifying_key())
        }

        pub(crate) fn sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
            #[cfg(test)]
            super::calls::count(&super::calls::SIGN);
            Ok(self.0.sign(msg).to_bytes())
        }
    }

    /// Cofactorless verification, as Go's `ed25519.Verify`: ed25519-dalek's `verify`.
    pub(crate) fn verify(public_key: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> bool {
        #[cfg(test)]
        super::calls::count(&super::calls::VERIFY);
        public_key.verify(msg, &Signature::from_bytes(sig)).is_ok()
    }
}

#[cfg(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32")))]
mod aws_lc {
    use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
    use ed25519_dalek::VerifyingKey;
    use zeroize::Zeroizing;

    use crate::{Result, err};

    /// The backend's name, for tests and the docs.
    #[allow(dead_code)]
    pub(crate) const NAME: &str = "aws-lc-rs";

    /// A secret key: the crate's copy of the seed, wiped on drop, and AWS-LC's key object, which
    /// holds AWS-LC's own copy. The seed is never read back from AWS-LC: aws-lc-rs' `seed()`
    /// returns an unwiped copy, so the crate keeps its own for `seed()`.
    #[derive(Clone)]
    pub(crate) struct SecretKey {
        pub(super) seed: Zeroizing<[u8; 32]>,
        key: Ed25519KeyPair,
    }

    impl SecretKey {
        /// Fails with `SignatureError` if AWS-LC cannot build its key object, which it does only
        /// on an internal failure, such as running out of memory: any 32 bytes are a seed.
        pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self> {
            let key = Ed25519KeyPair::from_seed_unchecked(seed)
                .map_err(|_| err!(SignatureError, "AWS-LC could not build the Ed25519 key"))?;
            Ok(SecretKey {
                seed: Zeroizing::new(*seed),
                key,
            })
        }

        pub(crate) fn seed(&self) -> &[u8; 32] {
            &self.seed
        }

        /// The public key, as ed25519-dalek's type, which the crate parses and verifies with.
        pub(crate) fn verifying_key(&self) -> Result<VerifyingKey> {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(self.key.public_key().as_ref());
            VerifyingKey::from_bytes(&bytes)
                .map_err(|_| err!(SignatureError, "AWS-LC gave an invalid Ed25519 public key"))
        }

        /// Fails with `SignatureError` if AWS-LC fails to sign, which it does only on an internal
        /// failure.
        pub(crate) fn sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
            #[cfg(test)]
            super::calls::count(&super::calls::SIGN);
            let sig = self
                .key
                .try_sign(msg)
                .map_err(|_| err!(SignatureError, "AWS-LC failed to sign"))?;
            let mut out = [0u8; 64];
            out.copy_from_slice(sig.as_ref());
            Ok(out)
        }
    }

    /// Cofactorless verification through AWS-LC, as Go's `ed25519.Verify`, with differences the
    /// crate never reaches or cannot observe.
    ///
    /// The default build (aws-lc-sys), and the FIPS build where it runs the s2n-bignum kernels,
    /// refuse a key whose encoding is not canonical: its `y` is not below the field prime, or
    /// its `x` is 0 with the sign bit set (−0). Go reduces `y` and ignores the sign of 0. The
    /// FIPS build's C code, used without assembly or on other platforms, refuses neither, as Go.
    ///
    /// - Every −0 encoding is of a small-order point, as is a key whose reduced `y` gives one;
    ///   the crate refuses those keys when they are parsed, as Go nkeys does.
    /// - Any other key with `y` not below the prime, which the crate accepts as Go nkeys does,
    ///   gets Go's acceptance only for a signature that satisfies the verification equation for
    ///   that point, and making one needs the point's discrete logarithm. No seed gives such a
    ///   key (a seed's public key is always canonically encoded), so nobody holds one, and both
    ///   refuse every signature that can be made.
    pub(crate) fn verify(public_key: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> bool {
        #[cfg(test)]
        super::calls::count(&super::calls::VERIFY);
        UnparsedPublicKey::new(&ED25519, public_key.as_bytes())
            .verify(msg, sig)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::VerifyingKey;
    use serde_json::Value;

    use super::{NAME, SecretKey, verify};
    use crate::ed25519::{has_canonical_s, parse_verifying_key};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn go_vectors() -> Value {
        serde_json::from_str(include_str!("../tests/data/go-vectors.json")).unwrap()
    }

    type Id = (String, String);

    fn id(source: &str, id: &str) -> Id {
        (source.to_owned(), id.to_owned())
    }

    /// The cases where this backend's own verdict may differ from Go's `ed25519.Verify`. Each
    /// has a key the crate refuses when parsed, so the crate's verdict still equals that of Go nkeys.
    fn allowed_differences() -> Vec<Vec<Id>> {
        // speccheck 11 is the order-2 point (0, -1) encoded as −0.
        let refused = vec![
            id("ed25519-speccheck", "11"),
            id("crafted", "identity-negative-zero"),
            id("crafted", "identity-y-above-p"),
            id("crafted", "identity-y-above-p-negative-zero"),
        ];
        if NAME == "ed25519-dalek" {
            // ed25519-dalek decodes as Go does.
            vec![vec![]]
        } else if cfg!(feature = "fips") {
            // The FIPS build refuses those encodings in its s2n-bignum path and accepts them in
            // its C path (without assembly, or on other platforms).
            // Either is allowed: telling which path a target takes would mean tracking AWS-LC's
            // assembler-age gates.
            vec![vec![], refused]
        } else {
            // aws-lc-sys refuses them in both its paths.
            vec![refused]
        }
    }

    /// The backend alone, behind only the crate's canonical-`S` check, gives Go's
    /// `ed25519.Verify` verdict on all 225 edge cases (ed25519-speccheck, Wycheproof and the
    /// crafted ones of `govectors`), except the allowed ones, whose keys the crate refuses.
    #[test]
    fn backend_verdicts_equal_go_crypto_ed25519() {
        let vectors = go_vectors();
        let cases = vectors["verify"].as_array().unwrap();
        assert_eq!(cases.len(), 225);
        let mut differ = Vec::new();
        for case in cases {
            let case_id = id(
                case["source"].as_str().unwrap(),
                case["id"].as_str().unwrap(),
            );
            let key: [u8; 32] = hex(case["public_key"].as_str().unwrap())
                .try_into()
                .unwrap();
            let msg = hex(case["message"].as_str().unwrap());
            let go = case["go_crypto_ed25519_verify"].as_bool().unwrap();
            let ours = match (
                VerifyingKey::from_bytes(&key),
                <[u8; 64]>::try_from(hex(case["signature"].as_str().unwrap())),
            ) {
                (Ok(vk), Ok(sig)) => has_canonical_s(&sig) && verify(&vk, &msg, &sig),
                _ => false,
            };
            if ours != go {
                assert!(
                    parse_verifying_key(&key).is_err(),
                    "{case_id:?}: {NAME} differs from Go on a key the crate accepts"
                );
                differ.push(case_id);
            }
        }
        assert!(
            allowed_differences().contains(&differ),
            "{NAME}: differs from Go on {differ:?}"
        );
    }

    /// The `fips` feature links AWS-LC's FIPS module, which reports itself in FIPS mode; the
    /// `aws-lc` feature alone links the default build, which does not.
    #[cfg(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32")))]
    #[test]
    fn aws_lc_build_matches_the_feature() {
        assert_eq!(NAME, "aws-lc-rs");
        assert_eq!(aws_lc_rs::try_fips_mode().is_ok(), cfg!(feature = "fips"));
    }

    /// The backend's own copy of the seed is a type that wipes itself on drop.
    #[test]
    fn backend_seed_wipes_on_drop() {
        fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let key = SecretKey::from_seed(&[7; 32]).unwrap();
        #[cfg(not(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32"))))]
        wipes_on_drop(&key.0);
        #[cfg(all(any(feature = "aws-lc", feature = "fips"), not(target_arch = "wasm32")))]
        wipes_on_drop(&key.seed);
    }

    /// The backend derives Go's public key and signs Go's signatures, byte for byte.
    #[test]
    fn backend_keys_and_signatures_equal_go() {
        let vectors = go_vectors();
        let pairs = vectors["ed25519"].as_array().unwrap();
        assert_eq!(pairs.len(), 15);
        for pair in pairs {
            let seed: [u8; 32] = hex(pair["raw"].as_str().unwrap()).try_into().unwrap();
            let key = SecretKey::from_seed(&seed).unwrap();
            assert_eq!(key.seed(), &seed);
            let vk = key.verifying_key().unwrap();
            let (_, _, want) =
                crate::from_public_key(pair["public_key"].as_str().unwrap()).unwrap();
            assert_eq!(vk.as_bytes().as_slice(), want.as_slice());
            for sig in pair["signatures"].as_array().unwrap() {
                let msg = hex(sig["message"].as_str().unwrap());
                let want = hex(sig["signature"].as_str().unwrap());
                let got = key.sign(&msg).unwrap();
                assert_eq!(got.as_slice(), want.as_slice(), "{NAME}");
                assert!(verify(&vk, &msg, &got));
            }
        }
    }
}
