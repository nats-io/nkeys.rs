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

//! ML-DSA key pairs (FIPS 204): the post-quantum operator, account, user, server and cluster
//! keys of Go nkeys v0.5, under the `pq` feature.
//!
//! [`KeyPair`] here is the concrete ML-DSA type, for ML-DSA-44, ML-DSA-65 and ML-DSA-87. The
//! crate's top-level [`KeyPair`](crate::KeyPair) wraps it, so most code uses that one; this
//! module is for code that needs to know it holds an ML-DSA key, for example to sign with
//! randomness it supplies.
//!
//! A key pair is derived from a 32-byte seed, FIPS 204's ξ (`ML-DSA.KeyGen_internal`), as Go's
//! `crypto/mldsa` derives it, so the same seed string gives the same keys in both. Signatures
//! are pure ML-DSA (not HashML-DSA) with a context of up to 255 bytes; [`sign`](KeyPair::sign)
//! and [`sign_with_context`](KeyPair::sign_with_context) use the hedged variant, as Go nkeys'
//! `Sign` and `SignWithContext` do, with 32 bytes from the operating system;
//! [`sign_with_randomness`](KeyPair::sign_with_randomness) takes those 32 bytes from the caller,
//! all zero for the deterministic variant. The arithmetic is libcrux-ml-dsa's.

use core::fmt;

use libcrux_ml_dsa::{
    MLDSASignature, MLDSAVerificationKey, SigningError, ml_dsa_44, ml_dsa_65, ml_dsa_87,
};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::KeyPairType;
use crate::error::Error;
use crate::pqcodec::{self, Algorithm, KeyKind, SigningAlgorithm};
use crate::secret::{SecretString, secret_from_ascii};
use crate::{MAX_CONTEXT_LENGTH, Result, err};

/// An ML-DSA key pair with its role, or the public half alone.
///
/// A key pair built from a seed, or generated, can sign; one built from a public key can only
/// verify. It owns the seed, in a buffer wiped when the key pair, or any clone of it, is
/// dropped, and libcrux's expanded signing key, in a heap buffer wiped the same way. Moves,
/// construction and each signature leave unwiped copies on the stack
/// ([`docs/secrets.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/secrets.md) lists them).
/// `Debug` shows only the role and the algorithm.
#[derive(Clone)]
pub struct KeyPair {
    kp_type: KeyPairType,
    level: Level,
    public: Box<[u8]>,
    secret: Option<Secret>,
}

/// The ML-DSA parameter set.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    L44,
    L65,
    L87,
}

impl Level {
    fn of(alg: Algorithm) -> Option<Level> {
        match alg {
            Algorithm::MlDsa44 => Some(Level::L44),
            Algorithm::MlDsa65 => Some(Level::L65),
            Algorithm::MlDsa87 => Some(Level::L87),
            _ => None,
        }
    }

    fn of_signing(alg: SigningAlgorithm) -> Option<Level> {
        match alg {
            SigningAlgorithm::MlDsa44 => Some(Level::L44),
            SigningAlgorithm::MlDsa65 => Some(Level::L65),
            SigningAlgorithm::MlDsa87 => Some(Level::L87),
            SigningAlgorithm::Ed25519 => None,
        }
    }

    fn signing_algorithm(self) -> SigningAlgorithm {
        match self {
            Level::L44 => SigningAlgorithm::MlDsa44,
            Level::L65 => SigningAlgorithm::MlDsa65,
            Level::L87 => SigningAlgorithm::MlDsa87,
        }
    }

    fn algorithm(self) -> Algorithm {
        self.signing_algorithm().into()
    }
}

#[derive(Clone)]
struct Secret {
    seed: Zeroizing<[u8; 32]>,
    signing_key: SigningKey,
}

/// libcrux's expanded signing key, on the heap, wiped when dropped.
#[derive(Clone)]
enum SigningKey {
    L44(Box<ml_dsa_44::MLDSA44SigningKey>),
    L65(Box<ml_dsa_65::MLDSA65SigningKey>),
    L87(Box<ml_dsa_87::MLDSA87SigningKey>),
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        match self {
            SigningKey::L44(k) => k.as_mut_slice().zeroize(),
            SigningKey::L65(k) => k.as_mut_slice().zeroize(),
            SigningKey::L87(k) => k.as_mut_slice().zeroize(),
        }
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KeyPair ({:?}, {})",
            self.kp_type,
            self.level.algorithm()
        )
    }
}

/// Derives the key pair of a seed. The expanded signing key is written straight into a heap
/// buffer, through libcrux's portable code; the public key is the same on every backend.
fn derive(level: Level, seed: &[u8; 32]) -> (SigningKey, Box<[u8]>) {
    macro_rules! derive_with {
        ($m:ident, $variant:ident, $vk:ty) => {{
            let mut sk = Box::new(<$m::$variant>::zero());
            let mut vk = <$vk>::zero();
            $m::portable::generate_key_pair_mut(*seed, sk.as_ref_mut(), vk.as_ref_mut());
            (sk, Box::from(vk.as_slice()))
        }};
    }
    match level {
        Level::L44 => {
            let (sk, vk) = derive_with!(
                ml_dsa_44,
                MLDSA44SigningKey,
                ml_dsa_44::MLDSA44VerificationKey
            );
            (SigningKey::L44(sk), vk)
        }
        Level::L65 => {
            let (sk, vk) = derive_with!(
                ml_dsa_65,
                MLDSA65SigningKey,
                ml_dsa_65::MLDSA65VerificationKey
            );
            (SigningKey::L65(sk), vk)
        }
        Level::L87 => {
            let (sk, vk) = derive_with!(
                ml_dsa_87,
                MLDSA87SigningKey,
                ml_dsa_87::MLDSA87VerificationKey
            );
            (SigningKey::L87(sk), vk)
        }
    }
}

impl KeyPair {
    /// Generates a key pair of the given role and ML-DSA algorithm from the operating system's
    /// random number generator. Go nkeys main's `CreatePair(prefix, alg)`.
    ///
    /// Refuses [`KeyPairType::Curve`] and [`SigningAlgorithm::Ed25519`] with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm). Fails
    /// with [`SignatureError`](crate::error::ErrorKind::SignatureError) if the random number
    /// generator fails.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed)
    /// there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new(kp_type: KeyPairType, alg: SigningAlgorithm) -> Result<KeyPair> {
        let level = check_role_and_algorithm(&kp_type, alg)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::fill_random(&mut *seed)?;
        Ok(Self::from_checked_seed(kp_type, level, seed))
    }

    /// Builds a key pair of the given role and ML-DSA algorithm from a 32-byte seed, FIPS
    /// 204's ξ. Go nkeys main's `FromRawSeed(prefix, alg, rawSeed)` (v0.5.1's
    /// `FromRawSeedWithAlg`).
    ///
    /// The seed is borrowed, as by [`crate::KeyPair::from_raw_seed`]: `&[u8]`, `&[u8; 32]`,
    /// `&Vec<u8>` and `&Zeroizing<[u8; 32]>` all go in as they are, and it stays the caller's to
    /// wipe. The crate copies it once, into the key pair, where it is wiped on drop. The seed is
    /// raw bytes: a `&str` is taken as its UTF-8 bytes, not decoded, so an encoded seed (`S…`) goes
    /// to [`from_seed`](Self::from_seed) instead. The bytes must come from a cryptographically
    /// secure random source. Refuses a role and algorithm as [`new`](Self::new) does, then a seed
    /// that is not 32 bytes with [`InvalidKeyLength`](crate::error::ErrorKind::InvalidKeyLength).
    pub fn from_raw_seed<S: AsRef<[u8]> + ?Sized>(
        kp_type: KeyPairType,
        alg: SigningAlgorithm,
        seed: &S,
    ) -> Result<KeyPair> {
        let level = check_role_and_algorithm(&kp_type, alg)?;
        let raw = crate::raw_seed(seed.as_ref())?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(raw);
        Ok(Self::from_checked_seed(kp_type, level, seed))
    }

    /// Builds a key pair from an encoded ML-DSA seed, such as `SUPQ2…`.
    ///
    /// Whitespace around the seed is ignored, as Go nkeys' `FromSeed` ignores it; what is left
    /// must be the canonical encoding. Refuses an Ed25519 or curve seed with
    /// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType): use
    /// [`KeyPair::from_seed`](crate::KeyPair::from_seed) for any signing seed.
    pub fn from_seed(source: &str) -> Result<KeyPair> {
        let decoded = decode_kind(crate::trim_key(source), KeyKind::Seed)?;
        let level = Level::of(decoded.alg).ok_or_else(|| not_mldsa(decoded.alg))?;
        let role = decoded.role.expect("a seed has a role");
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&decoded.payload);
        Ok(Self::from_checked_seed(role, level, seed))
    }

    /// Builds a public-only key pair from an encoded ML-DSA public key, such as `UPQ2…`, which
    /// can verify signatures but not sign.
    ///
    /// Whitespace around the key is ignored, as Go nkeys' `FromPublicKey` ignores it; what is
    /// left must be the canonical encoding of a full public key. Refuses a post-quantum ID
    /// with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType): an ID names a key
    /// but cannot verify. Refuses an Ed25519 or curve key the same way.
    pub fn from_public_key(source: &str) -> Result<KeyPair> {
        let decoded = decode_kind(crate::trim_key(source), KeyKind::PublicKey)?;
        let level = Level::of(decoded.alg).ok_or_else(|| not_mldsa(decoded.alg))?;
        Ok(KeyPair {
            kp_type: decoded.role.expect("a public key has a role"),
            level,
            public: Box::from(&decoded.payload[..]),
            secret: None,
        })
    }

    fn from_checked_seed(kp_type: KeyPairType, level: Level, seed: Zeroizing<[u8; 32]>) -> KeyPair {
        let (signing_key, public) = derive(level, &seed);
        KeyPair {
            kp_type,
            level,
            public,
            secret: Some(Secret { seed, signing_key }),
        }
    }

    /// The encoded public key, such as `UPQ2…`: 2,108 characters for ML-DSA-44, 3,132 for
    /// ML-DSA-65 and 4,156 for ML-DSA-87.
    pub fn public_key(&self) -> String {
        pqcodec::encode_public_key(&self.kp_type, self.level.algorithm(), &self.public)
            .expect("a key pair holds a valid role, algorithm and public key")
    }

    /// The ID of the public key, such as `UPQ2…`: the hash of the public key, 60 characters for
    /// ML-DSA-44, 85 for ML-DSA-65 and 111 for ML-DSA-87. Go nkeys' `ID`.
    pub fn id(&self) -> String {
        pqcodec::id_of(&self.kp_type, self.level.algorithm(), &self.public)
    }

    /// The raw public key: 1,312, 1,952 or 2,592 bytes.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public
    }

    /// The encoded seed, such as `SUPQ2…`, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if the key
    /// pair has only a public key.
    pub fn seed(&self) -> Result<SecretString> {
        let Some(secret) = &self.secret else {
            return Err(err!(IncorrectKeyType, "this key pair has no seed"));
        };
        let encoded = pqcodec::encode_seed(&self.kp_type, self.level.algorithm(), &secret.seed[..])
            .expect("a key pair holds a valid role, algorithm and seed");
        Ok(secret_from_ascii(&encoded))
    }

    /// The role of this key pair.
    pub fn key_pair_type(&self) -> KeyPairType {
        self.kp_type.clone()
    }

    /// The algorithm of this key pair: ML-DSA-44, ML-DSA-65 or ML-DSA-87.
    pub fn algorithm(&self) -> SigningAlgorithm {
        self.level.signing_algorithm()
    }

    /// Signs `input` with the empty context, hedged. Go nkeys' `Sign`.
    ///
    /// Fails as [`sign_with_context`](Self::sign_with_context) does.
    pub fn sign(&self, input: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_context(input, &[])
    }

    /// Signs `input` under a FIPS 204 context of up to 255 bytes, with the hedged variant: 32
    /// bytes from the operating system's random number generator go into each signature, so
    /// two signatures of the same input differ. Go nkeys' `SignWithContext`.
    ///
    /// Fails with [`InvalidContext`](crate::error::ErrorKind::InvalidContext) if `context` is
    /// longer than 255 bytes, and with
    /// [`SignatureError`](crate::error::ErrorKind::SignatureError) if the key pair has no seed
    /// or the random number generator fails. On wasm32-unknown-unknown, which has no random
    /// number generator, it always fails with `SignatureError`; use
    /// [`sign_with_randomness`](Self::sign_with_randomness) there.
    pub fn sign_with_context(&self, input: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        check_context(context)?;
        let secret = self.signing_secret()?;
        let mut rnd = Zeroizing::new([0u8; 32]);
        crate::fill_random(&mut *rnd)?;
        sign_raw(secret, input, context, *rnd)
    }

    /// Signs `input` under a FIPS 204 context of up to 255 bytes, with the 32 bytes of signing
    /// randomness (FIPS 204's `rnd`) given rather than drawn from the operating system: for
    /// wasm32-unknown-unknown, which has no random number generator, and for known-answer tests.
    ///
    /// Fresh random bytes give the hedged variant, as
    /// [`sign_with_context`](Self::sign_with_context) does. All-zero bytes give the deterministic
    /// variant (FIPS 204 section 3.4), Go's `crypto/mldsa` `SignDeterministic`: the same key, input
    /// and context then always give the same signature. Reusing randomness, or giving poor
    /// randomness, is no worse than the deterministic variant, since the key's secret seed goes
    /// into every signature; but prefer fresh randomness, which FIPS 204 recommends because it
    /// resists fault and side-channel attacks better. Every variant verifies the same way.
    ///
    /// Fails with [`InvalidContext`](crate::error::ErrorKind::InvalidContext) if `context` is
    /// longer than 255 bytes, and with
    /// [`SignatureError`](crate::error::ErrorKind::SignatureError) if the key pair has no seed.
    pub fn sign_with_randomness(
        &self,
        input: &[u8],
        context: &[u8],
        randomness: &[u8; 32],
    ) -> Result<Vec<u8>> {
        check_context(context)?;
        sign_raw(self.signing_secret()?, input, context, *randomness)
    }

    /// Verifies `sig` over `input` with the empty context. Go nkeys' `Verify`.
    ///
    /// Fails as [`verify_with_context`](Self::verify_with_context) does.
    pub fn verify(&self, input: &[u8], sig: &[u8]) -> Result<()> {
        self.verify_with_context(input, sig, &[])
    }

    /// Verifies `sig` over `input` under a FIPS 204 context of up to 255 bytes. Go nkeys'
    /// `VerifyWithContext`.
    ///
    /// Fails with [`InvalidContext`](crate::error::ErrorKind::InvalidContext) if `context` is
    /// longer than 255 bytes,
    /// [`InvalidSignatureLength`](crate::error::ErrorKind::InvalidSignatureLength) if `sig` is
    /// not 2,420, 3,309 or 4,627 bytes for ML-DSA-44, ML-DSA-65 or ML-DSA-87, and
    /// [`VerifyError`](crate::error::ErrorKind::VerifyError) if it does not verify.
    pub fn verify_with_context(&self, input: &[u8], sig: &[u8], context: &[u8]) -> Result<()> {
        check_context(context)?;
        macro_rules! verify_with {
            ($m:ident) => {{
                let sig = sig
                    .try_into()
                    .map_err(|_| wrong_signature_length(self.level, sig.len()))?;
                let key = (&self.public[..])
                    .try_into()
                    .expect("a key pair holds a public key of its algorithm's length");
                $m::verify(
                    &MLDSAVerificationKey::new(key),
                    input,
                    context,
                    &MLDSASignature::new(sig),
                )
                .is_ok()
            }};
        }
        let valid = match self.level {
            Level::L44 => verify_with!(ml_dsa_44),
            Level::L65 => verify_with!(ml_dsa_65),
            Level::L87 => verify_with!(ml_dsa_87),
        };
        if valid {
            Ok(())
        } else {
            Err(err!(VerifyError, "the signature does not match"))
        }
    }

    /// The ML-DSA-44 key pair of an X-Wing curve key, which signs as the sender of xkv2. It
    /// carries the curve role, which no public constructor allows, and never leaves the crate.
    #[cfg(feature = "xkeys-pq")]
    pub(crate) fn xkv2_signer(seed: &[u8; 32]) -> KeyPair {
        Self::from_checked_seed(KeyPairType::Curve, Level::L44, Zeroizing::new(*seed))
    }

    /// The public-only ML-DSA-44 key of an X-Wing curve public key, which verifies an xkv2
    /// sender's signature. `public` is 1,312 bytes, as the codec has checked.
    #[cfg(feature = "xkeys-pq")]
    pub(crate) fn xkv2_verifier(public: &[u8]) -> KeyPair {
        debug_assert_eq!(public.len(), pqcodec::MLDSA44_PUBLIC_KEY_LEN);
        KeyPair {
            kp_type: KeyPairType::Curve,
            level: Level::L44,
            public: Box::from(public),
            secret: None,
        }
    }

    fn signing_secret(&self) -> Result<&Secret> {
        self.secret.as_ref().ok_or_else(|| {
            err!(
                SignatureError,
                "this key pair has only a public key and cannot sign"
            )
        })
    }
}

fn sign_raw(secret: &Secret, input: &[u8], context: &[u8], rnd: [u8; 32]) -> Result<Vec<u8>> {
    let signed = match &secret.signing_key {
        SigningKey::L44(k) => {
            ml_dsa_44::sign(k, input, context, rnd).map(|s| s.as_slice().to_vec())
        }
        SigningKey::L65(k) => {
            ml_dsa_65::sign(k, input, context, rnd).map(|s| s.as_slice().to_vec())
        }
        SigningKey::L87(k) => {
            ml_dsa_87::sign(k, input, context, rnd).map(|s| s.as_slice().to_vec())
        }
    };
    signed.map_err(|e| match e {
        SigningError::ContextTooLongError => context_too_long(),
        SigningError::RejectionSamplingError => err!(
            SignatureError,
            "ML-DSA signing gave up after the most rejection-sampling rounds libcrux allows"
        ),
    })
}

/// The check of every ML-DSA operation's context: at most 255 bytes.
pub(crate) fn check_context(context: &[u8]) -> Result<()> {
    if context.len() > MAX_CONTEXT_LENGTH {
        Err(context_too_long())
    } else {
        Ok(())
    }
}

fn context_too_long() -> Error {
    err!(
        InvalidContext,
        "a signing context is at most {} bytes",
        MAX_CONTEXT_LENGTH
    )
}

fn wrong_signature_length(level: Level, len: usize) -> Error {
    let want = match level {
        Level::L44 => 2420,
        Level::L65 => 3309,
        Level::L87 => 4627,
    };
    err!(
        InvalidSignatureLength,
        "expected a {}-byte {} signature, got {} bytes",
        want,
        level.algorithm(),
        len
    )
}

fn check_role_and_algorithm(kp_type: &KeyPairType, alg: SigningAlgorithm) -> Result<Level> {
    match Level::of_signing(alg) {
        Some(level) if !matches!(kp_type, KeyPairType::Curve) => Ok(level),
        _ => Err(err!(
            InvalidAlgorithm,
            "an ML-DSA key pair needs ML-DSA-44, ML-DSA-65 or ML-DSA-87 and a signing role, not {} \
             with the {:?} role",
            alg,
            kp_type
        )),
    }
}

fn not_mldsa(alg: Algorithm) -> Error {
    err!(
        IncorrectKeyType,
        "expected an ML-DSA key, got {}; use nats_nkeys::KeyPair, or XKey for curve keys",
        alg
    )
}

/// Decodes `source` and requires the given kind.
pub(crate) fn decode_kind(source: &str, want: KeyKind) -> Result<pqcodec::DecodedKey> {
    let decoded = pqcodec::decode(source.as_bytes()).map_err(|e| e.to_error())?;
    if decoded.kind == want {
        Ok(decoded)
    } else {
        Err(err!(
            IncorrectKeyType,
            "expected a {}, got a {}",
            kind_noun(want),
            kind_noun(decoded.kind)
        ))
    }
}

pub(crate) fn kind_noun(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Seed => "seed",
        KeyKind::PublicKey => "public key",
        KeyKind::Id => "key ID, which names a key but cannot verify",
        KeyKind::PrivateKey => "private key",
    }
}
