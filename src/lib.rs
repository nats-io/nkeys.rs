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

//! # nats-nkeys
//!
//! NATS nkeys for Rust: the Ed25519 identities NATS uses for authentication, and the nkeys
//! string encoding of their seeds and public keys. It is ported from the reference
//! implementation, [Go nkeys](https://github.com/nats-io/nkeys), and keeps most of the API of
//! the `nkeys` crate. Every constructor that makes a key takes its algorithm: the crate picks none
//! for the caller. So do Go nkeys' on its main branch, the v1 API of
//! [nats-io/nkeys#108](https://github.com/nats-io/nkeys/pull/108), merged but not yet tagged (no
//! v1.0.0 is released; v0.5.1, the latest release, still defaults to Ed25519 and X25519). "Go nkeys
//! main" below means that branch.
//!
//! ```
//! use nats_nkeys::{KeyPair, SigningAlgorithm};
//!
//! # fn main() -> Result<(), nats_nkeys::error::Error> {
//! // Generate a user key pair, of the algorithm every NATS server and client can load.
//! let user = KeyPair::new_user(SigningAlgorithm::Ed25519)?;
//!
//! // Sign with the full key pair, and verify.
//! let msg = b"this is super secret";
//! let sig = user.sign(msg)?;
//! user.verify(msg, &sig)?;
//!
//! // The encoded seed is the secret; it is wiped when dropped.
//! let seed = user.seed()?;
//! // The public key can be shared.
//! let pk = user.public_key();
//!
//! // A full key pair again, from the seed.
//! let user = KeyPair::from_seed(&seed)?;
//! assert_eq!(user.public_key(), pk);
//!
//! // A key pair that can verify but not sign.
//! let verifier = KeyPair::from_public_key(&pk)?;
//! verifier.verify(msg, &sig)?;
//! assert!(verifier.seed().is_err());
//! # Ok(())
//! # }
//! ```
//!
//! ## Keys
//!
//! An Ed25519 or X25519 public key is 56 characters: a role letter, then the base32 encoding of
//! the key and a checksum. Its seed is 58 characters starting with `S` and the role letter. The
//! roles are **O** operator, **A** account, **U** user, **N** server and **C** cluster, the
//! signing roles, and **X**, a curve key used to seal payloads, which a [`KeyPair`] never holds.
//! A private key is encoded with **P**. The post-quantum keys of Go nkeys v0.5 are longer; see
//! "Post-quantum keys" below.
//!
//! A key is read as Go nkeys v0.5.1 reads it: whitespace around it is ignored, and what is left
//! must be the one canonical string of the key. The constructors and decoders that take a key
//! string ([`KeyPair::from_seed`], [`KeyPair::from_public_key`], `XKey::from_seed`,
//! `XKey::from_public_key`, the module-level [`from_public_key`] and [`decode_seed`], and
//! `decode_key`) trim leading and trailing whitespace first, as Go's `FromSeed`,
//! `FromCurveSeed`, `FromPublicKey`, `DecodeSeed` and `Inspect` do: Unicode white space, the
//! characters of [`char::is_whitespace`], which are those of Go's `unicode.IsSpace`. Whitespace
//! inside a key, lower case, padding, a wrong length, non-zero unused bits and stray low bits in
//! the prefix or role are refused. The checks (`check_public_key`, the `is_valid_*` functions,
//! `check_id`, `id_from_public_key`, `match_public_key_to_id`) trim nothing, as Go's
//! `IsValidPublic*Key`, `IsValid*ID`, `IDFromPublicKey` and `MatchPublicKeyToID` do not.
//!
//! An Ed25519 public key that is a small-order point, or not a curve point at all, is refused
//! when it is parsed.
//!
//! ## Credentials and key files
//!
//! [`parse_decorated_jwt`], [`parse_decorated_nkey`] and [`parse_decorated_user_nkey`] read a
//! credentials file as `nsc` and the NATS CLI write it, LF or CRLF, as Go nkeys'
//! `ParseDecoratedJWT`, `ParseDecoratedNKey` and `ParseDecoratedUserNKey` do. [`parse_key_file`]
//! and `read_key_file` find the nkey in a key file, line ending trimmed.
//!
//! ## Errors
//!
//! Every fallible function returns [`error::Error`], which carries an
//! [`ErrorKind`](error::ErrorKind). Messages never include the key or seed passed in.
//!
//! ## Other key types
//!
//! [`KeyPair`] is a key pair over algorithms, Ed25519 and, with the `pq` feature, ML-DSA, and
//! [`ed25519::KeyPair`] (and `mldsa::KeyPair`) is the concrete type it wraps. [`KeyPair`],
//! [`KeyPairType`], [`Algorithm`], [`SigningAlgorithm`], [`CurveAlgorithm`] and
//! [`ErrorKind`](error::ErrorKind) are `#[non_exhaustive]`. Outside the concrete modules, seeds,
//! public keys and signatures cross the API as strings, slices and `Vec<u8>`, so other algorithms
//! can be added in a minor release: the module-level [`from_public_key`] and [`decode_seed`]
//! return the prefix byte, the [`Algorithm`] and a `Vec<u8>`, as Go nkeys main's `FromPublicKey`
//! and `DecodeSeed` return the algorithm, for keys of every algorithm. Two functions keep a fixed
//! size, where the type or the method names the algorithm: the concrete
//! [`ed25519::KeyPair::from_raw_seed`] takes a `&[u8; 32]`, and an X25519 `XKey`'s
//! `seal_with_nonce` takes a 24-byte nonce. `XKey`, under `xkeys`, is the curve key type: an
//! X25519 key and, with `xkeys-pq`, also an X-Wing key (one type for both, as Go has one curve key
//! type), whose strings run to 4,053 characters.
//!
//! ## Algorithms
//!
//! [`Algorithm`] names the algorithm of any key, as the decoders report it. A constructor takes the
//! narrower [`SigningAlgorithm`] (a [`KeyPair`]) or [`CurveAlgorithm`] (an `XKey`), so a signing
//! algorithm for a curve key, or the reverse, does not compile; `From` and `TryFrom` convert
//! between them. None of the three has a default. Every variant exists in every build: an ML-DSA
//! algorithm without `pq`, or X-Wing without `xkeys-pq`, compiles and is refused at run time with
//! [`PostQuantumNotEnabled`](error::ErrorKind::PostQuantumNotEnabled), since Cargo unifies features
//! and a variant that existed only when some crate in the build turned a feature on would break
//! code when that crate changed. [`KeyPair::new`] says how to choose an algorithm.
//!
//! ## Curve keys
//!
//! With the `xkeys` feature, `XKey` holds a curve (X25519) key pair, or the public half of one,
//! and seals and opens payloads in the xkv1 format of Go nkeys' `Seal` and `Open`, with
//! crypto_box's `SalsaBox`. The feature is off by default.
//!
//! ## Post-quantum keys
//!
//! With the `pq` feature, which is on by default, as Go nkeys always supports these keys, a
//! [`KeyPair`] also holds ML-DSA-44, ML-DSA-65 or ML-DSA-87 keys
//! (FIPS 204), in the formats of Go nkeys v0.5.1 ([nats-io/nkeys#101]): a seed is 61
//! characters, `S`, the role letter, `PQ` and the parameter (`2`, `3` or `5`), such as
//! `SUPQ2…`; a full public key is `UPQ2…`, 2,108 to 4,156 characters; and an ID, the hash of the
//! public key, is 60 to 111 characters. [`KeyPair::from_seed`] and [`KeyPair::from_public_key`]
//! take either kind of key; [`KeyPair::new`] and [`KeyPair::from_raw_seed`] make one of a given
//! [`SigningAlgorithm`]. `KeyPair::sign_with_context` and `KeyPair::verify_with_context` take
//! a FIPS 204 context of up to 255 bytes, such as `CONTEXT_CLIENT_AUTH_NONCE_V1`; Ed25519
//! refuses a non-empty one. `decode_key` decodes any key string, and `id_from_public_key`,
//! `match_public_key_to_id` and `check_id` work with IDs. `mldsa::KeyPair` is the concrete
//! ML-DSA type. With `xkeys-pq`, `XKey` also holds X-Wing curve keys and seals in the xkv2 format.
//!
//! `default-features = false` gives the Ed25519-only build, without libcrux-ml-dsa. In every
//! build, with or without these features, the crate recognizes post-quantum key
//! strings: [`is_post_quantum_key`] tells them apart, [`parse_key_file`] finds them, and
//! [`parse_decorated_jwt`] never hands out a post-quantum seed or private key as a JWT.
//! [`algorithm`] and [`prefix`] read the [`Algorithm`] and prefix byte of any key string from its
//! header, as Go's `Algorithm` and `Prefix` do, and the module-level [`decode_seed`] and
//! [`from_public_key`] decode a seed or full public key of any algorithm, as Go's `DecodeSeed`
//! and `FromPublicKey` do. A build without `pq` refuses a valid ML-DSA key in
//! [`KeyPair::from_seed`] and [`KeyPair::from_public_key`] (and one without `xkeys-pq` an X-Wing
//! key in `XKey::from_seed` and `XKey::from_public_key`) with
//! [`PostQuantumNotEnabled`](error::ErrorKind::PostQuantumNotEnabled), naming the feature, rather
//! than as a malformed key.
//!
//! ```
//! # #[cfg(feature = "pq")]
//! # fn main() -> Result<(), nats_nkeys::error::Error> {
//! use nats_nkeys::{CONTEXT_CLIENT_AUTH_NONCE_V1, KeyPair, SigningAlgorithm};
//!
//! let user = KeyPair::new_user(SigningAlgorithm::MlDsa44)?;
//! let nonce = b"server nonce";
//! let sig = user.sign_with_context(nonce, CONTEXT_CLIENT_AUTH_NONCE_V1)?;
//!
//! let verifier = KeyPair::from_public_key(&user.public_key())?;
//! verifier.verify_with_context(nonce, &sig, CONTEXT_CLIENT_AUTH_NONCE_V1)?;
//! assert!(user.id().starts_with("UPQ2"));
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "pq"))]
//! # fn main() {}
//! ```
//!
//! [nats-io/nkeys#101]: https://github.com/nats-io/nkeys/pull/101
//!
//! ### What `pq` widens
//!
//! With `pq` on, the default, these accept post-quantum strings, as their Go counterparts in Go
//! nkeys v0.5 do. Cargo turns a feature on for every crate in a build that uses this one, so
//! `default-features = false` gives the Ed25519-only build only if no crate in the tree leaves
//! the default features on; one that does widens these for all code in the build:
//! `KeyPair::from_seed` and `KeyPair::from_public_key`; `check_public_key`,
//! `is_valid_public_key` and the `is_valid_public_*_key` functions (`is_valid_public_curve_key`
//! then accepts X-Wing curve keys, even without `xkeys-pq`); `parse_decorated_nkey` and
//! `parse_decorated_user_nkey`. In the same way, `xkeys-pq` makes `XKey::from_seed` and
//! `XKey::from_public_key` accept X-Wing keys for every `xkeys` user in the build.
//! `public_key()` and `seed()` then return 61 to 4,156 characters for a post-quantum key. The
//! module-level `decode_seed` and `from_public_key` take post-quantum seeds and keys in every
//! build, whatever the features. Code that needs a classical key should check for one, with
//! `matches!(kp, KeyPair::Ed25519(_))` (which compiles in every build, since `KeyPair` is
//! `#[non_exhaustive]`), the [`Algorithm`] the decoders return, or the string's length, not rely
//! on these functions to refuse others, and should not size storage for 56 or 58 characters.
//!
//! ## Features and targets
//!
//! Key generation ([`KeyPair::new`], [`KeyPair::new_user`] and the like, `XKey::new`,
//! [`ed25519::KeyPair::new`] and `mldsa::KeyPair::new`) and `XKey::seal` use the operating
//! system's random number generator through `getrandom`. They are available on every target but
//! wasm32-unknown-unknown, which has none; there, build keys with [`KeyPair::from_raw_seed`] or
//! `XKey::from_raw_seed` (and the concrete types' `from_raw_seed`) from randomness you supply, and
//! seal with `XKey::seal_with_nonce`. `read_key_file` is left out there too, since that target has
//! no file system.
//!
//! Ed25519 is signed and verified with ed25519-dalek by default. The `aws-lc` feature signs and
//! verifies with aws-lc-rs on AWS-LC's default build instead, and `fips` with AWS-LC's FIPS
//! code line in FIPS mode, which is not by itself a validated module;
//! [`docs/fips.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/fips.md) says what the
//! FIPS certificates cover. ML-DSA, with `pq`, always uses libcrux, outside AWS-LC and its FIPS
//! code line, so a key whose signatures must come from that code line is an Ed25519 key; the
//! crate does not enforce it. Exactly one library signs and verifies Ed25519 in a build, and the
//! two give the same signatures and the same verdicts: key parsing and the check of a signature's
//! `S` are made by the crate, in front of either. On wasm32, where aws-lc-rs is not built, the two
//! features change nothing.

#![forbid(unsafe_code)]
#![deny(unreachable_pub)]
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(rustdoc::private_intra_doc_links)]
#![deny(rustdoc::invalid_codeblock_attributes)]
#![deny(rustdoc::invalid_rust_codeblocks)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod backend;
// src/codec.rs is also compiled on its own, as a public module, for the Aeneas check (fv/, and
// scripts/check-aeneas.sh reads its `pub fn`s), so its items stay `pub`.
#[allow(unreachable_pub)]
mod codec;
mod creds;
pub mod ed25519;
pub mod error;
#[cfg(feature = "pq")]
#[cfg_attr(docsrs, doc(cfg(feature = "pq")))]
pub mod mldsa;
#[cfg(feature = "pq")]
mod pq;
// Compiled in every build: the default build needs only its seed decoding, so that a
// credentials file never hands out a post-quantum seed as its JWT (`creds.rs`).
// `KeyKind` and `DecodedKey` are public only with `pq`; without it they are used inside the crate.
#[cfg_attr(not(feature = "pq"), allow(unreachable_pub))]
mod pqcodec;
mod secret;
#[cfg(test)]
mod vectors;
#[cfg(feature = "xkeys")]
mod xkeys;
#[cfg(feature = "xkeys-pq")]
mod xkv2;

use core::fmt;
use core::str::FromStr;

pub use codec::KeyPairType;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use creds::read_key_file;
pub use creds::{
    parse_decorated_jwt, parse_decorated_nkey, parse_decorated_user_nkey, parse_key_file,
};
#[cfg(feature = "pq")]
pub(crate) use pq::fill_random;
#[cfg(feature = "pq")]
pub use pq::{
    CONTEXT_CLIENT_AUTH_NONCE_V1, CONTEXT_LEAF_AUTH_NONCE_V1, CONTEXT_PROXY_AUTH_NONCE_V1,
    MAX_CONTEXT_LENGTH, check_id, decode_key, encode_public_key, encode_seed, id_from_public_key,
    is_valid_account_id, is_valid_cluster_id, is_valid_curve_id, is_valid_id, is_valid_operator_id,
    is_valid_server_id, is_valid_user_id, match_public_key_to_id,
};
// In every build: `algorithm` gives one, with or without `pq`, and every key constructor takes
// one of the two narrower types; a build refuses the algorithms it cannot make at run time.
pub use pqcodec::{Algorithm, CurveAlgorithm, SigningAlgorithm};
#[cfg(feature = "pq")]
#[cfg_attr(docsrs, doc(cfg(feature = "pq")))]
pub use pqcodec::{DecodedKey, KeyKind};
pub use secret::SecretString;
#[cfg(feature = "xkeys")]
#[cfg_attr(docsrs, doc(cfg(feature = "xkeys")))]
pub use xkeys::XKey;

use codec::CodecError;

/// The README's examples, compiled and run as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use error::Error;

type Result<T> = core::result::Result<T, Error>;

// ---------------------------------------------------------------------------------------------
// The key pair over algorithms

/// A key pair, or the public half of one, of any algorithm the crate supports.
///
/// The algorithms are Ed25519 and, with the `pq` feature, ML-DSA. The type is
/// `#[non_exhaustive]`, so other algorithms can be added without a breaking release; code
/// matching on it needs a wildcard arm. Most code never matches: the methods below work for
/// every algorithm.
///
/// `Debug` shows the role, and for ML-DSA the algorithm, never a secret; the seed is wiped when
/// the key pair, or any clone of it, is dropped.
#[non_exhaustive]
#[derive(Clone)]
// The large variant is the Ed25519 one, as it was before the ML-DSA variant (which keeps its keys
// on the heap) came; boxing it would change the public type of the variant.
#[cfg_attr(feature = "pq", allow(clippy::large_enum_variant))]
pub enum KeyPair {
    /// An Ed25519 key pair: an operator, account, user, server or cluster key.
    Ed25519(ed25519::KeyPair),
    /// An ML-DSA-44, ML-DSA-65 or ML-DSA-87 key pair: a post-quantum operator, account, user,
    /// server or cluster key. Under the `pq` feature.
    #[cfg(feature = "pq")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pq")))]
    MlDsa(mldsa::KeyPair),
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyPair::Ed25519(kp) => fmt::Debug::fmt(kp, f),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => fmt::Debug::fmt(kp, f),
        }
    }
}

impl KeyPair {
    /// Generates a key pair of the given role and algorithm from the operating system's random
    /// number generator. Go nkeys main's `CreatePair(prefix, alg)` (v0.5.1's `CreatePairWithAlg`).
    ///
    /// The crate picks no algorithm for the caller, as Go nkeys main picks none: a default would
    /// have to change some day, and the same code would then make keys that released clients
    /// cannot load.
    ///
    /// The checks run in this order, so that an input wrong in every build gets the same error in
    /// every build:
    ///
    /// 1. The role: [`KeyPairType::Curve`] is refused with
    ///    [`InvalidAlgorithm`](error::ErrorKind::InvalidAlgorithm), as Go refuses a curve prefix
    ///    with a signing algorithm with `ErrInvalidAlgorithm`. Curve keys are `XKey`s, under the
    ///    `xkeys` feature.
    /// 2. The build: an ML-DSA algorithm in a build without the `pq` feature (which any crate in
    ///    the build can turn on) is refused with
    ///    [`PostQuantumNotEnabled`](error::ErrorKind::PostQuantumNotEnabled), naming the feature.
    /// 3. The random number generator: if it fails, with
    ///    [`SignatureError`](error::ErrorKind::SignatureError).
    ///
    /// # Choosing an algorithm
    ///
    /// - [`SigningAlgorithm::Ed25519`] for keys that every released NATS server and client can
    ///   load.
    /// - The issuer's algorithm, for a key in a trust chain:
    ///   `KeyPair::new_user(account.algorithm())`, as Go's guide recommends
    ///   `CreateUser(accKP.Algorithm())`.
    /// - ML-DSA only when every peer that loads the key takes post-quantum keys: clients on Go
    ///   nkeys v0.5.1 or later, or on this crate, and nats-server v2.15.4 or later. nkeys v0.4 and
    ///   the `nkeys` crate refuse them. Go nkeys main's `nk` tool generates ML-DSA-44 by default
    ///   (v0.5.1's generates Ed25519); this crate follows the library, which has no default.
    /// - Under the `fips` feature, only Ed25519 signs and verifies in AWS-LC's FIPS code line;
    ///   ML-DSA always runs in libcrux
    ///   ([`docs/fips.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/fips.md)).
    ///
    /// Not available on wasm32-unknown-unknown, which has no random number generator; use
    /// [`from_raw_seed`](Self::from_raw_seed) there.
    ///
    /// ```
    /// use nats_nkeys::{KeyPair, KeyPairType, SigningAlgorithm};
    ///
    /// # fn main() -> Result<(), nats_nkeys::error::Error> {
    /// let account = KeyPair::new(KeyPairType::Account, SigningAlgorithm::Ed25519)?;
    /// // A user key of its issuer's algorithm.
    /// let user = KeyPair::new_user(account.algorithm())?;
    /// assert_eq!(user.algorithm(), SigningAlgorithm::Ed25519);
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new(kp_type: KeyPairType, alg: SigningAlgorithm) -> Result<KeyPair> {
        check_signing_role(&kp_type, alg)?;
        match alg {
            SigningAlgorithm::Ed25519 => ed25519::KeyPair::new(kp_type).map(KeyPair::Ed25519),
            SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
                #[cfg(feature = "pq")]
                {
                    mldsa::KeyPair::new(kp_type, alg).map(KeyPair::MlDsa)
                }
                #[cfg(not(feature = "pq"))]
                {
                    Err(signing_algorithm_not_built(alg))
                }
            }
        }
    }

    /// Builds a key pair of the given role and algorithm from a raw seed: the Ed25519 seed, or
    /// FIPS 204's ξ for ML-DSA. Go nkeys main's `FromRawSeed(prefix, alg, rawSeed)` (v0.5.1's
    /// `FromRawSeedWithAlg`). Available in every build and on every target.
    ///
    /// The seed is borrowed, so it stays the caller's to wipe: `&[u8]`, `&[u8; 32]`, `&Vec<u8>`
    /// and `&Zeroizing<[u8; 32]>` all go in as they are, without a copy. The key pair keeps one
    /// copy, wiped on drop; with the `aws-lc` or `fips` feature an Ed25519 key pair also has
    /// AWS-LC's, which AWS-LC wipes when it frees the key (see [`ed25519::KeyPair`] and
    /// [`docs/secrets.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/secrets.md)).
    /// The seed is raw bytes: a `&str` is taken as its UTF-8 bytes, not decoded, so an encoded
    /// seed (`S…`) goes to [`from_seed`](Self::from_seed) instead. The bytes must come from a
    /// cryptographically secure random source, and a raw seed belongs to one algorithm: the same
    /// bytes as an Ed25519 seed and as an ML-DSA ξ make two keys that one leak compromises, so
    /// derive a separate seed for each.
    ///
    /// The checks run in this order: the role, refused as [`new`](Self::new) refuses it; the
    /// seed's length, which depends on the algorithm (32 bytes for each today), else
    /// [`InvalidKeyLength`](error::ErrorKind::InvalidKeyLength), as Go's `ErrInvalidSeedLen`; then
    /// the build, as `new` checks it.
    ///
    /// ```
    /// use nats_nkeys::{KeyPair, KeyPairType, SigningAlgorithm};
    /// use zeroize::Zeroizing;
    ///
    /// # fn main() -> Result<(), nats_nkeys::error::Error> {
    /// let seed = Zeroizing::new([7u8; 32]); // from a secure random source in real use
    /// let user = KeyPair::from_raw_seed(KeyPairType::User, SigningAlgorithm::Ed25519, &seed)?;
    /// assert!(user.seed()?.starts_with("SU"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_raw_seed<S: AsRef<[u8]> + ?Sized>(
        kp_type: KeyPairType,
        alg: SigningAlgorithm,
        seed: &S,
    ) -> Result<KeyPair> {
        check_signing_role(&kp_type, alg)?;
        let seed = raw_seed(seed.as_ref())?;
        match alg {
            SigningAlgorithm::Ed25519 => {
                ed25519::KeyPair::from_raw_seed(kp_type, seed).map(KeyPair::Ed25519)
            }
            SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
                #[cfg(feature = "pq")]
                {
                    mldsa::KeyPair::from_raw_seed(kp_type, alg, seed).map(KeyPair::MlDsa)
                }
                #[cfg(not(feature = "pq"))]
                {
                    Err(signing_algorithm_not_built(alg))
                }
            }
        }
    }

    /// Generates a user key pair of the given algorithm, whose seed starts `SU` and public key
    /// `U`. Go nkeys main's `CreateUser(alg)`. Refuses and fails as [`new`](Self::new) does, which
    /// says how to choose the algorithm.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_user(alg: SigningAlgorithm) -> Result<KeyPair> {
        Self::new(KeyPairType::User, alg)
    }

    /// Generates an account key pair of the given algorithm, whose seed starts `SA` and public
    /// key `A`. Go nkeys main's `CreateAccount(alg)`. Refuses and fails as [`new`](Self::new) does,
    /// which says how to choose the algorithm.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_account(alg: SigningAlgorithm) -> Result<KeyPair> {
        Self::new(KeyPairType::Account, alg)
    }

    /// Generates an operator key pair of the given algorithm, whose seed starts `SO` and public
    /// key `O`. Go nkeys main's `CreateOperator(alg)`. Refuses and fails as [`new`](Self::new)
    /// does, which says how to choose the algorithm.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_operator(alg: SigningAlgorithm) -> Result<KeyPair> {
        Self::new(KeyPairType::Operator, alg)
    }

    /// Generates a cluster key pair of the given algorithm, whose seed starts `SC` and public key
    /// `C`. Go nkeys main's `CreateCluster(alg)`. Refuses and fails as [`new`](Self::new) does,
    /// which says how to choose the algorithm.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_cluster(alg: SigningAlgorithm) -> Result<KeyPair> {
        Self::new(KeyPairType::Cluster, alg)
    }

    /// Generates a server key pair of the given algorithm, whose seed starts `SN` and public key
    /// `N`. Go nkeys main's `CreateServer(alg)`. Refuses and fails as [`new`](Self::new) does,
    /// which says how to choose the algorithm.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_server(alg: SigningAlgorithm) -> Result<KeyPair> {
        Self::new(KeyPairType::Server, alg)
    }

    /// The algorithm of this key pair: Ed25519, or with `pq` one of the ML-DSA algorithms. Go
    /// nkeys' `Algorithm`. In every build, so a key's algorithm can be passed on, as in
    /// `KeyPair::new_user(account.algorithm())`.
    pub fn algorithm(&self) -> SigningAlgorithm {
        match self {
            KeyPair::Ed25519(_) => SigningAlgorithm::Ed25519,
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.algorithm(),
        }
    }

    /// The ID of this key pair's public key: the public key itself for Ed25519, and with `pq` the
    /// hash ID, such as `UPQ2…` (60 to 111 characters), for ML-DSA. Go nkeys' `ID`. In every
    /// build.
    pub fn id(&self) -> String {
        match self {
            KeyPair::Ed25519(kp) => kp.public_key(),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.id(),
        }
    }

    /// Builds a key pair from an encoded seed, such as `SUAM…`. Go nkeys' `FromSeed`.
    ///
    /// Whitespace around the seed is ignored, as Go's `FromSeed` ignores it (see "Keys" in the
    /// crate documentation); what is left must be the canonical encoding: exactly 58 characters,
    /// upper case, no padding and no whitespace inside. Refuses a curve seed (`SX…`) with
    /// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType): use `XKey::from_seed` under the
    /// `xkeys` feature.
    ///
    /// With the `pq` feature, which any crate in the build can turn on, it also takes an ML-DSA
    /// seed, such as `SUPQ2…` (61 characters), and
    /// refuses an X-Wing curve seed (`SXPQW…`) with
    /// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType).
    ///
    /// Without `pq`, a valid ML-DSA seed is refused with
    /// [`PostQuantumNotEnabled`](error::ErrorKind::PostQuantumNotEnabled), not as a malformed
    /// seed.
    pub fn from_seed(source: &str) -> Result<KeyPair> {
        let source = trim_key(source);
        #[cfg(feature = "pq")]
        if pqcodec::looks_like_pq_seed(source) {
            return pq::key_pair_from_pq_seed(source);
        }
        #[cfg(not(feature = "pq"))]
        if let Some(e) = post_quantum_refusal(source, PqTaker::SigningSeed) {
            return Err(e);
        }
        ed25519::KeyPair::from_seed(source).map(KeyPair::Ed25519)
    }

    /// Builds a public-only key pair from an encoded public key, such as `UAB3…`, which can
    /// verify signatures but not sign. Go nkeys' `FromPublicKey`.
    ///
    /// Whitespace around the key is ignored, as Go's `FromPublicKey` ignores it (see "Keys" in
    /// the crate documentation); what is left must be the canonical encoding. Refuses a curve key
    /// (`X…`) with
    /// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType), and an Ed25519 key that is
    /// small-order or not a curve point with [`VerifyError`](error::ErrorKind::VerifyError).
    /// Unlike Go's `FromPublicKey`, which refuses only the small-order ones, it refuses an
    /// Ed25519 key that is not a curve point; no signature verifies under such a key, in Go
    /// either.
    ///
    /// With the `pq` feature, which any crate in the build can turn on, it also takes a full ML-DSA
    /// public key, such as `UPQ2…`. It refuses
    /// a post-quantum ID, which names a key but cannot verify, and an X-Wing curve key with
    /// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType).
    ///
    /// Without `pq`, a valid full ML-DSA public key is refused with
    /// [`PostQuantumNotEnabled`](error::ErrorKind::PostQuantumNotEnabled), and a post-quantum ID
    /// or X-Wing key with `IncorrectKeyType` as above.
    pub fn from_public_key(source: &str) -> Result<KeyPair> {
        let source = trim_key(source);
        #[cfg(feature = "pq")]
        if pqcodec::looks_like_pq_public_key_or_id(source) {
            return pq::key_pair_from_pq_public_key(source);
        }
        #[cfg(not(feature = "pq"))]
        if let Some(e) = post_quantum_refusal(source, PqTaker::SigningPublicKey) {
            return Err(e);
        }
        ed25519::KeyPair::from_public_key(source).map(KeyPair::Ed25519)
    }

    /// The encoded public key, such as `UAB3…`; for an ML-DSA key, the full public key, such as
    /// `UPQ2…`, of 2,108 to 4,156 characters.
    pub fn public_key(&self) -> String {
        match self {
            KeyPair::Ed25519(kp) => kp.public_key(),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.public_key(),
        }
    }

    /// Signs `input`, returning the signature.
    ///
    /// Fails with [`SignatureError`](error::ErrorKind::SignatureError) if the key pair has no
    /// seed. An ML-DSA key pair signs with the empty context and the hedged variant, as Go
    /// nkeys' `Sign` does (see `mldsa::KeyPair::sign_with_context` for its refusals).
    pub fn sign(&self, input: &[u8]) -> Result<Vec<u8>> {
        match self {
            KeyPair::Ed25519(kp) => kp.sign(input),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.sign(input),
        }
    }

    /// Verifies that `sig` is a valid signature of `input` by this key pair's public key.
    ///
    /// Fails with [`InvalidSignatureLength`](error::ErrorKind::InvalidSignatureLength) if `sig`
    /// has the wrong length for the algorithm and [`VerifyError`](error::ErrorKind::VerifyError)
    /// if it does not verify.
    pub fn verify(&self, input: &[u8], sig: &[u8]) -> Result<()> {
        match self {
            KeyPair::Ed25519(kp) => kp.verify(input, sig),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.verify(input, sig),
        }
    }

    /// The encoded seed, such as `SUAM…`, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType) if the key pair has
    /// only a public key.
    pub fn seed(&self) -> Result<SecretString> {
        match self {
            KeyPair::Ed25519(kp) => kp.seed(),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.seed(),
        }
    }

    /// The role of this key pair.
    pub fn key_pair_type(&self) -> KeyPairType {
        match self {
            KeyPair::Ed25519(kp) => kp.key_pair_type(),
            #[cfg(feature = "pq")]
            KeyPair::MlDsa(kp) => kp.key_pair_type(),
        }
    }
}

/// The role check of the key pair's constructors, the first of their checks: a signing key pair
/// never has the curve role. Go's `checkValidAlgForPrefix` refuses a curve prefix with a signing
/// algorithm with `ErrInvalidAlgorithm`.
fn check_signing_role(kp_type: &KeyPairType, alg: SigningAlgorithm) -> Result<()> {
    if matches!(kp_type, KeyPairType::Curve) {
        Err(curve_role_refused(alg))
    } else {
        Ok(())
    }
}

/// The refusal of the curve role by a signing key pair's constructor.
pub(crate) fn curve_role_refused(alg: SigningAlgorithm) -> Error {
    err!(
        InvalidAlgorithm,
        "keys of the curve role cannot be {}; curve keys are XKeys: use XKey::new or \
         XKey::from_raw_seed with the xkeys feature",
        alg
    )
}

/// A raw seed of the length every algorithm's seed has today, borrowed, or the refusal of another
/// length: Go's `ErrInvalidSeedLen`.
pub(crate) fn raw_seed(seed: &[u8]) -> Result<&[u8; pqcodec::SEED_LEN]> {
    seed.try_into().map_err(|_| {
        err!(
            InvalidKeyLength,
            "expected a {}-byte seed, got {} bytes",
            pqcodec::SEED_LEN,
            seed.len()
        )
    })
}

/// The refusal of a signing algorithm this build cannot make: ML-DSA without `pq`.
#[cfg(not(feature = "pq"))]
fn signing_algorithm_not_built(alg: SigningAlgorithm) -> Error {
    err!(
        PostQuantumNotEnabled,
        "{} keys need the `pq` feature, which this build of nats-nkeys does not have",
        alg
    )
}

// ---------------------------------------------------------------------------------------------
// KeyPairType

impl fmt::Debug for KeyPairType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyPairType::Server => "Server",
            KeyPairType::Cluster => "Cluster",
            KeyPairType::Operator => "Operator",
            KeyPairType::Account => "Account",
            KeyPairType::User => "User",
            KeyPairType::Curve => "Curve",
        })
    }
}

impl FromStr for KeyPairType {
    type Err = Error;

    /// Parses a role name, ignoring ASCII case: `server`, `cluster`, `operator`, `account`,
    /// `user` or `curve`. Any other name is refused with
    /// [`InvalidPrefix`](error::ErrorKind::InvalidPrefix).
    fn from_str(s: &str) -> Result<Self> {
        const NAMES: [(&str, KeyPairType); 6] = [
            ("server", KeyPairType::Server),
            ("cluster", KeyPairType::Cluster),
            ("operator", KeyPairType::Operator),
            ("account", KeyPairType::Account),
            ("user", KeyPairType::User),
            ("curve", KeyPairType::Curve),
        ];
        NAMES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(s))
            .map(|(_, t)| t.clone())
            .ok_or_else(|| {
                err!(
                    InvalidPrefix,
                    "not a known key pair type; expected one of server, cluster, operator, \
                     account, user or curve"
                )
            })
    }
}

impl TryFrom<u8> for KeyPairType {
    type Error = Error;

    /// The role a public-key prefix byte names, such as `20 << 3` for a user. Any other byte
    /// is refused with [`InvalidPrefix`](error::ErrorKind::InvalidPrefix).
    fn try_from(prefix_byte: u8) -> Result<Self> {
        codec::role_of_prefix_byte(prefix_byte).ok_or_else(|| {
            err!(
                InvalidPrefix,
                "byte {:#04x} is not the prefix of a known key pair type",
                prefix_byte
            )
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Module-level decoding

/// Decodes an encoded public key of any role and algorithm, curve keys included, into its prefix
/// byte (such as `20 << 3` for a user), its [`Algorithm`] and its key bytes: Go nkeys main's
/// `FromPublicKey`, which returns the three in a public-only key pair. Most code wants
/// [`KeyPair::from_public_key`] instead.
///
/// Whitespace around the key is ignored, as Go's `FromPublicKey` ignores it (see "Keys" in the
/// crate documentation); what is left must be the canonical encoding of a full public key. The
/// key bytes are those of the algorithm, checked as Go checks them:
///
/// - Ed25519 (32 bytes): a small-order key is refused with
///   [`VerifyError`](error::ErrorKind::VerifyError), as Go refuses it, and so is a key that is
///   not a curve point, which Go takes (no signature verifies under such a key, in Go either).
/// - X25519 (32 bytes): any key, as in Go.
/// - ML-DSA-44, ML-DSA-65 and ML-DSA-87 (1,312, 1,952 and 2,592 bytes): the length, which is all
///   FIPS 204's `pkDecode`, and Go's `mldsa.NewPublicKey`, ask of a key.
/// - X-Wing with ML-DSA-44 (2,528 bytes): the length, then an ML-KEM-768 part that passes the
///   modulus check, as Go's `crypto/hpke` requires, else
///   [`VerifyError`](error::ErrorKind::VerifyError).
///
/// It decodes; it makes no key. So it takes a full public key of every algorithm in every build,
/// with or without the `pq`, `xkeys` and `xkeys-pq` features, as [`decode_seed`] takes every seed:
/// the checks above need none of them. Whether this build can use the key is what
/// [`KeyPair::from_public_key`], `XKey::from_public_key` and [`check_public_key`] answer.
///
/// A post-quantum ID, which names a key but cannot verify, is refused with
/// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType) (Go's `ErrKeyIDNotPublicKey`), and
/// so is a post-quantum seed or private key; a classical seed or private key is refused as a
/// malformed public key.
///
/// ```
/// use nats_nkeys::{Algorithm, KeyPair, SigningAlgorithm};
///
/// # fn main() -> Result<(), nats_nkeys::error::Error> {
/// let user = KeyPair::new_user(SigningAlgorithm::Ed25519)?;
/// let (prefix, alg, key) = nats_nkeys::from_public_key(&user.public_key())?;
/// assert_eq!((prefix, alg, key.len()), (20 << 3, Algorithm::Ed25519, 32));
/// # Ok(())
/// # }
/// ```
pub fn from_public_key(source: &str) -> Result<(u8, Algorithm, Vec<u8>)> {
    let source = trim_key(source);
    if pqcodec::looks_like_pq_public_key_or_id(source) {
        let decoded = checked_public_key(source)?;
        let role = decoded.role.as_ref().expect("a public key has a role");
        return Ok((
            codec::prefix_byte(role),
            decoded.alg,
            decoded.payload.to_vec(),
        ));
    }
    let (prefix, key) = classical_public_key(source)?;
    Ok((prefix, classical_algorithm(prefix), key.to_vec()))
}

/// Decodes an encoded seed of any role and algorithm, curve seeds included, into its role's
/// prefix byte (such as `20 << 3` for a user), its [`Algorithm`] and its seed bytes: Go nkeys
/// main's `DecodeSeed`. Most code wants [`KeyPair::from_seed`] or `XKey::from_seed` instead.
///
/// It decodes; it makes no key. So it takes a seed of every algorithm in every build, with or
/// without the `pq` and `xkeys-pq` features: an ML-DSA seed such as `SUPQ2…` (61 characters) as
/// well as an Ed25519 or X25519 one (58). Every seed is 32 bytes today; the type leaves room for
/// other lengths.
///
/// The seed bytes are returned in a plain `Vec`, which is **not** wiped when dropped: the caller
/// is responsible for them. Whitespace around the seed is ignored, as Go's `DecodeSeed` ignores
/// it; what is left must be the canonical encoding. Go refuses everything below too; the kinds
/// are the crate's:
///
/// - a role and an algorithm that do not go together (such as `SXPQ2…`):
///   [`InvalidAlgorithm`](error::ErrorKind::InvalidAlgorithm);
/// - an unknown role or parameter, or a reserved bit set in the fourth byte of a post-quantum
///   seed's header: [`InvalidPrefix`](error::ErrorKind::InvalidPrefix);
/// - a post-quantum public key, ID or private key:
///   [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType);
/// - any other length than 58, or 61 with `PQ` after the role letter:
///   [`InvalidKeyLength`](error::ErrorKind::InvalidKeyLength). A reserved bit set in the third
///   byte of a post-quantum header changes the `Q`, so such a 61-character string is refused
///   here;
/// - an encoding that is not canonical, or a checksum that does not match:
///   [`CodecFailure`](error::ErrorKind::CodecFailure),
///   [`ChecksumFailure`](error::ErrorKind::ChecksumFailure).
///
/// ```
/// use nats_nkeys::Algorithm;
///
/// # fn main() -> Result<(), nats_nkeys::error::Error> {
/// let go_v05_user_seed = "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2";
/// let (prefix, alg, seed) = nats_nkeys::decode_seed(go_v05_user_seed)?;
/// assert_eq!((prefix, alg), (20 << 3, Algorithm::MlDsa44));
/// assert_eq!(seed, (0x20..0x40).collect::<Vec<u8>>());
/// # Ok(())
/// # }
/// ```
pub fn decode_seed(source: &str) -> Result<(u8, Algorithm, Vec<u8>)> {
    let source = trim_key(source);
    // A string shaped like any post-quantum key goes to the post-quantum decoder, which gives a
    // corrupted one its own error and refuses another kind, as `from_public_key` refuses a seed.
    if pqcodec::looks_like_pq_seed(source) || pqcodec::looks_like_pq_public_key_or_id(source) {
        let decoded = pqcodec::decode_kind(source, pqcodec::KeyKind::Seed)?;
        let role = decoded.role.as_ref().expect("a seed has a role");
        return Ok((
            codec::prefix_byte(role),
            decoded.alg,
            decoded.payload.to_vec(),
        ));
    }
    decode_seed_bytes(source.as_bytes())
}

/// A full public key of any algorithm, decoded and its key material checked, in every build: Go
/// nkeys' `decodePublicKey`. Any other kind of key string is refused with
/// `pqcodec::wrong_kind`. The key material is checked as Go checks it, but for Ed25519, which
/// the crate's classical decoder checks (small-order keys and keys that are not curve points
/// refused); `pqcodec::pq_public_key_is_valid`, the post-quantum check, is compiled into every
/// build. The module-level `from_public_key`, `check_public_key`, `is_valid_public_key`,
/// `id_from_public_key` and the key-file parser all use it.
pub(crate) fn checked_public_key(source: &str) -> Result<pqcodec::DecodedKey> {
    let decoded = pqcodec::decode_kind(source, pqcodec::KeyKind::PublicKey)?;
    let valid = match decoded.alg {
        Algorithm::Ed25519 => decode_public_key_bytes(source.as_bytes()).is_ok(),
        Algorithm::X25519 => true,
        alg => pqcodec::pq_public_key_is_valid(alg, &decoded.payload),
    };
    if valid {
        Ok(decoded)
    } else {
        Err(invalid_key_material(decoded.alg))
    }
}

/// The algorithm of a classical key or seed of the role whose prefix byte is `prefix`: X25519 for
/// the curve role, Ed25519 for every other.
fn classical_algorithm(prefix: u8) -> Algorithm {
    if prefix == codec::PREFIX_BYTE_CURVE {
        Algorithm::X25519
    } else {
        Algorithm::Ed25519
    }
}

/// The refusal of a full public key of the right length whose key material does not parse: an
/// X-Wing key whose ML-KEM-768 part fails the modulus check, or an Ed25519 key.
fn invalid_key_material(alg: Algorithm) -> Error {
    match alg {
        Algorithm::XWingMlDsa44 => err!(
            VerifyError,
            "not a valid X-Wing public key: its ML-KEM-768 part fails the modulus check"
        ),
        _ => ed25519::invalid_ed25519_key(),
    }
}

/// A classical public key, without the trimming of [`from_public_key`]: the canonical string
/// only, as Go's `IsValidPublic*Key` take it. A string shaped like a post-quantum key is refused
/// as [`post_quantum_refusal`] refuses it for a check.
fn classical_public_key(source: &str) -> Result<(u8, [u8; 32])> {
    if let Some(e) = post_quantum_refusal(source, PqTaker::Check) {
        return Err(e);
    }
    decode_public_key_bytes(source.as_bytes())
}

/// The key string inside the whitespace around it, as the crate's constructors and decoders read
/// it: Go nkeys trims with `strings.TrimSpace` and `bytes.TrimSpace` in `FromSeed`,
/// `FromCurveSeed`, `FromPublicKey`, `DecodeSeed` and `Inspect`. Both trim the characters of
/// Go's `unicode.IsSpace`, the Unicode White_Space property, and so does `str::trim`, which
/// trims those of `char::is_whitespace` (the unit test `trims_go_s_white_space` holds the 25 of
/// them). Whitespace inside the key is left for the decoder to refuse.
pub(crate) fn trim_key(source: &str) -> &str {
    source.trim()
}

pub(crate) fn decode_public_key_bytes(source: &[u8]) -> Result<(u8, [u8; 32])> {
    let mut key = [0u8; 32];
    let role =
        codec::decode_public_key(source, &mut key).map_err(|e| public_key_error(e, source))?;
    if codec::is_ed25519_role(&role) {
        ed25519::parse_verifying_key(&key)?;
    }
    Ok((codec::prefix_byte(&role), key))
}

/// A classical (Ed25519 or X25519) seed through the codec core, as [`decode_seed`] returns it.
/// The decoding buffer is wiped; the seed is copied from it straight into the returned `Vec`.
pub(crate) fn decode_seed_bytes(source: &[u8]) -> Result<(u8, Algorithm, Vec<u8>)> {
    let mut raw = zeroize::Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
    let role = codec::decode_seed(source, &mut raw).map_err(|e| seed_error(e, source))?;
    let prefix = codec::prefix_byte(&role);
    Ok((prefix, classical_algorithm(prefix), raw[2..34].to_vec()))
}

// ---------------------------------------------------------------------------------------------
// Post-quantum key strings, recognized in every build

/// Whether `source` is a post-quantum nkey string in the format of Go nkeys v0.5: an ML-DSA or
/// X-Wing seed, full public key, ID or private key (`SUPQ2…`, `UPQ2…`, `XPQW…`, `PPQ2…` and the
/// like), canonical, with a matching CRC, a known header and the right length. The key material
/// is not checked. Whitespace around the string is ignored, as `KeyPair::from_seed` and the like
/// ignore it.
///
/// Available in every build, with or without the `pq` feature. A build without `pq` refuses such
/// strings in `KeyPair::from_seed` and the like with
/// [`PostQuantumNotEnabled`](error::ErrorKind::PostQuantumNotEnabled) (or `IncorrectKeyType`
/// where the kind is wrong), and this tells them apart from malformed input before trying.
///
/// ```
/// let go_v05_user_seed = "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2";
/// assert!(nats_nkeys::is_post_quantum_key(go_v05_user_seed));
/// assert!(!nats_nkeys::is_post_quantum_key(
///     "SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI"
/// ));
/// ```
pub fn is_post_quantum_key(source: &str) -> bool {
    let source = trim_key(source);
    (pqcodec::looks_like_pq_seed(source) || pqcodec::looks_like_pq_public_key_or_id(source))
        && pqcodec::decode(source.as_bytes()).is_ok_and(|d| d.alg.is_post_quantum())
}

/// The algorithm of a key string of any kind: a seed, a full public key, a post-quantum ID or a
/// private key, classical or post-quantum. Go nkeys v0.5.1's `Algorithm`, with `None` where it
/// gives `AlgUnknown`. Available in every build, with or without `pq`.
///
/// Only the encoding, the CRC and the header are checked, as Go checks them: canonical base32 of
/// at most 4,156 characters (nothing is trimmed), a matching CRC, a header the format defines,
/// and a role and algorithm that go together. A seed must have a seed's length; any other kind
/// of key may have a payload of any length. So a post-quantum public key one byte short still
/// gives its algorithm, where [`is_post_quantum_key`], which checks the length and ignores
/// whitespace around the key, refuses it, and so does `decode_key` (with `pq`). Code that must
/// reach Go's verdicts where Go calls `Algorithm`, such as jwt v2.9.0's binding checks, needs
/// this.
///
/// ```
/// use nats_nkeys::Algorithm;
///
/// let go_v05_user_seed = "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2";
/// assert_eq!(
///     nats_nkeys::algorithm(go_v05_user_seed),
///     Some(Algorithm::MlDsa44)
/// );
/// assert!(nats_nkeys::algorithm(go_v05_user_seed).is_some_and(|a| a.is_post_quantum()));
/// assert_eq!(nats_nkeys::algorithm(&format!(" {go_v05_user_seed}")), None);
/// ```
pub fn algorithm(source: &str) -> Option<Algorithm> {
    pqcodec::classify(source.as_bytes()).map(|(_, alg)| alg)
}

/// The prefix byte of a key string of any kind, Go nkeys v0.5.1's `Prefix`: the role's prefix
/// byte for a public key or ID (such as `20 << 3` for a user), `18 << 3` for a seed of any role
/// and `15 << 3` for a private key. `None` where Go gives `PrefixByteUnknown`. The checks are
/// [`algorithm`]'s. Available in every build, with or without `pq`.
pub fn prefix(source: &str) -> Option<u8> {
    pqcodec::classify(source.as_bytes()).map(|(prefix, _)| prefix)
}

/// What a function that refuses the post-quantum strings it cannot take was asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PqTaker {
    /// A signing key pair's seed: `KeyPair::from_seed` without `pq`.
    #[cfg_attr(feature = "pq", allow(dead_code))]
    SigningSeed,
    /// A signing key pair's public key: `KeyPair::from_public_key` without `pq`.
    #[cfg_attr(feature = "pq", allow(dead_code))]
    SigningPublicKey,
    /// A curve key's seed: `XKey::from_seed` without `xkeys-pq`.
    #[cfg_attr(any(not(feature = "xkeys"), feature = "xkeys-pq"), allow(dead_code))]
    CurveSeed,
    /// A curve key's public key: `XKey::from_public_key` without `xkeys-pq`.
    #[cfg_attr(any(not(feature = "xkeys"), feature = "xkeys-pq"), allow(dead_code))]
    CurvePublicKey,
    /// A classical public key: `classical_public_key`, for `check_public_key` and the
    /// `is_valid_public_*` functions (which take full post-quantum public keys under `pq` and
    /// reach here with one only without it), and for the module-level `from_public_key` (which
    /// takes them in every build and sends only other post-quantum strings, seeds, here).
    Check,
}

/// The refusal of a valid post-quantum key string by a function that cannot take it in this
/// build, so that the error names the reason (the missing feature or the wrong kind of key)
/// rather than a length; or `None` if `source` is not shaped like a post-quantum string, which
/// then goes to the classical decoder as before. A string shaped like one (its length and the
/// `PQ` after the role letter) that does not decode is refused with the post-quantum decoder's
/// own error, as a build with `pq` refuses it.
pub(crate) fn post_quantum_refusal(source: &str, taker: PqTaker) -> Option<Error> {
    let shaped = match taker {
        PqTaker::SigningSeed | PqTaker::CurveSeed => pqcodec::looks_like_pq_seed(source),
        PqTaker::SigningPublicKey | PqTaker::CurvePublicKey => {
            pqcodec::looks_like_pq_public_key_or_id(source)
        }
        PqTaker::Check => {
            pqcodec::looks_like_pq_seed(source) || pqcodec::looks_like_pq_public_key_or_id(source)
        }
    };
    if !shaped {
        return None;
    }
    let decoded = match pqcodec::decode(source.as_bytes()) {
        Ok(decoded) => decoded,
        Err(e) => return Some(e.to_error()),
    };
    let alg = decoded.alg.name();
    let kind = pqcodec::kind_noun(decoded.kind);
    // The role, as in "a post-quantum ml-dsa-44 user seed"; a private key has none.
    let role = decoded
        .role
        .as_ref()
        .map_or(String::new(), |r| format!("{} ", role_name(r)));
    let curve = decoded.alg.is_curve();
    let signing = matches!(taker, PqTaker::SigningSeed | PqTaker::SigningPublicKey);
    let curve_taker = matches!(taker, PqTaker::CurveSeed | PqTaker::CurvePublicKey);
    let want = match taker {
        PqTaker::SigningSeed | PqTaker::CurveSeed => pqcodec::KeyKind::Seed,
        _ => pqcodec::KeyKind::PublicKey,
    };
    Some(if decoded.kind != want {
        pqcodec::wrong_kind(want, &decoded)
    } else if signing && curve {
        err!(
            IncorrectKeyType,
            "an X-Wing curve {}: curve keys are XKeys, and X-Wing keys need the `xkeys-pq` \
             feature",
            kind
        )
    } else if curve_taker && !curve {
        err!(
            IncorrectKeyType,
            "a post-quantum {} {}{}, not a curve key; use KeyPair",
            alg,
            role,
            kind
        )
    } else if curve_taker {
        err!(
            PostQuantumNotEnabled,
            "an X-Wing curve {}; this build of nats-nkeys has no `xkeys-pq` feature",
            kind
        )
    } else {
        err!(
            PostQuantumNotEnabled,
            "a post-quantum {} {}{}; this build of nats-nkeys has no `pq` feature",
            alg,
            role,
            kind
        )
    })
}

// ---------------------------------------------------------------------------------------------
// Typed public-key checks, from Go nkeys

/// Checks that `source` is a valid encoded public key of the `expected` role.
///
/// A key that is valid but of another role is refused with
/// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType); otherwise the refusals are those
/// of [`from_public_key`]. The `is_valid_public_*` functions are this check as a `bool`.
///
/// With the `pq` feature, which any crate in the build can turn on, it also accepts a full
/// post-quantum public key whose key material
/// parses, as Go nkeys' `IsValidPublic*Key` do; a post-quantum ID is refused with
/// [`IncorrectKeyType`](error::ErrorKind::IncorrectKeyType).
///
/// Unlike Go's `IsValidPublic*Key`, which refuse only the small-order ones, it refuses an
/// Ed25519 key that is not a curve point, as the whole crate does; no signature verifies under
/// such a key, in Go either.
pub fn check_public_key(source: &str, expected: KeyPairType) -> Result<()> {
    #[cfg(feature = "pq")]
    if pqcodec::looks_like_pq_public_key_or_id(source) {
        let decoded = checked_public_key(source)?;
        let role = decoded.role().expect("a public key has a role");
        return if role == expected {
            Ok(())
        } else {
            Err(wrong_role(&expected, &role))
        };
    }
    let (prefix, _) = classical_public_key(source)?;
    if prefix == codec::prefix_byte(&expected) {
        Ok(())
    } else {
        let found = codec::role_of_prefix_byte(prefix).map_or("unknown", |r| role_name(&r));
        Err(err!(
            IncorrectKeyType,
            "wrong role: expected {}, got {}",
            role_name(&expected),
            found
        ))
    }
}

/// Whether `source` is a valid encoded public key of any role, curve keys included. Go
/// nkeys' `IsValidPublicKey`. With the `pq` feature, which any crate in the build can turn on,
/// full post-quantum public keys count; IDs do not.
///
/// Unlike Go's, it refuses an Ed25519 key that is not a curve point, as [`check_public_key`]
/// says.
pub fn is_valid_public_key(source: &str) -> bool {
    #[cfg(feature = "pq")]
    if pqcodec::looks_like_pq_public_key_or_id(source) {
        return checked_public_key(source).is_ok();
    }
    classical_public_key(source).is_ok()
}

/// Whether `source` is a valid encoded user public key. Go nkeys' `IsValidPublicUserKey`.
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), it
/// also accepts a full post-quantum public key of the role, 2,108 to 4,156 characters (see the
/// crate documentation, "What `pq` widens").
///
/// Unlike Go's, it refuses an Ed25519 key that is not a curve point, as [`check_public_key`]
/// says.
pub fn is_valid_public_user_key(source: &str) -> bool {
    check_public_key(source, KeyPairType::User).is_ok()
}

/// Whether `source` is a valid encoded account public key. Go nkeys'
/// `IsValidPublicAccountKey`.
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), it
/// also accepts a full post-quantum public key of the role, 2,108 to 4,156 characters (see the
/// crate documentation, "What `pq` widens").
///
/// Unlike Go's, it refuses an Ed25519 key that is not a curve point, as [`check_public_key`]
/// says.
pub fn is_valid_public_account_key(source: &str) -> bool {
    check_public_key(source, KeyPairType::Account).is_ok()
}

/// Whether `source` is a valid encoded server public key. Go nkeys' `IsValidPublicServerKey`.
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), it
/// also accepts a full post-quantum public key of the role, 2,108 to 4,156 characters (see the
/// crate documentation, "What `pq` widens").
///
/// Unlike Go's, it refuses an Ed25519 key that is not a curve point, as [`check_public_key`]
/// says.
pub fn is_valid_public_server_key(source: &str) -> bool {
    check_public_key(source, KeyPairType::Server).is_ok()
}

/// Whether `source` is a valid encoded cluster public key. Go nkeys'
/// `IsValidPublicClusterKey`.
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), it
/// also accepts a full post-quantum public key of the role, 2,108 to 4,156 characters (see the
/// crate documentation, "What `pq` widens").
///
/// Unlike Go's, it refuses an Ed25519 key that is not a curve point, as [`check_public_key`]
/// says.
pub fn is_valid_public_cluster_key(source: &str) -> bool {
    check_public_key(source, KeyPairType::Cluster).is_ok()
}

/// Whether `source` is a valid encoded operator public key. Go nkeys'
/// `IsValidPublicOperatorKey`.
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), it
/// also accepts a full post-quantum public key of the role, 2,108 to 4,156 characters (see the
/// crate documentation, "What `pq` widens").
///
/// Unlike Go's, it refuses an Ed25519 key that is not a curve point, as [`check_public_key`]
/// says.
pub fn is_valid_public_operator_key(source: &str) -> bool {
    check_public_key(source, KeyPairType::Operator).is_ok()
}

/// Whether `source` is a valid encoded curve (X25519) public key: exactly 56 characters and
/// 32 key bytes. Go nkeys' `IsValidPublicCurveKey`, which checks the length too from v0.5.1
/// (v0.4 took any payload length).
///
/// With the `pq` feature, which any crate in the build can turn on (Cargo unifies features), it
/// also accepts an X-Wing curve public key (`XPQW…`, 4,053 characters), even without `xkeys-pq`
/// (see the crate documentation, "What `pq` widens").
pub fn is_valid_public_curve_key(source: &str) -> bool {
    check_public_key(source, KeyPairType::Curve).is_ok()
}

// ---------------------------------------------------------------------------------------------
// Errors from the core

/// The error for a valid key of another role.
#[cfg(feature = "pq")]
pub(crate) fn wrong_role(expected: &KeyPairType, found: &KeyPairType) -> Error {
    err!(
        IncorrectKeyType,
        "wrong role: expected {}, got {}",
        role_name(expected),
        role_name(found)
    )
}

pub(crate) fn role_name(role: &KeyPairType) -> &'static str {
    match role {
        KeyPairType::Server => "server",
        KeyPairType::Cluster => "cluster",
        KeyPairType::Operator => "operator",
        KeyPairType::Account => "account",
        KeyPairType::User => "user",
        KeyPairType::Curve => "curve",
    }
}

/// How long a refused key string is, for its error message: its characters, and its bytes as
/// well where the two differ (the length checks count bytes; a key string is ASCII).
fn length_of(source: &[u8]) -> String {
    let chars = core::str::from_utf8(source).map_or(source.len(), |s| s.chars().count());
    if chars == source.len() {
        format!("{chars} characters")
    } else {
        format!("{chars} characters ({} bytes)", source.len())
    }
}

/// The error for a refused public key. Built from the core's reason and the input's length
/// alone, so it cannot echo the input.
pub(crate) fn public_key_error(e: CodecError, source: &[u8]) -> Error {
    match e {
        CodecError::Length => err!(
            InvalidKeyLength,
            "not the length of a public key, got {}; whitespace around a key is ignored, \
             whitespace inside it is not",
            length_of(source)
        ),
        CodecError::Encoding => err!(CodecFailure, "not a canonical nkey encoding"),
        CodecError::Checksum => err!(ChecksumFailure, "checksum mismatch"),
        CodecError::Prefix => err!(InvalidPrefix, "not a known nkey public key type"),
        CodecError::SmallOrder => ed25519::invalid_ed25519_key(),
        CodecError::CurveRole => err!(
            IncorrectKeyType,
            "expected an Ed25519 public key, got a curve key; use XKey::from_public_key with \
             the xkeys feature"
        ),
        CodecError::Ed25519Role => err!(
            IncorrectKeyType,
            "expected a curve public key, got an Ed25519 key; use KeyPair::from_public_key"
        ),
    }
}

/// The error for a refused seed. Built from the core's reason and the input's length alone,
/// so it cannot echo the seed.
pub(crate) fn seed_error(e: CodecError, source: &[u8]) -> Error {
    match e {
        CodecError::Length => err!(
            InvalidKeyLength,
            "not the length of a seed (58 characters, or 61 with `PQ` after the role letter), got \
             {}; whitespace around a key is ignored, whitespace inside it is not",
            length_of(source)
        ),
        CodecError::Encoding => err!(CodecFailure, "not a canonical nkey encoding"),
        CodecError::Checksum => err!(ChecksumFailure, "checksum mismatch"),
        CodecError::Prefix => err!(InvalidPrefix, "not a known nkey seed type"),
        CodecError::SmallOrder => ed25519::invalid_ed25519_key(),
        CodecError::CurveRole => err!(
            IncorrectKeyType,
            "expected an Ed25519 seed, got a curve seed; use XKey::from_seed with the xkeys \
             feature"
        ),
        CodecError::Ed25519Role => err!(
            IncorrectKeyType,
            "expected a curve seed, got an Ed25519 seed; use KeyPair::from_seed"
        ),
    }
}

impl fmt::Debug for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CodecError::Length => "Length",
            CodecError::Encoding => "Encoding",
            CodecError::Checksum => "Checksum",
            CodecError::Prefix => "Prefix",
            CodecError::SmallOrder => "SmallOrder",
            CodecError::CurveRole => "CurveRole",
            CodecError::Ed25519Role => "Ed25519Role",
        })
    }
}

#[cfg(test)]
mod tests {
    /// Go's `unicode.IsSpace`, which `strings.TrimSpace` and `bytes.TrimSpace` trim: every code
    /// point for which it is true, listed by a Go 1.27 program over the whole code space. It is
    /// the Unicode White_Space property, and so is `char::is_whitespace`.
    const GO_SPACE: [u32; 25] = [
        0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x0085, 0x00A0, 0x1680, 0x2000, 0x2001,
        0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029,
        0x202F, 0x205F, 0x3000,
    ];

    #[test]
    fn trims_go_s_white_space() {
        let rust: Vec<u32> = (0..=0x10FFFF)
            .filter_map(char::from_u32)
            .filter(|c| super::trim_key(&format!("{c}A{c}")) == "A")
            .map(u32::from)
            .collect();
        assert_eq!(rust, GO_SPACE);
        // Characters that look blank but are not White_Space, in Go or here: Mongolian vowel
        // separator, zero width space, word joiner, byte order mark.
        for c in ['\u{180E}', '\u{200B}', '\u{2060}', '\u{FEFF}'] {
            assert_eq!(super::trim_key(&format!("{c}A")), format!("{c}A"));
        }
    }
}
