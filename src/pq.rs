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

//! The post-quantum API of the top level, under the `pq` feature: the signing contexts, the
//! key pair's algorithm-aware methods, and the module-level functions on key strings and IDs.

use crate::codec::KeyPairType;
use crate::error::Error;
use crate::pqcodec::{self, Algorithm, DecodedKey, KeyKind};
use crate::secret::{SecretString, secret_from_ascii};
use crate::{KeyPair, Result, ed25519, err, mldsa};

// ---------------------------------------------------------------------------------------------
// Signing contexts

/// The longest signing context FIPS 204 allows, in bytes. Go nkeys' `MaxContextLength`.
pub const MAX_CONTEXT_LENGTH: usize = 255;

/// The context a post-quantum client signs the server's `CONNECT` nonce under:
/// `NATS client auth nonce v1`. Go nkeys' `ContextClientAuthNonceV1`.
pub const CONTEXT_CLIENT_AUTH_NONCE_V1: &[u8] = b"NATS client auth nonce v1";

/// The context a post-quantum leaf node signs the hub's `CONNECT` nonce under:
/// `NATS leaf auth nonce v1`. Go nkeys' `ContextLeafAuthNonceV1`.
pub const CONTEXT_LEAF_AUTH_NONCE_V1: &[u8] = b"NATS leaf auth nonce v1";

/// The context of a trusted proxy's signature of the `CONNECT` nonce (`proxy_sig`):
/// `NATS proxy auth nonce v1`. Go nkeys' `ContextProxyAuthNonceV1`.
pub const CONTEXT_PROXY_AUTH_NONCE_V1: &[u8] = b"NATS proxy auth nonce v1";

/// The context of an ML-DSA signature of a NATS JWT v2: `NATS jwt v2`. Go nkeys'
/// `ContextJWTV2`.
pub const CONTEXT_JWT_V2: &[u8] = b"NATS jwt v2";

// ---------------------------------------------------------------------------------------------
// The key pair

impl KeyPair {
    /// Generates a key pair of the given role and algorithm from the operating system's random
    /// number generator. Go nkeys' `CreatePairWithAlg`.
    ///
    /// The algorithm is Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87. A role and algorithm that do
    /// not go together (the curve role with a signing algorithm, or a curve algorithm with a
    /// signing role) are refused with
    /// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm); the curve role with a
    /// curve algorithm, which only an `XKey` holds, with
    /// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType). (`KeyPair::new` refuses
    /// the curve role with `IncorrectKeyType`, since it takes no algorithm.) Fails with
    /// [`SignatureError`](crate::error::ErrorKind::SignatureError) if the random number generator
    /// fails.
    ///
    /// [`new`](Self::new) and the `new_user` family generate Ed25519 keys, as Go nkeys v0.5.0's
    /// `CreatePair` and `CreateUser` family do.
    ///
    /// Not available on wasm32-unknown-unknown; use [`from_raw_seed`](Self::from_raw_seed)
    /// there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new_with_algorithm(kp_type: KeyPairType, alg: Algorithm) -> Result<KeyPair> {
        check_signing_algorithm(&kp_type, alg)?;
        match alg {
            Algorithm::Ed25519 => ed25519::KeyPair::new(kp_type).map(KeyPair::Ed25519),
            _ => mldsa::KeyPair::new(kp_type, alg).map(KeyPair::MlDsa),
        }
    }

    /// Builds a key pair of the given role and algorithm from a 32-byte seed. Go nkeys'
    /// `FromRawSeedWithAlg`.
    ///
    /// The bytes must come from a cryptographically secure random source. Refuses a seed that
    /// is not 32 bytes with [`InvalidKeyLength`](crate::error::ErrorKind::InvalidKeyLength),
    /// and a role and algorithm as [`new_with_algorithm`](Self::new_with_algorithm) does.
    pub fn from_raw_seed(kp_type: KeyPairType, alg: Algorithm, seed: &[u8]) -> Result<KeyPair> {
        check_signing_algorithm(&kp_type, alg)?;
        match alg {
            Algorithm::Ed25519 => {
                let seed: [u8; 32] = seed.try_into().map_err(|_| {
                    err!(
                        InvalidKeyLength,
                        "expected a 32-byte seed, got {} bytes",
                        seed.len()
                    )
                })?;
                ed25519::KeyPair::new_from_raw(kp_type, seed).map(KeyPair::Ed25519)
            }
            _ => mldsa::KeyPair::from_raw_seed(kp_type, alg, seed).map(KeyPair::MlDsa),
        }
    }

    /// The algorithm of this key pair.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            KeyPair::Ed25519(_) => Algorithm::Ed25519,
            KeyPair::MlDsa(kp) => kp.algorithm(),
        }
    }

    /// The ID of this key pair's public key: the public key itself for Ed25519, and the hash ID,
    /// such as `UPQ2…` (60 to 111 characters), for ML-DSA. Go nkeys' `ID`.
    pub fn id(&self) -> String {
        match self {
            KeyPair::Ed25519(kp) => kp.public_key(),
            KeyPair::MlDsa(kp) => kp.id(),
        }
    }

    /// Signs `input` under a FIPS 204 context of up to 255 bytes, such as
    /// [`CONTEXT_CLIENT_AUTH_NONCE_V1`]. Go nkeys' `SignWithContext`.
    ///
    /// An empty context is [`sign`](Self::sign). Fails with
    /// [`InvalidContext`](crate::error::ErrorKind::InvalidContext) if `context` is longer than
    /// 255 bytes, and with
    /// [`ContextNotSupported`](crate::error::ErrorKind::ContextNotSupported) if it is not empty
    /// and the key is Ed25519, which has no contexts. ML-DSA signs with the hedged variant (see
    /// [`mldsa::KeyPair::sign_with_context`]).
    pub fn sign_with_context(&self, input: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        mldsa::check_context(context)?;
        match self {
            KeyPair::Ed25519(kp) => {
                check_ed25519_context(context)?;
                kp.sign(input)
            }
            KeyPair::MlDsa(kp) => kp.sign_with_context(input, context),
        }
    }

    /// Verifies `sig` over `input` under a FIPS 204 context of up to 255 bytes. Go nkeys'
    /// `VerifyWithContext`.
    ///
    /// An empty context is [`verify`](Self::verify). Refuses a context as
    /// [`sign_with_context`](Self::sign_with_context) does; otherwise fails as `verify` does.
    pub fn verify_with_context(&self, input: &[u8], sig: &[u8], context: &[u8]) -> Result<()> {
        mldsa::check_context(context)?;
        match self {
            KeyPair::Ed25519(kp) => {
                check_ed25519_context(context)?;
                kp.verify(input, sig)
            }
            KeyPair::MlDsa(kp) => kp.verify_with_context(input, sig, context),
        }
    }
}

fn check_ed25519_context(context: &[u8]) -> Result<()> {
    if context.is_empty() {
        Ok(())
    } else {
        Err(err!(
            ContextNotSupported,
            "Ed25519 has no signing contexts; sign with an empty context"
        ))
    }
}

/// The role and algorithm check of the key pair's constructors: they must go together, and the
/// algorithm must be a signing one.
fn check_signing_algorithm(kp_type: &KeyPairType, alg: Algorithm) -> Result<()> {
    if !alg.allows_role(kp_type) {
        return Err(err!(
            InvalidAlgorithm,
            "keys of the {} role cannot be {}",
            crate::role_name(kp_type),
            alg
        ));
    }
    if alg.is_curve() {
        return Err(curve_key_refused());
    }
    Ok(())
}

fn curve_key_refused() -> Error {
    err!(
        IncorrectKeyType,
        "expected a signing key, got a curve key; curve keys are XKeys"
    )
}

/// [`KeyPair::from_seed`] for a string of the length of a post-quantum seed.
pub(crate) fn key_pair_from_pq_seed(source: &str) -> Result<KeyPair> {
    let decoded = mldsa::decode_kind(source, KeyKind::Seed)?;
    if decoded.alg.is_curve() {
        return Err(curve_key_refused());
    }
    mldsa::KeyPair::from_seed(source).map(KeyPair::MlDsa)
}

/// [`KeyPair::from_public_key`] for a string of the length of a post-quantum public key or ID.
pub(crate) fn key_pair_from_pq_public_key(source: &str) -> Result<KeyPair> {
    let decoded = mldsa::decode_kind(source, KeyKind::PublicKey)?;
    if decoded.alg.is_curve() {
        return Err(curve_key_refused());
    }
    mldsa::KeyPair::from_public_key(source).map(KeyPair::MlDsa)
}

/// Fills `buf` from the operating system's random number generator.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        getrandom::fill(buf).map_err(|_| {
            err!(
                SignatureError,
                "the operating system's random number generator failed"
            )
        })
    }
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        let _ = buf;
        Err(err!(
            SignatureError,
            "wasm32-unknown-unknown has no random number generator; supply the randomness \
             (mldsa::KeyPair::sign_with_randomness, XKey::seal_with_randomness)"
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Key strings

/// Decodes a key string of any kind, role and algorithm: a seed, a full public key, a
/// post-quantum ID or a private key, classical or post-quantum. Go nkeys' `Inspect`, with the
/// payload that `DecodeWithAlg` and `DecodeSeedWithAlg` return.
///
/// Whitespace around the string is ignored, as `Inspect` ignores it (see "Keys" in the crate
/// documentation). What is left must be the canonical encoding (no whitespace inside, upper case
/// only, zero unused bits), with a matching CRC, a header the format defines, a role and algorithm that go together, and
/// a payload of the length its kind and algorithm need. The key material is not checked: use
/// [`KeyPair::from_public_key`], [`check_public_key`](crate::check_public_key) or
/// [`check_id`] for that.
///
/// Refusals: [`InvalidKeyLength`](crate::error::ErrorKind::InvalidKeyLength) for a string longer
/// than 4,156 characters once trimmed, or a payload of the wrong length,
/// [`CodecFailure`](crate::error::ErrorKind::CodecFailure) for a string that is not canonical
/// base32, [`ChecksumFailure`](crate::error::ErrorKind::ChecksumFailure),
/// [`InvalidPrefix`](crate::error::ErrorKind::InvalidPrefix) for an unknown or malformed header,
/// and [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm) for a role and algorithm
/// that do not go together.
pub fn decode_key(source: &str) -> Result<DecodedKey> {
    decode_canonical(crate::trim_key(source))
}

/// The algorithm of a key string of any kind: a seed, a full public key, a post-quantum ID or a
/// private key, classical or post-quantum. Go nkeys' `Algorithm`, with `None` where it gives
/// `AlgUnknown`.
///
/// Only the encoding, the CRC and the header are checked, as Go checks them: canonical base32 of
/// at most 4,156 characters (nothing is trimmed), a matching CRC, a header the format defines,
/// and a role and algorithm that go together. A seed must have a seed's length; any other kind
/// of key may have a payload of any length, so a truncated post-quantum public key still gives
/// its algorithm, where [`decode_key`] and [`is_post_quantum_key`](crate::is_post_quantum_key)
/// refuse it. [`has_post_quantum_header`](crate::has_post_quantum_header) asks whether the
/// algorithm is post-quantum in every build.
pub fn algorithm(source: &str) -> Option<Algorithm> {
    pqcodec::classify(source.as_bytes()).map(|(_, alg)| alg)
}

/// The prefix byte of a key string of any kind, Go nkeys' `Prefix`: the role's prefix byte for a
/// public key or ID (such as `20 << 3` for a user), `18 << 3` for a seed of any role and
/// `15 << 3` for a private key. `None` where Go gives `PrefixByteUnknown`. The checks are
/// [`algorithm`]'s.
pub fn prefix(source: &str) -> Option<u8> {
    pqcodec::classify(source.as_bytes()).map(|(prefix, _)| prefix)
}

/// [`decode_key`] without its trimming, for the checks: Go's `IsValid*ID`, `IDFromPublicKey` and
/// `MatchPublicKeyToID` trim nothing.
fn decode_canonical(source: &str) -> Result<DecodedKey> {
    pqcodec::decode(source.as_bytes()).map_err(|e| e.to_error())
}

/// Encodes a 32-byte seed of the given role and algorithm, such as `SUPQ2…`. Go nkeys'
/// `EncodeSeedWithAlg`. The string is wiped when dropped.
///
/// Refuses a role and algorithm that do not go together with
/// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm), and a seed that is not 32
/// bytes with [`InvalidKeyLength`](crate::error::ErrorKind::InvalidKeyLength).
pub fn encode_seed(role: KeyPairType, alg: Algorithm, seed: &[u8]) -> Result<SecretString> {
    let encoded = pqcodec::encode_seed(&role, alg, seed).map_err(|e| e.to_error())?;
    Ok(secret_from_ascii(&encoded))
}

/// Encodes a raw public key of the given role and algorithm, such as `UPQ2…`. Go nkeys'
/// `EncodeWithAlg`, with the payload length checked.
///
/// Refuses a role and algorithm that do not go together with
/// [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm), and a key of the wrong
/// length for the algorithm with [`InvalidKeyLength`](crate::error::ErrorKind::InvalidKeyLength).
/// The key material is not checked, so the string may be one that
/// [`KeyPair::from_public_key`] refuses, such as a small-order Ed25519 key.
pub fn encode_public_key(role: KeyPairType, alg: Algorithm, key: &[u8]) -> Result<String> {
    pqcodec::encode_public_key(&role, alg, key).map_err(|e| e.to_error())
}

/// Decodes a full public key of any algorithm and checks its key material as Go nkeys'
/// `FromPublicKey` does, and an Ed25519 key as the crate's own `from_public_key` does.
pub(crate) fn pq_public_key(source: &str) -> Result<DecodedKey> {
    let decoded = mldsa::decode_kind(source, KeyKind::PublicKey)?;
    let valid = match decoded.alg {
        Algorithm::Ed25519 => crate::decode_public_key_bytes(source.as_bytes()).is_ok(),
        Algorithm::X25519 => true,
        alg => pqcodec::pq_public_key_is_valid(alg, &decoded.payload),
    };
    if valid {
        Ok(decoded)
    } else {
        Err(invalid_key_material(decoded.alg))
    }
}

fn invalid_key_material(alg: Algorithm) -> Error {
    match alg {
        Algorithm::XWingMlDsa44 => err!(
            VerifyError,
            "not a valid X-Wing public key: its ML-KEM-768 part fails the modulus check"
        ),
        _ => ed25519::invalid_ed25519_key(),
    }
}

/// The ID of an encoded full public key: the key itself for Ed25519 and X25519, and the hash ID
/// for a post-quantum key. Go nkeys' `IDFromPublicKey`.
///
/// Refuses what [`check_public_key`](crate::check_public_key) refuses, a post-quantum ID with
/// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) among them. Like the rest of
/// the crate, and unlike Go, it refuses an Ed25519 key that is not a curve point.
pub fn id_from_public_key(public: &str) -> Result<String> {
    let decoded = pq_public_key(public)?;
    let role = decoded.role().expect("a public key has a role");
    Ok(pqcodec::id_of(&role, decoded.alg, &decoded.payload))
}

/// Checks that `public` is a valid full public key whose ID is `id`. Go nkeys'
/// `MatchPublicKeyToID`.
///
/// Refuses an invalid `public` as [`id_from_public_key`] does and an invalid `id` as
/// [`check_id`] does; two valid strings that do not match are refused with
/// [`KeyIdMismatch`](crate::error::ErrorKind::KeyIdMismatch).
pub fn match_public_key_to_id(public: &str, id: &str) -> Result<()> {
    let want = id_from_public_key(public)?;
    decode_id(id)?;
    if want == id {
        Ok(())
    } else {
        Err(err!(KeyIdMismatch, "the public key does not match the ID"))
    }
}

/// Decodes a key ID: a post-quantum hash ID, or an Ed25519 or X25519 public key, which is its own
/// ID. An Ed25519 key must pass the crate's checks of a public key.
fn decode_id(source: &str) -> Result<DecodedKey> {
    let decoded = decode_canonical(source)?;
    match (decoded.kind, decoded.alg) {
        (KeyKind::Id, _) => Ok(decoded),
        (KeyKind::PublicKey, Algorithm::Ed25519) => {
            crate::decode_public_key_bytes(source.as_bytes())?;
            Ok(decoded)
        }
        (KeyKind::PublicKey, Algorithm::X25519) => Ok(decoded),
        (kind, _) => Err(err!(
            IncorrectKeyType,
            "expected a key ID, got a {}",
            mldsa::kind_noun(kind)
        )),
    }
}

/// Checks that `source` is a valid key ID of the `expected` role: a post-quantum hash ID, or an
/// Ed25519 or X25519 public key, which is its own ID.
///
/// A full post-quantum public key is refused with
/// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType): derive its ID with
/// [`id_from_public_key`]. A valid ID of another role is refused the same way. The
/// `is_valid_*_id` functions are this check as a `bool`.
///
/// Stricter than Go's `IsValid*ID` in one place: an Ed25519 key that is not a curve point is
/// refused, as everywhere in the crate (Go refuses only the small-order ones).
pub fn check_id(source: &str, expected: KeyPairType) -> Result<()> {
    let decoded = decode_id(source)?;
    let role = decoded.role().expect("an ID has a role");
    if role == expected {
        Ok(())
    } else {
        Err(crate::wrong_role(&expected, &role))
    }
}

/// Whether `source` is a valid key ID of any role. Go nkeys' `IsValidID`, but stricter on
/// Ed25519 keys that are not curve points, as [`check_id`] says.
pub fn is_valid_id(source: &str) -> bool {
    decode_id(source).is_ok()
}

/// Whether `source` is a valid user ID. Go nkeys' `IsValidUserID`, stricter as
/// [`check_id`] says.
pub fn is_valid_user_id(source: &str) -> bool {
    check_id(source, KeyPairType::User).is_ok()
}

/// Whether `source` is a valid account ID. Go nkeys' `IsValidAccountID`, stricter as
/// [`check_id`] says.
pub fn is_valid_account_id(source: &str) -> bool {
    check_id(source, KeyPairType::Account).is_ok()
}

/// Whether `source` is a valid server ID. Go nkeys' `IsValidServerID`, stricter as
/// [`check_id`] says.
pub fn is_valid_server_id(source: &str) -> bool {
    check_id(source, KeyPairType::Server).is_ok()
}

/// Whether `source` is a valid cluster ID. Go nkeys' `IsValidClusterID`, stricter as
/// [`check_id`] says.
pub fn is_valid_cluster_id(source: &str) -> bool {
    check_id(source, KeyPairType::Cluster).is_ok()
}

/// Whether `source` is a valid operator ID. Go nkeys' `IsValidOperatorID`, stricter as
/// [`check_id`] says.
pub fn is_valid_operator_id(source: &str) -> bool {
    check_id(source, KeyPairType::Operator).is_ok()
}

/// Whether `source` is a valid curve ID. Go nkeys' `IsValidCurveID`, stricter as
/// [`check_id`] says.
pub fn is_valid_curve_id(source: &str) -> bool {
    check_id(source, KeyPairType::Curve).is_ok()
}
