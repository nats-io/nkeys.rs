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

//! Curve keys: X25519 key pairs with the `X` prefix, and the xkv1 sealed format.
//!
//! The box is crypto_box's `SalsaBox` (X25519, XSalsa20 and Poly1305, NaCl's `crypto_box`),
//! byte-compatible with Go nkeys' `Seal` and `Open` for every peer it accepts: a sealed message
//! is `xkv1`, the 24-byte nonce, then the box.

use core::fmt;
use core::ops::Mul;

use crypto_box::aead::Aead;
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use curve25519_dalek_4::montgomery::MontgomeryPoint;
use curve25519_dalek_4::scalar::{Scalar, clamp_integer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec::{self, KeyPairType};
use crate::error::Error;
use crate::secret::{SecretString, secret_from_ascii};
use crate::{Result, err};

/// The version prefix of a sealed message.
const XKV1: &[u8] = b"xkv1";
/// The length of a nonce.
const NONCE_LENGTH: usize = 24;
/// The length of the Poly1305 tag in a box.
const TAG_LENGTH: usize = 16;

/// A curve (X25519) key pair, or the public half of one, for sealing and opening payloads in
/// the xkv1 format that Go nkeys' `Seal` and `Open` write and read.
///
/// An `XKey` never holds an Ed25519 key: `from_seed` takes only an `SX` seed and
/// `from_public_key` only an `X` key. The key owns one copy of the seed, in a buffer wiped when
/// the key, or any clone of it, is dropped; moves, construction and each seal or open leave
/// unwiped copies on the stack (the README's section on secrets lists them). `Debug` shows
/// nothing of the key.
#[derive(Clone)]
pub struct XKey {
    public: PublicKey,
    seed: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for XKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XKey")
    }
}

impl XKey {
    /// Generates a curve key pair from the operating system's random number generator.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails.
    ///
    /// Not available on wasm32-unknown-unknown, which has no random number generator; use
    /// [`new_from_raw`](Self::new_from_raw) there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        if let Err(e) = getrandom::fill(&mut *seed) {
            panic!("nkeys: cannot generate a curve key: {e}");
        }
        Self::from_checked_seed(seed)
    }

    /// Builds a curve key pair from 32 bytes used as the X25519 secret key.
    ///
    /// The bytes must come from a cryptographically secure random source.
    pub fn new_from_raw(random_bytes: [u8; 32]) -> Self {
        Self::from_checked_seed(Zeroizing::new(random_bytes))
    }

    /// Builds a public-only curve key from an encoded curve public key, such as `XAB3…`, which
    /// can be the recipient of [`seal`](Self::seal) and the sender given to
    /// [`open`](Self::open), but cannot seal or open itself.
    ///
    /// Only the canonical encoding of an `X` key is accepted. Refuses an Ed25519 public key
    /// with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType).
    ///
    /// A valid X-Wing curve key (Go nkeys v0.5's `XPQW…`) is refused with
    /// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled), and any other
    /// post-quantum string with `IncorrectKeyType`, rather than as a malformed key.
    pub fn from_public_key(source: &str) -> Result<Self> {
        if let Some(e) = crate::post_quantum_refusal(source, crate::PqTaker::CurvePublicKey) {
            return Err(e);
        }
        let mut key = [0u8; 32];
        codec::decode_curve_public_key(source.as_bytes(), &mut key)
            .map_err(|e| crate::public_key_error(e, source.len()))?;
        Ok(XKey {
            public: PublicKey::from(key),
            seed: None,
        })
    }

    /// Builds a curve key pair from an encoded curve seed, such as `SXAM…`.
    ///
    /// Only the canonical encoding is accepted. Refuses an Ed25519 seed (`SU…`, `SA…` and the
    /// like) with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType): use
    /// [`KeyPair::from_seed`](crate::KeyPair::from_seed) for those.
    ///
    /// A valid X-Wing curve seed (`SXPQW…`) is refused with
    /// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled), and an ML-DSA
    /// seed with `IncorrectKeyType`.
    pub fn from_seed(source: &str) -> Result<Self> {
        if let Some(e) = crate::post_quantum_refusal(source, crate::PqTaker::CurveSeed) {
            return Err(e);
        }
        let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
        codec::decode_curve_seed(source.as_bytes(), &mut raw)
            .map_err(|e| crate::seed_error(e, source.len()))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw[2..34]);
        Ok(Self::from_checked_seed(seed))
    }

    /// The encoded seed, such as `SXAM…`, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if the key
    /// has only a public key.
    pub fn seed(&self) -> Result<SecretString> {
        let seed = self.secret_bytes()?;
        let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
        let mut out = Zeroizing::new([0u8; codec::ENCODED_SEED_LEN]);
        codec::encode_seed(&KeyPairType::Curve, seed, &mut raw, &mut out);
        Ok(secret_from_ascii(&out[..]))
    }

    /// The encoded public key, such as `XAB3…`.
    pub fn public_key(&self) -> String {
        let mut out = [0u8; codec::ENCODED_PUBLIC_KEY_LEN];
        codec::encode_public_key(&KeyPairType::Curve, self.public.as_bytes(), &mut out);
        out.iter().map(|&b| char::from(b)).collect()
    }

    /// The encoded private key, such as `PAB3…`: the prefix `P` and the 32-byte X25519 secret
    /// key, as Go nkeys' `PrivateKey` writes it, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if the key
    /// has only a public key.
    pub fn private_key(&self) -> Result<SecretString> {
        let seed = self.secret_bytes()?;
        let mut raw = Zeroizing::new([0u8; codec::RAW_PUBLIC_KEY_LEN]);
        let mut out = Zeroizing::new([0u8; codec::ENCODED_PUBLIC_KEY_LEN]);
        codec::encode_private_key(seed, &mut raw, &mut out);
        Ok(secret_from_ascii(&out[..]))
    }

    /// The role of this key: always [`KeyPairType::Curve`].
    pub fn key_pair_type(&self) -> KeyPairType {
        KeyPairType::Curve
    }

    /// Opens a sealed message from `sender`, returning the plaintext.
    ///
    /// Fails with [`SignatureError`](crate::error::ErrorKind::SignatureError) if this key has
    /// only a public key; [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if
    /// `input` is shorter than 44 bytes, too short to hold the version, the nonce and the tag,
    /// or the box does not open (a wrong key, or a changed byte);
    /// [`InvalidPrefix`](crate::error::ErrorKind::InvalidPrefix) if it does not start with the
    /// version `xkv1`; and [`InvalidPeerKey`](crate::error::ErrorKind::InvalidPeerKey) if
    /// `sender`'s X25519 shared secret with this key is all zeros, the check of RFC 7748
    /// section 6.1, which every low-order point fails and no key made from a seed does.
    /// Go nkeys v0.4.18 opens such a message; Go's `crypto/ecdh`, and libsodium, refuse the
    /// shared secret.
    pub fn open(&self, input: &[u8], sender: &Self) -> Result<Vec<u8>> {
        let seed = self.secret_bytes().map_err(|_| {
            err!(
                SignatureError,
                "this curve key has only a public key and cannot open"
            )
        })?;
        if input.len() <= XKV1.len() + NONCE_LENGTH {
            return Err(err!(
                InvalidPayload,
                "expected more than {} bytes, got {} bytes",
                XKV1.len() + NONCE_LENGTH,
                input.len()
            ));
        }
        let Some(rest) = input.strip_prefix(XKV1) else {
            return Err(err!(
                InvalidPrefix,
                "not a sealed message of a known version; expected xkv1"
            ));
        };
        if input.len() < XKV1.len() + NONCE_LENGTH + TAG_LENGTH {
            return Err(err!(
                InvalidPayload,
                "expected at least {} bytes, the version, the nonce and the tag, got {} bytes",
                XKV1.len() + NONCE_LENGTH + TAG_LENGTH,
                input.len()
            ));
        }
        let (nonce, sealed) = rest.split_at(NONCE_LENGTH);
        salsa_box(seed, &sender.public, "sender")?
            .decrypt(nonce.into(), sealed)
            .map_err(|_| {
                err!(
                    InvalidPayload,
                    "the sealed message does not open with these keys"
                )
            })
    }

    /// Seals `input` for `recipient`, with a nonce from the operating system's random number
    /// generator. The output is `xkv1`, the nonce and the box, as Go nkeys' `Seal` writes it.
    ///
    /// Fails with [`SignatureError`](crate::error::ErrorKind::SignatureError) if this key has
    /// only a public key or the random number generator fails, and with
    /// [`InvalidPeerKey`](crate::error::ErrorKind::InvalidPeerKey) as
    /// [`seal_with_nonce`](Self::seal_with_nonce) does.
    ///
    /// Not available on wasm32-unknown-unknown; use [`seal_with_nonce`](Self::seal_with_nonce)
    /// there.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn seal(&self, input: &[u8], recipient: &Self) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LENGTH];
        getrandom::fill(&mut nonce).map_err(|_| {
            err!(
                SignatureError,
                "the operating system's random number generator failed"
            )
        })?;
        self.seal_with_nonce(input, recipient, nonce)
    }

    /// Seals `input` for `recipient` with the given nonce. The output is `xkv1`, the nonce and
    /// the box.
    ///
    /// A nonce must never be used twice with the same pair of keys: doing so reveals the
    /// plaintexts. Use [`seal`](Self::seal), which draws a random one, unless the nonce has to be
    /// fixed, as in tests.
    ///
    /// Fails with [`SignatureError`](crate::error::ErrorKind::SignatureError) if this key has
    /// only a public key, and with [`InvalidPeerKey`](crate::error::ErrorKind::InvalidPeerKey)
    /// if `recipient`'s X25519 shared secret with this key is all zeros, the check of RFC 7748
    /// section 6.1, which every low-order point fails and no key made from a seed does. Go nkeys
    /// v0.4.18 seals to such a key; Go's `crypto/ecdh`, and libsodium, refuse the shared secret.
    pub fn seal_with_nonce(
        &self,
        input: &[u8],
        recipient: &Self,
        nonce: [u8; NONCE_LENGTH],
    ) -> Result<Vec<u8>> {
        let seed = self.secret_bytes().map_err(|_| {
            err!(
                SignatureError,
                "this curve key has only a public key and cannot seal"
            )
        })?;
        let sealed = salsa_box(seed, &recipient.public, "recipient")?
            .encrypt(&nonce.into(), input)
            .map_err(|_| err!(SignatureError, "the payload cannot be sealed"))?;
        let mut out = Vec::with_capacity(XKV1.len() + NONCE_LENGTH + TAG_LENGTH + input.len());
        out.extend_from_slice(XKV1);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// The key pair of a seed that passed the core's curve role check, or came from raw bytes.
    fn from_checked_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let public = box_secret(&seed).public_key();
        XKey {
            public,
            seed: Some(seed),
        }
    }

    fn secret_bytes(&self) -> Result<&[u8; 32]> {
        match &self.seed {
            Some(seed) => Ok(seed),
            None => Err(no_seed()),
        }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Default for XKey {
    /// A new random curve key pair, as [`XKey::new`].
    fn default() -> Self {
        Self::new()
    }
}

/// crypto_box's secret key for `seed`, built so that its X25519 is RFC 7748's, as Go's.
///
/// crypto_box 0.9.1's `SecretKey::from_bytes` reduces the clamped scalar modulo the group order.
/// For an honest peer, a point of the prime-order subgroup, that gives the same shared secret;
/// for any other peer (a point with a small-order component, or a point on the twist) it gives a
/// different one, so a box sealed to or opened from such a peer would not match Go's. RFC 7748
/// multiplies by the clamped integer itself. `Scalar::from_bits` keeps the clamped bits as they
/// are (it clears only bit 255, which clamping has already cleared), and crypto_box's Montgomery
/// ladder uses bits 254 to 0, so the box gets RFC 7748's X25519. The public key, the clamped
/// integer times the basepoint, is the same either way, since the basepoint has the group's
/// prime order. crypto_box fixed this after 0.9.1 (RustCrypto/nacl-compat#177, in 0.10.0
/// pre-releases); this function, and the `legacy_compatibility` feature of curve25519-dalek 4
/// that makes `Scalar::from_bits` public, can go when a stable crypto_box release has the fix.
fn box_secret(seed: &[u8; 32]) -> SecretKey {
    SecretKey::from(*box_scalar(seed))
}

/// The scalar of [`box_secret`]: the clamped seed, unreduced, wiped when dropped.
fn box_scalar(seed: &[u8; 32]) -> Zeroizing<Scalar> {
    // Deprecated because scalar-scalar arithmetic is undefined on an unreduced scalar; the only
    // use here is the Montgomery-ladder multiplication, which the deprecation note allows.
    #[allow(deprecated)]
    Zeroizing::new(Scalar::from_bits(clamp_integer(*seed)))
}

/// The box between `seed` and `peer`, after the check of RFC 7748 section 6.1: a peer whose
/// X25519 shared secret with the key is all zeros is refused with `InvalidPeerKey`. Every
/// low-order point, on the curve or its twist and in any encoding, gives that secret, and no
/// key made from a seed does. The secret is computed with the same scalar and ladder as
/// crypto_box's, so the check is on the value the box would use, and compared in constant time.
/// `peer_role` names the peer in the error message.
fn salsa_box(seed: &[u8; 32], peer: &PublicKey, peer_role: &str) -> Result<SalsaBox> {
    let scalar = box_scalar(seed);
    // `Mul::mul` on references, so the scalar is not copied out of its wiped buffer.
    let shared = Zeroizing::new(Mul::mul(&*scalar, &MontgomeryPoint(*peer.as_bytes())));
    if bool::from(shared.0.ct_eq(&[0u8; 32])) {
        return Err(err!(
            InvalidPeerKey,
            "the {} key gives an all-zero X25519 shared secret with this key",
            peer_role
        ));
    }
    Ok(SalsaBox::new(peer, &SecretKey::from(*scalar)))
}

fn no_seed() -> Error {
    err!(IncorrectKeyType, "this curve key has no seed")
}
