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

//! Curve keys: X25519 key pairs with the `X` prefix, and the xkv1 sealed format; with the
//! `xkeys-pq` feature, X-Wing curve keys (`XPQW…`) and the xkv2 sealed format too.
//!
//! The xkv1 box is crypto_box's `SalsaBox` (X25519, XSalsa20 and Poly1305, NaCl's `crypto_box`),
//! byte-compatible with Go nkeys' `Seal` and `Open` for every peer it accepts: a sealed message
//! is `xkv1`, the 24-byte nonce, then the box. xkv2 is in `xkv2.rs`.

use core::fmt;
use core::ops::Mul;

use crypto_box::aead::Aead;
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use curve25519_dalek_4::montgomery::MontgomeryPoint;
use curve25519_dalek_4::scalar::{Scalar, clamp_integer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::codec::{self, KeyPairType};
use crate::error::{Error, ErrorKind};
use crate::pqcodec::CurveAlgorithm;
#[cfg(feature = "xkeys-pq")]
use crate::pqcodec::{self, Algorithm, KeyKind};
use crate::secret::{SecretString, secret_from_ascii};
#[cfg(feature = "xkeys-pq")]
use crate::xkv2::XWingKey;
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
/// unwiped copies on the stack
/// ([`docs/secrets.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/secrets.md) lists them).
/// `Debug` shows nothing of the key.
///
/// With the `xkeys-pq` feature it also holds an X-Wing curve key, whose seed starts `SXPQW` and
/// public key `XPQW`, and seals and opens in the xkv2 format of Go nkeys v0.5. The algorithm of
/// the key decides the format; a key seals only to, and opens only from, a key of its own
/// algorithm.
#[derive(Clone)]
pub struct XKey {
    inner: Inner,
}

#[derive(Clone)]
enum Inner {
    X25519 {
        public: PublicKey,
        seed: Option<Zeroizing<[u8; 32]>>,
    },
    #[cfg(feature = "xkeys-pq")]
    XWing(Box<XWingKey>),
}

impl fmt::Debug for XKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XKey")
    }
}

impl XKey {
    /// Generates a curve key pair of the given algorithm from the operating system's random
    /// number generator. Go nkeys main's `CreateCurveKeys(alg)` (v0.5.1's
    /// `CreatePairWithAlg(PrefixByteCurve, alg)`).
    ///
    /// The crate picks no algorithm for the caller, as Go nkeys main picks none. X25519 keys seal
    /// in the xkv1 format and X-Wing keys in xkv2, and a key seals only to, and opens only from, a
    /// key of its own algorithm, so pick the algorithm of the peers: [`CurveAlgorithm::X25519`] for
    /// every released NATS server and client, X-Wing only when every peer has an X-Wing key (Go
    /// nkeys v0.5.1 or later, or this crate with `xkeys-pq`). Neither runs in AWS-LC, whatever the
    /// features.
    ///
    /// The checks run in this order: the build, where X-Wing without the `xkeys-pq` feature (which
    /// any crate in the build can turn on) is refused with
    /// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled), naming the
    /// feature; then the random number generator, which fails with
    /// [`SignatureError`](crate::error::ErrorKind::SignatureError).
    ///
    /// Not available on wasm32-unknown-unknown, which has no random number generator; use
    /// [`from_raw_seed`](Self::from_raw_seed) there.
    ///
    /// ```
    /// use nats_nkeys::{CurveAlgorithm, XKey};
    ///
    /// # fn main() -> Result<(), nats_nkeys::error::Error> {
    /// let key = XKey::new(CurveAlgorithm::X25519)?;
    /// assert_eq!(key.algorithm(), CurveAlgorithm::X25519);
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn new(alg: CurveAlgorithm) -> Result<Self> {
        check_curve_algorithm_built(alg)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| {
            err!(
                SignatureError,
                "the operating system's random number generator failed"
            )
        })?;
        Self::from_raw_seed(alg, &seed)
    }

    /// Builds a curve key pair of the given algorithm from a raw seed: the X25519 secret key, or
    /// the X-Wing master seed. Go nkeys main's `FromRawSeed(PrefixByteCurve, alg, rawSeed)`.
    /// Available on every target.
    ///
    /// The seed is borrowed, so it stays the caller's to wipe: `&[u8]`, `&[u8; 32]`, `&Vec<u8>`
    /// and `&Zeroizing<[u8; 32]>` all go in as they are, without a copy. The crate copies it once,
    /// into the key, where it is wiped on drop. The seed is raw bytes: a `&str` is taken as its
    /// UTF-8 bytes, not decoded, so an encoded seed (`SX…`) goes to [`from_seed`](Self::from_seed)
    /// instead. The bytes must come from a cryptographically secure random source, and a raw seed
    /// belongs to one algorithm: derive a separate seed for each.
    ///
    /// The checks run in this order: the seed's length, which depends on the algorithm (32 bytes
    /// for each today), else [`InvalidKeyLength`](crate::error::ErrorKind::InvalidKeyLength), as
    /// Go's `ErrInvalidSeedLen`; then the build, as [`new`](Self::new) checks it.
    pub fn from_raw_seed<S: AsRef<[u8]> + ?Sized>(alg: CurveAlgorithm, seed: &S) -> Result<Self> {
        let raw = crate::raw_seed(seed.as_ref())?;
        match alg {
            CurveAlgorithm::X25519 => Ok(Self::from_checked_seed(wiped_copy(raw))),
            #[cfg(feature = "xkeys-pq")]
            CurveAlgorithm::XWingMlDsa44 => Ok(Self::from_xwing_master(wiped_copy(raw))),
            #[cfg(not(feature = "xkeys-pq"))]
            CurveAlgorithm::XWingMlDsa44 => Err(curve_algorithm_not_built(alg)),
        }
    }

    /// The algorithm of this key: X25519, or with `xkeys-pq` X-Wing with ML-DSA-44. Go nkeys'
    /// `Algorithm`. With `xkeys`, whatever the other features.
    pub fn algorithm(&self) -> CurveAlgorithm {
        match &self.inner {
            Inner::X25519 { .. } => CurveAlgorithm::X25519,
            #[cfg(feature = "xkeys-pq")]
            Inner::XWing(_) => CurveAlgorithm::XWingMlDsa44,
        }
    }

    /// The ID of the public key: the public key itself for X25519, and with `xkeys-pq` the hash
    /// ID, `XPQW…` (60 characters), for X-Wing. Go nkeys' `ID`. With `xkeys`, whatever the other
    /// features.
    pub fn id(&self) -> String {
        match &self.inner {
            Inner::X25519 { .. } => self.public_key(),
            #[cfg(feature = "xkeys-pq")]
            Inner::XWing(key) => key.id(),
        }
    }

    /// Builds a public-only curve key from an encoded curve public key, such as `XAB3…`, which
    /// can be the recipient of [`seal`](Self::seal) and the sender given to
    /// [`open`](Self::open), but cannot seal or open itself.
    ///
    /// Whitespace around the key is ignored, as Go nkeys' `FromPublicKey` ignores it; what is
    /// left must be the canonical encoding of an `X` key. Whitespace inside it is refused, though
    /// Go's xkv1 `Seal` and `Open`, which take the peer as a string, drop CR and LF anywhere in it
    /// (Go's `IsValidPublicCurveKey` refuses such a string, as this does). Refuses an Ed25519
    /// public key with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType).
    ///
    /// With `xkeys-pq` it also takes a full X-Wing curve public key (`XPQW…`, 4,053 characters),
    /// whose ML-KEM-768 part must pass the modulus check, else
    /// [`VerifyError`](crate::error::ErrorKind::VerifyError); a curve ID is refused with
    /// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType). Without `xkeys-pq`, an
    /// X-Wing key is refused with
    /// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled).
    pub fn from_public_key(source: &str) -> Result<Self> {
        let source = crate::trim_key(source);
        #[cfg(feature = "xkeys-pq")]
        if pqcodec::looks_like_pq_public_key_or_id(source) {
            let decoded = pqcodec::decode_kind(source, KeyKind::PublicKey)?;
            check_xwing(decoded.alg)?;
            let key = XWingKey::from_public_bytes(&decoded.payload)?;
            return Ok(XKey {
                inner: Inner::XWing(Box::new(key)),
            });
        }
        #[cfg(not(feature = "xkeys-pq"))]
        if let Some(e) = crate::post_quantum_refusal(source, crate::PqTaker::CurvePublicKey) {
            return Err(e);
        }
        let mut key = [0u8; 32];
        codec::decode_curve_public_key(source.as_bytes(), &mut key)
            .map_err(|e| crate::public_key_error(e, source.as_bytes()))?;
        Ok(XKey {
            inner: Inner::X25519 {
                public: PublicKey::from(key),
                seed: None,
            },
        })
    }

    /// Builds a curve key pair from an encoded curve seed, such as `SXAM…`.
    ///
    /// Whitespace around the seed is ignored, as Go nkeys' `FromCurveSeed` ignores it; what is
    /// left must be the canonical encoding. Refuses an Ed25519 seed (`SU…`, `SA…` and the
    /// like) with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType): use
    /// [`KeyPair::from_seed`](crate::KeyPair::from_seed) for those.
    ///
    /// With `xkeys-pq` it also takes an X-Wing curve seed (`SXPQW…`, 61 characters); without it,
    /// such a seed is refused with
    /// [`PostQuantumNotEnabled`](crate::error::ErrorKind::PostQuantumNotEnabled).
    pub fn from_seed(source: &str) -> Result<Self> {
        let source = crate::trim_key(source);
        #[cfg(feature = "xkeys-pq")]
        if pqcodec::looks_like_pq_seed(source) {
            let decoded = pqcodec::decode_kind(source, KeyKind::Seed)?;
            check_xwing(decoded.alg)?;
            let mut master = Zeroizing::new([0u8; 32]);
            master.copy_from_slice(&decoded.payload);
            return Ok(Self::from_xwing_master(master));
        }
        #[cfg(not(feature = "xkeys-pq"))]
        if let Some(e) = crate::post_quantum_refusal(source, crate::PqTaker::CurveSeed) {
            return Err(e);
        }
        let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
        codec::decode_curve_seed(source.as_bytes(), &mut raw)
            .map_err(|e| crate::seed_error(e, source.as_bytes()))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw[2..34]);
        Ok(Self::from_checked_seed(seed))
    }

    /// The encoded seed, such as `SXAM…`, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if the key
    /// has only a public key.
    pub fn seed(&self) -> Result<SecretString> {
        #[cfg(feature = "xkeys-pq")]
        if let Inner::XWing(key) = &self.inner {
            let master = key.master_seed().ok_or_else(no_seed)?;
            let encoded =
                pqcodec::encode_seed(&KeyPairType::Curve, Algorithm::XWingMlDsa44, master)
                    .expect("a 32-byte curve seed");
            return Ok(secret_from_ascii(&encoded));
        }
        let seed = self.secret_bytes()?;
        let mut raw = Zeroizing::new([0u8; codec::RAW_SEED_LEN]);
        let mut out = Zeroizing::new([0u8; codec::ENCODED_SEED_LEN]);
        codec::encode_seed(&KeyPairType::Curve, seed, &mut raw, &mut out);
        Ok(secret_from_ascii(&out[..]))
    }

    /// The encoded public key, such as `XAB3…`, or for an X-Wing key `XPQW…` (4,053
    /// characters).
    pub fn public_key(&self) -> String {
        match &self.inner {
            Inner::X25519 { public, .. } => {
                let mut out = [0u8; codec::ENCODED_PUBLIC_KEY_LEN];
                codec::encode_public_key(&KeyPairType::Curve, public.as_bytes(), &mut out);
                out.iter().map(|&b| char::from(b)).collect()
            }
            #[cfg(feature = "xkeys-pq")]
            Inner::XWing(key) => key.public_key(),
        }
    }

    /// The encoded private key, such as `PAB3…`: the prefix `P` and the 32-byte X25519 secret
    /// key, as Go nkeys' `PrivateKey` writes it, as a string wiped when dropped.
    ///
    /// Fails with [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if the key
    /// has only a public key.
    ///
    /// For an X-Wing key it is `PPQW…` and the 32-byte master seed, as Go writes it.
    pub fn private_key(&self) -> Result<SecretString> {
        #[cfg(feature = "xkeys-pq")]
        if let Inner::XWing(key) = &self.inner {
            let master = key.master_seed().ok_or_else(no_seed)?;
            let encoded = pqcodec::encode_private_key(Algorithm::XWingMlDsa44, master)
                .expect("a 32-byte curve seed");
            return Ok(secret_from_ascii(&encoded));
        }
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
    /// An xkv1 box authenticates the pair of keys, not the direction: both keys derive the same
    /// box key, so a message this key sealed to `sender` also opens here as if `sender` had
    /// sealed it, as in Go nkeys. An application that both sends and receives xkv1 with the same
    /// peer has to tell the directions apart itself, for example by message type. xkv2 does not
    /// have this property.
    ///
    /// Fails with [`SignatureError`](crate::error::ErrorKind::SignatureError) if this key has
    /// only a public key. Then, in Go nkeys v0.5.1's order, with
    /// [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if `input` is shorter than
    /// 4 bytes, too short to hold the version;
    /// [`InvalidPrefix`](crate::error::ErrorKind::InvalidPrefix) if it does not start with the
    /// version `xkv1`; and [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if it is
    /// shorter than 44 bytes, too short to hold the version, the nonce and the tag. Last, with
    /// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) for a sender of the other
    /// algorithm; [`InvalidPeerKey`](crate::error::ErrorKind::InvalidPeerKey) if `sender`'s
    /// X25519 shared secret with this key is all zeros, the check of RFC 7748 section 6.1,
    /// which every low-order point fails and no key made from a seed does; and
    /// [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if the box does not open (a
    /// wrong key, or a changed byte). Go nkeys v0.5.1 refuses a low-order sender too, through
    /// Go's `crypto/ecdh`, as libsodium does; v0.4.18 opens such a message.
    ///
    /// An X-Wing key opens xkv2 messages from an X-Wing sender. It fails, in Go nkeys v0.5.1's
    /// order, with [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if `input` is
    /// shorter than 4 bytes; [`InvalidPrefix`](crate::error::ErrorKind::InvalidPrefix) if it does
    /// not start with `xkv2`; [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if it
    /// is shorter than 3,560 bytes; then
    /// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) for a sender of the other
    /// algorithm; [`InvalidPayload`](crate::error::ErrorKind::InvalidPayload) if it does not
    /// open (a wrong key, a changed byte, or an X-Wing encapsulation whose X25519 part is
    /// low-order); and [`VerifyError`](crate::error::ErrorKind::VerifyError) if it opens but
    /// the sender's ML-DSA-44 signature does not verify.
    pub fn open(&self, input: &[u8], sender: &Self) -> Result<Vec<u8>> {
        #[cfg(feature = "xkeys-pq")]
        if let Inner::XWing(key) = &self.inner {
            return key.open(input, xwing_peer(sender, "sender"));
        }
        let seed = self.secret_bytes().map_err(|e| match e.kind() {
            ErrorKind::IncorrectKeyType => err!(
                SignatureError,
                "this curve key has only a public key and cannot open"
            ),
            _ => e,
        })?;
        // Go nkeys v0.5.1's order: long enough for the version, the version, then long enough
        // for the version, the nonce and the tag.
        let too_short = || {
            err!(
                InvalidPayload,
                "expected at least {} bytes, the version, the nonce and the tag, got {} bytes",
                XKV1.len() + NONCE_LENGTH + TAG_LENGTH,
                input.len()
            )
        };
        if input.len() < XKV1.len() {
            return Err(too_short());
        }
        let Some(rest) = input.strip_prefix(XKV1) else {
            return Err(err!(
                InvalidPrefix,
                "not a sealed message of a known version; expected xkv1"
            ));
        };
        if input.len() < XKV1.len() + NONCE_LENGTH + TAG_LENGTH {
            return Err(too_short());
        }
        let (nonce, sealed) = rest.split_at(NONCE_LENGTH);
        salsa_box(seed, x25519_peer(sender, "sender")?, "sender")?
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
    ///
    /// An X-Wing key seals in the xkv2 format to an X-Wing recipient, with 64 bytes of X-Wing
    /// encapsulation randomness and 32 of ML-DSA signing randomness from the random number
    /// generator, as Go's `Seal` does; see `seal_with_randomness` for its refusals.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn seal(&self, input: &[u8], recipient: &Self) -> Result<Vec<u8>> {
        #[cfg(feature = "xkeys-pq")]
        if let Inner::XWing(key) = &self.inner {
            let recipient = xwing_peer(recipient, "recipient");
            let mut randomness = Zeroizing::new([0u8; crate::xkv2::RANDOMNESS_LEN]);
            let mut signing = Zeroizing::new([0u8; 32]);
            crate::fill_random(&mut randomness[..])?;
            crate::fill_random(&mut signing[..])?;
            return key.seal(input, recipient, &randomness, Some(&signing));
        }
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
    /// v0.5.1 refuses it too, through Go's `crypto/ecdh`, as libsodium does; v0.4.18 seals to such a
    /// key.
    pub fn seal_with_nonce(
        &self,
        input: &[u8],
        recipient: &Self,
        nonce: [u8; NONCE_LENGTH],
    ) -> Result<Vec<u8>> {
        let seed = self.secret_bytes().map_err(|e| match e.kind() {
            ErrorKind::IncorrectKeyType => err!(
                SignatureError,
                "this curve key has only a public key and cannot seal"
            ),
            _ => e,
        })?;
        let sealed = salsa_box(seed, x25519_peer(recipient, "recipient")?, "recipient")?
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
            inner: Inner::X25519 {
                public,
                seed: Some(seed),
            },
        }
    }

    /// The X25519 seed, if this is an X25519 key pair with one.
    fn secret_bytes(&self) -> Result<&[u8; 32]> {
        match &self.inner {
            Inner::X25519 {
                seed: Some(seed), ..
            } => Ok(seed),
            Inner::X25519 { seed: None, .. } => Err(no_seed()),
            #[cfg(feature = "xkeys-pq")]
            Inner::XWing(_) => Err(err!(
                InvalidAlgorithm,
                "this is an X-Wing curve key, which seals in the xkv2 format; the operation is \
                 for X25519 keys"
            )),
        }
    }
}

#[cfg(feature = "xkeys-pq")]
#[cfg_attr(docsrs, doc(cfg(feature = "xkeys-pq")))]
impl XKey {
    /// Seals `input` for `recipient` in the xkv2 format with the given 64 bytes of X-Wing
    /// encapsulation randomness (32 for ML-KEM-768, then the ephemeral X25519 secret), and the
    /// deterministic variant of ML-DSA for the sender's signature. The same keys, input and
    /// randomness give the same bytes, as in the known-answer tests.
    ///
    /// The randomness must come from a cryptographically secure generator, stay secret and be
    /// used once: anyone who knows it can open the message. The 64 bytes are the ML-KEM-768
    /// coins and the ephemeral X25519 secret, so the encapsulation, and with it the key that
    /// seals the message, follow from them and the two public keys. Used twice, from the same
    /// sender to the same recipient, it repeats the AES-256-GCM key and nonce, which reveals the
    /// XOR of the plaintexts, and any other sender who used it for the same recipient can
    /// decrypt the message. The sender's ML-DSA-44 signature still stops forged plaintexts. Use
    /// [`seal`](Self::seal), which draws fresh randomness, unless it has to be fixed, as in
    /// tests or on wasm32-unknown-unknown.
    ///
    /// Fails with [`InvalidAlgorithm`](crate::error::ErrorKind::InvalidAlgorithm) if this key is
    /// an X25519 key (use [`seal_with_nonce`](Self::seal_with_nonce));
    /// [`SignatureError`](crate::error::ErrorKind::SignatureError) if it has only a public key,
    /// whatever the recipient, as Go's `Seal` refuses a public-only key first;
    /// [`IncorrectKeyType`](crate::error::ErrorKind::IncorrectKeyType) if `recipient` is not an
    /// X-Wing key; and [`InvalidPeerKey`](crate::error::ErrorKind::InvalidPeerKey) if the
    /// recipient's X25519 part gives an all-zero X25519 shared secret with the ephemeral key, as
    /// Go's `Seal` refuses it.
    pub fn seal_with_randomness(
        &self,
        input: &[u8],
        recipient: &Self,
        randomness: &[u8; 64],
    ) -> Result<Vec<u8>> {
        let Inner::XWing(key) = &self.inner else {
            return Err(err!(
                InvalidAlgorithm,
                "seal_with_randomness is for X-Wing keys; seal with an X25519 key with \
                 seal_with_nonce"
            ));
        };
        key.seal(input, xwing_peer(recipient, "recipient"), randomness, None)
    }

    fn from_xwing_master(master: Zeroizing<[u8; 32]>) -> Self {
        XKey {
            inner: Inner::XWing(Box::new(XWingKey::from_master(master))),
        }
    }
}

/// The X25519 public key of a peer of an X25519 key.
#[cfg_attr(not(feature = "xkeys-pq"), allow(unused_variables))]
fn x25519_peer<'a>(peer: &'a XKey, role: &str) -> Result<&'a PublicKey> {
    match &peer.inner {
        Inner::X25519 { public, .. } => Ok(public),
        #[cfg(feature = "xkeys-pq")]
        Inner::XWing(_) => Err(err!(
            IncorrectKeyType,
            "the {} is an X-Wing curve key; an X25519 key seals only to X25519 keys",
            role
        )),
    }
}

/// The X-Wing key of a peer of an X-Wing key.
#[cfg(feature = "xkeys-pq")]
fn xwing_peer<'a>(peer: &'a XKey, role: &str) -> Result<&'a XWingKey> {
    match &peer.inner {
        Inner::XWing(key) => Ok(key),
        Inner::X25519 { .. } => Err(err!(
            IncorrectKeyType,
            "the {} is an X25519 curve key; an X-Wing key seals only to X-Wing keys",
            role
        )),
    }
}

/// The build check of [`XKey::new`], before it draws a seed: X-Wing needs `xkeys-pq`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn check_curve_algorithm_built(alg: CurveAlgorithm) -> Result<()> {
    match alg {
        CurveAlgorithm::X25519 => Ok(()),
        #[cfg(feature = "xkeys-pq")]
        CurveAlgorithm::XWingMlDsa44 => Ok(()),
        #[cfg(not(feature = "xkeys-pq"))]
        CurveAlgorithm::XWingMlDsa44 => Err(curve_algorithm_not_built(alg)),
    }
}

/// The refusal of a curve-key algorithm this build cannot make: X-Wing without `xkeys-pq`.
#[cfg(not(feature = "xkeys-pq"))]
fn curve_algorithm_not_built(alg: CurveAlgorithm) -> Error {
    err!(
        PostQuantumNotEnabled,
        "{} curve keys need the `xkeys-pq` feature, which this build of nats-nkeys does not have",
        alg
    )
}

/// A copy of a raw seed in a buffer wiped when dropped.
fn wiped_copy(raw: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(raw);
    seed
}

/// The algorithm check of a decoded post-quantum string given to `XKey`: X-Wing only.
#[cfg(feature = "xkeys-pq")]
fn check_xwing(alg: Algorithm) -> Result<()> {
    if alg == Algorithm::XWingMlDsa44 {
        Ok(())
    } else {
        Err(err!(
            IncorrectKeyType,
            "expected a curve key, got a {} key; use KeyPair",
            alg
        ))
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
