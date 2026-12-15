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

//! X-Wing curve keys and the xkv2 sealed format of Go nkeys v0.5, under the `xkeys-pq` feature.
//!
//! A key is one 32-byte master seed, expanded with HKDF-SHA256 (salt `NATS nkeys XPQW seed v1`)
//! into an X-Wing (MLKEM768-X25519) decapsulation seed (info `X-Wing`) and an ML-DSA-44 seed
//! (info `ML-DSA-44`). Its public key is the X-Wing public key (1,216 bytes) followed by the
//! ML-DSA-44 public key (1,312 bytes), and its ID digest the SHA-256 of the public-key header
//! and that key.
//!
//! Seal is "sign in HPKE": HPKE base mode (RFC 9180) with the X-Wing KEM (0x647A), HKDF-SHA256
//! and AES-256-GCM, `info` = `NATS nkeys xkv2 hpke v1` || sender ID digest || recipient ID
//! digest; the sender signs the 32-byte export `NATS nkeys xkv2 auth v1` followed by the SHA-256
//! of the plaintext with its ML-DSA-44 key under the context `NATS nkeys xkv2 sender`, and the
//! AEAD seals the signature followed by the plaintext with `aad` = `xkv2` || enc. The output is
//! `xkv2` || enc (1,120 bytes) || the AEAD ciphertext, 3,560 bytes more than the plaintext.
//! This is Go's `sealV2` and `openV2` (`xkeys.go` of Go nkeys v0.5.1), step for step.
//!
//! As in Go, `seal` refuses a recipient whose X25519 part gives an all-zero X25519 shared secret
//! with the ephemeral key, and `open` refuses an encapsulation whose X25519 part does
//! (crypto/ecdh's check, which the X-Wing draft does not make).

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport, TryDecapsulate,
};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::KeyPairType;
use crate::error::Error;
use crate::mldsa;
use crate::pqcodec::{self, Algorithm, MLDSA44_PUBLIC_KEY_LEN, XWING_PUBLIC_KEY_LEN};
use crate::{Result, err};

/// The version prefix of an xkv2 sealed message.
pub(crate) const XKV2: &[u8] = b"xkv2";
const ENC_LEN: usize = 1120;
const SIGNATURE_LEN: usize = 2420;
const TAG_LEN: usize = 16;
/// The shortest sealed message: the version, the encapsulation, the signature and the tag.
pub(crate) const MIN_SEALED_LEN: usize = XKV2.len() + ENC_LEN + SIGNATURE_LEN + TAG_LEN;
/// The length of the X-Wing encapsulation randomness: 32 bytes for ML-KEM-768, then the
/// ephemeral X25519 secret.
pub(crate) const RANDOMNESS_LEN: usize = 64;

const SEED_SALT: &[u8] = b"NATS nkeys XPQW seed v1";
const SEED_INFO_KEM: &[u8] = b"X-Wing";
const SEED_INFO_SIG: &[u8] = b"ML-DSA-44";
const HPKE_INFO_LABEL: &[u8] = b"NATS nkeys xkv2 hpke v1";
const AUTH_EXPORT_LABEL: &[u8] = b"NATS nkeys xkv2 auth v1";
/// The ML-DSA context of the sender's signature. Go keeps it internal too.
const SENDER_CONTEXT: &[u8] = b"NATS nkeys xkv2 sender";

/// An X-Wing curve key, or the public half of one.
#[derive(Clone)]
pub(crate) struct XWingKey {
    /// The X-Wing public key followed by the ML-DSA-44 public key.
    public: Box<[u8]>,
    /// The SHA-256 ID digest of the public key.
    digest: [u8; 32],
    secret: Option<Secret>,
}

#[derive(Clone)]
struct Secret {
    master: Zeroizing<[u8; 32]>,
    /// x-wing wipes its seed on drop (its `zeroize` feature).
    kem: DecapsulationKeyRejectNonContrib,
    /// The ML-DSA-44 key that signs as the sender; it wipes itself on drop.
    signer: mldsa::KeyPair,
}

impl XWingKey {
    /// The key of a master seed.
    pub(crate) fn from_master(master: Zeroizing<[u8; 32]>) -> XWingKey {
        // The PRK of the master seed, and the HMAC state keyed with it, are as good as the key, as
        // in Go, which clears the PRK: the PRK bytes are wiped here, and the HMAC state on drop
        // (sha2's `zeroize` feature, which `xkeys-pq` turns on). `Hkdf::new` would drop the PRK
        // unwiped.
        let (mut prk_bytes, prk) = Hkdf::<Sha256>::extract(Some(SEED_SALT), &master[..]);
        prk_bytes.as_mut_slice().zeroize();
        let mut kem_seed = Zeroizing::new([0u8; 32]);
        let mut sig_seed = Zeroizing::new([0u8; 32]);
        prk.expand(SEED_INFO_KEM, &mut kem_seed[..])
            .expect("32 bytes is a valid HKDF-SHA256 length");
        prk.expand(SEED_INFO_SIG, &mut sig_seed[..])
            .expect("32 bytes is a valid HKDF-SHA256 length");
        let kem = DecapsulationKeyRejectNonContrib::from(*kem_seed);
        let signer = mldsa::KeyPair::xkv2_signer(&sig_seed);
        let mut public = Vec::with_capacity(XWING_PUBLIC_KEY_LEN + MLDSA44_PUBLIC_KEY_LEN);
        public.extend_from_slice(&kem.encapsulation_key().to_bytes());
        public.extend_from_slice(signer.public_key_bytes());
        let public = public.into_boxed_slice();
        XWingKey {
            digest: digest_of(&public),
            public,
            secret: Some(Secret {
                master,
                kem,
                signer,
            }),
        }
    }

    /// The public-only key of a raw public key whose length the codec has checked: its X-Wing
    /// part must parse, as Go's crypto/hpke requires.
    pub(crate) fn from_public_bytes(public: &[u8]) -> Result<XWingKey> {
        if !pqcodec::xwing_public_key_is_valid(&public[..XWING_PUBLIC_KEY_LEN]) {
            return Err(err!(
                VerifyError,
                "not a valid X-Wing public key: its ML-KEM-768 part fails the modulus check"
            ));
        }
        Ok(XWingKey {
            digest: digest_of(public),
            public: Box::from(public),
            secret: None,
        })
    }

    pub(crate) fn master_seed(&self) -> Option<&[u8; 32]> {
        self.secret.as_ref().map(|s| &*s.master)
    }

    pub(crate) fn public_key(&self) -> String {
        pqcodec::encode_public_key(&KeyPairType::Curve, Algorithm::XWingMlDsa44, &self.public)
            .expect("an X-Wing key holds a public key of the right length")
    }

    pub(crate) fn id(&self) -> String {
        pqcodec::id_of(&KeyPairType::Curve, Algorithm::XWingMlDsa44, &self.public)
    }

    /// Seals `input` for `recipient` with the given X-Wing encapsulation randomness and, for the
    /// sender's signature, the given ML-DSA randomness (`None`: the deterministic variant). A
    /// recipient the caller could not take (a key of the other algorithm) is refused after a
    /// public-only key, as Go's `Seal` refuses a public-only key before it reads the recipient.
    pub(crate) fn seal(
        &self,
        input: &[u8],
        recipient: Result<&XWingKey>,
        randomness: &[u8; RANDOMNESS_LEN],
        signing_randomness: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>> {
        let secret = self.secret.as_ref().ok_or_else(|| {
            err!(
                SignatureError,
                "this curve key has only a public key and cannot seal"
            )
        })?;
        let recipient = recipient?;
        seal_as(
            &self.digest,
            &secret.signer,
            input,
            recipient,
            randomness,
            signing_randomness,
        )
    }

    /// Opens a sealed message from `sender`. A sender the caller could not take (a key of the
    /// other algorithm) is refused after the framing checks, as Go's `Open` refuses its sender
    /// after them.
    pub(crate) fn open(&self, input: &[u8], sender: Result<&XWingKey>) -> Result<Vec<u8>> {
        let secret = self.secret.as_ref().ok_or_else(|| {
            err!(
                SignatureError,
                "this curve key has only a public key and cannot open"
            )
        })?;
        check_sealed_framing(input)?;
        let sender = sender?;
        let (aad, ct) = input.split_at(XKV2.len() + ENC_LEN);
        let enc = x_wing::Ciphertext::try_from(&aad[XKV2.len()..]).expect("1,120 bytes");
        let mut shared = secret.kem.try_decapsulate(&enc).map_err(|_| {
            err!(
                InvalidPayload,
                "the sealed message does not open: its X25519 encapsulation is low-order"
            )
        })?;
        let shared = take_shared(&mut shared);

        let info = hpke_info(&sender.digest, &self.digest);
        let ctx = KeySchedule::<32>::new(&XKV2_SUITE, &shared[..], &info);
        let mut inner = Zeroizing::new(ct.to_vec());
        ctx.cipher()
            .decrypt_in_place(&ctx.nonce(), aad, &mut *inner)
            .map_err(|_| {
                err!(
                    InvalidPayload,
                    "the sealed message does not open with these keys"
                )
            })?;
        if inner.len() < SIGNATURE_LEN {
            return Err(err!(
                InvalidPayload,
                "the sealed message holds no sender signature"
            ));
        }
        let (sig, pt) = inner.split_at(SIGNATURE_LEN);
        let auth = ctx.export(AUTH_EXPORT_LABEL);
        let signed = signed_message(&auth, pt);
        let verifier = mldsa::KeyPair::xkv2_verifier(&sender.public[XWING_PUBLIC_KEY_LEN..]);
        verifier
            .verify_with_context(&signed[..], sig, SENDER_CONTEXT)
            .map_err(|_| {
                err!(
                    VerifyError,
                    "the sealed message opens, but the sender's signature does not verify"
                )
            })?;
        Ok(pt.to_vec())
    }
}

/// Seals `input` to `recipient` as the sender whose ID digest is `sender_digest`, signed by
/// `signer`. An honest seal passes the sender's own digest and signer; the tests pass another
/// signer to build a message whose signature does not verify.
fn seal_as(
    sender_digest: &[u8; 32],
    signer: &mldsa::KeyPair,
    input: &[u8],
    recipient: &XWingKey,
    randomness: &[u8; RANDOMNESS_LEN],
    signing_randomness: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    let pk_x: [u8; 32] = recipient.public[XWING_PUBLIC_KEY_LEN - 32..XWING_PUBLIC_KEY_LEN]
        .try_into()
        .expect("32 bytes");
    let mut ek_x = Zeroizing::new([0u8; 32]);
    ek_x.copy_from_slice(&randomness[32..]);
    if !contributory(&ek_x, &pk_x) {
        return Err(err!(
            InvalidPeerKey,
            "the recipient key gives an all-zero X25519 shared secret"
        ));
    }
    let ek = EncapsulationKey::try_from(&recipient.public[..XWING_PUBLIC_KEY_LEN])
        .map_err(|_| err!(VerifyError, "not a valid X-Wing public key"))?;
    let mut eseed = Zeroizing::new((*randomness).into());
    let (enc, mut shared) = ek.encapsulate_deterministic(&eseed);
    eseed.as_mut_slice().zeroize();
    let shared = take_shared(&mut shared);

    let info = hpke_info(sender_digest, &recipient.digest);
    let ctx = KeySchedule::<32>::new(&XKV2_SUITE, &shared[..], &info);
    let auth = ctx.export(AUTH_EXPORT_LABEL);
    let signed = signed_message(&auth, input);
    let sig = match signing_randomness {
        Some(rnd) => signer.sign_with_randomness(&signed[..], SENDER_CONTEXT, rnd)?,
        None => signer.sign_with_randomness(&signed[..], SENDER_CONTEXT, &[0u8; 32])?,
    };

    let mut out = Vec::with_capacity(MIN_SEALED_LEN + input.len());
    out.extend_from_slice(XKV2);
    out.extend_from_slice(&enc);
    let mut inner = Zeroizing::new(Vec::with_capacity(sig.len() + input.len() + TAG_LEN));
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(input);
    ctx.cipher()
        .encrypt_in_place(&ctx.nonce(), &out, &mut *inner)
        .map_err(|_| err!(SignatureError, "the payload cannot be sealed"))?;
    out.extend_from_slice(&inner);
    Ok(out)
}

/// The checks of a sealed message's framing, in Go's order: long enough for the version, the
/// version, then long enough for everything but the plaintext.
pub(crate) fn check_sealed_framing(input: &[u8]) -> Result<()> {
    if input.len() < XKV2.len() {
        return Err(too_short(input.len()));
    }
    if &input[..XKV2.len()] != XKV2 {
        return Err(err!(
            InvalidPrefix,
            "not a sealed message of the key's version; expected xkv2"
        ));
    }
    if input.len() < MIN_SEALED_LEN {
        return Err(too_short(input.len()));
    }
    Ok(())
}

fn too_short(len: usize) -> Error {
    err!(
        InvalidPayload,
        "expected at least {} bytes, the version, the encapsulation, the signature and the tag, \
         got {} bytes",
        MIN_SEALED_LEN,
        len
    )
}

/// Whether X25519 of the ephemeral secret and the recipient's X25519 key is not all zero: the
/// check crypto/ecdh makes in Go's `Seal`. Computed as x25519-dalek computes it inside x-wing
/// (the clamped secret times the point), compared in constant time.
fn contributory(ek_x: &[u8; 32], pk_x: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    let mut shared = MontgomeryPoint(*pk_x).mul_clamped(*ek_x);
    let zero = bool::from(shared.0.ct_eq(&[0u8; 32]));
    shared.0.zeroize();
    !zero
}

/// The shared secret x-wing returned, copied into a buffer wiped on drop, and wiped where it was.
fn take_shared(shared: &mut x_wing::SharedKey) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.as_slice());
    shared.as_mut_slice().zeroize();
    out
}

fn digest_of(public: &[u8]) -> [u8; 32] {
    pqcodec::id_digest(&KeyPairType::Curve, Algorithm::XWingMlDsa44, public)
        .expect("X-Wing has a hash ID")
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

fn hpke_info(sender: &[u8; 32], recipient: &[u8; 32]) -> Vec<u8> {
    [HPKE_INFO_LABEL, sender, recipient].concat()
}

/// The message the sender signs: the auth export followed by the SHA-256 of the plaintext.
fn signed_message(auth: &[u8; 32], pt: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut m = Zeroizing::new([0u8; 64]);
    m[..32].copy_from_slice(auth);
    m[32..].copy_from_slice(&Sha256::digest(pt));
    m
}

// ---------------------------------------------------------------------------------------------
// HPKE (RFC 9180), base mode, single shot (the sequence number is 0, so the nonce is the base
// nonce), with HKDF-SHA256. xkv2 uses one suite: KEM 0x647A (MLKEM768-X25519), KDF 0x0001
// (HKDF-SHA256), AEAD 0x0002 (AES-256-GCM). The suite identifier and the AEAD key length are
// parameters so that the tests can run this same code on RFC 9180's test vectors, whose suites
// differ only in them.
//
// Why this is written here and not taken from an HPKE crate: xkv2 needs one suite, base mode and
// a single shot, and its primitives already come from RustCrypto crates (x-wing for the KEM,
// hkdf, aes-gcm). What remains is the key schedule below, about 80 lines of fixed derivations
// with no randomness and no branching of their own, so known-answer tests check it byte for
// byte: RFC 9180's vector A.1.1 (`key_schedule_matches_rfc9180_a_1_1`), Go's X-Wing HPKE vector
// (`x_wing_hpke_matches_go_s_draft_vector`) and Go nkeys' xkv2 messages
// (`go_two_party_decryptions` in tests/xkv2.rs). An HPKE crate (`hpke`, or `hpke-rs` and its
// backends) would add dependencies and another party to trust in place of those lines. The
// minimum Rust version is not the reason. Reconsider if xkv2 ever needs another mode or suite.

/// `suite_id` = "HPKE" || kem_id || kdf_id || aead_id.
type SuiteId = [u8; 10];

const XKV2_SUITE: SuiteId = *b"HPKE\x64\x7a\x00\x01\x00\x02";
const MODE_BASE: u8 = 0x00;

/// The key schedule's outputs for an AEAD key of `NK` bytes, wiped when dropped.
struct KeySchedule<const NK: usize> {
    suite: SuiteId,
    key: Zeroizing<[u8; NK]>,
    base_nonce: Zeroizing<[u8; 12]>,
    exporter_secret: Zeroizing<[u8; 32]>,
}

impl<const NK: usize> KeySchedule<NK> {
    /// `KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = "")`, RFC 9180 section
    /// 5.1.
    fn new(suite: &SuiteId, shared_secret: &[u8], info: &[u8]) -> KeySchedule<NK> {
        let psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(suite, b"", b"info_hash", info);
        let mut context = [0u8; 65];
        context[0] = MODE_BASE;
        context[1..33].copy_from_slice(&psk_id_hash[..]);
        context[33..].copy_from_slice(&info_hash[..]);
        let secret = labeled_extract(suite, shared_secret, b"secret", b"");
        let mut ks = KeySchedule {
            suite: *suite,
            key: Zeroizing::new([0u8; NK]),
            base_nonce: Zeroizing::new([0u8; 12]),
            exporter_secret: Zeroizing::new([0u8; 32]),
        };
        labeled_expand(suite, &secret, b"key", &context, &mut ks.key[..]);
        labeled_expand(
            suite,
            &secret,
            b"base_nonce",
            &context,
            &mut ks.base_nonce[..],
        );
        labeled_expand(
            suite,
            &secret,
            b"exp",
            &context,
            &mut ks.exporter_secret[..],
        );
        ks
    }

    /// `Export(exporter_context, 32)`, RFC 9180 section 5.3.
    fn export(&self, exporter_context: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        labeled_expand(
            &self.suite,
            &self.exporter_secret,
            b"sec",
            exporter_context,
            &mut out[..],
        );
        out
    }

    fn nonce(&self) -> aes_gcm::Nonce<aes_gcm::aead::consts::U12> {
        (*self.base_nonce).into()
    }
}

impl KeySchedule<32> {
    /// The AEAD, AES-256-GCM. Built from the key slice, so no unwiped copy of the key is made
    /// here; aes-gcm's `zeroize` feature wipes its round keys on drop.
    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key[..]).expect("a 32-byte key")
    }
}

/// `LabeledExtract(salt, label, ikm)`: HKDF-Extract(salt, "HPKE-v1" || suite_id || label ||
/// ikm). The output is wiped when dropped, and so are the PRK copy and the HMAC state left by the
/// extraction (sha2's `zeroize` feature).
fn labeled_extract(suite: &SuiteId, salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut extract = hkdf::HkdfExtract::<Sha256>::new(Some(salt));
    extract.input_ikm(b"HPKE-v1");
    extract.input_ikm(suite);
    extract.input_ikm(label);
    extract.input_ikm(ikm);
    let (mut prk, _) = extract.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

/// `LabeledExpand(prk, label, info, L)`: HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" ||
/// suite_id || label || info, L), into `out`, whose length is L.
fn labeled_expand(suite: &SuiteId, prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let len = u16::try_from(out.len()).expect("HPKE outputs here are short");
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a 32-byte PRK")
        .expand_multi_info(&[&len.to_be_bytes(), b"HPKE-v1", suite, label, info], out)
        .expect("HPKE outputs here are within HKDF-SHA256's limit");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The crate's own key schedule, export and base nonce against RFC 9180's test vector A.1.1:
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode. Its suite differs from
    /// xkv2's only in the identifier (0x0020, 0x0001, 0x0001) and the AEAD key length (16), which
    /// are parameters of the same code; the shared secret is the vector's. The AEAD step builds
    /// its own AES-128-GCM from the crate's key and seals at sequence 0 with the crate's
    /// `nonce()`; the crate's own `cipher()` is AES-256 only, and Go's xkv2 vector checks it.
    #[test]
    fn key_schedule_matches_rfc9180_a_1_1() {
        const A11_SUITE: SuiteId = *b"HPKE\x00\x20\x00\x01\x00\x01";
        let shared = unhex("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc");
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let ks = KeySchedule::<16>::new(&A11_SUITE, &shared, &info);
        assert_eq!(ks.key.to_vec(), unhex("4531685d41d65f03dc48f6b8302c05b0"));
        assert_eq!(ks.base_nonce.to_vec(), unhex("56d890e5accaaf011cff4b7d"));
        assert_eq!(
            ks.exporter_secret.to_vec(),
            unhex("45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8")
        );
        for (context, exported) in [
            (
                "",
                "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
            ),
            (
                "00",
                "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5",
            ),
            (
                "54657374436f6e74657874",
                "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931",
            ),
        ] {
            assert_eq!(
                ks.export(&unhex(context)).to_vec(),
                unhex(exported),
                "{context}"
            );
        }

        // Sequence number 0: the nonce is the base nonce, as in xkv2, which seals once per key
        // schedule.
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(&ks.key[..]).unwrap();
        let mut buffer = unhex("4265617574792069732074727574682c20747275746820626561757479");
        cipher
            .encrypt_in_place(&ks.nonce(), &unhex("436f756e742d30"), &mut buffer)
            .unwrap();
        assert_eq!(
            buffer,
            unhex(
                "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea\
                 87e13c512a"
            )
        );

        // xkv2's suite through the same code gives other outputs.
        let xkv2 = KeySchedule::<32>::new(&XKV2_SUITE, &shared[..], &info);
        assert_ne!(xkv2.base_nonce.to_vec(), ks.base_nonce.to_vec());
    }

    /// X-Wing in HPKE against an external vector: entry 4 of Go's
    /// `src/crypto/hpke/testdata/hpke-pq.json` (draft-ietf-hpke-pq; KEM 0x647A, X-Wing; KDF
    /// 0x0001; AEAD 0x0003), vendored as `tests/data/hpke-xwing-vector.json`. x-wing derives the
    /// recipient's public key from its seed, decapsulates the vector's encapsulation to its shared
    /// secret, and encapsulates the same bytes from the vector's randomness; the crate's own key
    /// schedule, with that suite's identifier and a 32-byte key, gives the vector's key, base
    /// nonce, exporter secret and all five exports. xkv2's suite differs only in the AEAD
    /// identifier (0x0002, AES-256-GCM).
    #[test]
    fn x_wing_hpke_matches_go_s_draft_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/hpke-xwing-vector.json")).unwrap();
        let hex = |field: &str| unhex(v[field].as_str().unwrap());
        assert_eq!(v["kem_id"], 0x647a);
        let suite: SuiteId = hex("suite_id").try_into().unwrap();
        assert_eq!(&suite[..8], &XKV2_SUITE[..8]);

        let sk: [u8; 32] = hex("skRm").try_into().unwrap();
        let dk = DecapsulationKeyRejectNonContrib::from(sk);
        assert_eq!(dk.encapsulation_key().to_bytes().to_vec(), hex("pkRm"));
        let enc = x_wing::Ciphertext::try_from(&hex("enc")[..]).unwrap();
        let mut shared = dk.try_decapsulate(&enc).unwrap();
        let shared = take_shared(&mut shared);
        assert_eq!(shared.to_vec(), hex("shared_secret"));
        let ek = EncapsulationKey::try_from(&hex("pkRm")[..]).unwrap();
        let ikm: [u8; RANDOMNESS_LEN] = hex("ikmE").try_into().unwrap();
        let (enc2, mut shared2) = ek.encapsulate_deterministic(&ikm.into());
        assert_eq!(enc2.to_vec(), hex("enc"));
        assert_eq!(take_shared(&mut shared2).to_vec(), hex("shared_secret"));

        let ks = KeySchedule::<32>::new(&suite, &shared[..], &hex("info"));
        assert_eq!(ks.key.to_vec(), hex("key"));
        assert_eq!(ks.base_nonce.to_vec(), hex("base_nonce"));
        assert_eq!(ks.exporter_secret.to_vec(), hex("exporter_secret"));
        let exports = v["exports"].as_array().unwrap();
        assert_eq!(exports.len(), 5);
        for e in exports {
            assert_eq!(e["L"], 32);
            let context = unhex(e["exporter_context"].as_str().unwrap());
            let want = unhex(e["exported_value"].as_str().unwrap());
            assert_eq!(ks.export(&context).to_vec(), want);
        }
    }

    /// The HMAC and SHA-256 state of the seed expansion and the key schedule is wiped on drop:
    /// `xkeys-pq` turns on sha2's `zeroize` feature, so SHA-256's core state and
    /// the block buffer around it implement `ZeroizeOnDrop`.
    #[test]
    fn hash_state_is_wiped_on_drop() {
        fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wipes_on_drop::<sha2::block_api::Sha256VarCore>();
        wipes_on_drop::<sha2::Sha256>();
    }

    /// A message whose AEAD is valid but whose signature is not the claimed sender's: HPKE base
    /// mode does not authenticate the sender, so only the inner signature tells.
    #[test]
    fn a_signature_by_another_key_is_refused() {
        let sender = XWingKey::from_master(Zeroizing::new([1; 32]));
        let recipient = XWingKey::from_master(Zeroizing::new([2; 32]));
        let forger = XWingKey::from_master(Zeroizing::new([3; 32]));
        let signer = &forger.secret.as_ref().unwrap().signer;
        let ct = seal_as(
            &sender.digest,
            signer,
            b"forged",
            &recipient,
            &[4; 64],
            None,
        )
        .unwrap();
        let e = recipient.open(&ct, Ok(&sender)).unwrap_err();
        assert_eq!(e.kind(), crate::error::ErrorKind::VerifyError);
        // The same message, honestly sealed, opens.
        let ct = sender
            .seal(b"forged", Ok(&recipient), &[4; 64], None)
            .unwrap();
        assert_eq!(recipient.open(&ct, Ok(&sender)).unwrap(), b"forged");
    }

    #[test]
    fn low_order_x25519_parts_are_not_contributory() {
        let ek = [0x42u8; 32];
        assert!(!contributory(&ek, &[0u8; 32]));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!contributory(&ek, &one));
        let mut nine = [0u8; 32];
        nine[0] = 9;
        assert!(contributory(&ek, &nine));
    }
}
