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

//! Curve keys and the xkv1 box: agreement with Go nkeys, the API, and every refusal.

#![cfg(feature = "xkeys")]

use nats_nkeys::error::{Error, ErrorKind};
use nats_nkeys::{
    Algorithm, CurveAlgorithm, KeyPair, KeyPairType, SigningAlgorithm, XKey, decode_seed,
    from_public_key,
};

/// Curve key pairs from Go nkeys (main, commit 01d28ce of nats-io/nkeys):
/// `FromCurveSeed(EncodeSeed(PrefixByteCurve, raw))`, then `Seed()`, `PublicKey()` and
/// `PrivateKey()`. Raw seed byte `j` of key `i` is `(97 j + 53 i + 11) mod 256`.
struct GoKey {
    raw: &'static str,
    seed: &'static str,
    public_key: &'static str,
    private_key: &'static str,
}

const GO_KEYS: [GoKey; 4] = [
    // Key 0.
    GoKey {
        raw: "0b6ccd2e8ff051b21374d53697f859ba1b7cdd3e9f0061c22384e546a70869ca",
        seed: "SXAAW3GNF2H7AUNSCN2NKNUX7BM3UG343U7J6ADBYIRYJZKGU4EGTSWYHI",
        public_key: "XBUEAKDBRULH2WMURKKQRNHEHZR2SNXI2BXYAF2R6GSHJZ75WZCV3YD5",
        private_key: "PAFWZTJOR7YFDMQTOTKTNF7YLG5BW7G5H2PQAYOCEOCOKRVHBBU4VZQT",
    },
    // Key 1.
    GoKey {
        raw: "40a10263c42586e748a90a6bcc2d8eef50b11273d43596f758b91a7bdc3d9eff",
        seed: "SXAEBIICMPCCLBXHJCUQU26MFWHO6UFRCJZ5INMW65MLSGT33Q6Z57ZS2M",
        public_key: "XD3NXII6ONHHSL3UBP3BYGLOGOO3HKYI5KKVBON546ONUYNDZY7S332V",
        private_key: "PBAKCATDYQSYNZ2IVEFGXTBNR3XVBMISOPKDLFXXLC4RU664HWPP6DH2",
    },
    // Key 3.
    GoKey {
        raw: "aa0b6ccd2e8ff051b21374d53697f859ba1b7cdd3e9f0061c22384e546a70869",
        seed: "SXAKUC3MZUXI74CRWIJXJVJWS74FTOQ3PTOT5HYAMHBCHBHFI2TQQ2NEPQ",
        public_key: "XDOHI3XYMQXPXCRM7LG6PNA7WJAELAIED3SIIBLHW5WQXAD5GPRFNWMP",
        private_key: "PCVAW3GNF2H7AUNSCN2NKNUX7BM3UG343U7J6ADBYIRYJZKGU4EGTGSV",
    },
    // Key 10.
    GoKey {
        raw: "1d7edf40a10263c42586e748a90a6bcc2d8eef50b11273d43596f758b91a7bdc",
        seed: "SXAB27W7ICQQEY6EEWDOOSFJBJV4YLMO55ILCETT2Q2ZN52YXENHXXAC5A",
        public_key: "XD5DGCLJ6X6URHBGWRCV4RBPCRMTBJW6M6NF4EZZZJHMJTLJRENTCDL4",
        private_key: "PAOX5X2AUEBGHRBFQ3TURKIKNPGC3DXPKCYRE46UGWLPOWFZDJ55YPGB",
    },
];

/// Messages sealed by Go nkeys: sender and recipient (indices into `GO_KEYS`), the message,
/// the output of `Seal` (a random nonce), and the nonce and output of `SealWithRand` reading
/// that fixed nonce.
struct GoSeal {
    sender: usize,
    recipient: usize,
    message: &'static str,
    sealed: &'static str,
    nonce: &'static str,
    sealed_with_nonce: &'static str,
}

const GO_SEALS: [GoSeal; 3] = [
    // The empty message: the version, the nonce and a bare 16-byte tag.
    GoSeal {
        sender: 0,
        recipient: 2,
        message: "",
        sealed: "786b76318f9ccbd001c61e085d18717e218539230272f42ea17571a6b0b05d376635a2b2b731e0de\
                 8816b897",
        nonce: "b2ee1cd1ff9c664ec4fa05f2b0803cc27137acb42c004d4c",
        sealed_with_nonce: "786b7631b2ee1cd1ff9c664ec4fa05f2b0803cc27137acb42c004d4cee465d98d1e1\
                            36a283ca2aacadfab223",
    },
    GoSeal {
        sender: 1,
        recipient: 3,
        message: "7e",
        sealed: "786b76314d33dccc2357b7de2d5bf549b0a7de551988dc9b98dcf5f32a859fee2357dd079c41dd3a\
                 9e16a29741",
        nonce: "bc1d7cff3ae40e71ac70ad627f14762127846a5a0c2f8dd4",
        sealed_with_nonce: "786b7631bc1d7cff3ae40e71ac70ad627f14762127846a5a0c2f8dd4e159524debe8\
                            e2eb4855a475169344ee76",
    },
    GoSeal {
        sender: 2,
        recipient: 0,
        message: "27d674ccc3de06c8156bd06986592684",
        sealed: "786b76313a532bad7870973bdde68b2b4573f2f385f1a3a1d9b4fc6d4cde934f20e587de40e1259b\
                 ad2e01a49d5e9903ff5feddaf89b20e2cfb6049a",
        nonce: "6caea1dc1fd5a149d4cb1635c4344db6547ceeafd0868050",
        sealed_with_nonce: "786b76316caea1dc1fd5a149d4cb1635c4344db6547ceeafd08680509aa0bd3f8ce1\
                            c01407edc614e856978a20527e1fa2cdd438e3829cd6cc8bffd6",
    },
];

/// Messages Go nkeys v0.4.18 sealed to X peers that are not keys made from a seed: a point on the
/// twist, a curve point with a small-order component, the all-zero key and a point of order 8.
/// Go's box uses RFC 7748 X25519, which multiplies by the clamped secret itself; a library that
/// reduces the clamped secret modulo the group order (crypto_box 0.9.1's `SecretKey::from_bytes`)
/// gets a different shared secret for every such peer but the low-order ones. Sender is an index
/// into `GO_KEYS`; `sealed` is Go's `Seal` (random nonce), `sealed_with_nonce` its `SealWithRand`
/// reading `nonce`. The two low-order peers give an all-zero shared secret, which the crate
/// refuses (RFC 7748 section 6.1), unlike Go nkeys v0.4.18; their records are kept as Go wrote
/// them.
struct GoPeerSeal {
    sender: usize,
    peer: &'static str,
    low_order: bool,
    message: &'static str,
    nonce: &'static str,
    sealed_with_nonce: &'static str,
    sealed: &'static str,
}

const GO_PEER_SEALS: [GoPeerSeal; 4] = [
    // A point on the twist of Curve25519.
    GoPeerSeal {
        sender: 3,
        peer: "XC7J2O54GN3CXOQL6WPEQDNFFSQSELXN7FWVFHOCQNJ6KJJADSNSYIJ5",
        low_order: false,
        message: "742fd1f6c6fdcdf69cb0cfdd3ef210107857",
        nonce: "0f6088c0525af03c28b0d680b61c1aa06da3aa635f48cd97",
        sealed_with_nonce: "786b76310f6088c0525af03c28b0d680b61c1aa06da3aa635f48cd978dc94f49745f\
                            8117d1d2556918c848077e1b1457e4ba119a9aa574e3717a6919ae6b",
        sealed: "786b76310f130a251404d826e9d5cbecdc7cc331430b910d356250526fee255c4f29bea91c2f5bae\
                 37e1bc7798290269b5159e25ef48a11783efc473c3b0",
    },
    // A point on the curve, outside the prime-order subgroup.
    GoPeerSeal {
        sender: 0,
        peer: "XATCDKVU6QFCQW2NKAKPMIURFKMRQT5CKANG7EQILDFBDCGD47T4AUHX",
        low_order: false,
        message: "8a64a9f9cb86fa6fd608e416b89b404de029b58eca51c9e95f0051a164d1b85f2475240bd4949e6d8af\
                  7eec1f591b44e2251f890c412",
        nonce: "c945bfe7c7c772d1cf395e93aa8aa9525b53e57e4ff0a87a",
        sealed_with_nonce: "786b7631c945bfe7c7c772d1cf395e93aa8aa9525b53e57e4ff0a87aa828a8dfe5b1\
                            f1c587e109c33bb1f2fdf16b3dcded2d9736362dc4f097927937f39a0d21e3bb5997d2c6\
                            2adc3cec3db5ed64fb2a0293438c5699899972703ae99e58c0bfbd6c",
        sealed: "786b763112960eedc2180155caada110c1e0700ab00a2475afb5e4f6897df298ef0b54c101dfce4e\
                 a05ee841cfb5aa7ef4098d05307fb3b3789fd1e132b36860d99c0eb31827d27c82a3e08d584a827a\
                 bdcc452aedb8d9471b19cb728dd5197edab8",
    },
    // The all-zero key: the shared secret is zero whatever the secret key.
    GoPeerSeal {
        sender: 0,
        peer: "XAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAPQN",
        low_order: true,
        message: "becad6b49a0463d4dca28cd4d46ab97ea32a8bc54511d300afaf68db7e",
        nonce: "e8a03b603983bbd69d4325d6271cd8435f55d48f9775aa93",
        sealed_with_nonce: "786b7631e8a03b603983bbd69d4325d6271cd8435f55d48f9775aa9327eff1290e53\
                            5190362547b8bc8c932c29bb5a5bfed026bcbcefc1092b8c0737da2fa955572deeda4920\
                            6a438b",
        sealed: "786b7631d207026c610f277a4e81b0110745e0be10d8c1dc00337010d642a6f703428c10d0a73254\
                 439571522fc2c4bf875d6817cccc25335040e797bfcb2689edd539b89cfb6b8b1c",
    },
    // A point of order 8.
    GoPeerSeal {
        sender: 2,
        peer: "XBPZZFN4UNIIYJFR2CYVLHED55NQIRC4YRMBZDUG3ARE5XOQT4IVPWKT",
        low_order: true,
        message: "a91988d97599db2038652bc0abcaf3615d9ffa77fd37a7d93af52ec9ffaf51d025a58dfe2bb27bfa659\
                  feb173c8a1c5d27072524f628caf69fd9d9e388057b116e2b3f54b596f76409ec6c0cebf35106eafc\
                  5363efbbafed0365e489f51d1b08",
        nonce: "24200678e7ec561681c21a1d3b571d11bb75981adf41417d",
        sealed_with_nonce: "786b763124200678e7ec561681c21a1d3b571d11bb75981adf41417d6d1266590829\
                            8fe76b60e612f64b96ac3fdf3a01b930282598a28b9c25d41e1d5f9848823709fbba6408\
                            74d7f7d339019f1f0465601597d5ad5835c30eee5d9fb4afc284fc824ec7cb535dac78ca\
                            fdde177914955dcfb8c3479f796ca0175b74e3fcc393919395b0392f69ddbd8bc641",
        sealed: "786b76316f2b537d030a71faa8e178b095e5653901f7fab79cbcf50a4424caeca8b3ae2e2301c981\
                 0d71cdb67b5d2b1412aaf1c799cad3bd80006a1153463355cffa34088ac6684df37e6099f54e674c\
                 1d43ffbbbf2916dabc911cf37614238d8340ed0ef3fd5977debc1eec50bac1080c9995fab4a269a1\
                 4399ca4610d167a0b94d22b12842a1c8005e09af",
    },
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn go_key(i: usize) -> XKey {
    XKey::from_seed(GO_KEYS[i].seed).unwrap()
}

fn go_public(i: usize) -> XKey {
    XKey::from_public_key(GO_KEYS[i].public_key).unwrap()
}

#[test]
fn key_strings_agree_with_go() {
    for k in &GO_KEYS {
        let raw: [u8; 32] = unhex(k.raw).try_into().unwrap();
        let from_raw = XKey::from_raw_seed(CurveAlgorithm::X25519, &raw).unwrap();
        let from_seed = XKey::from_seed(k.seed).unwrap();
        for x in [&from_raw, &from_seed] {
            assert_eq!(&*x.seed().unwrap(), k.seed);
            assert_eq!(x.public_key(), k.public_key);
            assert_eq!(&*x.private_key().unwrap(), k.private_key);
            assert_eq!(x.key_pair_type(), KeyPairType::Curve);
        }
        let public = XKey::from_public_key(k.public_key).unwrap();
        assert_eq!(public.public_key(), k.public_key);
        // The module-level decoders give the same bytes.
        assert_eq!(
            decode_seed(k.seed).unwrap(),
            (23 << 3, Algorithm::X25519, raw.to_vec())
        );
        let (prefix, alg, _) = from_public_key(k.public_key).unwrap();
        assert_eq!((prefix, alg), (23 << 3, Algorithm::X25519));
    }
}

#[test]
fn opens_what_go_seals() {
    for s in &GO_SEALS {
        let opened = go_key(s.recipient)
            .open(&unhex(s.sealed), &go_public(s.sender))
            .unwrap();
        assert_eq!(hex(&opened), s.message);
        let opened = go_key(s.recipient)
            .open(&unhex(s.sealed_with_nonce), &go_public(s.sender))
            .unwrap();
        assert_eq!(hex(&opened), s.message);
        // The sender's full key pair works as the sender too: only its public half is used.
        let opened = go_key(s.recipient)
            .open(&unhex(s.sealed), &go_key(s.sender))
            .unwrap();
        assert_eq!(hex(&opened), s.message);
    }
}

#[test]
fn seal_with_nonce_is_byte_identical_to_go() {
    for s in &GO_SEALS {
        let nonce: [u8; 24] = unhex(s.nonce).try_into().unwrap();
        let sealed = go_key(s.sender)
            .seal_with_nonce(&unhex(s.message), &go_public(s.recipient), nonce)
            .unwrap();
        assert_eq!(hex(&sealed), s.sealed_with_nonce);
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn seal_and_open_round_trip() {
    let alice = XKey::new(CurveAlgorithm::X25519).unwrap();
    let bob = XKey::new(CurveAlgorithm::X25519).unwrap();
    let bob_public = XKey::from_public_key(&bob.public_key()).unwrap();
    let alice_public = XKey::from_public_key(&alice.public_key()).unwrap();
    for len in [0usize, 1, 16, 1000, 4096] {
        let msg: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let sealed = alice.seal(&msg, &bob_public).unwrap();
        assert_eq!(&sealed[..4], b"xkv1");
        assert_eq!(sealed.len(), 4 + 24 + 16 + len);
        assert_eq!(bob.open(&sealed, &alice_public).unwrap(), msg);
        // Two seals of the same message use different nonces.
        assert_ne!(sealed, alice.seal(&msg, &bob_public).unwrap());
    }
    assert!(alice.seed().unwrap().starts_with("SX"));
    assert!(alice.public_key().starts_with('X'));
    assert!(alice.private_key().unwrap().starts_with('P'));
    assert_ne!(alice.public_key(), bob.public_key());
}

/// `XKey::new` and `XKey::from_raw_seed` with X25519 make X25519 keys, as Go nkeys main's
/// `CreateCurveKeys(AlgX25519)` and `FromRawSeed(PrefixByteCurve, AlgX25519, …)` do, with or
/// without `xkeys-pq`: 58- and 56-character strings, sealing xkv1. `algorithm()` and `id()` are
/// there with `xkeys` alone.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn x25519_constructors_make_x25519_keys() {
    let peer =
        XKey::from_public_key(&XKey::new(CurveAlgorithm::X25519).unwrap().public_key()).unwrap();
    let raw = zeroize::Zeroizing::new([5u8; 32]);
    for key in [
        XKey::new(CurveAlgorithm::X25519).unwrap(),
        XKey::from_raw_seed(CurveAlgorithm::X25519, &raw).unwrap(),
        XKey::from_raw_seed(CurveAlgorithm::X25519, &raw[..]).unwrap(),
        XKey::from_raw_seed(CurveAlgorithm::X25519, &raw.to_vec()).unwrap(),
    ] {
        let seed = key.seed().unwrap();
        assert!(seed.starts_with("SX") && seed.len() == 58);
        assert!(!nats_nkeys::is_post_quantum_key(&seed));
        let public = key.public_key();
        assert!(public.starts_with('X') && public.len() == 56);
        let private = key.private_key().unwrap();
        assert!(private.starts_with('P') && private.len() == 56);
        assert_eq!(&key.seal(b"m", &peer).unwrap()[..4], b"xkv1");
        assert_eq!(key.algorithm(), CurveAlgorithm::X25519);
        assert_eq!(key.id(), public);
    }
}

/// Boxes to and from X peers outside the prime-order subgroup match Go's byte for byte, but for
/// the low-order peers, which the crate refuses in both directions.
#[test]
fn boxes_with_peers_outside_the_subgroup_agree_with_go() {
    for s in &GO_PEER_SEALS {
        let sender = go_key(s.sender);
        let peer = XKey::from_public_key(s.peer).unwrap();
        let nonce: [u8; 24] = unhex(s.nonce).try_into().unwrap();
        if s.low_order {
            let sealed = sender.seal_with_nonce(&unhex(s.message), &peer, nonce);
            assert_eq!(sealed.unwrap_err().kind(), ErrorKind::InvalidPeerKey);
            for boxed in [s.sealed, s.sealed_with_nonce] {
                let opened = sender.open(&unhex(boxed), &peer);
                assert_eq!(opened.unwrap_err().kind(), ErrorKind::InvalidPeerKey);
            }
            continue;
        }
        let sealed = sender
            .seal_with_nonce(&unhex(s.message), &peer, nonce)
            .unwrap();
        assert_eq!(hex(&sealed), s.sealed_with_nonce, "{}", s.peer);
        // The box key is the same for both directions, so the sender opens what it sealed.
        for boxed in [s.sealed, s.sealed_with_nonce] {
            let opened = sender.open(&unhex(boxed), &peer).unwrap();
            assert_eq!(hex(&opened), s.message, "{}", s.peer);
        }
    }
}

/// The message of `err` must not contain `input`, nor any 8 consecutive characters of it.
fn assert_no_echo(err: &Error, input: &str) {
    let msg = format!("{err} {err:?}");
    let trimmed = input.trim();
    if trimmed.len() < 8 {
        return;
    }
    for i in 0..=trimmed.len() - 8 {
        if let Some(window) = trimmed.get(i..i + 8) {
            assert!(!msg.contains(window), "message echoes the input: {msg}");
        }
    }
}

#[track_caller]
fn refused<T: std::fmt::Debug>(r: Result<T, Error>, input: &str, kind: ErrorKind, says: &str) {
    let err = r.expect_err("expected a refusal");
    assert_eq!(err.kind(), kind, "{err}");
    assert!(
        err.to_string().contains(says),
        "{err:?} does not say {says:?}"
    );
    assert_no_echo(&err, input);
}

#[test]
fn from_seed_and_from_public_key_refuse_ed25519_keys() {
    let user_seed = "SUAJ2YNRTXX72WTAXKCEV5ES5QWMIRCJYVUXWMTJDFYDXLADDSXH6YALCA";
    let user_public = "UDLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRUVAL";
    refused(
        XKey::from_seed(user_seed),
        user_seed,
        ErrorKind::IncorrectKeyType,
        "expected a curve seed, got an Ed25519 seed; use KeyPair::from_seed",
    );
    refused(
        XKey::from_public_key(user_public),
        user_public,
        ErrorKind::IncorrectKeyType,
        "expected a curve public key, got an Ed25519 key; use KeyPair::from_public_key",
    );
    // An Ed25519 key is refused by its role before anything is checked about its bytes, so a
    // small-order key or one that is not a curve point gets IncorrectKeyType too.
    for ed25519_key in [
        "UAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABVBG",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "UABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHWN",
    ] {
        refused(
            XKey::from_public_key(ed25519_key),
            ed25519_key,
            ErrorKind::IncorrectKeyType,
            "expected a curve public key, got an Ed25519 key",
        );
        assert_eq!(
            from_public_key(ed25519_key).unwrap_err().kind(),
            ErrorKind::VerifyError
        );
    }
    // And the other way round, with the messages pointing here.
    refused(
        KeyPair::from_seed(GO_KEYS[0].seed),
        GO_KEYS[0].seed,
        ErrorKind::IncorrectKeyType,
        "use XKey::from_seed with the xkeys feature",
    );
    refused(
        KeyPair::from_public_key(GO_KEYS[0].public_key),
        GO_KEYS[0].public_key,
        ErrorKind::IncorrectKeyType,
        "use XKey::from_public_key with the xkeys feature",
    );
    refused(
        KeyPair::from_raw_seed(KeyPairType::Curve, SigningAlgorithm::Ed25519, &[1; 32]),
        "",
        ErrorKind::InvalidAlgorithm,
        "use XKey::new or XKey::from_raw_seed with the xkeys feature",
    );
}

/// Whitespace around a curve key or seed is ignored, as Go nkeys v0.5.1's `FromPublicKey` and
/// `FromCurveSeed` ignore it: the key is the one of the canonical string. Whitespace inside is
/// refused, even CR and LF, which Go's xkv1 `Seal` and `Open` drop from a peer string (Go's
/// `IsValidPublicCurveKey` refuses those, and so does the crate's check, which trims nothing).
#[test]
fn whitespace_around_a_curve_key_is_ignored() {
    let key = go_key(0);
    let public = key.public_key();
    let seed = key.seed().unwrap().to_string();
    for (before, after) in [
        ("", "\n"),
        ("", "\r\n"),
        ("\r", ""),
        (" ", "\t"),
        ("\u{a0}", "\u{3000}"),
    ] {
        let padded = format!("{before}{public}{after}");
        assert_eq!(XKey::from_public_key(&padded).unwrap().public_key(), public);
        assert!(!nats_nkeys::is_valid_public_curve_key(&padded));
        let padded = format!("{before}{seed}{after}");
        assert_eq!(&*XKey::from_seed(&padded).unwrap().seed().unwrap(), seed);
    }
    for inside in [
        format!("{}\r{}", &public[..28], &public[28..]),
        format!("{}\n{}", &public[..1], &public[1..]),
        format!("{} {}", &public[..55], &public[55..]),
    ] {
        assert!(XKey::from_public_key(&inside).is_err(), "{inside:?}");
    }
    assert!(XKey::from_seed(&format!("{}\n{}", &seed[..2], &seed[2..])).is_err());
}

/// A malformed peer key never reaches `seal`, `seal_with_nonce` or `open`: the peer is an
/// `XKey`, and the only way to make one from a string refuses every malformed key with an error.
/// None panics.
#[test]
fn malformed_peer_keys_are_refused_when_parsed() {
    let public = GO_KEYS[1].public_key;
    let seed = GO_KEYS[1].seed;
    let mut peers: Vec<String> = Vec::new();
    // Every wrong length, from the empty string to 100 characters, made from a valid key.
    for len in [0usize, 1, 8, 32, 35, 55, 57, 58, 60, 64, 100] {
        let s: String = public.chars().cycle().take(len).collect();
        peers.push(s);
    }
    // A curve seed passed as a peer.
    peers.push(seed.to_owned());
    // A public key with characters appended, and with CR or LF anywhere inside it (whitespace
    // around it is ignored: see whitespace_around_a_curve_key_is_ignored).
    for tail in ["A", "AA", "AAA", "AAAAAA", "="] {
        peers.push(format!("{public}{tail}"));
    }
    for (i, c) in [(1, '\n'), (20, '\r'), (55, '\n'), (28, '=')] {
        let mut v: Vec<char> = public.chars().collect();
        v[i] = c;
        peers.push(v.into_iter().collect());
        let mut v: Vec<char> = public.chars().collect();
        v.insert(i, c);
        peers.push(v.into_iter().collect());
    }
    peers.push(public.to_lowercase());

    for peer in &peers {
        let err = XKey::from_public_key(peer).expect_err(peer);
        assert!(
            matches!(
                err.kind(),
                ErrorKind::InvalidKeyLength
                    | ErrorKind::CodecFailure
                    | ErrorKind::ChecksumFailure
                    | ErrorKind::InvalidPrefix
            ),
            "{peer:?}: {err}"
        );
        assert_no_echo(&err, peer);
        if peer != seed {
            assert!(XKey::from_seed(peer).is_err(), "{peer:?}");
        }
    }
    // The valid key itself parses, and seals and opens.
    let recipient = XKey::from_public_key(public).unwrap();
    let sealed = go_key(0)
        .seal_with_nonce(b"payload", &recipient, [9; 24])
        .unwrap();
    assert_eq!(go_key(1).open(&sealed, &go_public(0)).unwrap(), b"payload");
}

#[test]
fn open_refusals() {
    let sender = go_public(0);
    let receiver = go_key(2);
    let good = unhex(GO_SEALS[0].sealed);
    assert_eq!(receiver.open(&good, &sender).unwrap(), b"");

    // In Go nkeys v0.5.1's order: fewer than 4 bytes cannot hold the version, a wrong version is
    // refused at any length from 4 bytes on, and 4 to 43 bytes of xkv1 hold no whole tag.
    for len in [0usize, 1, 3, 4, 27, 28, 29, 30, 43] {
        refused(
            receiver.open(&good[..len], &sender),
            "",
            ErrorKind::InvalidPayload,
            &format!(
                "expected at least 44 bytes, the version, the nonce and the tag, got {len} bytes"
            ),
        );
    }
    for version in [&b"xkv2"[..], b"XKV1", b"xkv0", b"\0\0\0\0"] {
        for len in [4usize, 28, 29, 43, good.len()] {
            let mut input = good[..len].to_vec();
            input[..4].copy_from_slice(version);
            refused(
                receiver.open(&input, &sender),
                "",
                ErrorKind::InvalidPrefix,
                "expected xkv1",
            );
        }
    }
    // Any changed byte of the nonce, the tag or the ciphertext.
    let longer = unhex(GO_SEALS[2].sealed);
    let longer_receiver = go_key(0);
    let longer_sender = go_public(2);
    for i in 4..longer.len() {
        let mut tampered = longer.clone();
        tampered[i] ^= 0x01;
        refused(
            longer_receiver.open(&tampered, &longer_sender),
            "",
            ErrorKind::InvalidPayload,
            "does not open",
        );
    }
    // A byte appended or removed.
    let mut appended = longer.clone();
    appended.push(0);
    assert!(longer_receiver.open(&appended, &longer_sender).is_err());
    assert!(
        longer_receiver
            .open(&longer[..longer.len() - 1], &longer_sender)
            .is_err()
    );
    // The wrong sender, or the wrong recipient.
    assert_eq!(
        longer_receiver
            .open(&longer, &go_public(1))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPayload
    );
    assert_eq!(
        go_key(3).open(&longer, &longer_sender).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );
    // Every truncation and random-looking input of up to 100 bytes is an error, never a panic.
    for len in 0..=100usize {
        let input: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
        assert!(receiver.open(&input, &sender).is_err());
        let mut versioned = b"xkv1".to_vec();
        versioned.extend_from_slice(&input);
        assert!(receiver.open(&versioned, &sender).is_err());
    }
}

#[test]
fn a_public_only_key_cannot_seal_open_or_give_secrets() {
    let public = go_public(0);
    let peer = go_public(1);
    refused(
        public.seal_with_nonce(b"x", &peer, [0; 24]),
        "",
        ErrorKind::SignatureError,
        "cannot seal",
    );
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    refused(
        public.seal(b"x", &peer),
        "",
        ErrorKind::SignatureError,
        "cannot seal",
    );
    refused(
        public.open(&unhex(GO_SEALS[0].sealed), &peer),
        "",
        ErrorKind::SignatureError,
        "cannot open",
    );
    refused(public.seed(), "", ErrorKind::IncorrectKeyType, "no seed");
    refused(
        public.private_key(),
        "",
        ErrorKind::IncorrectKeyType,
        "no seed",
    );
    assert_eq!(public.key_pair_type(), KeyPairType::Curve);
}

#[test]
fn debug_is_redacted_and_clones_are_independent() {
    let k = go_key(0);
    assert_eq!(format!("{k:?}"), "XKey");
    assert_eq!(
        format!("{:?}", k.seed().unwrap()),
        "SecretString(<redacted>)"
    );
    assert_eq!(
        format!("{:?}", k.private_key().unwrap()),
        "SecretString(<redacted>)"
    );
    let copy = k.clone();
    drop(k);
    assert_eq!(&*copy.seed().unwrap(), GO_KEYS[0].seed);
    let sealed = copy.seal_with_nonce(b"m", &go_public(1), [3; 24]).unwrap();
    assert_eq!(go_key(1).open(&sealed, &go_public(0)).unwrap(), b"m");
}

#[test]
fn xkeys_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<XKey>();
}

/// The low-order X25519 u-coordinates of the curve and its twist, the non-canonical encodings
/// u + p below 2^255, each also with bit 255 set (X25519 ignores it): 14 encodings, the set whose
/// shared secret with any key is all zeros.
fn low_order_peers() -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for u in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let raw: [u8; 32] = unhex(u).try_into().unwrap();
        let mut high = raw;
        high[31] |= 0x80;
        out.extend([raw, high]);
    }
    out
}

/// The curve key (`X`) of 32 raw bytes: the prefix byte, the bytes and the CRC-16, in base32.
fn curve_key_of(raw: [u8; 32]) -> String {
    let mut frame = vec![23 << 3];
    frame.extend_from_slice(&raw);
    let crc = crc16(&frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    base32(&frame)
}

fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Low-order peers decode, as in Go, but `seal` and `open` refuse them with `InvalidPeerKey`:
/// the X25519 shared secret with any key is all zeros, which RFC 7748 section 6.1 says to check
/// for, and which libsodium and Go's `crypto/ecdh` refuse. Go nkeys v0.4.18 seals to and opens
/// from them; that is this crate's one difference from it here.
#[test]
fn low_order_peers_decode_but_seal_and_open_refuse_them() {
    let peers = low_order_peers();
    assert_eq!(peers.len(), 14);
    let mut input = b"xkv1".to_vec();
    input.extend_from_slice(&[0; 24 + 17]);
    for raw in peers {
        let encoded = curve_key_of(raw);
        let peer = XKey::from_public_key(&encoded).unwrap();
        assert_eq!(peer.public_key(), encoded);
        for i in 0..GO_KEYS.len() {
            let me = go_key(i);
            let sealed = me.seal_with_nonce(b"m", &peer, [0; 24]);
            refused(
                sealed,
                &encoded,
                ErrorKind::InvalidPeerKey,
                "all-zero X25519 shared secret",
            );
            refused(
                me.open(&input, &peer),
                &encoded,
                ErrorKind::InvalidPeerKey,
                "all-zero X25519 shared secret",
            );
        }
    }
}

/// `open` checks the length and the version before the peer, as Go nkeys v0.5.1 does, and in
/// its order: a low-order sender with a payload too short, or with a wrong version, gets the
/// payload error.
#[test]
fn open_checks_the_payload_before_the_peer() {
    let receiver = go_key(2);
    let zero = XKey::from_public_key(&curve_key_of([0; 32])).unwrap();
    let mut wrong_version = b"xkv2".to_vec();
    wrong_version.extend_from_slice(&[0; 24 + 17]);
    for (input, kind, says) in [
        (
            b"xkv".to_vec(),
            ErrorKind::InvalidPayload,
            "expected at least 44 bytes",
        ),
        (vec![0u8; 28], ErrorKind::InvalidPrefix, "expected xkv1"),
        (wrong_version, ErrorKind::InvalidPrefix, "expected xkv1"),
        (
            [&b"xkv1"[..], &[0; 39]].concat(),
            ErrorKind::InvalidPayload,
            "expected at least 44 bytes",
        ),
    ] {
        refused(receiver.open(&input, &zero), "", kind, says);
    }
    let mut enough = b"xkv1".to_vec();
    enough.extend_from_slice(&[0; 24 + 16]);
    refused(
        receiver.open(&enough, &zero),
        "",
        ErrorKind::InvalidPeerKey,
        "the sender key gives an all-zero X25519 shared secret",
    );
    refused(
        receiver.seal_with_nonce(b"m", &zero, [0; 24]),
        "",
        ErrorKind::InvalidPeerKey,
        "the recipient key gives an all-zero X25519 shared secret",
    );
}

/// An xkv1 box authenticates the pair of keys, not the direction: a message R sealed to S opens
/// at R as if S had sealed it, as in Go nkeys v0.5.1 (`XKey::open`'s documentation says so).
#[test]
fn xkv1_boxes_reflect() {
    let r = XKey::from_raw_seed(CurveAlgorithm::X25519, &[0x11; 32]).unwrap();
    let s = XKey::from_raw_seed(CurveAlgorithm::X25519, &[0x22; 32]).unwrap();
    let s_public = XKey::from_public_key(&s.public_key()).unwrap();
    let sealed = r.seal_with_nonce(b"reflected", &s_public, [7; 24]).unwrap();
    assert_eq!(r.open(&sealed, &s_public).unwrap(), b"reflected");
}

/// No key made from a seed is refused as a peer: its shared secret with a seed-made key is never
/// all zeros.
#[test]
fn seed_made_peers_are_never_refused() {
    let mut raw = [7u8; 32];
    for i in 0..200u8 {
        raw[0] = i;
        raw[31] = i.wrapping_mul(31);
        let a = XKey::from_raw_seed(CurveAlgorithm::X25519, &raw).unwrap();
        let b = XKey::from_raw_seed(CurveAlgorithm::X25519, &[i; 32]).unwrap();
        let b_public = XKey::from_public_key(&b.public_key()).unwrap();
        let a_public = XKey::from_public_key(&a.public_key()).unwrap();
        let sealed = a.seal_with_nonce(b"m", &b_public, [i; 24]).unwrap();
        assert_eq!(b.open(&sealed, &a_public).unwrap(), b"m");
    }
}
