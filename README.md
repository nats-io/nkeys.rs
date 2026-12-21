# nats-nkeys

[![License Apache 2](https://img.shields.io/badge/License-Apache2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Crates.io](https://img.shields.io/crates/v/nats-nkeys.svg)](https://crates.io/crates/nats-nkeys)
[![Documentation](https://docs.rs/nats-nkeys/badge.svg)](https://docs.rs/nats-nkeys/)
[![Build Status](https://github.com/nats-io/nkeys.rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nats-io/nkeys.rs/actions)

NATS nkeys for Rust: the Ed25519 and ML-DSA identities NATS uses for authentication, and the nkeys
string encoding of their seeds and public keys. It is ported from the reference implementation,
[Go nkeys](https://github.com/nats-io/nkeys), and keeps most of the API of the
[`nkeys`](https://crates.io/crates/nkeys) crate. Every constructor that makes a key takes its
algorithm: the crate picks none for the caller, as Go nkeys' constructors pick none on its main
branch (see [Algorithms](#algorithms)).

```toml
[dependencies]
nats-nkeys = "0.2"
```

```rust
use nats_nkeys::{KeyPair, SigningAlgorithm};

fn main() -> Result<(), nats_nkeys::error::Error> {
    let user = KeyPair::new_user(SigningAlgorithm::Ed25519)?;
    let sig = user.sign(b"nonce")?;
    user.verify(b"nonce", &sig)?;

    let seed = user.seed()?; // SU…, wiped when dropped
    let user = KeyPair::from_seed(&seed)?;
    let verifier = KeyPair::from_public_key(&user.public_key())?;
    verifier.verify(b"nonce", &sig)?;
    Ok(())
}
```

## Features

| Feature | Default | Gives |
|---|---|---|
| `pq` | on | ML-DSA-44, ML-DSA-65 and ML-DSA-87 key pairs, post-quantum key strings and IDs, signing contexts, through libcrux-ml-dsa |
| `xkeys` | off | `XKey`: curve (X25519) keys and the xkv1 sealed format, through crypto_box 0.9.1 |
| `xkeys-pq` | off | turns on `xkeys` and `pq`: X-Wing curve keys and the xkv2 sealed format |
| `aws-lc` | off | Ed25519 signing and verifying through aws-lc-rs on AWS-LC's default build, in place of ed25519-dalek |
| `fips` | off | the same through AWS-LC's FIPS code line, aws-lc-fips-sys; not a validated module |

`pq` is on by default, as Go nkeys always supports ML-DSA. `default-features = false` gives the
Ed25519-only build, without libcrux-ml-dsa:

```toml
nats-nkeys = { version = "0.2", default-features = false }
```

Cargo turns a feature on for every crate in a build: if any crate in the tree turns one on, every
user of nats-nkeys in that build gets it (see [What `pq` widens](#what-pq-widens)).

## Keys

An Ed25519 or X25519 public key is 56 characters: a role letter, then the base32 encoding of the
32-byte key and a CRC-16. Its seed is 58 characters: `S`, the role letter, then the seed and a
CRC-16. Post-quantum keys are longer (see
[Post-quantum keys](#post-quantum-keys-the-pq-feature)).

| Letter | Role | Algorithm |
|---|---|---|
| `O` | operator | Ed25519 |
| `A` | account | Ed25519 |
| `U` | user | Ed25519 |
| `N` | server | Ed25519 |
| `C` | cluster | Ed25519 |
| `X` | curve key, for sealing payloads | X25519 |

A `KeyPair` holds Ed25519 keys and, with `pq`, ML-DSA keys. It refuses a curve seed or public key
rather than read it as a signing key; curve keys are `XKey`s.

### Algorithms

Every constructor that makes a key takes its algorithm, and the crate picks none: a default would
have to change some day, and the same code would then make keys that released clients cannot
load. Go nkeys removed its defaults too, on its main branch: the v1 API of
[nats-io/nkeys#108](https://github.com/nats-io/nkeys/pull/108), merged on 2026-12-16 and not yet
tagged. No v1.0.0 is released, and v0.5.1, the latest release, still defaults to Ed25519 and
X25519; "Go nkeys main" below means that branch. A `KeyPair` constructor takes a
`SigningAlgorithm` (`Ed25519`, `MlDsa44`, `MlDsa65`, `MlDsa87`), and an `XKey` constructor a
`CurveAlgorithm` (`X25519`, `XWingMlDsa44`), so a curve algorithm for a signing key, or the
reverse, does not compile. `Algorithm`, any of the six, is what the decoders report; `From` and
`TryFrom` convert between it and the two. None of them has a default.

- `SigningAlgorithm::Ed25519` and `CurveAlgorithm::X25519` make keys that every released NATS
  server and client loads. The examples here use them.
- A key in a trust chain can take its issuer's algorithm, as Go's guide recommends:
  `KeyPair::new_user(account.algorithm())`. `algorithm()` is there in every build.
- ML-DSA and X-Wing keys load only where every peer takes post-quantum keys: Go nkeys v0.5.1 or
  later, or this crate, and nats-server v2.15.4 or later. Go nkeys main's `nk` tool generates
  them by default (v0.5.1's `nk` generates Ed25519 and X25519); this crate follows Go's library,
  which on main has no default.
- Under `fips`, only Ed25519 signs and verifies in AWS-LC's FIPS code line (see
  [Signing with AWS-LC](#signing-with-aws-lc-the-aws-lc-and-fips-features)).

Every variant exists in every build. An ML-DSA algorithm in a build without `pq`, or X-Wing
without `xkeys-pq`, compiles, and the constructor refuses it at run time with
`ErrorKind::PostQuantumNotEnabled`, naming the feature: Cargo unifies features, so a variant that
existed only when some crate in the build turned a feature on would break code whenever that crate
changed. A constructor checks the role first (`InvalidAlgorithm` for `KeyPairType::Curve` given to
a `KeyPair`, as Go's `ErrInvalidAlgorithm`), then a raw seed's length (`InvalidKeyLength`), then
the build, then the random number generator (`SignatureError`).

Every build recognizes the post-quantum strings of Go nkeys v0.5.1 (`SUPQ2…` seeds, `UPQ2…`
public keys, `XPQW…` curve keys), with or without `pq`: `is_post_quantum_key` tells them apart,
`parse_key_file` finds them, and `parse_decorated_jwt` never returns a post-quantum seed or
private key as a JWT. `algorithm` and `prefix` read the `Algorithm` and prefix byte of any key
string from its header, as Go's `Algorithm` and `Prefix` do, and the module-level `decode_seed`
and `from_public_key` decode a seed or full public key of any algorithm, as Go's `DecodeSeed` and
`FromPublicKey` do. A build without `pq` refuses a valid ML-DSA key in `KeyPair::from_seed` and
`KeyPair::from_public_key` (and one without `xkeys-pq` an X-Wing key in `XKey::from_seed` and
`XKey::from_public_key`) with `ErrorKind::PostQuantumNotEnabled`, whose message names the
feature, rather than as a malformed key.

## Strict parsing

A key is read as Go nkeys v0.5.1 reads it. The constructors and decoders that take a key string
(`KeyPair::from_seed`, `KeyPair::from_public_key`, `XKey::from_seed`, `XKey::from_public_key`,
the module-level `from_public_key` and `decode_seed`, and `decode_key`) first trim the whitespace
around it, as Go's `FromSeed`, `FromCurveSeed`, `FromPublicKey`, `DecodeSeed` and `Inspect` do:
Unicode white space, the characters of Rust's `char::is_whitespace`, which are those of Go's
`unicode.IsSpace`. So a key read with its line ending loads, as the same key. What is left must be
the one canonical string of the key. Refused:

- whitespace inside the key, line endings included;
- lower case, padding (`=`), and any character outside `A-Z2-7`;
- a wrong length, including the extra characters Go nkeys v0.4's base32 decoder ignored;
- non-zero unused bits in the last character;
- non-zero low bits in the prefix byte or in a seed's role byte.

The checks (`check_public_key`, `is_valid_public_key` and the `is_valid_public_*_key` functions,
`check_id`, `is_valid_*_id`, `id_from_public_key`, `match_public_key_to_id`) trim nothing, as Go's
`IsValidPublic*Key`, `IsValid*ID`, `IDFromPublicKey` and `MatchPublicKeyToID` do not.

Go nkeys v0.5.1 refuses all of these too, with one exception: its xkv1 `Seal` and `Open` take the
peer key as a string and drop CR and LF anywhere in it, where `XKey::from_public_key` refuses them
inside the key (as Go's own `IsValidPublicCurveKey` does).

An Ed25519 public key that is a small-order point, as Go nkeys has refused since v0.4.17, or not
a curve point at all is refused when it is parsed. Neither rule applies to curve (`X`) keys.
`verify` accepts exactly what Go's `ed25519.Verify` accepts.

## Moving from `nkeys` 0.4

Renaming the dependency keeps every `use nkeys::…` path, so only the changes in the table below
need code changes:

```toml
[dependencies]
nkeys = { package = "nats-nkeys", version = "0.2" }
```

A crate whose API takes `nkeys`' own types still needs `nkeys`, since its `KeyPair` and this
crate's are different types: `nats-jwt` 0.3, for example, signs with an `nkeys::KeyPair`. Keep
`nkeys` for that crate, without the rename, and hand an Ed25519 key across as its seed string,
which both crates parse: `nkeys::KeyPair::from_seed(&key_pair.seed()?)`.

| `nkeys` 0.4 | `nats-nkeys` |
|---|---|
| `KeyPair::new(kp_type) -> KeyPair` | `KeyPair::new(kp_type, alg) -> Result<KeyPair>`, with `SigningAlgorithm::Ed25519` for 0.4's keys; refuses `KeyPairType::Curve` |
| `KeyPair::new_user() -> KeyPair`, and `new_account`, `new_operator`, `new_cluster`, `new_server` | take the algorithm and return `Result<KeyPair>`: `KeyPair::new_user(SigningAlgorithm::Ed25519)?` |
| `KeyPair::new_from_raw(kp_type, [u8; 32])` | `KeyPair::from_raw_seed(kp_type, SigningAlgorithm::Ed25519, &seed)`, which borrows the seed |
| `KeyPair::new_from_raw(KeyPairType::Curve, …)` gave an Ed25519 key with an `X` prefix | refused with `InvalidAlgorithm` |
| `KeyPair::from_seed("SX…")` gave a wrong Ed25519 key | refused: curve keys are `XKey`s |
| `KeyPair::from_public_key("X…")` read an X25519 key as Ed25519 | refused |
| `from_public_key(s) -> Result<(u8, [u8; 32])>` | `-> Result<(u8, Algorithm, Vec<u8>)>`, a key of any algorithm, as Go nkeys main's `FromPublicKey`: `let (prefix, alg, key) = from_public_key(s)?` |
| `decode_seed(s) -> Result<(u8, [u8; 32])>` | `-> Result<(u8, Algorithm, Vec<u8>)>`, a seed of any algorithm, as Go nkeys main's `DecodeSeed`: `let (prefix, alg, seed) = decode_seed(s)?` |
| unknown prefixes loaded as `Operator`; unknown names parsed as `Module` | refused with `InvalidPrefix` |
| `impl From<u8> for KeyPairType` | `impl TryFrom<u8>` |
| `KeyPairType::{Module, Service}`, `new_module`, `new_service`, prefixes `M` and `V` | removed; no NATS server or official library accepts them |
| `seed() -> Result<String>` | `-> Result<SecretString>`, which derefs to `&str` and is wiped on drop |
| `impl From<signature::Error>` and `From<data_encoding::DecodeError>` for `Error` | removed: no third-party type in the API |
| small-order Ed25519 public keys accepted | refused, as in Go nkeys v0.4.17 |
| a key string with whitespace before or after it refused | the whitespace ignored, as in Go nkeys v0.5.1; whitespace inside a key is still refused |
| the `cli` feature and the `nk` binary | removed; use `nats auth nkey` from the NATS CLI |
| `KeyPairType`, `ErrorKind` exhaustive | `#[non_exhaustive]`: add a wildcard arm |
| `XKey::new() -> XKey` | `XKey::new(CurveAlgorithm::X25519) -> Result<XKey>` |
| `XKey::new_from_raw([u8; 32]) -> XKey` | `XKey::from_raw_seed(CurveAlgorithm::X25519, &seed) -> Result<XKey>`, which borrows the seed |
| `impl Default for XKey` | removed: `XKey::new` names the algorithm |
| `XKey::new_with_rand` and `XKey::seal_with_rand`, which take `rand` 0.8 traits | removed: use `new`, `from_raw_seed`, `seal` or `seal_with_nonce` |
| `XKey::seal_with_nonce(…, Nonce)` | takes `[u8; 24]` |
| `XKey::seed()` and `XKey::private_key() -> Result<String>` | `-> Result<SecretString>` |
| `XKey::from_seed` with an Ed25519 seed: `InvalidPrefix` | `IncorrectKeyType`, as `KeyPair` refuses a curve seed |
| `XKey::from_public_key` with an Ed25519 key: `InvalidPrefix` | `IncorrectKeyType`, small-order Ed25519 keys included |
| `XKey::from_public_key` decoded any length before checking the key's 32 bytes | only the canonical 56-character string |
| `XKey::seal` and `open` accepted a low-order peer | refused with the new `ErrorKind::InvalidPeerKey`, the check of RFC 7748 section 6.1 |
| `XKey::open` of 4 to 28 bytes with a wrong version: `InvalidPayload` | `InvalidPrefix`, in Go nkeys v0.5.1's order |
| `XKey::new` and `seal` absent on every wasm32 target | present on wasm32-wasip2; absent only on wasm32-unknown-unknown |

Everything else keeps its name and signature, under the same features. New, from Go nkeys:
`is_valid_public_key` and the `is_valid_public_*_key` functions, `parse_decorated_jwt`,
`parse_decorated_nkey` and `parse_decorated_user_nkey` for credentials files, and the algorithm
types. New in this crate: `check_public_key`, which says why a key is refused, `read_key_file` and
`parse_key_file` for key files, and the post-quantum API.

### `nkeys` 0.5 and 0.6

The table compares with `nkeys` 0.4.5, which the differential tests run against. `nkeys` 0.5.0
and 0.6.0, both released on 2026-11-30, close part of the gap. Their change logs list strict
signature verification, a `VerifyError` kind, zeroized seeds and a wasm32-unknown-unknown build
without JavaScript (0.5.0); and refusal of curve keys in `KeyPair`, a fallible `KeyPair::new`,
refusal of unknown names in `KeyPairType::from_str`, of seeds with an unknown key type and of
small-order public keys (0.6.0). As far as the 0.6.0 source shows:

- 0.6 also refuses the curve role in `KeyPair::new` and `new_from_raw`, a curve seed in
  `KeyPair::from_seed` and a curve key in `KeyPair::from_public_key`, small-order keys and unknown
  prefixes (seeds included; unknown names with `IncorrectKeyType`), and its `KeyPair::new` returns
  a `Result`. Only the error kind can differ: `IncorrectKeyType` for a curve key, as here, but
  also for the curve role, which this crate refuses with `InvalidAlgorithm`, and `VerifyError` for
  a small-order key.
- Every other row still holds. 0.6's constructors take no algorithm: `new` and `new_from_raw`
  keep their 0.4 signatures but for `new`'s `Result`, and `new_user` and the rest still return a
  `KeyPair`. `From<u8>` still maps an unknown byte to `Operator`, `Module` and `Service` remain,
  and the `XKey` rows are unchanged; `nkeys` has no whitespace trimming, no `#[non_exhaustive]`
  and no post-quantum keys, and `seed()` returns a `String`.
- 0.5.0 verifies with ed25519-dalek's `verify_strict`, while this crate accepts exactly what Go's
  `ed25519.Verify` accepts. Whether the two disagree on any signature has not been tested.

## Credentials and key files

A credentials (`.creds`) file, as `nsc` and the NATS CLI write it, holds a user JWT and the user's
seed, each between two lines of dashes. `parse_decorated_jwt`, `parse_decorated_nkey` and
`parse_decorated_user_nkey` read it as Go nkeys' `ParseDecoratedJWT`, `ParseDecoratedNKey` and
`ParseDecoratedUserNKey` do:

```rust
fn main() -> Result<(), nats_nkeys::error::Error> {
    let creds = "-----BEGIN NATS USER JWT-----\r\n\
                 eyJ0eXAiOiJKV1QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ.e30.c2lnbmF0dXJl\r\n\
                 ------END NATS USER JWT------\r\n\
                 \r\n\
                 -----BEGIN USER NKEY SEED-----\r\n\
                 SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI\r\n\
                 ------END USER NKEY SEED------\r\n";
    let jwt = nats_nkeys::parse_decorated_jwt(creds)?;
    let user = nats_nkeys::parse_decorated_user_nkey(creds)?;
    let signature = user.sign(b"nonce from the server")?;
    assert!(jwt.starts_with("eyJ"));
    assert_eq!(signature.len(), 64);
    Ok(())
}
```

- Wherever Go's parsers return a usable JWT or seed, these return the same. Only where Go's
  reading fails do they read the file again with every line trimmed, so spaces or tabs around
  the lines do not stop them. LF and CRLF files read the same. The seed itself is always parsed
  strictly.
- `parse_decorated_jwt` never returns a seed or a private key (`P…`) as the JWT: no string that
  Go nkeys from v0.1.3 to v0.5.1 loads as a seed of at least 32 bytes, or decodes as a private key
  of at least 32 bytes, in any letter case, with or without `=` signs, or with other bits in the
  unused low bits of its last character.
- `parse_decorated_nkey` takes only operator, account and user seeds, as in Go;
  `parse_decorated_user_nkey` only user seeds.
- The parsers take text: convert a file that is not UTF-8, such as one with a Latin-1 comment
  line, first.
- They are 0.1's parsers. Go nkeys main now reads credentials with `FindBlock`, which reads some
  malformed files differently; the crate does not follow it yet.

The API documentation gives the rules and errors of each parser.

For a key file, such as an `.nk` file holding one seed, `parse_key_file` returns the first line that, trimmed, is a
seed or a public key, and `read_key_file` reads the file and returns that line in a
`SecretString`. A file holding only the key can go to `KeyPair::from_seed` as it is, line ending
and all; a file with other lines, such as a comment, needs these. `read_key_file` skips lines that
are not UTF-8, refuses files over 1 MiB, and reads into a buffer it wipes whenever it grows and
when it returns, so no copy is left in freed memory, FIFOs included. It is not available on
wasm32-unknown-unknown, which has no file system.

`examples/interop.rs` mirrors the NATS CLI's `nats auth nkey` (`gen`, `show`, `sign`, `verify`,
`seal`, `unseal`) with the same arguments, files and output, so keys, signatures and sealed files
pass between the two:

```sh
cargo run --example interop --features xkeys -- gen user --output user.nk --public
cargo run --example interop --features xkeys -- sign message.txt user.nk > message.sig
nats auth nkey verify message.txt message.sig user.nk
```

## Errors

Every fallible function returns `nats_nkeys::error::Error`, with an `ErrorKind`. Messages say what
was expected and what was found, and never include the key or seed that was passed in, so an
error can be logged.

## Key types and API stability

`KeyPair` is a key pair over algorithms: Ed25519 and, with `pq`, ML-DSA. The concrete types are
`nats_nkeys::ed25519::KeyPair` and `nats_nkeys::mldsa::KeyPair`. `XKey` is the curve key type:
X25519 and, with `xkeys-pq`, X-Wing (one type for both, as Go has one curve key type).

`KeyPair`, `KeyPairType`, `Algorithm`, `SigningAlgorithm`, `CurveAlgorithm` and `ErrorKind` are
`#[non_exhaustive]`, and outside the concrete modules seeds, public keys and signatures cross the
API as strings, slices and `Vec<u8>`, so other algorithms can be added in a minor release:
`KeyPair::from_raw_seed` and `XKey::from_raw_seed` take any `&S` where `S: AsRef<[u8]>`, and check
the length for the algorithm at run time, and the module-level `from_public_key` and `decode_seed`
return the prefix byte, the `Algorithm` and a `Vec<u8>` for a key or seed of any algorithm, as Go
nkeys main's `FromPublicKey` and `DecodeSeed` return the algorithm. Two functions keep a fixed
size, where the type or the method names the algorithm: the concrete
`ed25519::KeyPair::from_raw_seed` takes a `&[u8; 32]`, and an X25519 `XKey`'s `seal_with_nonce`
takes a 24-byte nonce.

## Post-quantum keys: the `pq` feature

With `pq`, on by default, a `KeyPair` also holds ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys
(FIPS 204), in the formats of Go nkeys v0.5.1 (from
[nats-io/nkeys#101](https://github.com/nats-io/nkeys/pull/101)), byte for byte: the same seed
string gives the same keys, IDs and deterministic signatures in both, and the crate passes every
key, ID, signature and context vector of Go's `testvectors/nkeys_pq_vectors.json`.

| String | Example | Length |
|---|---|---|
| seed | `SUPQ2…` (`S`, role, `PQ`, parameter `2`, `3` or `5`) | 61 |
| full public key | `UPQ2…` | 2,108 (ML-DSA-44), 3,132 (ML-DSA-65), 4,156 (ML-DSA-87) |
| ID, the hash of the public key | `UPQ2…` | 60, 85, 111 |

```rust
#[cfg(feature = "pq")]
{
    use nats_nkeys::{CONTEXT_CLIENT_AUTH_NONCE_V1, KeyPair, SigningAlgorithm};

    let user = KeyPair::new_user(SigningAlgorithm::MlDsa44).unwrap();
    let seed = user.seed().unwrap(); // SUPQ2…
    let user = KeyPair::from_seed(&seed).unwrap();

    // The CONNECT nonce of a NATS server, signed as a post-quantum client signs it.
    let sig = user
        .sign_with_context(b"nonce", CONTEXT_CLIENT_AUTH_NONCE_V1)
        .unwrap();
    let verifier = KeyPair::from_public_key(&user.public_key()).unwrap();
    verifier
        .verify_with_context(b"nonce", &sig, CONTEXT_CLIENT_AUTH_NONCE_V1)
        .unwrap();
    assert_eq!(nats_nkeys::id_from_public_key(&user.public_key()).unwrap(), user.id());
}
```

- `KeyPair::from_seed` and `KeyPair::from_public_key` take Ed25519 and ML-DSA keys alike.
  `KeyPair::new`, `new_user` and the like, and `from_raw_seed` make a key of the
  `SigningAlgorithm` they are given, as Go nkeys main's `CreatePair`, `CreateUser` and `FromRawSeed`
  do (v0.5.1's `CreatePairWithAlg` and `FromRawSeedWithAlg`). Without `pq` they refuse ML-DSA with
  `PostQuantumNotEnabled`.
- A raw seed belongs to one algorithm: the same 32 bytes as an Ed25519 seed and as an ML-DSA ξ make
  two keys that one leak compromises, so derive a separate seed for each.
- `sign` and `verify` use the empty context, which is also what a JWT signed with ML-DSA
  (RFC 9964) uses. `sign_with_context` and `verify_with_context` take a FIPS 204 context of up to
  255 bytes (`ErrorKind::InvalidContext` beyond); an Ed25519 key refuses a non-empty one with
  `ErrorKind::ContextNotSupported`, as in Go. The NATS contexts are constants:
  `CONTEXT_CLIENT_AUTH_NONCE_V1`, `CONTEXT_LEAF_AUTH_NONCE_V1`, `CONTEXT_PROXY_AUTH_NONCE_V1`.
- ML-DSA signatures are hedged: 32 random bytes go into each, so two signatures of the same
  message differ, as with Go's `Sign`. `mldsa::KeyPair::sign_with_randomness` takes the 32 bytes
  from the caller instead, for wasm32-unknown-unknown and known-answer tests: all-zero bytes give
  FIPS 204's deterministic variant.
- `id()` is the public key itself for Ed25519 and the hash ID for ML-DSA. An ID names a key but
  cannot verify. `id_from_public_key`, `match_public_key_to_id`, `check_id` and `is_valid_*_id`
  work with IDs; `check_public_key` and `is_valid_public_*_key` accept full post-quantum public
  keys.
- `decode_key` decodes any key string, classical or post-quantum, to its kind, role, algorithm
  and payload, without checking the key material; `encode_seed` and `encode_public_key` build
  strings from raw bytes. The module-level `from_public_key` and `decode_seed`, Go nkeys main's
  `FromPublicKey` and `DecodeSeed`, return the prefix byte, the `Algorithm` and the bytes of a
  full public key (key material checked) or a seed of any algorithm.
- Parsing is as strict as for Ed25519 keys. Any ML-DSA public key of the right length is valid
  (FIPS 204 has no invalid encoding); an X-Wing curve key's ML-KEM-768 part must pass the modulus
  check, as Go requires.

`docs/post-quantum.md` is the design note.

### What `pq` widens

With `pq` on, these accept post-quantum strings, as their Go counterparts in Go nkeys v0.5 do:
`KeyPair::from_seed`, `KeyPair::from_public_key`, `check_public_key`, `is_valid_public_key`, the
`is_valid_public_*_key` functions (`is_valid_public_curve_key` then accepts X-Wing curve keys,
even without `xkeys-pq`), `parse_decorated_nkey` and `parse_decorated_user_nkey`. `xkeys-pq` does
the same for `XKey::from_seed` and `XKey::from_public_key`. `public_key()` and `seed()` then
return up to 4,156 characters. The module-level `decode_seed` and `from_public_key` take
post-quantum seeds and keys in every build, whatever the features.

Because Cargo unifies features, `default-features = false` gives the Ed25519-only build only if no
crate in the tree leaves the default features on; one that does widens these for all code in the
build. Code that needs a classical key should check for one, with `matches!(kp,
KeyPair::Ed25519(_))` (which compiles in every build, since `KeyPair` is `#[non_exhaustive]`) or
the string's length, rather than rely on these to refuse others, and should not size storage for
56 or 58 characters.

## Curve keys: the `xkeys` feature

```toml
nats-nkeys = { version = "0.2", features = ["xkeys"] }
```

`XKey` holds a curve (X25519) key pair, or the public half of one, and seals and opens payloads in
the xkv1 format of Go nkeys' `Seal` and `Open`: `xkv1`, a 24-byte nonce, then a NaCl box made with
crypto_box's `SalsaBox` (X25519, XSalsa20 and Poly1305). Sealed messages pass both ways between
this crate and Go nkeys, and `seal_with_nonce` produces Go's bytes exactly, for every peer it
accepts. `XKey::from_seed` takes only an `SX` seed, and `XKey::from_public_key` only an `X` key,
any 32-byte one, as Go does.

```rust
#[cfg(feature = "xkeys")]
{
    use nats_nkeys::{CurveAlgorithm, XKey};

    let server = XKey::new(CurveAlgorithm::X25519).unwrap();
    let client = XKey::new(CurveAlgorithm::X25519).unwrap();
    // Each side knows only the other's public key.
    let to_server = XKey::from_public_key(&server.public_key()).unwrap();
    let from_client = XKey::from_public_key(&client.public_key()).unwrap();
    let sealed = client.seal(b"secret", &to_server).unwrap();
    assert_eq!(server.open(&sealed, &from_client).unwrap(), b"secret");
}
```

**What a box proves.** An xkv1 box authenticates the pair of keys, not the direction: both keys
derive the same box key, so a message R sealed to S also opens at R as if S had sealed it, in Go
too. An application that both sends and receives xkv1 with the same peer has to tell the
directions apart itself, for example by message type. xkv2 does not have this property.

**Low-order peers.** `seal` and `open` refuse a peer, the recipient or the sender, whose X25519
shared secret with the key is all zeros, with `ErrorKind::InvalidPeerKey`: the check of RFC 7748
section 6.1, which libsodium and Go's `crypto/ecdh` make. Every low-order point, on the curve or
its twist and in any encoding, fails it, and no key made from a seed does. The check is made on
the computed secret, in constant time. Go nkeys v0.5.1 refuses the same peers (the crate's Go
vectors cover all 14 low-order encodings); Go nkeys v0.4.x seals to and opens from them.

**A crypto_box defect, worked around.** crypto_box 0.9.1's `SecretKey::from_bytes` reduces the
clamped secret modulo the group order before the X25519 multiplication; RFC 7748, and Go, multiply
by the clamped secret itself. The two agree for an honest peer, whose public key is in the
prime-order subgroup, but not for a peer outside it (a point on the twist, or one with a
small-order component), so crypto_box 0.9.1's boxes to and from such peers do not match Go's.
nats-nkeys builds crypto_box's secret key from the unreduced clamped secret (`Scalar::from_bits`,
which is why it turns on curve25519-dalek 4's `legacy_compatibility` feature), so its boxes match
Go's for every peer it accepts. crypto_box fixed this after 0.9.1
([RustCrypto/nacl-compat#177](https://github.com/RustCrypto/nacl-compat/pull/177), in the 0.10
pre-releases); the workaround goes when a stable crypto_box release has the fix.

**RUSTSEC-2026-0620.** crypto_box 0.9.1 uses curve25519-dalek 4, and `xkeys` sets its floor at
4.1.3, the last 4.x release that is not yanked. Every 4.x release is within the range of
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620), a bug in the AVX-512
backend; the advisory names 5.1.0 as the only patched version, and as of December 2026 there is no
4.x release with the fix. The crate's use does not reach the bug:

- 4.1.3 compiles that backend only on a nightly compiler;
- the advisory covers Edwards and Ristretto multiplication by an attacker-chosen point, not the
  Montgomery-ladder X25519 that the box uses;
- `xkeys` turns on curve25519-dalek 4's `precomputed-tables`, so deriving a public key multiplies
  the fixed basepoint through a table rather than the vector backend.

Ed25519 uses curve25519-dalek 5.1, which is fixed. Without `xkeys`, no 4.x version is in your
dependency tree. With `xkeys`, `cargo audit` and `cargo deny` report the advisory against
curve25519-dalek 4.1.3. To record it after checking the reasoning above for your build:

```toml
# .cargo/audit.toml, for cargo audit
[advisories]
ignore = ["RUSTSEC-2026-0620"] # curve25519-dalek 4.1.3, through nats-nkeys' xkeys (crypto_box)

# deny.toml, for cargo deny
[advisories]
ignore = [
    { id = "RUSTSEC-2026-0620", reason = "curve25519-dalek 4.1.3 through nats-nkeys' xkeys feature (crypto_box): X25519 only, AVX-512 backend not compiled on stable" },
]
```

The ignore matches the advisory, not the version, so it would also hide curve25519-dalek 5.0.0;
nats-nkeys' own 5.1.0 floor keeps 5.0.0 out of the tree.

## Post-quantum curve keys: the `xkeys-pq` feature

```toml
nats-nkeys = { version = "0.2", features = ["xkeys-pq"] }
```

`xkeys-pq` turns on `xkeys` and `pq`, and lets an `XKey` hold an X-Wing curve key, Go nkeys v0.5's
`xwing-ml-dsa-44`: one 32-byte master seed (`SXPQW…`, 61 characters), expanded with HKDF-SHA256
into an X-Wing (MLKEM768-X25519) key and an ML-DSA-44 key, whose public keys together are the
curve public key (`XPQW…`, 4,053 characters; its ID is `XPQW…`, 60). Such a key seals and opens
in Go's xkv2 format: HPKE base mode (RFC 9180) with X-Wing, HKDF-SHA256 and AES-256-GCM, with the
sender's ML-DSA-44 signature inside, so the recipient can verify who sealed it and prove it to
others. A sealed message is `xkv2`, the 1,120-byte encapsulation, then the AEAD ciphertext:
3,560 bytes more than the plaintext. The crate opens Go's xkv2 test vector.

```rust
#[cfg(feature = "xkeys-pq")]
{
    use nats_nkeys::{CurveAlgorithm, XKey};

    let server = XKey::new(CurveAlgorithm::XWingMlDsa44).unwrap();
    let client = XKey::new(CurveAlgorithm::XWingMlDsa44).unwrap();
    let to_server = XKey::from_public_key(&server.public_key()).unwrap();
    let from_client = XKey::from_public_key(&client.public_key()).unwrap();
    let sealed = client.seal(b"secret", &to_server).unwrap();
    assert_eq!(&sealed[..4], b"xkv2");
    assert_eq!(server.open(&sealed, &from_client).unwrap(), b"secret");
}
```

- The key's algorithm picks the format: an X25519 key seals xkv1 to X25519 keys, an X-Wing key
  xkv2 to X-Wing keys. A key that can seal and open refuses a peer key of the other algorithm
  with `IncorrectKeyType`; as in Go, its `open` checks the message's length and version before
  the sender, so it refuses a message of the other format with `InvalidPrefix` whatever the
  sender. A public-only key refuses `seal` and `open` with `SignatureError` whatever the peer, as
  Go's does. `XKey::new` and `from_raw_seed` make a key of the `CurveAlgorithm` they are given,
  as Go nkeys main's `CreateCurveKeys` and `FromRawSeed` do; without `xkeys-pq` they refuse X-Wing
  with `PostQuantumNotEnabled`. `algorithm()` and `id()` report it, with `xkeys` alone too.
- As in Go, `seal` refuses a recipient whose X25519 part gives an all-zero X25519 shared secret
  (`InvalidPeerKey`), and `open` refuses an encapsulation whose X25519 part does, which the X-Wing
  draft does not ask for. `XKey::from_public_key` checks the ML-KEM-768 part as Go does and takes
  any X25519 part.
- `open` fails with `InvalidPayload` when the message does not open and with `VerifyError` when
  it opens but the sender's signature does not verify; Go returns one error for both.
- `seal` draws the X-Wing randomness and the signature's randomness from the operating system.
  `seal_with_randomness` takes the 64 bytes of X-Wing randomness from the caller and signs with
  ML-DSA's deterministic variant, for known-answer tests and wasm32-unknown-unknown. That
  randomness must come from a cryptographically secure generator, stay secret and be used once:
  anyone who knows it can open the message, since the encapsulation, and with it the key that
  seals the message, follow from it and the two public keys. Used twice, from the same sender to
  the same recipient, it repeats the AES-256-GCM key and nonce, which reveals the XOR of the
  plaintexts, and any other sender who used it for the same recipient can decrypt the message.
  The sender's signature still stops forged plaintexts. Go's `SealWithRand` refuses caller
  randomness for xkv2.
- The HPKE key schedule is written here, from RFC 9180, over hkdf and aes-gcm: xkv2 needs one
  suite in base mode and its primitives already come from RustCrypto crates, so an HPKE crate
  would add a dependency and another party to trust for a short key schedule. Unit tests run it on RFC 9180's test vector A.1.1 and on an X-Wing
  vector from Go's `crypto/hpke`; opening Go's xkv2 vector checks the AES-256-GCM call.

## Signing with AWS-LC: the `aws-lc` and `fips` features

```toml
[dependencies]
nats-nkeys = { version = "0.2", features = ["fips"] }   # or "aws-lc"
```

Exactly one library signs and verifies Ed25519 in a build: ed25519-dalek by default, or aws-lc-rs
with `aws-lc` (AWS-LC's default build, through aws-lc-sys) or `fips` (AWS-LC's FIPS code line,
through aws-lc-fips-sys). With both on, the FIPS build signs, though aws-lc-sys is still compiled.
On wasm32 the two features change nothing: aws-lc-rs is not built there. No aws-lc-rs type
appears in the API. `XKey` stays on crypto_box, since AWS-LC has no NaCl box, and ML-DSA and xkv2
always use libcrux, x-wing, hkdf and aes-gcm, outside AWS-LC and its FIPS code line.

**The same bytes and verdicts as Go.** The crate parses keys and checks a signature's `S` itself,
in front of either library, so both backends refuse the same keys and signatures. The tests run
against whichever backend the build has: both produce Go's signatures byte for byte, and give Go
nkeys' verdict on all 225 Ed25519 edge vectors and in the differential tests.

AWS-LC's own verify differs from Go's `crypto/ed25519` on non-canonical key encodings in some of
its builds. aws-lc-sys (with or without assembly), and the FIPS build where it runs the s2n-bignum
kernels, refuse a key whose `y` is not below the field prime, and a key whose `x` is 0 with the
sign bit set (−0); Go reduces `y` and ignores the sign of 0. The FIPS build's C code, which runs
without assembly and on the other platforms, refuses neither, as Go. Neither difference reaches
the crate's verdict:

- Every −0 encoding is of a small-order point, (0, 1) or (0, −1), such as ed25519-speccheck case
  11, and so is every key whose reduced `y` gives a small-order point. The crate refuses those
  keys when it parses them, as Go nkeys does.
- Any other key whose `y` is not below the prime is accepted, as Go nkeys accepts it. But no seed
  gives such a key, since a seed's public key is always canonically encoded, and a signature Go
  accepts for one needs the point's discrete logarithm, so every build refuses every signature
  that can be made.

**FIPS: as of 2026-12-14, the `fips` feature is not a validated module.** It builds AWS-LC's FIPS code line and runs
it in FIPS mode, but not the module that NIST's certificates (#5596, #5595) cover, which is
AWS-LC FIPS 4.0.0 built one exact way on Amazon Linux 2023. X25519 is not a FIPS-approved
algorithm, so xkv1 never is, and X25519, ML-DSA and xkv2 run outside AWS-LC whatever the features.
So a key whose signatures must come from AWS-LC's FIPS code line is an Ed25519 key, made with
`SigningAlgorithm::Ed25519`; Go's advice for `GODEBUG=fips140=only`, which runs ML-DSA and X-Wing
in Go's own module, does not carry over to this crate. Whether a given build meets your FIPS
requirement is your compliance call: the crate documents this and does not enforce it.
[`docs/fips.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/fips.md) gives what the
certificates cover, what `fips` builds, and the caveat on externally loaded keys.

**Building.**

- `aws-lc` needs a C compiler. On Windows x86_64, nats-nkeys turns on aws-lc-rs' `prebuilt-nasm`
  for aws-lc-sys, so no NASM install is needed.
- `fips` needs a C compiler, CMake, Perl and Go everywhere. On every Windows target it also needs
  Ninja, which aws-lc-fips-sys uses as the CMake generator there, and libclang, since it ships no
  pregenerated Windows bindings; on Windows x86_64 also NASM, since it ships no prebuilt NASM
  objects. CI builds and tests `fips` on Linux and macOS, not on Windows.
- On macOS the FIPS build is a shared library, `libaws_lc_fips_0_14_4_crypto.dylib`, which the
  binary loads through `@rpath`, and the binary is linked with no rpath entry. `cargo test` and
  `cargo run` find it in the build directory. A binary run on its own needs an rpath added at link
  time, for example `-C link-arg=-Wl,-rpath,@executable_path` with the library copied next to it,
  or `DYLD_LIBRARY_PATH` set to the library's directory. On Linux the FIPS build is linked
  statically.

**Licenses.** aws-lc-rs is `ISC AND (Apache-2.0 OR ISC)`. aws-lc-sys 0.47.0 is `ISC AND
(Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND
(Apache-2.0 OR ISC OR MIT-0)`. aws-lc-fips-sys 0.14.4 is `ISC AND (Apache-2.0 OR ISC) AND OpenSSL`,
and the OpenSSL license's terms include an advertising clause. `deny-aws-lc.toml` checks that
graph, allowing ISC and OpenSSL only for the crates that carry them.

## Secrets

Secrets are wiped when dropped:

- **Ed25519 with ed25519-dalek**, the default: one copy of the seed, inside ed25519-dalek's
  signing key, wiped when the key pair, or any clone of it, is dropped.
- **Ed25519 with AWS-LC** (`aws-lc` or `fips`): two copies. The crate's own, which `seed()`
  encodes, is wiped when the key pair or clone is dropped. AWS-LC's, inside its key object, is
  shared by the clones, and AWS-LC wipes it when it frees the object, after the last clone is
  dropped (with AWS-LC's default allocator; a custom allocator installed in AWS-LC decides for
  itself). The crate never reads the seed back from aws-lc-rs, whose `seed()` returns an unwiped
  copy.
- **ML-DSA** (`pq`, whatever the Ed25519 library): the seed, which `seed()` encodes, and
  libcrux's expanded signing key (2,560, 4,032 or 4,896 bytes), which libcrux's key generation
  writes straight into a heap buffer. Both are wiped when the key pair or clone is dropped;
  `tests/mldsa_wipe.rs` checks this with an allocator that inspects every freed block.
- **`XKey`**: its seed, wiped when it or any clone is dropped. An X-Wing `XKey` (`xkeys-pq`) also
  owns the X-Wing seed derived from its master seed, inside x-wing's decapsulation key, which
  x-wing wipes on drop (its `zeroize` feature, which the crate turns on), and an ML-DSA-44 key
  pair, as above.

`seed()` and `XKey::private_key()` return a `SecretString`, wiped on drop and redacted by
`Debug`. Seeds are decoded and encoded in buffers that are wiped. `decode_seed` returns the raw
seed in a plain `Vec<u8>`, unwiped, as Go's `DecodeSeed` returns a `[]byte`; prefer
`KeyPair::from_seed` or `XKey::from_seed`.

Wiping on drop shortens how long a secret stays in memory; it does not guarantee that no copy
remains. Moves, arguments passed by value, local variables in the codec and the libraries'
intermediate values leave copies that are not wiped;
[`docs/secrets.md`](https://github.com/nats-io/nkeys.rs/blob/main/docs/secrets.md) lists them. The
base32 and CRC code is not constant-time, as in Go nkeys.

## Targets and Rust version

Key generation (`KeyPair::new`, `new_user` and the like, `XKey::new`, and the concrete types'
`new`), `XKey::seal`, and ML-DSA's hedged `sign` and `sign_with_context` use the operating
system's random number generator through `getrandom`, on every target but wasm32-unknown-unknown,
which has none. There, ML-DSA's `sign` and `sign_with_context` fail with `SignatureError`; build
key pairs with `KeyPair::from_raw_seed` or `XKey::from_raw_seed` (or the concrete types'
`from_raw_seed`) from randomness you supply, sign ML-DSA with
`mldsa::KeyPair::sign_with_randomness`, and seal with `XKey::seal_with_nonce` (xkv1) or
`XKey::seal_with_randomness` (xkv2). `read_key_file` is left out there too; `parse_key_file` and
the credentials parsers, which take the contents, are there. The crate builds for
wasm32-unknown-unknown and wasm32-wasip2 with each of its features (CI builds
`--no-default-features`, the default, `xkeys`, `xkeys,aws-lc,fips` and `xkeys-pq,aws-lc,fips`).

The minimum supported Rust version is 1.88, in every build, the Ed25519-only one included. `pq`,
which is on by default, needs it: the libcrux 0.0.13 crates behind libcrux-ml-dsa declare 1.88,
and the crate's own code uses let-chains, which are stable from 1.88. `xkeys-pq` by itself would
need 1.87 (see ctutils and ml-kem below).

## Dependencies

`Cargo.toml` says why each dependency, feature and version floor is there.

| Crate | Feature | Why |
|---|---|---|
| ed25519-dalek 3 | | Ed25519 signing and verifying, with its `fast` and `zeroize` features |
| curve25519-dalek, at least 5.1.0 | | the canonical-S check in `verify`, and with `xkeys-pq` the all-zero X25519 check of an xkv2 seal; the floor keeps 5.0.0, affected by RUSTSEC-2026-0620, out |
| zeroize | | wiping secrets |
| getrandom 0.4 | not on wasm32-unknown-unknown | key generation, nonces and signing randomness |
| aws-lc-rs 1.19 | `aws-lc`, `fips`; not on wasm32 | Ed25519 through AWS-LC, default features off; `prebuilt-nasm` on Windows |
| crypto_box 0.9.1 | `xkeys` | the xkv1 box, `SalsaBox`, default features off |
| curve25519-dalek, at least 4.1.3 | `xkeys` | the 4.x line crypto_box uses, with `precomputed-tables` (see RUSTSEC-2026-0620 above), `legacy_compatibility` (the crypto_box workaround) and `zeroize` |
| subtle 2.6 | `xkeys` | the constant-time comparison of the all-zero X25519 check in `seal` and `open` |
| libcrux-ml-dsa 0.0.13 | `pq` | ML-DSA-44, ML-DSA-65 and ML-DSA-87, with FIPS 204 contexts and key generation from the 32-byte seed; default features off |
| sha2 0.11 | `pq` | the hashes of the post-quantum IDs (already in the tree through ed25519-dalek); with `xkeys-pq`, its `zeroize` feature, which wipes the HMAC state of every HKDF |
| x-wing 0.1.1 | `xkeys-pq` | X-Wing (MLKEM768-X25519), the KEM of xkv2, with `hazmat` (encapsulation from given randomness) and `zeroize` |
| hkdf 0.13, aes-gcm 0.11 | `xkeys-pq` | the HPKE key schedule (RFC 9180) and AEAD of xkv2 |
| ctutils, at least 0.4.7; ml-kem, at least 0.3.4 | `xkeys-pq` | not used directly: floors that keep every dependent's resolution past RUSTSEC-2026-0385 (non-constant-time masks) and on ml-kem's hardened releases, both of which need Rust 1.87. A library's lock file reaches no dependent; this crate's pins ctutils 0.4.9 and ml-kem 0.3.6 for its CI |

## What is verified

The crate's own code is tested, as below, and not formally verified. Beneath it:

- **Ed25519 with ed25519-dalek, the default.** curve25519-dalek's field arithmetic is written by
  hand unless the final build picks its `fiat` backend, whose field arithmetic is generated by
  [fiat-crypto](https://github.com/mit-plv/fiat-crypto). Only the build of the final binary can
  pick it, so this crate cannot pick it for you:

  ```sh
  RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"' cargo build --release
  ```

  On one Apple M1 Max, with curve25519-dalek 5.1.0 and Rust 1.97, it made signing about 10%
  slower and verifying about 13% slower; other machines are unmeasured. With `xkeys`, the setting
  also reaches the curve25519-dalek 4 that crypto_box uses.
- **Ed25519 with `aws-lc` or `fips`.** Encode, decode, scalar multiplication and mod-n run AWS-LC's
  s2n-bignum kernels, machine-checked in HOL Light for functional correctness, constant time and
  memory safety, only where AWS-LC's build selects them:
  - aws-lc-sys (`aws-lc`): x86_64 and aarch64 under Linux, Apple platforms, OpenBSD, FreeBSD and
    NetBSD, with assembly built; on x86_64 only if the assembler is new enough for ADX and AVX2
    (`MY_ASSEMBLER_IS_TOO_OLD_FOR_ADX_AVX2` not set);
  - aws-lc-fips-sys (`fips`): the same, but not NetBSD, and on x86_64 only if the assembler is
    new enough for AVX-512 (`MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX` not set).

  Elsewhere (Windows, other platforms, builds without assembly) AWS-LC runs its C code, whose
  field arithmetic (`third_party/fiat/curve25519_64.h` and `_32.h`) fiat-crypto generated
  (`unsaturated_solinas`, per the files' headers). The curve code around that arithmetic is not
  machine-checked, and AWS-LC's C glue, the aws-lc-rs layer and SHA-512 on arm64 are not verified
  anywhere. So the claim is curve
  kernels machine-checked, not verified signing. Both sys crates can also link an AWS-LC found on
  the system, through `OPENSSL_DIR` or pkg-config; then the version and kernel statements above
  may not hold.
- **fiat-crypto's proofs.** Its README describes it as synthesizing correct-by-construction code,
  with its proofs in Coq, but under "Status of Backends" says that only the Bedrock2 backend has
  proofs of its output step and that "none of the other backends have any proofs about them".
  curve25519-dalek's `fiat` backend uses its Rust output, AWS-LC its C output.
- **ML-DSA, under `pq`.**
  [libcrux-ml-dsa](https://github.com/cryspen/libcrux/tree/main/libcrux-ml-dsa)'s README says that
  its portable and AVX2 code for field arithmetic, NTT polynomial arithmetic and serialization is
  formally verified with hax and F*. That leaves out the rest of the crate, and its NEON code,
  which signs and verifies on aarch64 (key generation uses the portable code).
- **The xkv1 box, under `xkeys`.** crypto_box's XSalsa20-Poly1305 and X25519 are tested, not
  verified: no maintained, verified NaCl box exists in Rust, and this crate does not build one
  from verified parts.
- **xkv2, under `xkeys-pq`.** x-wing, hkdf, aes-gcm and the crate's HPKE key schedule are tested
  against RFC 9180's and Go's vectors, not verified.
- **The codec core.** Written so that it translates to Lean, with no proofs published; see
  [Kept translatable to Lean](#kept-translatable-to-lean).

## Testing

```sh
cargo test                              # the default build, with pq
cargo test --no-default-features        # the Ed25519-only build
cargo test --features xkeys
cargo test --no-default-features --features xkeys   # xkeys without pq
cargo test --features xkeys-pq
cargo test --features xkeys,aws-lc   # also fips, which needs CMake, Perl and Go
cargo test spec_vectors -- --nocapture   # the conformance vectors, with a summary
cargo +nightly fuzz run decode_public_key   # also decode_seed, creds, open, round_trip, decode_key, open_xkv2
```

`tests/data/README.md` says where each data file comes from.

- **The NATS nkeys conformance vectors.** The crate agrees with every vector it runs except two
  permitted rejections of Ed25519 keys that are not curve points, and nine keys with whitespace
  around them, which the vectors refuse and the crate reads after trimming, as Go nkeys v0.5.1
  does (`tests/data/deviations.txt`). Without `xkeys` it does not run the curve key pair cases.
- **Go nkeys' vectors** (`tests/go_vectors.rs`), written by the Go program in `govectors/` with
  the Go nkeys version its `go.mod` pins, Go nkeys main (`b36ad38`, the v1 API, not yet tagged),
  which writes the same vectors as v0.5.1 but for the version they record: keys, signatures and
  sealed payloads byte for byte; parsing, where Go accepts what the crate refuses in one
  deliberate class only (Ed25519 keys that are not curve points); and malformed curve peers, where
  Go's xkv1 `Seal` and `Open` also drop CR and LF inside a peer string. Both refuse the 14
  low-order peers. CI writes the file again and fails if it differs; a weekly read-only job writes
  it with the latest Go nkeys release newer than the pin and fails, with the diff, if anything
  changes, so a maintainer can bump the pin by hand.
- **Go nkeys' post-quantum vectors** (`tests/pq_vectors.rs` under `pq`, `tests/xkv2.rs` under
  `xkeys-pq`), from Go nkeys main (`b36ad38`): every key string, ID and private key, the
  deterministic signatures with and without a NATS context, the invalid inputs, the curve keys,
  and the xkv2 and xkv1 decryptions. Unit tests run the HPKE
  key schedule on RFC 9180's vector A.1.1 and on an X-Wing vector from Go's `crypto/hpke` test
  data, which also checks x-wing.
- **The `nkeys` crate** 0.4.5 (`tests/differential.rs`), as a dev-dependency: the same seeds,
  public keys, signatures and boxes for random keys, each opening the other's, and every parse on
  which the two disagree in a known class.
- **Ed25519 edge vectors** from ed25519-speccheck and Wycheproof, with Go's verdicts: the crate
  gives Go nkeys' verdict on every case.
- **The API.** `tests/errors.rs`, run in every build, covers the refusals and their messages, the
  constructors' checks and their order among them; `tests/pq_api.rs` the post-quantum API's
  refusals and round trips;
  `tests/post_quantum_strings.rs`, run with and without the features, post-quantum strings in
  every build; `tests/mldsa_wipe.rs` and `tests/key_file_wipe.rs` the wiping of secrets.
- **Fuzzing** (`fuzz/`, cargo-fuzz on nightly): key and seed parsing, `decode_key`, the
  credentials parsers, xkv1 and xkv2 `open`, and round trips.

CI runs the tests on Rust 1.88 and stable, with each signing backend (ed25519-dalek, `aws-lc` and
`fips`, `fips` on Linux and macOS only), each with and without `xkeys`, with `xkeys-pq` (also with
`aws-lc`), with `--no-default-features`, and with `xkeys` without `pq`. It also checks the crate
without dev-dependencies, and runs cargo-deny for each feature set: `deny.toml` on the default
features (no advisory exception), `deny-xkeys.toml` and `deny-pq.toml` on `xkeys` and `xkeys-pq`
(the RUSTSEC-2026-0620 exception), and `deny-aws-lc.toml` on `aws-lc` and `fips` (no exception,
with AWS-LC's licenses).

## Kept translatable to Lean

The codec core, `src/codec.rs` (base32, CRC-16, the prefix and role rules, and the key pair's role
checks, which decide before the signature library is called), is written in the subset of Rust
that [Charon](https://github.com/AeneasVerif/charon) and
[Aeneas](https://github.com/AeneasVerif/aeneas) translate to Lean. `fv/` compiles the file on its
own, under `#![no_std]` with no dependencies, and `scripts/check-aeneas.sh`, which CI runs, runs
Charon and Aeneas on it and fails on any error, any `sorry` or `axiom` in the generated Lean, or a
public function with no Lean definition. That is all that is checked: the file can be translated
and the translation is free of `sorry` and `axiom`. This repository publishes no proofs that the
file is correct.

```sh
CHARON=/path/to/charon AENEAS=/path/to/aeneas scripts/check-aeneas.sh
```

Use the `charon` that ships with the Aeneas release, and the Rust nightly its `rust-toolchain`
file names.

## Feedback

We encourage all folks in the NATS and Rust ecosystems to help us improve this library. Please open issues, submit PRs, etc. We're available in the `rust` channel on [the NATS slack](https://slack.nats.io) as well!

## License

Apache-2.0. Copyright The NATS Authors.
