# nats-nkeys

[![License Apache 2](https://img.shields.io/badge/License-Apache2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Crates.io](https://img.shields.io/crates/v/nats-nkeys.svg)](https://crates.io/crates/nats-nkeys)
[![Documentation](https://docs.rs/nats-nkeys/badge.svg)](https://docs.rs/nats-nkeys/)
[![Build Status](https://github.com/nats-io/nkeys.rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nats-io/nkeys.rs/actions)

NATS nkeys for Rust: the Ed25519 identities NATS uses for authentication, and the nkeys string
encoding of their seeds and public keys. It is ported from the reference implementation,
[Go nkeys](https://github.com/nats-io/nkeys), and keeps the API of the
[`nkeys`](https://crates.io/crates/nkeys) crate, so moving to it is mostly a rename.

```toml
[dependencies]
nats-nkeys = "0.1"
```

The default build carries ML-DSA, the post-quantum signature algorithm, as Go nkeys always does: a
`KeyPair` can hold Ed25519 or ML-DSA keys. `default-features = false` gives the Ed25519-only
build, without libcrux-ml-dsa:

```toml
nats-nkeys = { version = "0.1", default-features = false }
```

```rust
use nats_nkeys::KeyPair;

fn main() -> Result<(), nats_nkeys::error::Error> {
    let user = KeyPair::new_user();
    let sig = user.sign(b"nonce")?;
    user.verify(b"nonce", &sig)?;

    let seed = user.seed()?; // SU…, wiped when dropped
    let user = KeyPair::from_seed(&seed)?;
    let verifier = KeyPair::from_public_key(&user.public_key())?;
    verifier.verify(b"nonce", &sig)?;
    Ok(())
}
```

## Keys

An Ed25519 or X25519 public key is 56 characters: a role letter, then the base32 encoding of the
32-byte key and a CRC-16. Its seed is 58 characters, `S` and the role letter, then the seed and a
CRC-16. The post-quantum keys of Go nkeys v0.5 are longer (see
[Post-quantum keys](#post-quantum-keys-under-the-pq-feature)).

| Letter | Role | Algorithm |
|---|---|---|
| `O` | operator | Ed25519 |
| `A` | account | Ed25519 |
| `U` | user | Ed25519 |
| `N` | server | Ed25519 |
| `C` | cluster | Ed25519 |
| `X` | curve key, for sealing payloads | X25519 |

A `KeyPair` holds Ed25519 keys, and, with the `pq` feature (on by default) ML-DSA keys too. It refuses a curve seed
or public key rather than reading it as a signing key.

**Post-quantum strings in every build.** Go nkeys v0.5.1 generates post-quantum keys on request
(`CreatePairWithAlg`; its defaults stay Ed25519 and X25519) and reads them wherever it reads a key
(`SUPQ2…` seeds, `UPQ2…` public keys, `XPQW…` curve keys). Every build of this crate, with or
without `pq` (that is, with `default-features = false`), recognizes them: `is_post_quantum_key` tells them apart, `parse_key_file` finds them,
and `parse_decorated_jwt` never hands one out as a JWT. `algorithm` and `prefix` give the
`Algorithm` and prefix byte of any key string, as Go's `Algorithm` and `Prefix` do: from the header
alone, so a key of any kind but a seed may have a payload of any length, and nothing is trimmed. A
build without `pq` refuses a valid ML-DSA key in `KeyPair::from_seed` and `KeyPair::from_public_key`
(and one without `xkeys-pq` an X-Wing key in `XKey::from_seed` and `XKey::from_public_key`) with
`ErrorKind::PostQuantumNotEnabled`, whose message names the feature, rather than as a malformed key.

## Strict parsing

A key is read as Go nkeys v0.5.1 reads it. Whitespace before and after it is ignored: the
constructors and decoders that take a key string (`KeyPair::from_seed`,
`KeyPair::from_public_key`, `XKey::from_seed`, `XKey::from_public_key`, the module-level
`from_public_key` and `decode_seed`, and `decode_key`) trim it first, as Go's `FromSeed`,
`FromCurveSeed`, `FromPublicKey`, `DecodeSeed` and `Inspect` do. They trim Unicode white space, the
characters of Rust's `char::is_whitespace`, which are those of Go's `unicode.IsSpace`, so a key
read with its line ending still loads, and gives the same key as its canonical string. What is left
must be the one canonical string of the key; these are refused:

- whitespace inside the key, line endings included;
- lower case, padding (`=`), and any character outside `A-Z2-7`;
- a wrong length, including the extra characters Go nkeys v0.4's base32 decoder ignored;
- non-zero unused bits in the last character;
- non-zero low bits in the prefix byte or in a seed's role byte.

Go nkeys v0.5.1 refuses all of these too, but for one place: its xkv1 `Seal` and `Open` take the
peer key as a string and drop CR and LF anywhere in it, where `XKey::from_public_key` refuses them
inside the key (Go's own `IsValidPublicCurveKey` refuses that string too). The checks
(`check_public_key`, `is_valid_public_key` and the `is_valid_public_*_key` functions,
`check_id`, `is_valid_*_id`, `id_from_public_key`, `match_public_key_to_id`) trim nothing, as Go's
`IsValidPublic*Key`, `IsValid*ID`, `IDFromPublicKey` and `MatchPublicKeyToID` do not.

The crate trims whitespace around a key string, as Go nkeys v0.5.1 does.

An Ed25519 public key that is a small-order point, as Go nkeys v0.4.17 refuses, or not a curve
point at all is refused when it is parsed. Neither rule applies to curve (`X`) keys.
`verify` accepts exactly what Go's `ed25519.Verify` accepts.

## Moving from `nkeys` 0.4

Renaming the dependency keeps every `use nkeys::…` path, so only the changes in the table below
need code changes:

```toml
[dependencies]
nkeys = { package = "nats-nkeys", version = "0.1" }
```

A crate whose API takes `nkeys`' own types still needs `nkeys` itself, since its `KeyPair` and
this crate's are different types: `nats-jwt` 0.3, for example, signs with an `nkeys::KeyPair`.
Keep `nkeys` for that crate, without the rename, and hand an Ed25519 key across as its seed
string, which both crates parse: `nkeys::KeyPair::from_seed(&key_pair.seed()?)`.

| `nkeys` 0.4 | `nats-nkeys` |
|---|---|
| `KeyPair::new(kp_type) -> KeyPair` | `-> Result<KeyPair>`; refuses `KeyPairType::Curve` |
| `KeyPair::new_from_raw(KeyPairType::Curve, …)` gave an Ed25519 key with an `X` prefix | refused |
| `KeyPair::from_seed("SX…")` gave a wrong Ed25519 key | refused: curve keys are `XKey`s |
| `KeyPair::from_public_key("X…")` read an X25519 key as Ed25519 | refused |
| unknown prefixes loaded as `Operator`; unknown names parsed as `Module` | refused with `InvalidPrefix` |
| `impl From<u8> for KeyPairType` | `impl TryFrom<u8>` |
| `KeyPairType::{Module, Service}`, `new_module`, `new_service`, prefixes `M` and `V` | removed; no NATS server or official library accepts them |
| `seed() -> Result<String>` | `-> Result<SecretString>`, which derefs to `&str` and is wiped on drop |
| `impl From<signature::Error>` and `From<data_encoding::DecodeError>` for `Error` | removed: no third-party type in the API |
| small-order Ed25519 public keys accepted | refused, as in Go nkeys v0.4.17 |
| a key string with whitespace before or after it refused | the whitespace ignored, as in Go nkeys v0.5.1; whitespace inside a key is still refused |
| the `cli` feature and the `nk` binary | removed; use `nats auth nkey` from the NATS CLI |
| `KeyPairType`, `ErrorKind` exhaustive | `#[non_exhaustive]`: add a wildcard arm |
| `XKey::new_with_rand` and `XKey::seal_with_rand`, which take `rand` 0.8 traits | removed: use `new`, `new_from_raw`, `seal` or `seal_with_nonce` |
| `XKey::seal_with_nonce(…, Nonce)` | takes `[u8; 24]` |
| `XKey::seed()` and `XKey::private_key() -> Result<String>` | `-> Result<SecretString>` |
| `XKey::from_seed` with an Ed25519 seed: `InvalidPrefix` | `IncorrectKeyType`, as `KeyPair` refuses a curve seed |
| `XKey::from_public_key` with an Ed25519 key: `InvalidPrefix` | `IncorrectKeyType`, small-order Ed25519 keys included |
| `XKey::from_public_key` decoded any length before checking the key's 32 bytes | only the canonical 56-character string |
| `XKey::seal` and `open` accepted a low-order peer | refused with the new `ErrorKind::InvalidPeerKey`, the check of RFC 7748 section 6.1 |
| `XKey::new`, `seal` and `Default` absent on every wasm32 target | present on wasm32-wasip2; absent only on wasm32-unknown-unknown |

### `nkeys` 0.5 and 0.6

The table compares against `nkeys` 0.4.5. `nkeys` 0.5.0 and 0.6.0, both released on 2026-11-30,
close part of the gap. Their changelog lists:

- **0.5.0:** strict signature verification, a `VerifyError` kind, zeroized seeds, and a
  wasm32-unknown-unknown build without JavaScript.
- **0.6.0:** `KeyPair` refuses curve keys, `KeyPair::new` returns a `Result`,
  `KeyPairType::from_str` refuses unknown names, seeds with an unknown key type are refused, and
  `KeyPair::from_public_key` refuses small-order public keys.

What that changes in the table, as far as the 0.6.0 source shows:

- **The first four rows and the small-order row:** 0.6 refuses these keys too. Only the error kind
  can differ: 0.6 gives `IncorrectKeyType` for a curve key, as this crate does, and `VerifyError`
  for a small-order key.
- **The unknown-prefix row:** 0.6 refuses seeds with an unknown prefix too, and refuses unknown
  names in `from_str` with `IncorrectKeyType`.
- **Every other row still holds.** For example, `From<u8>` still maps an unknown byte to
  `Operator`, the `Module` and `Service` types remain, and the `XKey` rows are unchanged. `nkeys`
  still has no whitespace trimming, no `#[non_exhaustive]` and no post-quantum keys, and `seed()`
  still returns a `String`.
- **Signature verification:** 0.5.0 verifies with ed25519-dalek's `verify_strict`, while this
  crate accepts exactly what Go's `ed25519.Verify` accepts. Whether the two disagree on any
  signature has not been tested.

The differential tests run against `nkeys` 0.4.5.

Unchanged: `new_user`, `new_account`, `new_operator`, `new_cluster` and `new_server`;
`XKey` with `new`, `new_from_raw`, `from_seed`, `from_public_key`, `seed`, `public_key`,
`private_key`, `key_pair_type`, `seal`, `seal_with_nonce`, `open`, `Clone`, `Default` and the
redacting `Debug`, under the `xkeys` feature as before;
`public_key() -> String`; `sign() -> Result<Vec<u8>>`; `verify`; `key_pair_type`; `Clone`; the
redacting `Debug`; the module-level `from_public_key` and `decode_seed`, which return a prefix
byte and 32 bytes (the seed from `decode_seed` is not wiped); and the `error` module with `Error`,
`Error::new`, `kind()`, `ErrorKind`, `as_str` and the `err!` macro.

New, from Go nkeys: `is_valid_public_key`, `is_valid_public_user_key`, `…_account_key`,
`…_server_key`, `…_cluster_key`, `…_operator_key` and `…_curve_key`; and `parse_decorated_jwt`,
`parse_decorated_nkey` and `parse_decorated_user_nkey` for credentials files.

New in this crate: `check_public_key`, which says why a key is refused, and `read_key_file` and
`parse_key_file` for key files.

## Credentials and key files

A credentials (`.creds`) file, as `nsc` and the NATS CLI write it, holds a user JWT and the user's
seed, each between two lines of dashes. The parsers follow Go nkeys' `ParseDecoratedJWT`,
`ParseDecoratedNKey` and `ParseDecoratedUserNKey`:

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

- A file is read first exactly as Go's parsers read it, and that reading is used whenever it gives
  a usable JWT or seed, so the parsers return what Go returns wherever Go succeeds. Only if it
  does not is the file read again with every line trimmed, so that spaces or tabs around the
  lines, which break Go's reading, do not stop them. LF and CRLF files read the same either way.
  The seed itself is always parsed strictly.
- `parse_decorated_jwt` returns the value of the first block, or, in a file with no block, the
  whole file, trimmed, if it is a single JWT-like token. It never returns a seed, nor text holding
  one: a file whose first block is a seed, or a file with no block that is not a single token
  (a key file, a file with a seed line), is refused.
- `parse_decorated_nkey` takes the second block, or, with fewer than two blocks, the first line
  starting with `SO`, `SA` or `SU`. As in Go, only operator, account and user seeds are taken.
  `parse_decorated_user_nkey` also refuses any seed but a user seed.
- The parsers take text. A file that is not UTF-8, such as one with a Latin-1 comment line, has
  to be converted by the caller.

For a key file, such as an `.nk` file holding one seed, `parse_key_file` returns the first line
that, trimmed, is a seed or a public key, and `read_key_file` reads the file and returns that line
in a `SecretString`. `read_key_file` reads the file as bytes, skipping lines that are not UTF-8,
into a buffer it wipes whenever it grows and when it returns, so no copy is left in freed memory,
FIFOs included; it refuses files over 1 MiB. A file's single line can go to `KeyPair::from_seed`
with its line ending, which the constructors ignore, but a file of several lines (a comment, then
the key) needs these. `read_key_file` is not available on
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

## Other key types

The top-level `KeyPair` is a key pair over algorithms: Ed25519, and with the `pq` feature (on by
default) ML-DSA.
The concrete types are `nats_nkeys::ed25519::KeyPair` and `nats_nkeys::mldsa::KeyPair`. `KeyPair`,
`KeyPairType` and `ErrorKind` are `#[non_exhaustive]`. Outside the concrete modules, public keys
and signatures cross the API as strings, slices and `Vec<u8>`, so other algorithms can be added in
a minor release. Three exceptions are kept from the `nkeys` crate, all for 32-byte keys:
`KeyPair::new_from_raw` takes a `[u8; 32]` seed, and the module-level `from_public_key` and
`decode_seed` return `(u8, [u8; 32])` (and refuse post-quantum strings). Other sizes get functions
of their own. `XKey` is the curve key type: an X25519 key, whose `new_from_raw` and
`seal_with_nonce` take 32-byte keys and 24-byte nonces, and with `xkeys-pq` also an X-Wing key,
whose strings run to 4,053 characters (one type for both, as Go has one curve key type).

## Post-quantum keys, under the `pq` feature

The `pq` feature is on by default, as Go nkeys always supports ML-DSA keys. For the Ed25519-only
build, which has no libcrux-ml-dsa, turn the default features off:

```toml
nats-nkeys = { version = "0.1", default-features = false }
```

With `pq`, a `KeyPair` also holds ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys (FIPS 204), in the
formats of Go nkeys v0.5.1 (from [nats-io/nkeys#101](https://github.com/nats-io/nkeys/pull/101)),
byte for byte: the same seed string gives the same keys, IDs and deterministic signatures in both,
and the crate passes every key, ID, signature and context vector of Go's
`testvectors/nkeys_pq_vectors.json`.

| String | Example | Length |
|---|---|---|
| seed | `SUPQ2…` (`S`, role, `PQ`, parameter `2`, `3` or `5`) | 61 |
| full public key | `UPQ2…` | 2,108 (ML-DSA-44), 3,132 (ML-DSA-65), 4,156 (ML-DSA-87) |
| ID, the hash of the public key | `UPQ2…` | 60, 85, 111 |

```rust
#[cfg(feature = "pq")]
{
    use nats_nkeys::{Algorithm, CONTEXT_CLIENT_AUTH_NONCE_V1, KeyPair, KeyPairType};

    let user = KeyPair::new_with_algorithm(KeyPairType::User, Algorithm::MlDsa44).unwrap();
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
  `KeyPair::new` and `new_user` and the like generate Ed25519 keys, as Go nkeys v0.5.1's
  `CreatePair` and `CreateUser` do; `new_with_algorithm` and `from_raw_seed` take the algorithm,
  as Go's `CreatePairWithAlg` and `FromRawSeedWithAlg` do.
- `sign` and `verify` use the empty context. `sign_with_context` and `verify_with_context` take a
  FIPS 204 context of up to 255 bytes (`ErrorKind::InvalidContext` beyond); an Ed25519 key refuses
  a non-empty one with `ErrorKind::ContextNotSupported`, as in Go. The NATS contexts are constants:
  `CONTEXT_CLIENT_AUTH_NONCE_V1`, `CONTEXT_LEAF_AUTH_NONCE_V1`, `CONTEXT_PROXY_AUTH_NONCE_V1`. A
  JWT signed with ML-DSA (RFC 9964) uses the empty context, so `sign` and `verify` are the ones to call.
- ML-DSA signatures are hedged: 32 random bytes go into each, so two signatures of the same
  message differ, as with Go's `Sign`. `mldsa::KeyPair::sign_with_randomness` takes the 32
  bytes from the caller instead, for wasm32-unknown-unknown, where `sign` fails, and for
  known-answer tests: all-zero bytes give FIPS 204's deterministic variant.
- `id()` is the public key itself for Ed25519 and the hash ID for ML-DSA. `id_from_public_key`,
  `match_public_key_to_id`, `check_id` and `is_valid_*_id` work with IDs; `check_public_key` and
  `is_valid_public_*_key` accept full post-quantum public keys. An ID is not a public key: it
  names a key but cannot verify.
- `decode_key` decodes any key string, classical or post-quantum, to its kind, role, algorithm
  and payload, without checking the key material; `encode_seed` and `encode_public_key` build
  strings from raw bytes.
- Parsing is as strict as for Ed25519 keys. Any ML-DSA public key of the right length is valid
  (FIPS 204 has no invalid encoding); an X-Wing curve key's ML-KEM-768 part must pass the modulus
  check, as Go requires.

**What `pq` widens.** With `pq` on, which is the default, these accept post-quantum strings, as
their Go counterparts in Go nkeys v0.5 do. Cargo turns a feature on for every crate in a build, so
`default-features = false` gives the Ed25519-only build only if no crate in the tree leaves the
default features on; one that does widens these for all code in the build: `KeyPair::from_seed`,
`KeyPair::from_public_key`, `check_public_key`, `is_valid_public_key`, the
`is_valid_public_*_key` functions (`is_valid_public_curve_key` then accepts X-Wing curve keys,
even without `xkeys-pq`), `parse_decorated_nkey` and `parse_decorated_user_nkey`. In the same way
`xkeys-pq` makes `XKey::from_seed` and `XKey::from_public_key` accept X-Wing keys for every
`xkeys` user in the build. `public_key()` and `seed()` then return up to 4,156 characters. Code
that needs a classical key should check for one, with `matches!(kp, KeyPair::Ed25519(_))` (which
compiles in every build, since `KeyPair` is `#[non_exhaustive]`) or the string's length, rather
than rely on these to refuse others, and should not size storage for 56 or 58 characters.

ML-DSA is libcrux-ml-dsa's. Its README says that the portable and AVX2 code for field arithmetic,
NTT polynomial arithmetic and serialization is formally verified with hax and F*
([libcrux-ml-dsa](https://github.com/cryspen/libcrux/tree/main/libcrux-ml-dsa)); that claim does not
cover the rest of the crate, nor its NEON code, which signs and verifies on aarch64 (the crate
generates keys with the portable code). With `fips`, ML-DSA still uses libcrux, outside AWS-LC's
FIPS module. `docs/post-quantum.md` is the design note.

## Curve keys: `XKey`, under the `xkeys` feature

```toml
nats-nkeys = { version = "0.1", features = ["xkeys"] }
```

`XKey` holds a curve (X25519) key pair, or the public half of one, and seals and opens payloads in
the xkv1 format that Go nkeys' `Seal` and `Open` use: `xkv1`, a 24-byte nonce, then a NaCl box
made with crypto_box's `SalsaBox` (X25519, XSalsa20 and Poly1305). Sealed messages pass both ways
between this crate and Go nkeys, and `seal_with_nonce` produces Go's bytes exactly, for every
peer it accepts.

```rust
#[cfg(feature = "xkeys")]
{
    use nats_nkeys::XKey;

    let server = XKey::new();
    let client = XKey::new();
    // Each side knows only the other's public key.
    let to_server = XKey::from_public_key(&server.public_key()).unwrap();
    let from_client = XKey::from_public_key(&client.public_key()).unwrap();
    let sealed = client.seal(b"secret", &to_server).unwrap();
    assert_eq!(server.open(&sealed, &from_client).unwrap(), b"secret");
}
```

**A crypto_box defect, worked around.** crypto_box 0.9.1's `SecretKey::from_bytes` reduces the
clamped secret modulo the group order before the X25519 multiplication. RFC 7748, and Go, multiply
by the clamped secret itself. The two agree for an honest peer, whose public key is in the
prime-order subgroup, but not for a peer outside it (a point on the twist, or one with a
small-order component): with crypto_box 0.9.1 as it is, boxes to and from such peers do not match
Go's. nats-nkeys builds crypto_box's secret key from the unreduced clamped secret
(`Scalar::from_bits`, which is why it turns on curve25519-dalek 4's `legacy_compatibility`
feature), so its boxes match Go's for every peer it accepts. crypto_box fixed this after 0.9.1
([RustCrypto/nacl-compat#177](https://github.com/RustCrypto/nacl-compat/pull/177), in the 0.10
pre-releases); the workaround goes when a stable crypto_box release has the fix.

`XKey::from_seed` takes only an `SX` seed and `XKey::from_public_key` only an `X` key; a
`KeyPair` never holds a curve key. `from_public_key` accepts any 32-byte `X` key, as Go does.

**Low-order peers.** `seal` and `open` refuse a peer, the recipient or the sender, whose X25519
shared secret with the key is all zeros, with `ErrorKind::InvalidPeerKey`. That is the check of
RFC 7748 section 6.1, which libsodium and Go's `crypto/ecdh` make. Every low-order point, on the
curve or its twist and in any encoding, fails it, and no key made from a seed does. The check is
made on the computed secret, in constant time. Go nkeys v0.5.1 makes the same check (its xkv1
`Seal` and `Open` compute the shared secret with Go's `crypto/ecdh`), and the crate's Go vectors
show both refusing all 14 low-order encodings; Go nkeys v0.4.x seals to and opens from such a
peer.

**Not FIPS.** X25519 is not a FIPS-approved algorithm, so xkv1 is never FIPS-approved, whatever
library computes it.

**RUSTSEC-2026-0620.** crypto_box 0.9.1 uses the curve25519-dalek 4 line, and the `xkeys` feature
sets that line's floor at 4.1.3, the last 4.x release that is not yanked. Every 4.x release is
within the range of [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620), a bug
in the AVX-512 backend. The advisory names 5.1.0 as the only patched version, and as of
December 2026 upstream has published no 4.x release with the fix. The crate's use does not reach
it: 4.1.3 compiles that backend only on a nightly compiler; the advisory covers Edwards and Ristretto
multiplication by an attacker-chosen point, not the Montgomery-ladder X25519 that the box uses;
and the feature turns on curve25519-dalek 4's `precomputed-tables`, so deriving a public key
multiplies the fixed basepoint through a table rather than the vector backend. Ed25519 signing
and verifying use curve25519-dalek 5.1, which is fixed. Without `xkeys`, no 4.x version is in
your dependency tree.

With `xkeys` on, `cargo audit` and `cargo deny` report the advisory against curve25519-dalek
4.1.3. To record it after checking the reasoning above for your build:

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

## Post-quantum curve keys: X-Wing and xkv2, under the `xkeys-pq` feature

```toml
nats-nkeys = { version = "0.1", features = ["xkeys-pq"] }
```

`xkeys-pq` turns on `xkeys` and `pq`, and lets an `XKey` hold an X-Wing curve key, Go nkeys
v0.5's `xwing-ml-dsa-44`: one 32-byte master seed (`SXPQW…`, 61 characters), expanded with
HKDF-SHA256 into an X-Wing (MLKEM768-X25519) key and an ML-DSA-44 key, whose public keys together
are the curve public key (`XPQW…`, 4,053 characters; its ID is `XPQW…`, 60). Such a key seals and
opens in Go's xkv2 format: HPKE base mode (RFC 9180) with X-Wing, HKDF-SHA256 and AES-256-GCM,
with the sender's ML-DSA-44 signature inside, so the recipient knows who sealed it (and, unlike
xkv1, can prove it). A sealed message is `xkv2`, the 1,120-byte encapsulation, then the AEAD
ciphertext: 3,560 bytes more than the plaintext. The crate opens Go's xkv2 test vector.

```rust
#[cfg(feature = "xkeys-pq")]
{
    use nats_nkeys::{Algorithm, XKey};

    let server = XKey::new_with_algorithm(Algorithm::XWingMlDsa44).unwrap();
    let client = XKey::new_with_algorithm(Algorithm::XWingMlDsa44).unwrap();
    let to_server = XKey::from_public_key(&server.public_key()).unwrap();
    let from_client = XKey::from_public_key(&client.public_key()).unwrap();
    let sealed = client.seal(b"secret", &to_server).unwrap();
    assert_eq!(&sealed[..4], b"xkv2");
    assert_eq!(server.open(&sealed, &from_client).unwrap(), b"secret");
}
```

- The key's algorithm picks the format: an X25519 key seals xkv1 to X25519 keys, an X-Wing key
  xkv2 to X-Wing keys, and mixing them is refused with `IncorrectKeyType`. `XKey::new`
  generates X25519, as Go nkeys v0.5.1's `CreateCurveKeys` does; `new_with_algorithm` and
  `from_raw_seed` take the algorithm, and `algorithm()` and `id()` report it.
- As in Go, `seal` refuses a recipient whose X25519 part gives an all-zero X25519 shared secret
  (`InvalidPeerKey`), and `open` refuses an encapsulation whose X25519 part does, which the
  X-Wing draft does not ask for. `XKey::from_public_key` checks the ML-KEM-768 part as Go does
  and takes any X25519 part.
- `open` fails with `InvalidPayload` when the message does not open and with `VerifyError` when
  it opens but the sender's signature does not verify; Go returns one error for both.
- `seal` draws the X-Wing randomness and the signature's randomness from the operating system.
  `seal_with_randomness` takes the 64 bytes of X-Wing randomness and signs with ML-DSA's
  deterministic variant, for known-answer tests and wasm32-unknown-unknown; reusing its
  randomness for two messages to the same recipient reveals both. Go's `SealWithRand` refuses
  caller randomness for xkv2.
- The HPKE key schedule is written here from RFC 9180 over hkdf and aes-gcm, not taken from an
  HPKE crate: xkv2 needs one suite in base mode, its primitives come from RustCrypto crates, and
  what remains is a short key schedule that known-answer tests pin, so a crate would add a
  dependency and another party to trust for little code. A unit test runs the
  crate's own key schedule, export and base nonce on RFC 9180's test vector A.1.1 (whose suite
  differs from xkv2's only in the suite identifier and the AES key length, both parameters of that
  code), with an AES-128-GCM seal at sequence 0 built in the test; the crate's AES-256-GCM call is
  checked by opening Go's xkv2 vector.

## Signing with AWS-LC: the `aws-lc` and `fips` features

```toml
[dependencies]
nats-nkeys = { version = "0.1", features = ["fips"] }   # or "aws-lc"
```

Exactly one library signs and verifies Ed25519 in a build: ed25519-dalek by default, or aws-lc-rs
with `aws-lc` (AWS-LC's default build, through aws-lc-sys) or `fips` (AWS-LC's FIPS code line,
through aws-lc-fips-sys). With both on, the FIPS build signs, though aws-lc-sys is still compiled.
Cargo unifies features across a build, so if any crate in the tree turns either on, every user of
nats-nkeys in that build signs with AWS-LC. On wasm32 the two features change nothing: aws-lc-rs
is not built there, and ed25519-dalek signs. No aws-lc-rs type appears in the API, and `XKey`
stays on crypto_box, since AWS-LC has no NaCl box. ML-DSA and xkv2 (`pq`, `xkeys-pq`) are not
covered by these features either: they always use libcrux, x-wing, hkdf and aes-gcm, outside
AWS-LC and its FIPS code line.

**The same bytes and verdicts as Go.** Key parsing and the check of a signature's `S` are made by
the crate, in front of either library, so both backends refuse the same keys and signatures. The
tests run against whichever backend the build has: both sign Go's signatures byte for byte, and
give Go nkeys' verdict on all 225 Ed25519 edge vectors and in the differential tests.

AWS-LC's own verify differs from Go's `crypto/ed25519` on keys whose encoding is not canonical,
in some of its builds. aws-lc-sys (the `aws-lc` feature, with or without assembly), and the FIPS
build where it runs the s2n-bignum kernels (see below), refuse a key whose `y` is not below the
field prime, and a key whose `x` is 0 with the sign bit set (−0). Go reduces `y` and ignores the
sign of 0. The FIPS build's C code, which runs without assembly and on the other platforms,
refuses neither, as Go.

- Every −0 encoding is of a small-order point, (0, 1) or (0, −1), such as ed25519-speccheck case 11,
  and so is every key whose reduced `y` gives a small-order point. The crate refuses those keys
  when it parses them, as Go nkeys does, so its verdict is Go nkeys' whichever build verifies.
- Any other key whose `y` is not below the prime is accepted, as Go nkeys accepts it. A signature
  Go accepts for such a key needs the point's discrete logarithm, and no seed gives such a key,
  since a seed's public key is always canonically encoded, so nobody holds one: every build
  refuses every signature that can be made.

**FIPS, as of 2026-12-14: the `fips` feature is not a validated module.** NIST's FIPS 140-3
certificates #5596 and #5595 are for the AWS-LC 4 Cryptographic Module (static and dynamic),
validated on 2026-11-19. What they cover is narrower than any build of this crate:

- **The module.** Section 11.1 of each Security Policy defines it as AWS-LC FIPS 4.0.0, built from
  the sources of aws/aws-lc commit 1276fc7d9cd0f509000294e9657914c3a23e65d2, with "no additions,
  deletions, or alterations", by `cmake3 -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo` (with
  `-DBUILD_SHARED_LIBS=1` for the dynamic module) on Amazon Linux 2023. A module not installed
  that way is "not considered a validated module".
- **Ed25519 in the module.** Table 5 of each Security Policy (Approved Algorithms) lists EDDSA
  KeyGen, SigGen and SigVer for "Curve - ED-25519", pure mode included, which is the mode this
  crate uses. They are approved services of that module, AWS-LC FIPS 4.0.0 as section 11.1
  defines it, not of a `fips` build of this crate.
- **The environments.** Table 3 of each Security Policy lists the tested environments: Amazon
  Linux 2023 on Amazon EC2 c6i.metal, r8g.metal-24xl and c7a.metal. Vendor-affirmed environments
  are "N/A for this module". macOS, Windows and every other Linux distribution are outside it;
  CI builds and tests `fips` on macOS and Linux runners as a software check, not as FIPS
  environments.
- **What `fips` builds.** aws-lc-fips-sys 0.14 (aws-lc-rs 1.19 requires `^0.14.2`), which builds
  AWS-LC-FIPS 4.2.0 with its own CMake builder, on any operating system it supports. That is the
  same FIPS-module code line, running in FIPS mode (`aws_lc_rs::try_fips_mode` succeeds), not the
  module the Security Policy defines. AWS-LC FIPS 4.2.0's own service indicator does report the
  Ed25519 signing and verifying calls this crate makes as approved services (checked on macOS
  arm64).
- **Linking an existing install.** aws-lc-fips-sys can link an AWS-LC already installed
  elsewhere, through `AWS_LC_FIPS_SYS_SYSTEM_DIR`. That is untested with this crate, and whether
  such an install is the validated module is for you to establish.
- **Externally loaded keys.** The certificates carry the caveat "No assurance of minimum security
  of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with
  externally loaded SSPs". Our reading, not a NIST statement: it covers every key pair this crate
  builds under `fips`. `KeyPair::new` and the generators fill the seed from the operating system
  through `getrandom` and load it into AWS-LC; `from_seed` and `new_from_raw` load a seed you
  supply. A seed that AWS-LC generated, exported and loaded back is still loaded from outside.
- **X25519**, and so xkv1 and `XKey`, is not a FIPS-approved algorithm and runs in crypto_box,
  outside AWS-LC, whatever the feature.

Whether a given build meets your FIPS requirement is your compliance call. The crate documents
this and does not enforce it: features are additive, so `fips` does not turn off `xkeys` or key
generation.

**What is verified.** Ed25519's encode, decode, scalar-multiply and mod-n routines run AWS-LC's
s2n-bignum kernels, machine-checked in HOL Light for functional correctness, constant time and
memory safety, only where AWS-LC's build selects them:

- aws-lc-sys (`aws-lc`): x86_64 and aarch64 under Linux, Apple platforms, OpenBSD, FreeBSD and
  NetBSD, with assembly built; on x86_64 only if the assembler is new enough for ADX and AVX2
  (`MY_ASSEMBLER_IS_TOO_OLD_FOR_ADX_AVX2` not set).
- aws-lc-fips-sys (`fips`): the same, but not NetBSD, and on x86_64 only if the assembler is new
  enough for AVX-512 (`MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX` not set).

Elsewhere (Windows, other platforms, builds without assembly) AWS-LC runs its C code. Its field
arithmetic (`third_party/fiat/curve25519_64.h` and `_32.h`) is generated by
[fiat-crypto](https://github.com/mit-plv/fiat-crypto) (`unsaturated_solinas`, per the files'
headers), which its README describes as synthesizing correct-by-construction code, with its proofs
in Coq. The same README, under "Status of Backends", says that only the Bedrock2 backend has
proofs of its output step and that "none of the other backends have any proofs about them"; these
files come from the C backend. The curve code around that arithmetic is not machine-checked.
AWS-LC's C glue, the aws-lc-rs layer and SHA-512 on arm64 are not verified anywhere. So the claim
is curve kernels machine-checked, not verified signing. Both sys crates
can also link an AWS-LC found on the system, through `OPENSSL_DIR` or pkg-config; then the version
and kernel statements above may not hold.

**Building.**

- `aws-lc` needs a C compiler. On Windows x86_64, nats-nkeys turns on aws-lc-rs' `prebuilt-nasm`
  for aws-lc-sys, so the `aws-lc` build needs no NASM install.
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

An Ed25519 key pair owns one copy of its seed per signing library, and an ML-DSA key pair two
secrets:

- **ed25519-dalek**, the default: one copy, inside ed25519-dalek's signing key, wiped when the key
  pair, or any clone of it, is dropped.
- **AWS-LC**, with `aws-lc` or `fips`: two copies. The crate's own, wiped when the key pair or
  clone is dropped, is what `seed()` encodes. AWS-LC's, inside its key object, is shared by the
  clones of a key pair, and AWS-LC wipes it when it frees the object, after the last clone is
  dropped (with AWS-LC's default allocator; a custom allocator installed in AWS-LC decides for
  itself). The crate never reads the seed back from aws-lc-rs, whose `seed()` returns an unwiped
  copy.
- **ML-DSA**, with `pq` (libcrux-ml-dsa, whatever the Ed25519 library): the seed, in a buffer wiped
  when the key pair, or any clone of it, is dropped, which `seed()` encodes; and libcrux's
  expanded signing key (2,560, 4,032 or 4,896 bytes), which libcrux's key generation writes
  straight into a heap buffer that the key pair, or the clone, wipes on drop.
  `tests/mldsa_wipe.rs` checks both with an allocator that inspects every freed block.

An `XKey` owns one copy of its seed, in a buffer wiped when it, or any clone of it, is dropped. An
X-Wing `XKey` (`xkeys-pq`) owns its master seed, wiped the same way; the X-Wing seed derived from
it, inside x-wing's decapsulation key, which x-wing wipes on drop (its `zeroize` feature, which the
crate turns on); and an ML-DSA-44 key pair, as above. `seed()`, and `XKey::private_key()`, return a
`SecretString`, wiped on drop and redacted by `Debug`. Seeds are decoded and encoded in buffers that
are wiped. `decode_seed` returns the raw seed by value, unwiped, for compatibility; prefer
`KeyPair::from_seed` or `XKey::from_seed`.

Wiping on drop shortens how long a secret stays in memory; it does not guarantee that no copy
remains. These copies are not wiped:

- **Moves.** Rust moves a value by copying its bytes and does not clear the place it leaves, so
  moving a signing key into a key pair, a key pair out of a constructor, or an `XKey` can leave an
  unwiped copy of the seed in a stack frame. With AWS-LC the crate's own copy moves the same way;
  AWS-LC's stays where AWS-LC allocated it.
- **Arguments by value.** The `[u8; 32]` passed to `KeyPair::new_from_raw` or
  `XKey::new_from_raw`: the crate wipes only its own copy. The seed slice given to
  `KeyPair::from_raw_seed` or `XKey::from_raw_seed` stays the caller's.
- **The codec.** Its local variables hold seed bits while a seed is encoded or decoded.
- **`XKey` construction.** Deriving the public key builds crypto_box's `SecretKey` once from a
  copy of the seed.
- **Each `XKey::seal` and `open`.** The call copies the seed, clamps it (another copy), and builds
  crypto_box's `SecretKey` from the clamped value. The X25519 shared secret it computes for the
  all-zero check is held in a buffer wiped on drop. crypto_box 0.9.1 wipes the `SecretKey`'s scalar
  when it is dropped but not its copy of the key bytes
  ([RustCrypto/nacl-compat#191](https://github.com/RustCrypto/nacl-compat/issues/191)); that is
  tracked until a crypto_box release fixes it. Both Montgomery ladders' intermediate values and the
  Poly1305 state are not wiped either. crypto_box does wipe the shared secret and the box key it
  derives.
- **ML-DSA key generation** (`pq`). The seed is passed to libcrux by value, a copy on the stack,
  and libcrux's intermediate values (the expanded matrix, s1, s2, t0 among them) stay on its stack.
- **Each ML-DSA signature.** libcrux's intermediate values, the secret vectors and the mask among
  them, stay on its stack. The 32 bytes of hedging randomness are copied out of their wiped
  buffer into the call; they are of little use without the key, but they are a copy.
- **X-Wing keys** (`xkeys-pq`). The crate wipes what it holds: the master seed, the two HKDF outputs
  (the X-Wing seed and the ML-DSA-44 seed), the PRK bytes and the HMAC and SHA-256 state of every
  HKDF it runs (the seed expansion and the HPKE key schedule: `xkeys-pq` turns on sha2's `zeroize`
  feature, which digest and block-buffer follow), the shared secret (copied out of x-wing's return
  value, which is then wiped in place), the HPKE key, base nonce, exporter secret and auth export,
  its copies of the encapsulation randomness and of the ephemeral X25519 secret, and the buffers the
  AEAD seals and opens in. Not wiped: the X-Wing seed and the ML-DSA-44 seed, each passed by value
  once when the key is derived (into x-wing and into libcrux's key generation); the ephemeral X25519
  secret, passed by value into the all-zero check's multiplication; the encapsulation randomness,
  moved into x-wing's call; HKDF-Expand's intermediate output blocks, on hkdf's stack; the padded
  key block hmac 0.13 builds on its stack whenever an HMAC is keyed, left there XORed with the outer
  pad constant 0x5c, so as good as the key, for every HMAC key: the X-Wing shared secret (the salt
  of the HPKE `secret` extraction), the HPKE `secret` and exporter secret, and the master seed's
  PRK, as well as hmac's inner-hash output while it finishes each HMAC; and each `open`'s expansion
  of the X-Wing seed into ML-KEM-768 and X25519 keys, and x-wing's and ml-kem's intermediate values
  in `seal` and `open` (x-wing's `zeroize` feature, which the crate turns on, asks ml-kem and
  x25519-dalek to wipe their keys; not checked here).

The base32 and CRC code is not constant-time, as in Go nkeys.

## Targets and features

Key generation (`KeyPair::new`, `new_user` and the like, and `XKey::new`) and `XKey::seal` use the
operating system's random number generator through `getrandom`, on every target but
wasm32-unknown-unknown, which has none; so do ML-DSA's hedged `sign` and `sign_with_context`
(`pq`), which fail with `SignatureError` there (use `mldsa::KeyPair::sign_with_randomness`, and
`XKey::seal_with_randomness` for xkv2). There, build key pairs with `KeyPair::new_from_raw` or
`XKey::new_from_raw` from randomness you supply, and seal with `XKey::seal_with_nonce`. The crate
builds for wasm32-unknown-unknown and wasm32-wasip2 with each of its features (CI builds the
`--no-default-features`, the default, `xkeys`, `xkeys,aws-lc,fips` and `xkeys-pq,aws-lc,fips`). On
wasm32-unknown-unknown, `read_key_file` is left out too; `parse_key_file` and the credentials
parsers, which take the contents, are there.

| Feature | Default | Gives |
|---|---|---|
| `pq` | on | ML-DSA-44, ML-DSA-65 and ML-DSA-87 key pairs, post-quantum key strings and IDs, signing contexts, through libcrux-ml-dsa |
| `xkeys` | off | `XKey`: curve keys and the xkv1 box, through crypto_box 0.9.1 |
| `aws-lc` | off | Ed25519 signing and verifying through aws-lc-rs on AWS-LC's default build, in place of ed25519-dalek; nothing on wasm32 |
| `xkeys-pq` | off | turns on `xkeys` and `pq`: X-Wing curve keys and the xkv2 sealed format |
| `fips` | off | the same through AWS-LC's FIPS code line, aws-lc-fips-sys (not a validated module; needs CMake, Perl and Go, on Windows also Ninja and libclang, and on Windows x86_64 also NASM); nothing on wasm32 |

The minimum supported Rust version is 1.88, in every build. `pq`, which is on by default, needs
it: the libcrux 0.0.13 crates behind libcrux-ml-dsa declare 1.88, and the crate's own code uses
let-chains, which are stable from 1.88. The Ed25519-only build (`default-features = false`) has no
libcrux, but the crate's `rust-version` is 1.88 for it too. `xkeys-pq` would need only
1.87 by itself: x-wing reaches ctutils through ml-kem and digest, and every ctutils release past
RUSTSEC-2026-0385 (non-constant-time masks) needs 1.87, as does ml-kem 0.3.4 and later, which
harden their reductions with them. With `xkeys-pq` the crate asks for ctutils 0.4.7 and ml-kem
0.3.4 at least, so a dependent's resolution moves past the affected ctutils 0.4.2. (A library's
lock file reaches no dependent; this crate's own lock pins ctutils 0.4.9 and ml-kem 0.3.6 for its
CI.)

## Dependencies

| Crate | Why |
|---|---|
| ed25519-dalek 3 | Ed25519 signing and verifying, with its `fast` and `zeroize` features |
| curve25519-dalek, at least 5.1.0 | the canonical-S check in `verify`, and with `xkeys-pq` the all-zero X25519 check of an xkv2 seal (`MontgomeryPoint`); the floor keeps 5.0.0, affected by RUSTSEC-2026-0620, out of the resolution |
| zeroize | wiping secrets |
| getrandom 0.4 | key generation and seal nonces, on targets with an OS random number generator |
| aws-lc-rs 1.19, with `aws-lc` or `fips`, not on wasm32 | Ed25519 signing and verifying through AWS-LC, default features off; `prebuilt-nasm` on Windows |
| crypto_box 0.9.1, with `xkeys` | the xkv1 box: `SalsaBox`, default features off |
| curve25519-dalek, at least 4.1.3, with `xkeys` | the 4.x line crypto_box uses: its floor, `precomputed-tables` (see RUSTSEC-2026-0620 above), `legacy_compatibility` for the crypto_box workaround above, and `zeroize`, which crypto_box 0.9.1 already turns on, named so the wiping of the scalar and of the low-order check's shared secret does not depend on that |
| subtle 2.6, with `xkeys` | the constant-time comparison of the all-zero X25519 check in `seal` and `open` |
| libcrux-ml-dsa 0.0.13, with `pq` | ML-DSA-44, ML-DSA-65 and ML-DSA-87, with FIPS 204 contexts and key generation from the 32-byte seed; parts formally verified, as its README says (see above); default features off |
| sha2 0.11, with `pq` | SHA-256, SHA-384 and SHA-512 of the post-quantum IDs; already in the tree through ed25519-dalek. With `xkeys-pq`, its `zeroize` feature, which makes SHA-256's state, and so the HMAC state of every HKDF, wipe on drop |
| x-wing 0.1.1, with `xkeys-pq` | X-Wing (MLKEM768-X25519), the KEM of xkv2, with `hazmat` (encapsulation from given randomness) and `zeroize` |
| hkdf 0.13 and aes-gcm 0.11, with `xkeys-pq` | the HPKE key schedule (RFC 9180) and AEAD of xkv2 |
| ctutils ≥ 0.4.7 and ml-kem ≥ 0.3.4, with `xkeys-pq` | not used directly: floors that keep every dependent's resolution past RUSTSEC-2026-0385 and on ml-kem's hardened releases (both need Rust 1.87) |

## Testing

```sh
cargo test                              # the default build, with pq
cargo test --no-default-features        # the Ed25519-only build
cargo test --features xkeys
cargo test --features xkeys-pq
cargo test --features xkeys,aws-lc   # also fips, which needs CMake, Perl and Go
cargo test spec_vectors -- --nocapture   # the conformance vectors, with a summary
```

`tests/data/README.md` says where each data file comes from.

- **The NATS nkeys conformance vectors.** The crate agrees with every vector it runs, except
  two permitted rejections of Ed25519 keys that are not curve points, and nine keys with
  whitespace around them, which the vectors refuse and the crate reads after trimming, as Go nkeys
  v0.5.1 does (`tests/data/deviations.txt`). Without the `xkeys` feature it does not run the
  curve key pair cases, which need `XKey`.
- **Go nkeys' vectors** (`tests/go_vectors.rs`), written by the Go program in `govectors/` with
  the Go nkeys version its `go.mod` pins, v0.5.1: keys, signatures and sealed payloads byte for
  byte, and parsing, where Go accepts what the crate refuses only in one deliberate class (Ed25519
  keys that are not curve points), and malformed curve peers, where Go's xkv1 `Seal` and `Open`
  also drop CR and LF inside a peer string, which the crate refuses. Both refuse the 14 low-order peers in `seal` and `open`. CI
  writes the file again and fails if it differs; a weekly read-only job writes it with the latest
  Go nkeys release and fails, with the diff, if anything changes, so a maintainer can bump the
  pin by hand.
- **The `nkeys` crate** (`tests/differential.rs`), version 0.4.5, as a dev-dependency: the same
  seeds, public keys, signatures and boxes for random keys, each opening the other's, and every
  parse on which the two disagree in a known class.
- **Ed25519 edge vectors** from ed25519-speccheck and Wycheproof, with Go's verdicts: the crate
  gives Go nkeys' verdict on every case.
- **Go nkeys' post-quantum vectors** (`tests/pq_vectors.rs` under `pq`, `tests/xkv2.rs` under
  `xkeys-pq`), from Go nkeys v0.5.1: every key string, ID and private key, the deterministic
  signatures with and without a NATS context, the invalid inputs, the curve keys, and the xkv2 and
  xkv1 decryptions. `tests/pq_api.rs` covers the post-quantum API's refusals and round trips,
  `tests/mldsa_wipe.rs` the wiping of ML-DSA secrets, and unit tests run the crate's HPKE key
  schedule, export and base nonce on RFC 9180's vector A.1.1 (with an AES-128-GCM seal at sequence
  0) and on an X-Wing vector from Go's `crypto/hpke` test data, which also checks x-wing.
- **Post-quantum strings in every build** (`tests/post_quantum_strings.rs`, which runs with and
  without the features): recognized by `is_post_quantum_key`, found in key files, and refused with
  `PostQuantumNotEnabled` (or `IncorrectKeyType` for the wrong kind of key) where the build lacks
  the feature, from strings built by an encoder of the test's own and checked against a Go vector
  seed.
- **Fuzzing** (`fuzz/`, with cargo-fuzz on nightly): key and seed parsing, the credentials
  parsers, `open`, and round trips; `decode_key` (every kind and algorithm of key string) and
  `open_xkv2` (xkv2 sealed messages).

```sh
cargo +nightly fuzz run decode_public_key   # also decode_seed, creds, open, round_trip, decode_key, open_xkv2
```

CI runs the tests with each signing backend: ed25519-dalek, `aws-lc` and `fips`, each with and
without `xkeys` (`fips` on Linux and macOS only), and the Ed25519-only build with
`--no-default-features`. It also checks the crate without
dev-dependencies, and runs cargo-deny on the default features, which include `pq` (`deny.toml`, no advisory
exception), on `xkeys` (`deny-xkeys.toml`, the one exception above), on `aws-lc` and `fips`
(`deny-aws-lc.toml`, no exception, with AWS-LC's licenses), and on `xkeys-pq`
(`deny-pq.toml`, the `xkeys` exception). It tests on 1.88, the minimum supported version, and
stable, `xkeys-pq` also with `aws-lc`.

## What is verified

The crate's own code is tested, as above, and not formally verified. Beneath it:

- **Ed25519 with ed25519-dalek, the default.** curve25519-dalek's field arithmetic is written by
  hand unless the final build picks its `fiat` backend, whose field arithmetic is generated by
  [fiat-crypto](https://github.com/mit-plv/fiat-crypto). Only the build of the final binary can
  pick it, so this crate cannot pick it for you:

  ```sh
  RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"' cargo build --release
  ```

  On one Apple M1 Max, with curve25519-dalek 5.1.0 and Rust 1.97, it made signing about 10%
  slower and verifying about 13% slower; other machines are unmeasured. As with AWS-LC's copy of
  that arithmetic (see "What is verified" under the AWS-LC section), fiat-crypto's README says that
  none of its backends but Bedrock2 has proofs about its output, and this is its Rust output. With
  `xkeys`, the setting also reaches the curve25519-dalek 4 that crypto_box uses.
- **Ed25519 with `aws-lc` or `fips`.** Curve kernels are machine-checked where AWS-LC's build
  selects them, as the AWS-LC section says.
- **ML-DSA, under `pq`.** libcrux-ml-dsa's README says that its portable and AVX2 field
  arithmetic, NTT and serialization are formally verified; that leaves out the rest of the crate
  and its NEON code, which signs and verifies on aarch64. See the post-quantum section.
- **The xkv1 box, under `xkeys`.** crypto_box's XSalsa20-Poly1305 and X25519 are tested, not
  verified: no maintained, verified NaCl box exists in Rust, and this crate does not build one
  from verified parts.
- **xkv2, under `xkeys-pq`.** x-wing, hkdf, aes-gcm and the crate's HPKE key schedule are tested
  against RFC 9180's and Go's vectors, not verified.
- **The codec core.** Written so that it translates to Lean, with no proofs published; see the
  next section.

## Kept translatable to Lean

The codec core, `src/codec.rs`, is base32, CRC-16, the prefix and role rules, and the role checks
of the key pair, which decide before the signature library is called. It is written in the
subset of Rust that [Charon](https://github.com/AeneasVerif/charon) and
[Aeneas](https://github.com/AeneasVerif/aeneas) translate to Lean. `fv/` compiles the file on its
own, under `#![no_std]` with no dependencies, and `scripts/check-aeneas.sh` runs Charon and Aeneas
on it and fails on any error, `sorry` or `axiom` in the generated Lean, or on a public function
with no Lean definition. CI runs the same check. That is all that is checked: this repository
publishes no proofs, so the check shows that the file can be translated and that the translation
is free of `sorry` and `axiom`, not that the file is correct.

```sh
CHARON=/path/to/charon AENEAS=/path/to/aeneas scripts/check-aeneas.sh
```

Use the `charon` that ships with the Aeneas release, and the Rust nightly its `rust-toolchain`
file names.

## Feedback

We encourage all folks in the NATS and Rust ecosystems to help us improve this library. Please open issues, submit PRs, etc. We're available in the `rust` channel on [the NATS slack](https://slack.nats.io) as well!

## License

Apache-2.0. Copyright The NATS Authors.
