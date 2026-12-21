# Post-quantum keys: design note

nats-nkeys adds the post-quantum keys of Go nkeys v0.5.1 (from
[nats-io/nkeys#101](https://github.com/nats-io/nkeys/pull/101)), byte-compatible with Go: the same
seed string gives the same keys, IDs and deterministic signatures, and sealed payloads pass both
ways. Go defines the formats; where this note and Go differ, Go is right and this note is wrong.

## Features

| Feature | Gives | New dependencies |
|---|---|---|
| `pq` (default) | ML-DSA-44/65/87 signing keys of every signing role, post-quantum key strings and IDs, signing with a FIPS 204 context | libcrux-ml-dsa 0.0.13, sha2 0.11 (already in the tree) |
| `xkeys-pq` | turns on `xkeys` and `pq`; X-Wing + ML-DSA-44 `XKey`s and the xkv2 sealed format | x-wing 0.1.1 (ml-kem, x25519-dalek, sha3, shake), hkdf 0.13, aes-gcm 0.11 |

`pq` is a default feature, as Go nkeys always supports ML-DSA keys, so the default build carries
libcrux-ml-dsa; `default-features = false` gives the Ed25519-only build. The crate's `rust-version`
is 1.88, the minimum of the libcrux 0.0.13 crates behind `pq`. On its own `xkeys-pq`'s dependencies
need 1.87 (ctutils past RUSTSEC-2026-0385, which x-wing reaches, and ml-kem 0.3.4 and later); it
asks for ctutils ≥ 0.4.7 and ml-kem ≥ 0.3.4 so that dependents get them too. The Ed25519-only build,
and `xkeys` alone, gain no dependency. They recognize post-quantum strings (a codec module compiled
in every build, without sha2): `parse_decorated_jwt` never returns a post-quantum seed as the JWT,
`parse_key_file` finds post-quantum keys, and the constructors refuse a valid one with
`ErrorKind::PostQuantumNotEnabled`, naming the missing feature. Their new public items are
`is_post_quantum_key`, `algorithm`, `prefix`, the `Algorithm` type and five `ErrorKind` variants
(both types are `#[non_exhaustive]`).

## API

The algorithm is a value, not a key type. `Algorithm` (`#[non_exhaustive]`) is Go's `Alg`:
`Ed25519`, `X25519`, `MlDsa44`, `MlDsa65`, `MlDsa87`, `XWingMlDsa44`, with Go's names
(`ml-dsa-44`, ...). `KeyPairType` stays the role. `Algorithm` is exported in every build, with or
without `pq`, so that `algorithm` can give one there: a build without `pq`
reads a key's algorithm from its header as Go's `Algorithm` does, which jwt v2.9.0's checks need
to reach Go's verdicts.

- `KeyPair` gains a variant, `MlDsa(mldsa::KeyPair)`. `KeyPair::from_seed` and
  `KeyPair::from_public_key` take either kind of seed or public key.
- Every constructor that makes a key takes its algorithm, and the crate has no default, as Go
  nkeys main has none: the v1 API of
  [nats-io/nkeys#108](https://github.com/nats-io/nkeys/pull/108), merged and not yet tagged (no
  v1.0.0 is released). 0.2.0 made this change; 0.1 defaulted to Ed25519 and X25519, as Go v0.5.1,
  the latest release, does, and Go's pull request #101 defaulted to ML-DSA-44 until its release:
  a default moves, and each move silently changes what the same code makes.
  `KeyPair::new(role, alg)`, the `new_user(alg)` family and `from_raw_seed(role, alg, &seed)` (Go
  nkeys main's `CreatePair`, `CreateUser` and `FromRawSeed`) take a `SigningAlgorithm`;
  `XKey::new(alg)` and `XKey::from_raw_seed(alg, &seed)` (Go nkeys main's `CreateCurveKeys` and
  `FromRawSeed` with the curve prefix) a `CurveAlgorithm`. The two
  narrower enums make a signing algorithm for a curve key, and the reverse, a compile error;
  `Algorithm` stays what the decoders report, with `From` and `TryFrom` between it and them.
  Every variant exists in every build: an algorithm the build lacks the feature for is refused at
  run time with `ErrorKind::PostQuantumNotEnabled`, after the checks that hold in every build (the
  role, then a raw seed's length).
- `algorithm()`, and `id()`: the public key for Ed25519, the hash ID for ML-DSA. Both are in every
  build, so a child key can take its issuer's algorithm, `KeyPair::new_user(account.algorithm())`,
  without `pq`.
- `sign` / `verify` are the empty context. `sign_with_context(input, ctx)` /
  `verify_with_context(input, sig, ctx)` take `&[u8]`, at most 255 bytes, else
  `ErrorKind::InvalidContext`; a non-empty context on Ed25519 is `ErrorKind::ContextNotSupported`
  (Go's `ErrInvalidContext`, `ErrContextNotSupported`).
- Constants, each defined once: `CONTEXT_CLIENT_AUTH_NONCE_V1`, `CONTEXT_LEAF_AUTH_NONCE_V1`,
  `CONTEXT_PROXY_AUTH_NONCE_V1` (byte strings, Go's values), and
  `MAX_CONTEXT_LENGTH`. The xkv2 sender context stays private, as in Go.
- ML-DSA signing is hedged (32 bytes from getrandom per signature), as Go's `Sign`.
  `mldsa::KeyPair::sign_with_randomness(input, ctx, &[u8; 32])` takes FIPS 204's `rnd` from the
  caller; all zero is the deterministic variant, Go's
  `crypto/mldsa` `SignDeterministic`; it serves the known-answer tests and
  wasm32-unknown-unknown, where hedged signing fails with `SignatureError`.
- Key strings: `decode_key(&str) -> DecodedKey` (kind, role, algorithm, payload wiped on drop; Go's
  `Inspect`), `encode_seed`, `encode_public_key` (Go's `EncodeSeedWithAlg`, `EncodeWithAlg`, with
  the payload length checked), `id_from_public_key`, `match_public_key_to_id`, `check_id`,
  `is_valid_id` and the typed `is_valid_*_id`. `check_public_key` and `is_valid_public_*` accept
  full post-quantum public keys. An ID is not a public key and a full post-quantum public key is not
  an ID (`IncorrectKeyType`).
- The module-level `decode_seed` and `from_public_key` are Go nkeys main's `DecodeSeed` and
  `FromPublicKey`: each returns the prefix byte, the `Algorithm` and a `Vec<u8>`, for a seed or
  full public key of any algorithm, in every build, since they decode and make no key.
  `from_public_key` checks the key material as `FromPublicKey` does (an X-Wing key's ML-KEM-768
  part, with the crate's own check, compiled into every build); `decode_seed`'s seed is not wiped.
  Whether a build can use a key is what `KeyPair::from_public_key`, `XKey::from_public_key` and
  `check_public_key` answer. 0.2.0 made this change; 0.1 returned
  `(u8, [u8; 32])` and refused every post-quantum string with `InvalidAlgorithm`, as Go v0.5.1's
  classical-only `Decode` and `DecodeSeed` did.
- In every build, `algorithm` and `prefix` (Go's `Algorithm` and `Prefix`) read only the encoding,
  the CRC and the header of a key string of any kind, and a seed's length: nothing is trimmed, and
  any other kind of key may have a payload of any length.
- Public keys and signatures cross the API as `String`, `&[u8]` and `Vec<u8>`; no new public type
  has a fixed key or signature size.
- Errors: five new kinds, in every build: `PostQuantumNotEnabled` (a valid post-quantum key
  string, or a post-quantum algorithm given to a constructor, in a build without the feature it
  needs), `InvalidAlgorithm` (role and algorithm do not go together, unknown name),
  `InvalidContext`, `ContextNotSupported`, `KeyIdMismatch`.

The two halves of the API differ in shape, by choice: signing keys are a top-level enum,
`KeyPair`, over concrete types (`ed25519::KeyPair`, `mldsa::KeyPair`), while curve keys stay one
type, `XKey`, holding X25519 or X-Wing behind a private variant, as Go has one curve key-pair type.
So `seal_with_nonce` is an X25519-only method of a type that is now multi-algorithm, and a caller
cannot say "X25519 only" in the type; nothing needs to change for that before 1.0 unless symmetry
is wanted.

## Parsing

As the rest of the crate: one canonical string per key, after the whitespace around it is trimmed,
as Go's `From*`, `Inspect` and `DecodeSeed` trim it (Unicode white space; the checks
`check_public_key`, `is_valid_*`, `check_id`, `id_from_public_key` and `match_public_key_to_id` trim
nothing, as Go's `IsValid*`, `IDFromPublicKey` and `MatchPublicKeyToID` do not). Headers, reserved bits,
role/algorithm pairs and payload lengths are Go's `decodeHeader` and `decodeSeedRaw`. The classical
paths keep going through the Aeneas-checked `codec.rs`; the post-quantum codec is a new module,
`pqcodec.rs`, outside that check, reusing the core's base32 and CRC. A string goes to it only if it
has a post-quantum length and spells `PQ` after the role letter, so classical inputs keep their
classical errors. Key material: any ML-DSA public key of the right length is valid (FIPS 204
`pkDecode` cannot fail); an X-Wing key's ML-KEM-768 part must pass the FIPS 203 modulus check, as
Go's crypto/hpke requires.

## xkv2

`XKey` gains X-Wing keys: one 32-byte master seed, HKDF-SHA256-expanded into the X-Wing seed and
the ML-DSA-44 seed; seal is HPKE base mode (X-Wing, HKDF-SHA256, AES-256-GCM) with an ML-DSA-44
signature of `export || SHA-256(pt)` under the sender context, as in Go. The HPKE key schedule
is written from RFC 9180 over hkdf and aes-gcm, not taken from an HPKE crate: it is short and
pinned by known-answer tests, and a crate would add a dependency and another party to trust
(the comment above the key schedule in `src/xkv2.rs` says more). A unit test runs it on RFC
9180's vector A.1.1. As in Go, `seal` refuses a recipient whose X25519 part gives an all-zero shared secret and
`open` refuses an all-zero decapsulation (x-wing's `DecapsulationKeyRejectNonContrib`).
`seal_with_randomness` takes the 64 bytes of X-Wing encapsulation randomness and signs with the
deterministic variant: the wasm32-unknown-unknown path, and byte-exact tests.

## Not done

PEM and PKIX encodings; ML-DSA through AWS-LC under `fips` (ML-DSA always uses libcrux, outside
any FIPS module); private-key strings for ML-DSA key pairs (Go's `PrivateKey`).
