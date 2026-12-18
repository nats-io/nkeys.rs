# Changelog

All notable changes to nats-nkeys are recorded here.

## Unreleased (0.2.0)

Every constructor that makes a key takes its algorithm, and the crate picks none for the caller,
as Go nkeys does on its main branch: the v1 API of
[nats-io/nkeys#108](https://github.com/nats-io/nkeys/pull/108), merged on 2026-12-16 and not yet
tagged (no v1.0.0 is released; v0.5.1, the latest release, still defaults to Ed25519 and X25519).
0.1 picked Ed25519 for signing keys and X25519 for curve keys; a default has to change some day,
and the change is silent: the same code starts making keys that released clients cannot load.
This is a breaking release. 0.1.0 is superseded; it is not yanked, and a `"0.1"` requirement never
resolves to 0.2. Key strings, seeds and signatures do not
change: the same role, algorithm and raw seed give the same bytes as in 0.1 and as in Go.

Added:

- `SigningAlgorithm` (`Ed25519`, `MlDsa44`, `MlDsa65`, `MlDsa87`), what a `KeyPair` constructor
  takes, and `CurveAlgorithm` (`X25519`, `XWingMlDsa44`), what an `XKey` constructor takes. Both are
  `#[non_exhaustive]`, have Go's names (`name()`, `Display`, `FromStr`, exact as `Algorithm`'s) and
  `is_post_quantum()`, exist with every variant in every build, and have no default. `Algorithm`
  stays what the decoders report; `From<SigningAlgorithm>` and `From<CurveAlgorithm>` for
  `Algorithm`, and `TryFrom<Algorithm>` for each, which refuses the other kind with
  `InvalidAlgorithm`.
- `Algorithm::can_verify()`, Go's `Alg.CanVerify`: true for the signing algorithms.

Changed (each with its migration):

- `KeyPair::new(kp_type)` → `KeyPair::new(kp_type, alg: SigningAlgorithm)`. Migrate with
  `KeyPair::new(kp_type, SigningAlgorithm::Ed25519)` for 0.1's keys.
- `KeyPair::new_user()`, `new_account()`, `new_operator()`, `new_cluster()`, `new_server()`
  `-> KeyPair`, which panicked if the random number generator failed → `new_user(alg) ->
  Result<KeyPair>` and so on, which fail with `SignatureError` instead. Migrate with
  `KeyPair::new_user(SigningAlgorithm::Ed25519)?`.
- `KeyPair::from_raw_seed(kp_type, alg: Algorithm, &[u8])`, `pq` only → `KeyPair::from_raw_seed(
  kp_type, alg: SigningAlgorithm, seed: &S)` with `S: AsRef<[u8]> + ?Sized`, in every build and on
  every target: `&[u8]`, `&[u8; 32]`, `&Vec<u8>` and `&Zeroizing<[u8; 32]>` go in without a copy.
  Migrate `Algorithm::MlDsa44` to `SigningAlgorithm::MlDsa44`, or `alg.try_into()?`.
- `KeyPair::algorithm() -> Algorithm`, `pq` only → `-> SigningAlgorithm`, in every build; `id()`
  in every build too. `KeyPair::new_user(account.algorithm())` compiles without `pq`. Migrate a
  comparison with `Algorithm` with `Algorithm::from(kp.algorithm())`.
- `XKey::new() -> XKey`, which panicked if the random number generator failed →
  `XKey::new(alg: CurveAlgorithm) -> Result<XKey>`. Migrate with
  `XKey::new(CurveAlgorithm::X25519)?`.
- `XKey::from_raw_seed(alg: Algorithm, &[u8])`, `xkeys-pq` only → `XKey::from_raw_seed(alg:
  CurveAlgorithm, seed: &S)` with `xkeys`, taking the seed as `KeyPair::from_raw_seed` does.
  Migrate `Algorithm::X25519` and `Algorithm::XWingMlDsa44` to `CurveAlgorithm::X25519` and
  `CurveAlgorithm::XWingMlDsa44`, or `alg.try_into()?`.
- `XKey::algorithm() -> Algorithm`, `xkeys-pq` only → `-> CurveAlgorithm`, with `xkeys`; `id()`
  with `xkeys` too. Migrate a comparison with `Algorithm` with `Algorithm::from(key.algorithm())`.
- `mldsa::KeyPair::new(kp_type, alg)` and `from_raw_seed(kp_type, alg, &[u8])` take a
  `SigningAlgorithm`, and `mldsa::KeyPair::algorithm()` returns one; `from_raw_seed` takes the
  seed as `KeyPair::from_raw_seed` does (`seed: &S`, `S: AsRef<[u8]> + ?Sized`). Migrate as above.
- The curve role given to a signing key pair's constructor (`KeyPair::new`, `from_raw_seed`,
  `ed25519::KeyPair::new`, `ed25519::KeyPair::from_raw_seed`) is refused with `InvalidAlgorithm`,
  Go's `ErrInvalidAlgorithm`, whatever the algorithm; 0.1 gave `IncorrectKeyType` for
  `KeyPair::new(Curve)` and `new_from_raw(Curve, …)`. The message names `XKey::new` and
  `XKey::from_raw_seed`. Migrate code that matched `ErrorKind::IncorrectKeyType` for the curve
  role to match `ErrorKind::InvalidAlgorithm`.
- An ML-DSA algorithm without `pq`, or X-Wing without `xkeys-pq`, given to a constructor, is
  refused at run time with `PostQuantumNotEnabled`, naming the feature; 0.1 had no such
  constructor in those builds. The checks run in one order in every build: the role, a raw seed's
  length (`InvalidKeyLength`), the build, then the random number generator.

Removed (each with its replacement):

- `KeyPair::new_with_algorithm(kp_type, alg)` → `KeyPair::new(kp_type, alg)`.
- `KeyPair::new_from_raw(kp_type, [u8; 32])` →
  `KeyPair::from_raw_seed(kp_type, SigningAlgorithm::Ed25519, &seed)`, which borrows the seed.
- `XKey::new_with_algorithm(alg)` → `XKey::new(alg)`.
- `XKey::new_from_raw([u8; 32]) -> XKey` → `XKey::from_raw_seed(CurveAlgorithm::X25519, &seed)?`.
- `impl Default for XKey` → `XKey::new(CurveAlgorithm::X25519)?`.
- `ed25519::KeyPair::new_user()`, `new_account()`, `new_operator()`, `new_cluster()`,
  `new_server()`, which panicked if the random number generator failed →
  `ed25519::KeyPair::new(kp_type)?`, or the top-level
  `KeyPair::new_user(SigningAlgorithm::Ed25519)?`.
- `ed25519::KeyPair::new_from_raw(kp_type, [u8; 32])` → `ed25519::KeyPair::from_raw_seed(kp_type,
  &seed)`, which takes a `&[u8; 32]`, so the length is still checked when compiling and the seed
  is no longer copied by value.

## 0.1.0 (2026-12-15)

First release. nats-nkeys is a port of Go nkeys v0.5.1, the version nats-server v2.15.4 uses, and
keeps the API of the `nkeys` crate, so moving to it is mostly a rename of the dependency.
[Moving from `nkeys` 0.4](https://github.com/nats-io/nkeys.rs#moving-from-nkeys-04) lists the
changes that need code changes.

- Ed25519 key pairs for every NATS role, and the nkeys string encoding of their seeds, public keys
  and private keys, read as Go nkeys v0.5.1 reads them. The exceptions, all refusals of keys Go
  accepts, are listed under
  [Strict parsing](https://github.com/nats-io/nkeys.rs#strict-parsing).
- With the default `pq` feature: ML-DSA-44, ML-DSA-65 and ML-DSA-87 key pairs, post-quantum key
  strings and key IDs, and signing contexts.
- With `xkeys`: curve (X25519) keys and Go's xkv1 sealed format. With `xkeys-pq`: X-Wing curve keys
  and the xkv2 sealed format.
- With `aws-lc`: Ed25519 through AWS-LC; with `fips`: through AWS-LC's FIPS module.
- Credentials and key files: `parse_decorated_jwt`, `parse_decorated_nkey`,
  `parse_decorated_user_nkey`, `read_key_file` and `parse_key_file`.
- `check_public_key`, which says why a key is refused, `is_valid_public_key` and the
  `is_valid_public_*_key` functions, and `algorithm` and `prefix` for a key string of any kind.
- Seeds and private keys come back as `SecretString`, wiped when dropped.
- Rust 1.88 or later.
