# Changelog

All notable changes to nats-nkeys are recorded here.

## Unreleased

- The crate follows Go nkeys v0.5.1 ([nats-io/nkeys#107](https://github.com/nats-io/nkeys/pull/107)):
  ML-DSA JWTs (RFC 9964) are signed with the empty context, so the `CONTEXT_JWT_V2` constant is
  gone, as Go's `ContextJWTV2` is. Sign and verify a JWT with `sign` and `verify`. The vendored
  post-quantum vectors and the Go helper are at v0.5.1. The rest of v0.5.1 changes only
  documentation, and Go's PEM error text, which this crate has no PEM functions to follow.
- Key strings are read as Go nkeys v0.5.1 reads them: `KeyPair::from_seed`,
  `KeyPair::from_public_key`, `ed25519::KeyPair::from_seed` and `from_public_key`,
  `XKey::from_seed` and `from_public_key`, the module-level `from_public_key` and `decode_seed`,
  `is_post_quantum_key`, and with `pq` `mldsa::KeyPair::from_seed` and `from_public_key` and
  `decode_key`, ignore whitespace before and after the key, as Go's `FromSeed`, `FromCurveSeed`,
  `FromPublicKey`, `DecodeSeed` and `Inspect` do (Unicode white space, `char::is_whitespace`,
  the set of Go's `unicode.IsSpace`). The key is that of the canonical string. They refused such
  input before. Whitespace inside a key is still refused, including the CR and LF Go's xkv1 `Seal`
  and `Open` drop from a peer string. `check_public_key`, the `is_valid_*` functions,
  `check_id`, `id_from_public_key` and `match_public_key_to_id` trim nothing, as Go's
  `IsValidPublic*Key`, `IsValid*ID`, `IDFromPublicKey` and `MatchPublicKeyToID` do not. The
  length in an `InvalidKeyLength` message is that of the trimmed input.
- In every build, `algorithm` and `prefix` give the algorithm and the prefix byte of a key string
  of any kind, as Go nkeys v0.5.1's `Algorithm` and `Prefix` do: they check the encoding, the CRC,
  the header and a seed's length, nothing else, so a post-quantum public key, ID or private key
  with a payload of the wrong length still gives its algorithm, where `decode_key` and
  `is_post_quantum_key` refuse it. Code that must reach Go's verdicts where Go calls `Algorithm`,
  such as jwt v2.9.0's checks of signing keys, needs them. The `Algorithm` type they return is
  exported in every build.
- `XKey::seal`, `XKey::seal_with_nonce` and `XKey::open` refuse a peer, the recipient or the sender,
  for which the all-zero check of RFC 7748 section 6.1 fails, with `ErrorKind::InvalidPeerKey`, as
  Go nkeys v0.5.1 does; v0.4.18 accepts it. Every low-order point fails the check, and no key made
  from a seed does. `XKey::from_public_key` accepts any 32-byte `X` key.
- `XKey::open`, `XKey::seal` and `XKey::seal_with_randomness` check their input in Go nkeys
  v0.5.1's order, so each refusal is the one Go gives: an xkv1 message of 4 to 28 bytes with a
  wrong version is refused with `InvalidPrefix` (it was `InvalidPayload`), and a short one with
  "expected at least 44 bytes, the version, the nonce and the tag"; an X-Wing key checks an xkv2
  message's length and version before the sender's algorithm; and a public-only X-Wing key
  refuses with `SignatureError` whatever the peer.
- Every build recognizes the post-quantum key strings of Go nkeys v0.5.1 (nats-io/nkeys#101), which
  Go generates on request and reads wherever it reads a key. `parse_decorated_jwt` never returns as
  the JWT a string that Go nkeys, from v0.1.3 to v0.5.1, loads as a seed or decodes as a private
  key, post-quantum or not, in any letter case or with `=` signs. `parse_key_file` and `read_key_file` find post-quantum seeds and
  public keys. A build without the feature a key needs refuses it with the new
  `ErrorKind::PostQuantumNotEnabled`, naming the feature (the new `ErrorKind::InvalidAlgorithm` for
  a header whose role and algorithm do not go together), rather than as a malformed key:
  `KeyPair::from_seed` and `KeyPair::from_public_key` an ML-DSA key without `pq`, `XKey::from_seed`
  and `XKey::from_public_key` an X-Wing key without `xkeys-pq`. The module-level `from_public_key`
  and `decode_seed`, which give 32-byte keys only, refuse every post-quantum string, whatever its
  kind, with `ErrorKind::InvalidAlgorithm` in every build, as Go's `Decode` and `DecodeSeed` refuse
  one with `ErrInvalidAlgorithm`. The new `is_post_quantum_key` tells such
  strings apart in every build.
- The `pq` feature: ML-DSA-44, ML-DSA-65 and ML-DSA-87 key pairs (`KeyPair::MlDsa`,
  `mldsa::KeyPair`) in the formats of Go nkeys v0.5: post-quantum seeds, public keys and IDs,
  `KeyKind`, `DecodedKey`, `KeyPair::new_with_algorithm`, `KeyPair::from_raw_seed`,
  `KeyPair::algorithm`, `KeyPair::id`, `sign_with_context` and `verify_with_context` with the
  NATS context constants, `mldsa::KeyPair::sign_with_randomness`, `decode_key`, `encode_seed`,
  `encode_public_key`, `id_from_public_key`, `match_public_key_to_id`, `check_id` and
  `is_valid_*_id`. With `pq`, `KeyPair::from_seed`, `KeyPair::from_public_key`, the credentials
  parsers, `check_public_key` and `is_valid_public_*_key` take post-quantum strings too, for every
  crate in the build. New `ErrorKind` variants: `InvalidContext`, `ContextNotSupported`,
  `KeyIdMismatch`; `InvalidAlgorithm` also covers a role and algorithm that do not go together in
  `new_with_algorithm` and `from_raw_seed`. `KeyPair::new` and the `new_user` family still make
  Ed25519 keys. `pq` is a default feature, as Go nkeys always supports ML-DSA keys, so the default
  build carries ML-DSA; `default-features = false` gives the Ed25519-only build. The crate needs
  Rust 1.88 (`rust-version`), the minimum of the libcrux 0.0.13 crates.
- The `xkeys-pq` feature, which turns on `xkeys` and `pq`: X-Wing curve keys in `XKey`
  (`SXPQW…`, `XPQW…`) and Go nkeys v0.5's xkv2 sealed format, with `XKey::new_with_algorithm`,
  `XKey::from_raw_seed`, `XKey::algorithm`, `XKey::id` and `XKey::seal_with_randomness`.
  `XKey::new` still makes X25519 keys. It asks for ctutils 0.4.7 and ml-kem 0.3.4 at least.
