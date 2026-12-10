# Changelog

All notable changes to nats-nkeys are recorded here.

## Unreleased

- `XKey::seal`, `XKey::seal_with_nonce` and `XKey::open` refuse a peer, the recipient or the
  sender, for which the all-zero check of RFC 7748 section 6.1 fails, with
  `ErrorKind::InvalidPeerKey`, as Go nkeys v0.5.0 does; v0.4.18 accepts it. Every low-order
  point fails the check, and no key made from a seed does. `XKey::from_public_key` accepts any 32-byte `X` key.
- Every build recognises the post-quantum key strings of Go nkeys v0.5.0 (nats-io/nkeys#101), which
  Go generates on request and reads wherever it reads a key. `parse_decorated_jwt` never returns a
  post-quantum seed as the JWT. `parse_key_file` and `read_key_file` find post-quantum seeds and
  public keys. A build without the feature a key needs refuses it with the new
  `ErrorKind::PostQuantumNotEnabled`, naming the feature (the new `ErrorKind::InvalidAlgorithm` for
  a header whose role and algorithm do not go together), rather than as a malformed key:
  `KeyPair::from_seed` and `KeyPair::from_public_key` an ML-DSA key without `pq`, `XKey::from_seed`
  and `XKey::from_public_key` an X-Wing key without `xkeys-pq`. The module-level `from_public_key`
  and `decode_seed`, which give 32-byte keys only, refuse every post-quantum string. The new
  `is_post_quantum_key` tells such strings apart in every build.
- The `pq` feature: ML-DSA-44, ML-DSA-65 and ML-DSA-87 key pairs (`KeyPair::MlDsa`,
  `mldsa::KeyPair`) in the formats of Go nkeys v0.5: post-quantum seeds, public keys and IDs,
  `Algorithm`, `KeyKind`, `DecodedKey`, `KeyPair::new_with_algorithm`, `KeyPair::from_raw_seed`,
  `KeyPair::algorithm`, `KeyPair::id`, `sign_with_context` and `verify_with_context` with the
  NATS context constants, `mldsa::KeyPair::sign_with_randomness`, `decode_key`, `encode_seed`,
  `encode_public_key`, `id_from_public_key`, `match_public_key_to_id`, `check_id` and
  `is_valid_*_id`. With `pq`, `KeyPair::from_seed`, `KeyPair::from_public_key`, the credentials
  parsers, `check_public_key` and `is_valid_public_*_key` take post-quantum strings too, for every
  crate in the build. New `ErrorKind` variants: `InvalidContext`, `ContextNotSupported`,
  `KeyIdMismatch`; `InvalidAlgorithm` also covers a role and algorithm that do not go together in
  `new_with_algorithm` and `from_raw_seed`. `KeyPair::new` and the `new_user` family still make
  Ed25519 keys.
- The `xkeys-pq` feature, which turns on `xkeys` and `pq`: X-Wing curve keys in `XKey`
  (`SXPQW…`, `XPQW…`) and Go nkeys v0.5's xkv2 sealed format, with `XKey::new_with_algorithm`,
  `XKey::from_raw_seed`, `XKey::algorithm`, `XKey::id` and `XKey::seal_with_randomness`.
  `XKey::new` still makes X25519 keys. It needs Rust 1.87 (the rest of the crate stays at 1.85),
  and asks for ctutils 0.4.4 and ml-kem 0.3.4 at least.
