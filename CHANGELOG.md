# Changelog

All notable changes to nats-nkeys are recorded here.

## Unreleased

- `XKey::seal`, `XKey::seal_with_nonce` and `XKey::open` refuse a peer, the recipient or the
  sender, for which the all-zero check of RFC 7748 section 6.1 fails, with
  `ErrorKind::InvalidPeerKey`; Go nkeys v0.4.18 accepts it. Every low-order point fails the
  check, and no key made from a seed does. `XKey::from_public_key` accepts any 32-byte `X` key.
- Post-quantum key strings, which Go nkeys v0.5 (nats-io/nkeys#101) now generates by default, are
  recognised. `parse_decorated_jwt` never returns a post-quantum seed as the JWT. `parse_key_file`
  and `read_key_file` find post-quantum seeds and public keys. `KeyPair::from_seed`,
  `KeyPair::from_public_key`, `XKey::from_seed`, `XKey::from_public_key` and the module-level
  `from_public_key` and `decode_seed` refuse a valid one with the new
  `ErrorKind::PostQuantumNotEnabled` (or `IncorrectKeyType` for the wrong kind of key; the new
  `ErrorKind::InvalidAlgorithm` for a header whose role and algorithm do not go together), rather
  than as a malformed key. The new `is_post_quantum_key` tells such strings apart.
