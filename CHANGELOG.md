# Changelog

All notable changes to nats-nkeys are recorded here.

## Unreleased

- `XKey::seal`, `XKey::seal_with_nonce` and `XKey::open` refuse a peer, the recipient or the
  sender, for which the all-zero check of RFC 7748 section 6.1 fails, with
  `ErrorKind::InvalidPeerKey`; Go nkeys v0.4.18 accepts it. Every low-order point fails the
  check, and no key made from a seed does. `XKey::from_public_key` accepts any 32-byte `X` key.
