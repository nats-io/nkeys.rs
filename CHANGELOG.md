# Changelog

All notable changes to nats-nkeys are recorded here.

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
