# Secrets in memory

The crate wipes the secrets it holds when they are dropped (see the README's "Secrets" section).
Wiping shortens how long a secret stays in memory; it does not guarantee that no copy remains.
These copies are not wiped:

- **Moves.** Rust moves a value by copying its bytes and does not clear the place it leaves, so
  moving a signing key into a key pair, a key pair out of a constructor, or an `XKey` can leave an
  unwiped copy of the seed in a stack frame. With AWS-LC the crate's own copy moves the same way;
  AWS-LC's stays where AWS-LC allocated it.
- **Raw seeds.** No constructor takes a seed by value: `KeyPair::from_raw_seed`,
  `XKey::from_raw_seed` and the concrete types' `from_raw_seed` borrow it, so it stays the
  caller's, to hold in a `Zeroizing` buffer and wipe. The key keeps the copies the README's
  "Secrets" section lists, each wiped: one copy of the seed, or two for an Ed25519 key pair with
  `aws-lc` or `fips` (the crate's own and AWS-LC's).
- **`decode_seed`.** The module-level `decode_seed` returns the seed in a plain `Vec<u8>`, not
  wiped when dropped, as Go's `DecodeSeed` returns a `[]byte`: it is the caller's to wipe, for
  example by moving it into a `Zeroizing<Vec<u8>>`. The buffers it decodes in are wiped.
- **The codec.** Its local variables hold seed bits while a seed is encoded or decoded.
- **`XKey` construction.** Deriving the public key builds crypto_box's `SecretKey` once from a
  copy of the seed.
- **Each xkv1 `seal` and `open`.** The call copies the seed, clamps it (another copy), and builds
  crypto_box's `SecretKey` from the clamped value. crypto_box 0.9.1 wipes the `SecretKey`'s scalar
  when it is dropped but not its copy of the key bytes
  ([RustCrypto/nacl-compat#191](https://github.com/RustCrypto/nacl-compat/issues/191)), tracked
  until a crypto_box release fixes it. Both Montgomery ladders' intermediate values and the
  Poly1305 state are not wiped either. Wiped: the X25519 shared secret of the all-zero check, and
  the shared secret and box key crypto_box derives.
- **ML-DSA key generation** (`pq`). The seed is passed to libcrux by value, a copy on the stack,
  and libcrux's intermediate values (the expanded matrix, s1, s2, t0 among them) stay on its stack.
- **Each ML-DSA signature.** libcrux's intermediate values, the secret vectors and the mask among
  them, stay on its stack. The 32 bytes of hedging randomness are copied out of their wiped
  buffer into the call; they are of little use without the key, but they are a copy.
- **X-Wing keys and xkv2** (`xkeys-pq`). The crate wipes what it holds: the master seed, the two
  HKDF outputs (the X-Wing seed and the ML-DSA-44 seed), the PRK bytes and the HMAC and SHA-256
  state of every HKDF it runs (the seed expansion and the HPKE key schedule: `xkeys-pq` turns on
  sha2's `zeroize` feature, which digest and block-buffer follow), the shared secret (copied out of
  x-wing's return value, which is then wiped in place), the HPKE key, base nonce, exporter secret
  and auth export, its copies of the encapsulation randomness and of the ephemeral X25519 secret,
  and the buffers the AEAD seals and opens in. Not wiped:
  - the X-Wing seed and the ML-DSA-44 seed, each passed by value once when the key is derived
    (into x-wing and into libcrux's key generation);
  - the ephemeral X25519 secret, passed by value into the all-zero check's multiplication, and the
    encapsulation randomness, moved into x-wing's call;
  - HKDF-Expand's intermediate output blocks, on hkdf's stack;
  - the padded key block hmac 0.13 builds on its stack whenever an HMAC is keyed, left there XORed
    with the outer pad constant 0x5c, so as good as the key, for every HMAC key: the X-Wing shared
    secret (the salt of the HPKE `secret` extraction), the HPKE `secret` and exporter secret, and
    the master seed's PRK; and hmac's inner-hash output while it finishes each HMAC;
  - each `open`'s expansion of the X-Wing seed into ML-KEM-768 and X25519 keys, and x-wing's and
    ml-kem's intermediate values in `seal` and `open` (x-wing's `zeroize` feature, which the crate
    turns on, asks ml-kem and x25519-dalek to wipe their keys; not checked here).

The base32 and CRC code is not constant-time, as in Go nkeys.
