# FIPS and the `fips` feature

As of 2026-12-14, **the `fips` feature is not a validated module.** NIST's FIPS 140-3 certificates
#5596 and #5595 are for the AWS-LC 4 Cryptographic Module (static and dynamic), validated on
2026-11-19. What they cover is narrower than any build of this crate:

- **The module.** Section 11.1 of each Security Policy defines it as AWS-LC FIPS 4.0.0, built from
  the sources of aws/aws-lc commit 1276fc7d9cd0f509000294e9657914c3a23e65d2, with "no additions,
  deletions, or alterations", by `cmake3 -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo` (with
  `-DBUILD_SHARED_LIBS=1` for the dynamic module) on Amazon Linux 2023. A module not installed
  that way is "not considered a validated module".
- **Ed25519 in the module.** Table 5 of each Security Policy (Approved Algorithms) lists EDDSA
  KeyGen, SigGen and SigVer for "Curve - ED-25519", pure mode included, the mode this crate uses.
  They are approved services of that module, not of a `fips` build of this crate.
- **The environments.** Table 3 of each Security Policy lists the tested environments: Amazon
  Linux 2023 on Amazon EC2 c6i.metal, r8g.metal-24xl and c7a.metal. Vendor-affirmed environments
  are "N/A for this module". macOS, Windows and every other Linux distribution are outside it. CI
  builds and tests `fips` on macOS and Linux runners as a software check, not as FIPS environments.
- **What `fips` builds.** aws-lc-fips-sys 0.14 (aws-lc-rs 1.19 requires `^0.14.2`), which builds
  AWS-LC-FIPS 4.2.0 with its own CMake builder, on any operating system it supports: the same
  FIPS-module code line, in FIPS mode (`aws_lc_rs::try_fips_mode` succeeds), not the module the
  Security Policy defines. AWS-LC FIPS 4.2.0's own service indicator reports the Ed25519 signing
  and verifying calls this crate makes as approved services (checked on macOS arm64).
- **Linking an existing install.** aws-lc-fips-sys can link an AWS-LC installed elsewhere, through
  `AWS_LC_FIPS_SYS_SYSTEM_DIR`. That is untested with this crate, and whether such an install is
  the validated module is for you to establish.
- **Externally loaded keys.** The certificates carry the caveat "No assurance of minimum security
  of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with
  externally loaded SSPs". Our reading, not a NIST statement: it covers every key pair this crate
  builds under `fips`. `KeyPair::new` and the generators fill the seed from the operating system
  through `getrandom` and load it into AWS-LC; `from_seed` and `from_raw_seed` load a seed you
  supply. A seed that AWS-LC generated, exported and loaded back is still loaded from outside.
- **Outside AWS-LC.** X25519, and so xkv1 and `XKey`, is not a FIPS-approved algorithm and runs in
  crypto_box, whatever the features. ML-DSA (`pq`) and xkv2 (`xkeys-pq`) always run in libcrux,
  x-wing, hkdf and aes-gcm, outside AWS-LC's FIPS module.
- **Choosing the algorithm.** Every constructor takes its algorithm; the crate has no default.
  Under `fips`, only `SigningAlgorithm::Ed25519` keys sign and verify in AWS-LC's FIPS code line,
  so a key whose signatures must come from it is an Ed25519 key. No curve-key algorithm of the
  crate runs in AWS-LC: pick X25519 or X-Wing by the peers, not by FIPS. Go nkeys under
  `GODEBUG=fips140=only` differs: it refuses X25519 key creation and runs Ed25519, ML-DSA and
  X-Wing in Go's own module, so its advice there does not carry over to this crate. Table 5 of
  the AWS-LC 4 Security Policy (#5595) also lists ML-DSA KeyGen, SigGen and SigVer, but this crate
  does not route ML-DSA through AWS-LC.

Whether a given build meets your FIPS requirement is your compliance call. The crate documents
this and does not enforce it: features are additive, so `fips` does not turn off `xkeys`, `pq` or
key generation.
