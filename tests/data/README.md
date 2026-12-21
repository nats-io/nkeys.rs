# Test data

- [NATS nkeys conformance vectors](#nats-nkeys-conformance-vectors): `nkeys-vectors.json`
- [Go nkeys' vectors](#go-nkeys-vectors): `go-vectors.json`
- [Go nkeys' post-quantum vectors](#go-nkeys-post-quantum-vectors): `go-pq-vectors.json`
- [An X-Wing HPKE vector](#an-x-wing-hpke-vector): `hpke-xwing-vector.json`
- [Ed25519 edge vectors](#ed25519-edge-vectors): `ed25519/`

## NATS nkeys conformance vectors

`nkeys-vectors.json` holds 201 conformance cases for the nkeys string format: decoding and
encoding public keys, seeds and typed keys, each with its input and expected result. They are
generated from the NATS nkeys specification, which is not published yet; none is written by hand.
The copy is byte for byte, and `vectors::vendored_file_matches_its_provenance_note` fails if its
sha256 is not the one below. Where the crate differs from a case on purpose, `deviations.txt`
says so.

| | |
|---|---|
| File | `nkeys-vectors.json` |
| `schema_version` | 1 |
| Cases | 201 |
| sha256 | `c88c48d1c6132fed1e8b58eb95b42d9cbe6a784c33496546d4322c7ecf4d9033` |
| Source | generated from the NATS nkeys specification, not yet published |

The harness is `src/vectors.rs`; run it with `cargo test spec_vectors -- --nocapture` to see the
summary.

### Schema

The file is one JSON object: `schema_version`, `description`, `operations` (the operation names
a case may use), `tags` (the fixed list of tags a case may carry), `key_pairs` (the seed and
public key pairs the cases use, from RFC 8032 section 7.1, RFC 7748 section 6.1, and pairs
derived with Go nkeys v0.4.17 from seeds given by a formula) and `cases`.

Each case has an `id`, an `operation`, for typed operations and encodes a `prefix` (a letter of
the base32 alphabet standing for the byte `index << 3`), `input.hex` and, when the input is
valid UTF-8, `input.text`, a `verdict` (`accept` or `reject`), its `tags`, a `note`, and for an
accepted case the outputs: `role` (`letter` and `byte`), `key`, for a key pair `algorithm` and
`public_key` (`text` and `key`), and for an encode `output`.

| Operation | Accepts |
|---|---|
| `decode_public_key` | a 56-character public key: role `O N C A U X`, 32-byte key, valid CRC, canonical, and not a small-order key if the role is Ed25519 |
| `decode_seed` | a 58-character seed: seed prefix, role `O N C A U X`, 32-byte seed, valid CRC, canonical |
| `key_pair_from_seed` | what `decode_seed` accepts; an `X` seed gives an X25519 key pair, any other an Ed25519 one |
| `decode_typed` | prefix byte exactly the given prefix, any payload length, valid CRC, canonical |
| `encode_public_key` | a role prefix and a 32-byte key |
| `encode_seed` | a role prefix and a 32-byte seed |
| `encode_typed` | any prefix and payload |

| Tag | The case has |
|---|---|
| `crlf` | a CR or LF inserted into an otherwise valid string |
| `dangling` | 1, 3 or 6 characters appended to a valid string whose length is a multiple of 8 |
| `trailing-bits` | a non-zero unused bit in the last character |
| `role-low-bits` | non-zero low three bits in the second byte of a seed, CRC recomputed |
| `prefix-low-bits` | non-zero low three bits in the prefix byte, CRC recomputed |
| `lowercase` | lower-case letters |
| `padding` | an `=` character |
| `non-alphabet` | a character outside `A-Z` and `2-7` (other than CR, LF and `=`) |
| `length` | the wrong number of characters, or of decoded key or payload bytes |
| `crc` | a CRC that does not match its data |
| `small-order` | a small-order Ed25519 public key, which is rejected (the rule does not apply to `X` keys) |
| `wrong-role` | a prefix or role the operation does not accept |
| `not-a-point` | an Ed25519 public key whose bytes do not decode as a curve point; the specification accepts it, and a port may reject it |
| `raw-bytes` | bytes outside printable ASCII other than CR and LF; run it from `input.hex` |

### Harness contract

1. For each case, run the operation and compare the verdict and, for an accepted case, the
   outputs. Any mismatch is a difference.
2. The deviation list (`deviations.txt`) holds tags and case ids. A case is listed when its id
   or any of its tags is on the list. A tag is listed only when the crate differs on every case
   that carries it; otherwise ids are listed.
3. An unlisted case that differs fails the run.
4. A listed case on which the crate agrees with the specification fails the run, so the list only
   shrinks.
5. A panic is a failure, never a rejection, whether or not the case is listed.
6. A list entry that is neither a tag nor a case id in the file fails the run.
7. Two permitted rejections: an Ed25519 public key that is not a curve point (`not-a-point`)
   and a typed value with an empty payload (`typed/length/empty-payload`). A port that rejects
   them lists them like any other entry.
8. The not-offered list (`not-offered.txt`) holds the operations and case ids the crate does not
   offer. Those cases are skipped and reported apart. A case the crate cannot run that is not
   on the list fails the run, and so does a listed case the crate does offer, an entry on both
   lists, or an entry that is neither an operation nor a case id.

### How the crate runs them

`decode_public_key` and `decode_seed` go through the module-level `from_public_key` and
`decode_seed` when the case has text, and the outcome is theirs, read as the classical
specification reads it: the two also take post-quantum keys, as Go nkeys main's `FromPublicKey`
and `DecodeSeed` do, and the harness counts a result of any algorithm but Ed25519 and X25519 as a
refusal, so no case's verdict depends on the crate's features. The codec core, which reads the
canonical string only, must give the same for the text without the whitespace around it, which
the public functions trim as Go nkeys v0.5.0 does. A case with no text (bytes that are not UTF-8,
which the `&str` API cannot take) goes through the core alone. A public key given as text also
goes through `KeyPair::from_public_key`, which must agree for an Ed25519 key and refuse a curve
key, and, with the `xkeys` feature, through `XKey::from_public_key`, which must agree for a curve
key and refuse an Ed25519 one. `key_pair_from_seed` goes through `KeyPair::from_seed`, and a curve
seed, with the `xkeys` feature, through `XKey::from_seed`. The other operations are not public
API here: the encodes run against the codec core's encoders, and the typed operations against
the core's base32 and CRC, framed with the prefix byte by the harness.

The crate deviates on eleven cases. Two are permitted rejections of keys that are not curve
points. Nine have whitespace before or after a key (`public/crlf/lf-end`, `crlf-end`, `lf-start`,
`public/non-alphabet/space-end`, `seed/crlf/lf-end`, `crlf-end`, `seed/non-alphabet/space-end`,
`tab-end`, `pair/crlf/crlf-end`): the specification refuses them, and the crate trims the whitespace, as Go
nkeys v0.5.0's `FromPublicKey`, `FromSeed` and `DecodeSeed` do, and gives the specification's key for the
canonical string left.
It does not offer encodes whose prefix is not a role or whose key is not 32 bytes, which its
encoders' types rule out (`not-offered.txt`). Built without the `xkeys` feature, it does not
offer curve key pairs either (`not-offered-without-xkeys.txt`, which the harness adds only
then).

## Go nkeys' vectors

`go-vectors.json` holds what Go nkeys computes, written by the generator in `govectors/`, whose
`go.mod` pins the Go nkeys version, Go nkeys main at commit `b36ad38`, with the v1 API of
[nats-io/nkeys#108](https://github.com/nats-io/nkeys/pull/108), merged but not yet tagged
(pseudo-version `v0.5.2-0.20261218160348-b36ad3844727`, which the file records under
`go_nkeys`), and the Go version, 1.27.0, which Go nkeys needs. Every key and nonce comes from a
fixed byte stream through Go nkeys' `*WithRand` functions, so the generator writes the same file
byte for byte:

```sh
cd govectors && go run . > ../tests/data/go-vectors.json
```

CI writes it again and fails if the committed file differs. A weekly read-only workflow,
`.github/workflows/go-nkeys-drift.yml`, writes it with the latest Go nkeys release in a throwaway
copy, runs `tests/go_vectors.rs` against that file (through `NATS_NKEYS_GO_VECTORS`), and fails,
with the new version and the diff in its summary, if the file or any verdict changes; it opens
no pull request and makes no commit. It asks for `@upgrade`, not `@latest`: from the
pseudo-version pinned now, `@latest` would go back to v0.5.1, the latest tag, whose API the
generator no longer compiles against, while `@upgrade` keeps the pin until a newer version, such
as v1.0.0, is tagged. A maintainer then bumps the pin in `govectors/go.mod`, writes the file
again and commits it. The file holds:

- Ed25519 key pairs of every role: raw seed, seed, public key, private key, and signatures of
  seven messages (the crate offers no Ed25519 private key, so that field is not tested);
- curve key pairs, and payloads sealed between them with fixed nonces;
- parse cases, each with its class: Go's `FromPublicKey`, `FromSeed`, `DecodeSeed` and
  `IsValidPublic*Key` results;
- malformed curve peers (every wrong length, a seed, characters appended, line endings), with
  whether Go's `Seal`, `Open` and `IsValidPublicCurveKey` accept them;
- the 14 low-order curve peer encodings (class `low-order-peer`), whose X25519 shared secret
  with any key is all zeros, with whether Go's `Seal` and `Open` accept them;
- the Ed25519 edge vectors below, with Go's `crypto/ed25519` verdict and Go nkeys' (parse the key,
  then verify).

`tests/go_vectors.rs` runs them. Where Go accepts an input the crate refuses, the case's class
must be on its list of deliberate differences; within a listed class the crate must refuse
everything Go accepts; and each listed class must still occur:

| Class | Why Go accepts it and the crate refuses it |
|---|---|
| `not-a-point` | the crate refuses an Ed25519 key that is not a curve point when parsing it; Go fails it at verify |

For the malformed curve peers the harness compares Go's `Seal` and `Open`, which take the peer as
a string, with `XKey::from_public_key` (without the `xkeys` feature, the module-level
`from_public_key` of a curve key): the crate accepts no peer Go refuses, and where Go accepts one
the crate refuses, the class is listed. It also requires the crate's `is_valid_public_curve_key`
to give Go's `IsValidPublicCurveKey` on every peer.

| Class | Why Go's `Seal` and `Open` accept the peer and the crate refuses it |
|---|---|
| `crlf` | Go's xkv1 `Seal` and `Open` drop CR and LF anywhere in the peer string, which its own `IsValidPublicCurveKey` refuses; `XKey::from_public_key`, as Go's `FromPublicKey`, ignores whitespace only around the key. Both accept `lf-end` and `crlf-end`; Go accepts `cr-middle` and the crate refuses it |

Go nkeys v0.5.1 refuses the low-order peers in its xkv1 `Seal` and `Open`, which compute the
shared secret with Go's `crypto/ecdh`, as the crate's `seal` and `open` refuse them (the check of
RFC 7748 section 6.1); both decode the key. Go nkeys v0.4.18, the version the vectors pinned
before, sealed to and opened from them, and the harness listed the class until the pin moved.

The pin moved from v0.4.18 to v0.5.0 with no change to the generator: v0.5.0 keeps v0.4.18's
`Encode` and `EncodeSeed` (its algorithm-aware codecs are new `*WithAlg` functions). Six classes
of v0.4.18's leniency left the list with it, since v0.5.0 refuses them as the crate does:
`dangling`, `trailing-bits`, `role-low-bits`, `prefix-low-bits`, `ff-tail` and
`short-curve-payload`. v0.5.0 also names the curve role `curve` where v0.4.18 wrote `x25519`.
Two more left when the crate came to trim the whitespace around a key as v0.5.0 does: `crlf`,
whose cases Go accepts all have their line ending before or after the key, and `non-alphabet`,
whose case Go accepts, `seed-space`, has a space after the seed. Both now agree with Go.

The pin moved from v0.5.1 to Go nkeys main (`86dd2f2`, the v1 API) with the generator changed
only to the v1 signatures: an explicit algorithm to `CreatePairWithRand` (`AlgEd25519`),
`CreateCurveKeysWithRand` (`AlgX25519`) and `Encode` (`AlgEd25519`, or `AlgX25519` for a curve
key), and the algorithm that `Decode` and `DecodeSeed` now return, which the generator drops
(every input it decodes is Ed25519 or X25519). The file written again differs from v0.5.1's in
one line, `go_nkeys`: every key, signature, sealed payload and verdict is the same. It moved on to
`b36ad38`, which adds [nats-io/nkeys#111](https://github.com/nats-io/nkeys/pull/111), a change
to the END lines `DecorateBlock` writes in creds files; the file again differs in `go_nkeys` alone.

## Go nkeys' post-quantum vectors

`go-pq-vectors.json` is a byte-for-byte copy of `testvectors/nkeys_pq_vectors.json` of Go nkeys
main at commit `b36ad38`, the same file as at `86dd2f2`, the v1 API of
[nats-io/nkeys#108](https://github.com/nats-io/nkeys/pull/108), merged but not yet tagged, which
follows v0.5.0, the release of Go nkeys' post-quantum pull request,
[nats-io/nkeys#101](https://github.com/nats-io/nkeys/pull/101). It is not edited here; a newer
version replaces it whole. v0.5.1
([nats-io/nkeys#107](https://github.com/nats-io/nkeys/pull/107)) removed the JWT context: the
file's fourth context vector, `ml-dsa-87-jwt-v2`, became `ml-dsa-87-client-auth-nonce`; nothing
else in the file changed but its `version`. Go nkeys main changed only its `version`, to 1.0.0,
and each key vector's `alg_code`, Go's internal number for the algorithm, which v1 shifted up by
one (`AlgUnknown` is now 0, Ed25519 1); no test reads `alg_code`.

| | |
|---|---|
| File | `go-pq-vectors.json` |
| Source | `testvectors/nkeys_pq_vectors.json` of Go nkeys main (nats-io/nkeys commit `b36ad384472770b6fdb1b560bb48d333ca5462eb`, pseudo-version `v0.5.2-0.20261218160348-b36ad3844727`; no tag) |
| `version` | 1.0.0 |
| sha256 | `fd65b41031f72bcb66781c8fbcbc2a410c6e3bf198ef798136177169ea0191aa` |
| License | Apache License, Version 2.0, Copyright The NATS Authors |

It holds ten key vectors (Ed25519, ML-DSA-44 of every signing role, ML-DSA-65, ML-DSA-87,
X25519 and X-Wing with ML-DSA-44), each with its raw seed, seed, raw public key, public key, ID
and private key, and for the signing keys a deterministic signature of one message with the empty
context; four deterministic ML-DSA signatures under the four NATS contexts
(`context_vectors`, the client one twice, with ML-DSA-44 and ML-DSA-87); a two-party xkv2 and a two-party xkv1 decryption (`xkey_vectors`); and
eleven invalid inputs. `tests/pq_vectors.rs` runs the signing keys, signatures, contexts and
invalid inputs under the `pq` feature, and `tests/xkv2.rs` the curve key pairs and both
decryptions under `xkeys-pq`; the test `vendored_file_matches_its_provenance_note` fails if the
file's sha256 is not the one above. The PEM encodings in the file are not tested: the crate has
no PEM functions.

## An X-Wing HPKE vector

`hpke-xwing-vector.json` is entry 4 of `src/crypto/hpke/testdata/hpke-pq.json` in Go 1.27.0's
standard library (the vectors of draft-ietf-hpke-pq): base mode, KEM 0x647A (X-Wing,
MLKEM768-X25519), KDF 0x0001 (HKDF-SHA256), AEAD 0x0003. The entry is copied unchanged, as one
JSON object; the source file's sha256 is
`963d5c3130d42d150ab0c70379c37b025effe0fa16efc9a15a9b5600a4981c95`, and the vendored file's
`8d58386a84810039f784bfe39d3038c64398366376dd0425faf90299bedec30a`. License: BSD-3-Clause, Copyright
The Go Authors; the text is `LICENSE-go` in this directory, from the `go1.27.0` tag of Go's repository.

The unit test `xkv2::tests::x_wing_hpke_matches_go_s_draft_vector` (under `xkeys-pq`) checks
x-wing's public key, decapsulation and encapsulation against it, and the crate's own HPKE key
schedule with that suite's identifier: key, base nonce, exporter secret and five exports. xkv2's
suite differs only in the AEAD identifier (0x0002).

## Ed25519 edge vectors

Two published sets of Ed25519 edge cases, copied unchanged. Both are under the Apache License,
Version 2.0, the license of this repository.

| File | Source | Commit | sha256 |
|---|---|---|---|
| `ed25519/speccheck-cases.json` | `cases.json` of [novifinancial/ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck), Copyright (c) Facebook, Inc. and its affiliates | `65519336fda78a3d016e947df6d82848aca0c9da` | `08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450` |
| `ed25519/wycheproof-ed25519_test.json` | `testvectors_v1/ed25519_test.json` of [C2SP/wycheproof](https://github.com/C2SP/wycheproof), Copyright 2016-2026 The Wycheproof Authors | `c0cfeee0654850a5f407628a00381e6e685227cd` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |

`govectors` records Go's verdicts on them in `go-vectors.json`. `tests/go_vectors.rs` checks the
crate (parse the key as an nkey, then verify) against the vectors' own expectations (Wycheproof
valid cases verify and invalid ones do not; of the acceptable ones, small-order keys are refused
and mixed-order keys accepted; ed25519-speccheck cases 2 and 3 are accepted, the rest refused)
and against Go nkeys' verdict, on every case: 12 speccheck cases and 210 Wycheproof cases. Only
the Wycheproof file is in the crate's package, since only `govectors` reads the speccheck file.

`govectors` adds three crafted cases of its own (source `crafted`): the identity encoded with the
sign bit set on x = 0 (−0), with y = p + 1, and with both, each with a signature Go's
`crypto/ed25519` accepts (R the base point's encoding, S = 1). They are small-order keys, which Go
nkeys and the crate refuse when parsing them; they are there because AWS-LC refuses those
encodings in some of its builds where Go accepts them (see the README's section on AWS-LC).

