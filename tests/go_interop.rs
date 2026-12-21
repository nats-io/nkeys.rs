// Copyright 2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Byte-for-byte agreement with Go nkeys, the reference implementation.
//!
//! Each record was produced by Go nkeys (v0.4.17 and later, at commit 01d28ce of
//! nats-io/nkeys): `FromRawSeed(role, raw)`, then `Seed()`, `PublicKey()` and `Sign(msg)` of the
//! message `hello nats`, with seed byte `j` equal to `(131 j + 29 i + 17) mod 256` for record
//! `i`.

use nats_nkeys::{Algorithm, KeyPair, KeyPairType, SigningAlgorithm};

struct GoRecord {
    role: u8,
    raw: &'static str,
    seed: &'static str,
    public_key: &'static str,
    signature: &'static str,
}

const MESSAGE: &[u8] = b"hello nats";

const GO_RECORDS: [GoRecord; 5] = [
    GoRecord {
        role: 14 << 3,
        raw: "1194179a1da023a629ac2fb235b83bbe41c447ca4dd053d659dc5fe265e86bee",
        seed: "SOABDFAXTIO2AI5GFGWC7MRVXA534QOEI7FE3UCT2ZM5YX7CMXUGX3S3KA",
        public_key: "OCZUY3GCY5BYYHXAYAGBTHOC4D5GCMAGK3EPJ66SBW7XG5ZRJ47TDJ7R",
        signature: "7f5809c16c0d73902733068866b93da63936d76377546e532672a67ac211c32a\
                    65bdf9afe09e5ae80d46e2f79c800a3b8acd24d6eef406ed189543358281690c",
    },
    GoRecord {
        role: 0,
        raw: "2eb134b73abd40c346c94ccf52d558db5ee164e76aed70f376f97cff8205880b",
        seed: "SAAC5MJUW45L2QGDI3EUZT2S2VMNWXXBMTTWV3LQ6N3PS7H7QICYQCZ4YI",
        public_key: "ABD7FX33QR7HJVNVCXYDXMNAJJNZOLB5QHTS3FLCBWNVYXUUYBHAWCZV",
        signature: "e161410a633799736de3f5fe60573edd59e18a352f416f26f6cbfde4d8b78f87\
                    d74583758ba39342ebfd3eff6af79fc1ff323e3abe7d1e27c7aa43c49da7c608",
    },
    GoRecord {
        role: 20 << 3,
        raw: "4bce51d457da5de063e669ec6ff275f87bfe8104870a8d109316991c9f22a528",
        seed: "SUAEXTSR2RL5UXPAMPTGT3DP6J27Q676QECIOCUNCCJRNGI4T4RKKKGP7Q",
        public_key: "UBFTQFYIYSCOSVBSDF36KXET2V3RLYWKVMZPUF6DXPF7PJES3JZGRK7X",
        signature: "dd5ed23b7f8801df77dd62b798d888069104267518f9b9c82aa08db98665192a\
                    ac046eb9db33ea8cef6176faddace58caef738d4532546befb81ae19c7e7530d",
    },
    GoRecord {
        role: 13 << 3,
        raw: "68eb6ef174f77afd800386098c0f9215981b9e21a427aa2db033b639bc3fc245",
        seed: "SNAGR23O6F2PO6X5QABYMCMMB6JBLGA3TYQ2IJ5KFWYDHNRZXQ74ERN4LU",
        public_key: "NAAKSLVNZWNIPWOQUEGVSCSNF7C2SYC3Q5KZVGBBEAI6ZRKYBAXLT4TK",
        signature: "cfae49e976442c865e32fbf63d1b2c5d1b071b185cdb71331b6596c0711e07a7\
                    e39230415dde847d403f2bf3f63e4b1b1eecdb6e3da85eda211fadc98fac0901",
    },
    GoRecord {
        role: 2 << 3,
        raw: "85088b0e9114971a9d20a326a92caf32b538bb3ec144c74acd50d356d95cdf62",
        seed: "SCAIKCELB2IRJFY2TUQKGJVJFSXTFNJYXM7MCRGHJLGVBU2W3FON6YQF2Y",
        public_key: "CAQ4GBIVMGPTWANNR4EQRYYW6RQY24DNUY27ILREF6HQ6NDDJT366JX4",
        signature: "f0e7089cb8db72642f9c7cd9299cf377641ea43d9b7dbcbe6572d1c43ce6634e\
                    a7da46630c69bcbadc5233fa5e8c0e80df29430d424baba89a78b3e7af861404",
    },
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn agrees_with_go_nkeys() {
    for (i, r) in GO_RECORDS.iter().enumerate() {
        let raw: [u8; 32] = unhex(r.raw).try_into().unwrap();
        // The raw seed follows the formula the records were generated with.
        for (j, b) in raw.iter().enumerate() {
            assert_eq!(usize::from(*b), (131 * j + 29 * i + 17) % 256);
        }
        let role = KeyPairType::try_from(r.role).unwrap();
        let kp = KeyPair::from_raw_seed(role, SigningAlgorithm::Ed25519, &raw).unwrap();
        assert_eq!(&*kp.seed().unwrap(), r.seed);
        assert_eq!(kp.public_key(), r.public_key);
        assert_eq!(hex(&kp.sign(MESSAGE).unwrap()), r.signature);

        let from_seed = KeyPair::from_seed(r.seed).unwrap();
        assert_eq!(from_seed.public_key(), r.public_key);
        assert_eq!(hex(&from_seed.sign(MESSAGE).unwrap()), r.signature);

        let verifier = KeyPair::from_public_key(r.public_key).unwrap();
        verifier.verify(MESSAGE, &unhex(r.signature)).unwrap();
        assert_eq!(
            nats_nkeys::decode_seed(r.seed).unwrap(),
            (r.role, Algorithm::Ed25519, raw.to_vec())
        );
    }
}
