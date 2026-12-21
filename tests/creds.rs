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

//! Credentials files and key files: the layouts Go's tools write, LF and CRLF, whitespace
//! around the lines, and every refusal.

use nats_nkeys::error::{Error, ErrorKind};
use nats_nkeys::{
    Algorithm, KeyPair, KeyPairType, SigningAlgorithm, parse_decorated_jwt, parse_decorated_nkey,
    parse_decorated_user_nkey, parse_key_file,
};

// The credentials of Go nkeys' own creds test (creds_utils_test.go).
const SEED: &str = "SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKH5LI";
const JWT: &str = "eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ.eyJqdGkiOiJHVDROVU5NRUY3Wk1XQ1JCWFZWVURLUVQ2WllQWjc3VzRKUlFYRDNMMjRIS1VKRUNRSDdRIiwiaWF0IjoxNTkwNzgxNTkzLCJpc3MiOiJBQURXTFRISUNWNFNVQUdGNkVLTlZFVzVCQlA3WVJESUJHV0dHSFo1SkJET1FZQTdHVUZNNkFRVSIsIm5hbWUiOiJPUEVSQVRPUiIsInN1YiI6IlVERTZXVEdMVFRQQ1JKUkpDS0JKUkdWTlpUTElWUjdMRUVFTFI0Q1lXV1dCS0pTN1hZSUtYRFVVIiwibmF0cyI6eyJwdWIiOnt9LCJzdWIiOnt9LCJ0eXBlIjoidXNlciIsInZlcnNpb24iOjJ9fQ.c_XQT04wEoVVNDRjPHeKwe17BOrSpQTcftwIbB7KoNEIz6peZCJDc4-J3emVepHofUOWy7IAo9TlLwYhuGHWAQ";

fn creds() -> String {
    format!(
        "-----BEGIN NATS USER JWT-----\n\
         {JWT}\n\
         ------END NATS USER JWT------\n\
         \n\
         ************************* IMPORTANT *************************\n\
         NKEY Seed printed below can be used to sign and prove identity.\n\
         NKEYs are sensitive and should be treated as secrets.\n\
         \n\
         -----BEGIN USER NKEY SEED-----\n\
         {SEED}\n\
         ------END USER NKEY SEED------\n\
         \n\
         *************************************************************\n"
    )
}

fn crlf(s: &str) -> String {
    s.replace('\n', "\r\n")
}

fn user_public() -> String {
    KeyPair::from_seed(SEED).unwrap().public_key()
}

#[track_caller]
fn assert_creds(contents: &str) {
    assert_eq!(parse_decorated_jwt(contents).unwrap(), JWT, "{contents:?}");
    let kp = parse_decorated_nkey(contents).unwrap();
    assert_eq!(&*kp.seed().unwrap(), SEED);
    let user = parse_decorated_user_nkey(contents).unwrap();
    assert_eq!(user.public_key(), user_public());
    assert_eq!(user.key_pair_type(), KeyPairType::User);
}

/// The message must not contain the seed, nor any 8 consecutive characters of it.
#[track_caller]
fn assert_no_seed(err: &Error) {
    let msg = format!("{err} {err:?}");
    for i in 0..=SEED.len() - 8 {
        assert!(
            !msg.contains(&SEED[i..i + 8]),
            "message echoes the seed: {msg}"
        );
    }
}

#[test]
fn the_layout_go_tools_write_lf_and_crlf() {
    let lf = creds();
    assert_creds(&lf);
    // CRLF creds are what nats-server#1280 and jwt#71 were about.
    assert_creds(&crlf(&lf));
    // No line ending after the last line, and a file that ends at the seed's closing line.
    assert_creds(lf.trim_end());
    let cut = &lf[..lf.find("------END USER NKEY SEED------").unwrap() + 30];
    assert_creds(cut);
    assert_creds(&crlf(cut));
}

#[test]
fn extra_blank_lines_and_whitespace_around_the_lines() {
    let lf = creds();
    let extra = format!("\n\n{}\n\n", lf.replace("\n\n", "\n\n\n\n"));
    assert_creds(&extra);
    assert_creds(&crlf(&extra));
    // Spaces and tabs around every decoration line, around the values, and both.
    let decorations: String = lf
        .lines()
        .map(|l| {
            if l.starts_with("---") {
                format!("  {l} \t\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    assert_creds(&decorations);
    assert_creds(&crlf(&decorations));
    let values: String = lf
        .lines()
        .map(|l| {
            if l == JWT || l == SEED {
                format!(" \t{l}  \n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    assert_creds(&values);
    assert_creds(&crlf(&values));
    // A space before every line ending.
    assert_creds(&crlf(&lf.replace('\n', " \n")));
}

#[test]
fn seed_only_files() {
    for contents in [
        format!("{SEED}\n"),
        format!("{SEED}\r\n"),
        SEED.to_owned(),
        format!("  {SEED} \t\r\n"),
        format!("\n\n{SEED}\n\n"),
        format!("-----BEGIN USER NKEY SEED-----\r\n{SEED}\r\n------END USER NKEY SEED------\r\n"),
    ] {
        let kp = parse_decorated_user_nkey(&contents).unwrap();
        assert_eq!(&*kp.seed().unwrap(), SEED);
        assert_eq!(
            parse_decorated_nkey(&contents).unwrap().public_key(),
            user_public()
        );
        // The seed is never handed out as a JWT.
        let err = parse_decorated_jwt(&contents).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload);
        assert_no_seed(&err);
    }
}

#[test]
fn jwt_only_files() {
    let decorated =
        format!("-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n");
    for contents in [
        decorated.clone(),
        crlf(&decorated),
        format!("{JWT}\n"),
        format!("{JWT}\r\n"),
        JWT.to_owned(),
    ] {
        assert_eq!(parse_decorated_jwt(&contents).unwrap(), JWT);
        let err = parse_decorated_nkey(&contents).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload);
        assert!(err.to_string().contains("no nkey seed found"));
    }
    // A decorated JWT followed by an undecorated seed.
    let mixed = format!("{decorated}{SEED}\n");
    assert_creds(&mixed);
    assert_creds(&crlf(&mixed));
    // A file with no decorated block is taken whole as the JWT, as in Go nkeys.
    assert_eq!(parse_decorated_jwt("foo").unwrap(), "foo");
    for not_a_jwt in ["", "\n\n", "foo bar", "eyJ.a.b\neyJ.c.d"] {
        assert_eq!(
            parse_decorated_jwt(not_a_jwt).unwrap_err().kind(),
            ErrorKind::InvalidPayload
        );
    }
}

#[test]
fn seeds_of_other_roles() {
    let account =
        KeyPair::from_raw_seed(KeyPairType::Account, SigningAlgorithm::Ed25519, &[1; 32]).unwrap();
    let operator =
        KeyPair::from_raw_seed(KeyPairType::Operator, SigningAlgorithm::Ed25519, &[2; 32]).unwrap();
    let server =
        KeyPair::from_raw_seed(KeyPairType::Server, SigningAlgorithm::Ed25519, &[3; 32]).unwrap();
    let cluster =
        KeyPair::from_raw_seed(KeyPairType::Cluster, SigningAlgorithm::Ed25519, &[4; 32]).unwrap();
    // A curve seed, built by hand so the test runs without the xkeys feature.
    let curve = "SXAACAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAN4QM";
    assert_eq!(
        nats_nkeys::decode_seed(curve).unwrap(),
        (23 << 3, Algorithm::X25519, vec![1; 32])
    );

    for kp in [&account, &operator] {
        let seed = kp.seed().unwrap();
        for contents in [
            format!(
                "-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n-----BEGIN NKEY SEED-----\n{}\n------END NKEY SEED------\n",
                &*seed
            ),
            format!("{}\n", &*seed),
        ] {
            // Operator and account seeds are taken by the general parser, as in Go...
            assert_eq!(
                parse_decorated_nkey(&contents).unwrap().public_key(),
                kp.public_key()
            );
            // ...but not by the user parser.
            let err = parse_decorated_user_nkey(&contents).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::IncorrectKeyType);
            assert!(err.to_string().contains("expected a user seed"));
        }
    }
    let server_seed = server.seed().unwrap();
    let cluster_seed = cluster.seed().unwrap();
    for seed in [&*server_seed, &*cluster_seed, curve] {
        let decorated = format!(
            "-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n-----BEGIN NKEY SEED-----\n{seed}\n------END NKEY SEED------\n"
        );
        let err = parse_decorated_nkey(&decorated).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IncorrectKeyType);
        assert!(
            err.to_string()
                .contains("expected an operator, account or user seed")
        );
        assert!(!err.to_string().contains(seed));
        // Undecorated, a line that does not start with SO, SA or SU is not taken as a seed.
        let err = parse_decorated_nkey(&format!("{seed}\n")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload);
        assert_eq!(
            parse_decorated_user_nkey(&decorated).unwrap_err().kind(),
            ErrorKind::IncorrectKeyType
        );
    }
    // A JWT in the second block is not a seed.
    let two_jwts = format!(
        "-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n"
    );
    assert_eq!(
        parse_decorated_nkey(&two_jwts).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
}

#[test]
fn refusals_name_no_secret() {
    let lf = creds();
    // A seed that is not canonical: lower case, a changed character, one character short.
    for (bad, kind) in [
        // Lower case does not start with SU, so it is not taken as a seed at all.
        (SEED.to_lowercase(), ErrorKind::IncorrectKeyType),
        // These start with SU and are parsed, and refused as KeyPair::from_seed refuses them.
        (
            format!("{}A{}", &SEED[..20], &SEED[21..]),
            ErrorKind::ChecksumFailure,
        ),
        (SEED[..57].to_owned(), ErrorKind::InvalidKeyLength),
    ] {
        let contents = lf.replace(SEED, &bad);
        let err = parse_decorated_nkey(&contents).unwrap_err();
        assert_eq!(err.kind(), kind, "{err}");
        assert_no_seed(&err);
        assert!(!format!("{err}").contains(&bad[..10]));
    }
    // No seed at all.
    for contents in ["", "foo", "\n\n\n"] {
        let err = parse_decorated_nkey(contents).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload);
        assert_eq!(err.to_string(), "Invalid payload: no nkey seed found");
    }
    // A seed block before the JWT block: the first block is the seed, which is never a JWT.
    let swapped = format!(
        "-----BEGIN USER NKEY SEED-----\n{SEED}\n------END USER NKEY SEED------\n\n-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n"
    );
    let err = parse_decorated_jwt(&swapped).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidPayload);
    assert_no_seed(&err);
    // And its second block, the JWT, is not a seed.
    assert_eq!(
        parse_decorated_nkey(&swapped).unwrap_err().kind(),
        ErrorKind::IncorrectKeyType
    );
}

#[test]
fn decoration_lines_need_three_dashes_at_each_end() {
    // With short dashes there is no block, so the seed is found by its line. The JWT parser
    // would take the whole file, as Go does, but the file is not a single JWT (it holds the
    // seed), so it is refused.
    let short = creds().replace("------", "--").replace("-----", "--");
    assert_eq!(
        parse_decorated_nkey(&short).unwrap().public_key(),
        user_public()
    );
    assert_eq!(
        parse_decorated_jwt(&short).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );
    // A blank line inside a block breaks it, as in Go: the seed is still found by its line.
    let broken = creds().replace(
        "-----BEGIN USER NKEY SEED-----\n",
        "-----BEGIN USER NKEY SEED-----\n\n",
    );
    assert_eq!(parse_decorated_jwt(&broken).unwrap(), JWT);
    assert_eq!(
        parse_decorated_nkey(&broken).unwrap().public_key(),
        user_public()
    );
}

#[test]
fn key_files() {
    let account =
        KeyPair::from_raw_seed(KeyPairType::Account, SigningAlgorithm::Ed25519, &[5; 32]).unwrap();
    let account_public = account.public_key();
    let curve_public = "XCCSB4AJREYKOVDURN65ZNB665NA3PZ2BUTDQGXU5OSKTDVKTNHGULRF";
    for (contents, key) in [
        (format!("{SEED}\n"), SEED),
        (format!("{SEED}\r\n"), SEED),
        (format!("  {SEED}  \n"), SEED),
        (format!("# a comment\n\n{SEED}\n"), SEED),
        (format!("{account_public}\r\n"), account_public.as_str()),
        (format!("{curve_public}\n"), curve_public),
        // natscli's `gen --public` writes the seed, then the public key: the seed comes first.
        (format!("{SEED}\n{}\n", user_public()), SEED),
        (creds(), SEED),
    ] {
        assert_eq!(parse_key_file(&contents).unwrap(), key, "{contents:?}");
    }
    let contents = format!("{SEED}\r\n");
    let from_file = parse_key_file(&contents).unwrap();
    assert_eq!(
        KeyPair::from_seed(from_file).unwrap().public_key(),
        user_public()
    );
    for bad in ["", "foo\nbar", &SEED.to_lowercase(), &SEED[..57]] {
        let err = parse_key_file(bad).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload);
        assert_eq!(
            err.to_string(),
            "Invalid payload: no nkey seed or public key found"
        );
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn read_key_file_from_disk() {
    use std::io::ErrorKind as IoKind;

    let dir = std::env::temp_dir().join(format!("nats-nkeys-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("user.nk");
    std::fs::write(&path, format!("{SEED}\r\n")).unwrap();
    let seed = nats_nkeys::read_key_file(&path).unwrap();
    assert_eq!(&*seed, SEED);
    assert_eq!(format!("{seed:?}"), "SecretString(<redacted>)");
    assert_eq!(
        KeyPair::from_seed(&seed).unwrap().public_key(),
        user_public()
    );

    std::fs::write(&path, "no key here\n").unwrap();
    let err = nats_nkeys::read_key_file(&path).unwrap_err();
    assert_eq!(err.kind(), IoKind::InvalidData);
    let inner = err.get_ref().unwrap().downcast_ref::<Error>().unwrap();
    assert_eq!(inner.kind(), ErrorKind::InvalidPayload);

    std::fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
    assert_eq!(
        nats_nkeys::read_key_file(&path).unwrap_err().kind(),
        IoKind::InvalidData
    );

    let missing = nats_nkeys::read_key_file(dir.join("missing.nk")).unwrap_err();
    assert_eq!(missing.kind(), IoKind::NotFound);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// No input panics.
#[test]
fn no_input_panics() {
    let lf = creds();
    for cut in 0..lf.len() {
        if !lf.is_char_boundary(cut) {
            continue;
        }
        let s = &lf[..cut];
        let _ = parse_decorated_jwt(s);
        let _ = parse_decorated_nkey(s);
        let _ = parse_decorated_user_nkey(s);
        let _ = parse_key_file(s);
    }
    for s in [
        "---",
        "------",
        "------\n------",
        "------\nX\n------",
        "\r",
        "\r\n\r\n",
        "SU",
        "SO\nSA",
    ] {
        let _ = parse_decorated_jwt(s);
        let _ = parse_decorated_nkey(s);
        let _ = parse_key_file(s);
    }
}

/// `parse_decorated_jwt` never returns text holding a seed, however the file is laid out.
#[test]
fn no_jwt_is_text_holding_a_seed() {
    let public = user_public();
    for contents in [
        // What `nats auth nkey gen user --public --output f` writes.
        format!("{SEED}\n{public}\n"),
        // A byte-order mark before the seed.
        format!("\u{feff}{SEED}\r\n"),
        // A comment before the seed.
        format!("# my key\n{SEED}\n"),
        // A JWT and a seed, undecorated.
        format!("{JWT}\n{SEED}\n"),
        format!("{JWT}\r\n{SEED}\r\n"),
        SEED.to_owned(),
    ] {
        let err = parse_decorated_jwt(&contents).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload, "{contents:?}");
        assert_no_seed(&err);
    }
}

/// A file is read first as Go reads it: a block that only trimming would find does not take
/// the place of the blocks Go finds.
#[test]
fn go_reading_comes_first() {
    // Before the standard file, a block whose value line starts with a space: Go does not count
    // it, and reads the JWT and seed of the file.
    for prefix in [
        "-----A-----\n X\n-----B-----\n",
        "-----A-----\nX \n-----B-----\n",
    ] {
        let contents = format!("{prefix}{}", creds());
        assert_creds(&contents);
        assert_creds(&crlf(&contents));
    }
    // Go finds no usable seed in its second block: the trimmed reading is used.
    let contents = format!(
        "-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n\
         -----BEGIN USER NKEY SEED-----\n {SEED}\n------END USER NKEY SEED------\n"
    );
    assert_creds(&contents);
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn read_key_file_skips_lines_that_are_not_utf8() {
    let dir = std::env::temp_dir().join(format!("nats-nkeys-latin1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("user.nk");
    // A Latin-1 comment ("# clé"), then the seed with CRLF.
    let mut contents = b"# cl\xe9\r\n".to_vec();
    contents.extend_from_slice(SEED.as_bytes());
    contents.extend_from_slice(b"\r\n");
    std::fs::write(&path, &contents).unwrap();
    assert_eq!(&*nats_nkeys::read_key_file(&path).unwrap(), SEED);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Go's two parsers differ on a closing line that ends the file with no line ending: Go's jwt
/// package counts that block, Go nkeys does not. Wherever either returns a usable seed, so does
/// this crate.
#[test]
fn closing_line_at_the_end_of_the_file() {
    let seed_block =
        format!("-----BEGIN USER NKEY SEED-----\n{SEED}\n------END USER NKEY SEED------\n");
    let jwt_block = format!("-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------");
    // The seed block first, the JWT block last and unterminated. The jwt package's second block
    // is the JWT, not a seed; Go nkeys sees one block and takes the first seed line.
    for contents in [
        format!("{seed_block}\n{jwt_block}"),
        crlf(&format!("{seed_block}\n{jwt_block}")),
    ] {
        let kp = parse_decorated_user_nkey(&contents).unwrap();
        assert_eq!(&*kp.seed().unwrap(), SEED);
    }
    // A JWT, a broken seed block, and a JWT block at the end: the same.
    let broken = format!("-----BEGIN USER NKEY SEED-----\n{SEED}\nnot a closing line\n");
    let contents = format!("{jwt_block}\n\n{broken}\n{jwt_block}");
    assert_eq!(
        parse_decorated_nkey(&contents).unwrap().public_key(),
        user_public()
    );
    // The standard file without its final line ending reads as before.
    assert_creds(creds().trim_end());
}

/// When Go's first block is a seed but the file, read with its lines trimmed, has the JWT first,
/// the trimmed reading's JWT is returned: here a space after the JWT's closing dashes hides the
/// JWT block from Go, whose first block is then the seed.
#[test]
fn trimmed_reading_when_go_finds_a_seed_first() {
    let lf = creds().replace(
        "------END NATS USER JWT------\n",
        "------END NATS USER JWT------ \n",
    );
    for contents in [lf.clone(), crlf(&lf)] {
        assert_creds(&contents);
    }
}

#[test]
fn key_files_trim_the_same_whether_read_from_text_or_disk() {
    // A seed followed by a no-break space (U+00A0) and a line ending: trimmed by both.
    let contents = format!("{SEED}\u{a0}\n");
    assert_eq!(parse_key_file(&contents).unwrap(), SEED);
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        let dir = std::env::temp_dir().join(format!("nats-nkeys-nbsp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("user.nk");
        std::fs::write(&path, &contents).unwrap();
        assert_eq!(&*nats_nkeys::read_key_file(&path).unwrap(), SEED);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Where Go's two parsers return different usable seeds, the crate follows Go nkeys, which
/// nats.go uses. Here a JWT block, a raw account seed line, and a user seed block that ends the
/// file with no line ending: Go nkeys sees one block and takes the account seed line; Go's jwt
/// package counts two blocks and takes the user seed. For the user parser, Go nkeys' seed is not
/// usable (an account seed) and the jwt package's is, so it returns the user seed.
#[test]
fn go_nkeys_reading_comes_before_the_jwt_package() {
    let account =
        KeyPair::from_raw_seed(KeyPairType::Account, SigningAlgorithm::Ed25519, &[6; 32]).unwrap();
    let account_seed = account.seed().unwrap();
    let contents = format!(
        "-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n{}\n\n\
         -----BEGIN USER NKEY SEED-----\n{SEED}\n------END USER NKEY SEED------",
        &*account_seed
    );
    for contents in [contents.clone(), crlf(&contents)] {
        assert_eq!(parse_decorated_jwt(&contents).unwrap(), JWT);
        assert_eq!(
            parse_decorated_nkey(&contents).unwrap().public_key(),
            account.public_key()
        );
        assert_eq!(
            parse_decorated_user_nkey(&contents).unwrap().public_key(),
            user_public()
        );
    }
}

/// Post-quantum seeds, in the format Go nkeys v0.5 writes for a post-quantum key (Go's ML-DSA-44
/// user, ML-DSA-87 operator and X-Wing curve vector seeds), are never handed out as a JWT, in
/// every build: the guard does not need the `pq` feature. A JWT block holding one, a file that is
/// one, and a JWT block with one on a line of its own are all refused as a seed.
#[test]
fn post_quantum_seeds_are_never_a_jwt_in_any_build() {
    const PQ_SEEDS: [&str; 3] = [
        "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2",
        "SOPQ5ADAMFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPJ5XY7L6P4X2W",
        "SXPQWAEAQGBIHBEFQ2DYRCMKROGI3DUPSCIZFE4USWLJPGEZTKNZZHM6T6A26",
    ];
    for seed in PQ_SEEDS {
        for contents in [
            format!("-----BEGIN NATS USER JWT-----\n{seed}\n------END NATS USER JWT------\n"),
            format!("{seed}\n"),
            seed.to_owned(),
        ] {
            for contents in [contents.clone(), crlf(&contents)] {
                let err = parse_decorated_jwt(&contents).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidPayload, "{contents:?}");
                assert!(err.to_string().contains("seed"), "{err}");
            }
        }
    }
    // A string of the same shape that is not a seed (its CRC is wrong) is not taken for one, so a
    // single token of JWT characters is still handed out, as Go does.
    let not_a_seed = "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KRA";
    assert_eq!(parse_decorated_jwt(not_a_seed).unwrap(), not_a_seed);
}

/// SEC-002 test keys. Private keys as Go nkeys v0.5.1's `KeyPair.PrivateKey()` writes them, each
/// for a seed used above, paired with that seed: the private key's payload starts with the
/// seed's 32 bytes (Ed25519: seed then public key; the others: the seed alone).
const SEC_002_PRIVATE_KEYS: [(&str, &str); 5] = [
    // Ed25519, 108 characters: the user seed SEED.
    (
        "PDUYLJFB6IZKM6ZFDBC473EE36XCJO55IV4DI4QVH7BXKFHVICIKRSPLJTFZZXRIUYURFAUYTKW4ZVUKY7VSCCFY6BMLLLAVEZP34EFLC47Q",
        SEED,
    ),
    // ML-DSA-44 user and ML-DSA-87 operator, 60 characters.
    (
        "PPQ2AIBBEIRSIJJGE4UCSKRLFQWS4LZQGEZDGNBVGY3TQOJ2HM6D2PR7MP6A",
        "SUPQ2ABAEERCGJBFEYTSQKJKFMWC2LRPGAYTEMZUGU3DOOBZHI5TYPJ6H6KR2",
    ),
    (
        "PPQ5AYDBMJRWIZLGM5UGS2TLNRWW433QOFZHG5DVOZ3XQ6L2PN6H27T77LKQ",
        "SOPQ5ADAMFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPJ5XY7L6P4X2W",
    ),
    // X25519, 56 characters, and X-Wing, 60 characters.
    (
        "PAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDAVK",
        "SXAACAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAN4QM",
    ),
    (
        "PPQWBAEBQKBYJBMGQ6EITCULRSGY5D4QSGJJHFEVS2LZRGM2TOOJ3HU7EFAQ",
        "SXPQWAEAQGBIHBEFQ2DYRCMKROGI3DUPSCIZFE4USWLJPGEZTKNZZHM6T6A26",
    ),
];

/// Every secret spelling SEC-002 is about: classical and post-quantum seeds in lower case, mixed
/// case and with base32 padding, private keys of every algorithm, as they are and in lower case,
/// and the spellings Go nkeys v0.4's lenient base32 decoding takes for a key.
fn sec_002_secret_spellings() -> Vec<String> {
    let pad = |s: &str| format!("{s}{}", "=".repeat((8 - s.len() % 8) % 8));
    let mut spellings = Vec::new();
    for seed in [SEED, SEC_002_PRIVATE_KEYS[1].1, SEC_002_PRIVATE_KEYS[4].1] {
        spellings.push(seed.to_lowercase());
        spellings.push(format!("{}{}", &seed[..20], seed[20..].to_lowercase()));
        spellings.push(pad(seed));
        spellings.push(pad(&seed.to_lowercase()));
    }
    for (private, _) in SEC_002_PRIVATE_KEYS {
        spellings.push(private.to_owned());
        spellings.push(private.to_lowercase());
    }
    // Spellings that Go nkeys v0.4 decodes as the key, checked with Go nkeys v0.4.16, or whose
    // canonical spelling v0.5 decodes. Other bits in the unused low bits of the last character:
    // the user seed (two bits), the Ed25519 private key (four), and a post-quantum seed (one)
    // and private key (four).
    let last = |key: &str, c: char| format!("{}{c}", &key[..key.len() - 1]);
    spellings.push(last(SEED, 'J'));
    spellings.push(last(SEED, 'J').to_lowercase());
    spellings.push(last(SEC_002_PRIVATE_KEYS[0].0, 'R'));
    spellings.push(last(SEC_002_PRIVATE_KEYS[1].1, '3'));
    spellings.push(last(SEC_002_PRIVATE_KEYS[1].0, 'B'));
    // A last group of one, three or six characters, which Go nkeys v0.4 ignores, after the
    // X25519 private key, whose 56 characters are whole groups of eight.
    for extra in ["A", "AAA", "AAAAAA"] {
        spellings.push(format!("{}{extra}", SEC_002_PRIVATE_KEYS[3].0));
    }
    // The user seed with junk in the low three bits of its second byte, which Go nkeys v0.4's
    // `DecodeSeed` does not read: v0.4.16 loads it as SEED.
    spellings.push("SUC6TBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKATYA".to_owned());
    // A private-key string of 40 bytes, a length no key has, which Go nkeys v0.4's `Decode`
    // takes.
    spellings
        .push("PAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCGIHC".to_owned());
    // The user seed followed by one more byte, and by eight, the CRC recomputed: Go nkeys
    // v0.1.3 to v0.4.15 load each as SEED, with its public key, and sign with its first 32 bytes.
    spellings.push("SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKAAX4DA".to_owned());
    spellings
        .push("SUAOTBNEUHZDFJT3EUMELT7MQTP24JF3XVCXQNDSCU74G5IU6VAJBKAAAAAAAAAAAAAIVHY".to_owned());
    spellings
}

fn sec_002_first_block(value: &str) -> String {
    format!(
        "-----BEGIN NATS USER JWT-----\n{value}\n------END NATS USER JWT------\n\n\
         -----BEGIN USER NKEY SEED-----\n{SEED}\n------END USER NKEY SEED------\n"
    )
}

/// SEC-002: `parse_decorated_jwt` never hands out a seed in another spelling (lower or mixed case,
/// base32 `=` padding, other unused bits, the spellings Go nkeys v0.4 decodes), nor a private key
/// of any algorithm, as the JWT. Each is the secret: the seed comes back from it by upper-casing,
/// dropping the padding and decoding as Go nkeys v0.4 does, and every private key holds its
/// seed's 32 bytes. Go nkeys v0.5.1 returns all of them, as it returns a canonical seed.
#[test]
fn test_security_sec_002_secret_spellings_never_returned_as_jwt() {
    let spellings = sec_002_secret_spellings();
    for value in &spellings {
        let block = sec_002_first_block(value);
        for contents in [
            block.clone(),
            crlf(&block),
            format!("{value}\n"),
            value.clone(),
        ] {
            let err = parse_decorated_jwt(&contents).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidPayload, "{contents:?}");
            assert_eq!(
                err.to_string(),
                "Invalid payload: the credentials file holds an nkey seed or private key where its \
                 user JWT should be"
            );
            let msg = format!("{err} {err:?}").to_uppercase();
            let upper = value.to_uppercase();
            for i in 0..=upper.len() - 8 {
                assert!(
                    !msg.contains(&upper[i..i + 8]),
                    "message echoes the key: {msg}"
                );
            }
        }
        // A JWT block before it is still found: the secret is only refused, never skipped over.
        let jwt_first = format!(
            "-----BEGIN NATS USER JWT-----\n{JWT}\n------END NATS USER JWT------\n\n{block}"
        );
        assert_eq!(parse_decorated_jwt(&jwt_first).unwrap(), JWT);
    }

    // What is refused is the secret: upper-casing gives the seed back...
    assert_eq!(
        KeyPair::from_seed(&SEED.to_lowercase().to_uppercase())
            .unwrap()
            .public_key(),
        user_public()
    );
    // ...and each private key holds its seed's 32 bytes.
    #[cfg(feature = "pq")]
    for (private, seed) in SEC_002_PRIVATE_KEYS {
        let private = nats_nkeys::decode_key(private).unwrap();
        let seed = nats_nkeys::decode_key(seed).unwrap();
        assert_eq!(private.kind(), nats_nkeys::KeyKind::PrivateKey);
        assert_eq!(seed.kind(), nats_nkeys::KeyKind::Seed);
        assert_eq!(&private.payload()[..32], seed.payload());
    }

    // What is not a secret is still handed out, as Go does: a public key in any case, a short
    // token, the JWT, a private-key string of one byte (too short to hold a key), and a string
    // with the seed prefix and 40 bytes whose role bits name no role (prefix byte 2), which no Go
    // nkeys version from v0.1.3 to v0.5.1 loads as a seed or decodes as a private key.
    let public = user_public();
    for value in [
        public.as_str(),
        &public.to_lowercase(),
        "foo",
        JWT,
        "PAA5DEI",
        "SAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCE3I4",
    ] {
        assert_eq!(
            parse_decorated_jwt(&sec_002_first_block(value)).unwrap(),
            value
        );
    }
}

/// SEC-017: the trimmed reading finds Go's blocks in the trimmed lines, so a closing line starts
/// with three dashes and ends with three more, as in Go: a line such as `x---END---` opens a
/// block but does not close one. Go finds no block in any of these files, whose value lines
/// start with a space, so the crate does not return Go's answer for them either way: Go's
/// `ParseDecoratedJWT` returns each whole file and `ParseDecoratedUserNKey` refuses each.
#[test]
fn trimmed_reading_needs_a_closing_line() {
    let jwt = "eyJ0eXAi.eyJqdGki.c_XQT04w";
    let closed = format!("---a---\n {jwt}\n---END---\n");
    let not_closed = format!("---a---\n {jwt}\nx---END---\n");
    for contents in [closed.clone(), crlf(&closed)] {
        assert_eq!(parse_decorated_jwt(&contents).unwrap(), jwt);
    }
    for contents in [not_closed.clone(), crlf(&not_closed)] {
        let err = parse_decorated_jwt(&contents).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidPayload);
    }

    // An account seed line, then a JWT block and a user seed block, each value line indented.
    // With closing lines, the trimmed reading's second block is the user seed. Without, that
    // reading has no block, and its seed is the first seed line, the account seed.
    let account =
        KeyPair::from_raw_seed(KeyPairType::Account, SigningAlgorithm::Ed25519, &[7; 32]).unwrap();
    let account_seed = account.seed().unwrap();
    let file = |close: &str| {
        format!(
            "{}\n---a---\n {jwt}\n{close}\n---b---\n {SEED}\n{close}\n",
            &*account_seed
        )
    };
    let closed = file("---END---");
    let not_closed = file("x---END---");
    for contents in [closed.clone(), crlf(&closed)] {
        let user = parse_decorated_user_nkey(&contents).unwrap();
        assert_eq!(user.public_key(), user_public());
    }
    for contents in [not_closed.clone(), crlf(&not_closed)] {
        let err = parse_decorated_user_nkey(&contents).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IncorrectKeyType);
    }
    // Go nkeys' reading gives the account seed line, which the general parser takes, as Go does.
    for contents in [closed, not_closed] {
        let kp = parse_decorated_nkey(&contents).unwrap();
        assert_eq!(kp.public_key(), account.public_key());
    }
}

/// `read_key_file` reads a file of 1 MiB and refuses one a byte longer, from disk and from a
/// FIFO, whose size is not known in advance, so the buffer grows as it reads.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[test]
fn read_key_file_reads_up_to_1_mib() {
    use std::io::ErrorKind as IoKind;

    const LIMIT: usize = 1 << 20;
    // A comment line, then the seed on the last line: `size` bytes in all.
    let contents = |size: usize| {
        let tail = format!("\n{SEED}\n");
        let mut contents = "#".repeat(size - tail.len()).into_bytes();
        contents.extend_from_slice(tail.as_bytes());
        contents
    };
    #[track_caller]
    fn check(result: std::io::Result<nats_nkeys::SecretString>, size: usize) {
        if size <= LIMIT {
            assert_eq!(&*result.unwrap(), SEED);
        } else {
            let err = result.unwrap_err();
            assert_eq!(err.kind(), IoKind::InvalidData);
            let inner = err.get_ref().unwrap().downcast_ref::<Error>().unwrap();
            assert_eq!(inner.kind(), ErrorKind::InvalidPayload);
            // Refused for its size, not for a key search over a cut-off file.
            assert_eq!(
                inner.to_string(),
                "Invalid payload: the key file is larger than 1 MiB"
            );
        }
    }

    let dir = std::env::temp_dir().join(format!("nats-nkeys-limit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for size in [LIMIT, LIMIT + 1] {
        let path = dir.join(format!("file-{size}.nk"));
        std::fs::write(&path, contents(size)).unwrap();
        check(nats_nkeys::read_key_file(&path), size);
    }
    #[cfg(unix)]
    for size in [LIMIT, LIMIT + 1] {
        use std::io::Write;

        let fifo = dir.join(format!("fifo-{size}.nk"));
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(status.unwrap().success());
        let (path, contents) = (fifo.clone(), contents(size));
        let writer = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            for chunk in contents.chunks(1000) {
                f.write_all(chunk).unwrap();
            }
        });
        check(nats_nkeys::read_key_file(&fifo), size);
        writer.join().unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
