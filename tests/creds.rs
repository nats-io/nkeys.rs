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
    KeyPair, KeyPairType, parse_decorated_jwt, parse_decorated_nkey, parse_decorated_user_nkey,
    parse_key_file,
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
    let account = KeyPair::new_from_raw(KeyPairType::Account, [1; 32]).unwrap();
    let operator = KeyPair::new_from_raw(KeyPairType::Operator, [2; 32]).unwrap();
    let server = KeyPair::new_from_raw(KeyPairType::Server, [3; 32]).unwrap();
    let cluster = KeyPair::new_from_raw(KeyPairType::Cluster, [4; 32]).unwrap();
    // A curve seed, built by hand so the test runs without the xkeys feature.
    let curve = "SXAACAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAN4QM";
    assert_eq!(nats_nkeys::decode_seed(curve).unwrap(), (23 << 3, [1; 32]));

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
    let account = KeyPair::new_from_raw(KeyPairType::Account, [5; 32]).unwrap();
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
    let account = KeyPair::new_from_raw(KeyPairType::Account, [6; 32]).unwrap();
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
