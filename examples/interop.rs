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

//! The commands of `nats auth nkey` from the NATS CLI, with the same arguments, files and
//! output, so keys, signatures and sealed files pass between the two.
//!
//! ```text
//! cargo run --example interop --features xkeys -- <command> ...
//!
//! gen <type> [--output <file>] [--public] [--entropy <file>]
//!     type: user, account, server, cluster, operator, curve or x25519
//! show <keyfile>
//! sign <file> <keyfile>
//! verify <file> <sigfile> <keyfile>
//! seal <file> <keyfile> <recipient> [--output <file>] [--no-b64]
//! unseal <file> <keyfile> <sender> [--output <file>] [--no-b64]
//! ```
//!
//! As in the NATS CLI, `gen` writes the seed, and with `--public` the public key after it, to
//! the output file or to standard output; `--entropy` reads the 32 seed bytes from a file.
//! `sign` prints the signature in base64url without padding; `seal` writes standard base64
//! unless `--no-b64` is given, and `unseal` reads it. A key file is read with
//! `nats_nkeys::read_key_file`: its first line that is an nkey.

// The tool reads and writes files and generates keys, which wasm32-unknown-unknown cannot do.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn main() -> std::process::ExitCode {
    cli::main()
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn main() {}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod cli {
    use std::io::Read;
    use std::process::ExitCode;

    use nats_nkeys::{
        CurveAlgorithm, KeyPair, KeyPairType, SecretString, SigningAlgorithm, XKey, read_key_file,
    };

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nats: error: {e}");
                ExitCode::FAILURE
            }
        }
    }

    type Res<T> = Result<T, String>;

    /// Positional arguments and the flags this tool knows.
    struct Args {
        positional: Vec<String>,
        output: Option<String>,
        entropy: Option<String>,
        public: bool,
        b64: bool,
    }

    fn parse_args(args: &[String]) -> Res<Args> {
        let mut parsed = Args {
            positional: Vec::new(),
            output: None,
            entropy: None,
            public: false,
            b64: true,
        };
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
                _ => (arg.as_str(), None),
            };
            let mut value = |name: &str| -> Res<String> {
                match inline.clone() {
                    Some(v) => Ok(v),
                    None => it.next().cloned().ok_or(format!("{name} needs a value")),
                }
            };
            match flag {
                "--output" => parsed.output = Some(value("--output")?),
                "--entropy" => parsed.entropy = Some(value("--entropy")?),
                "--public" => parsed.public = true,
                "--b64" => parsed.b64 = inline.as_deref() != Some("false"),
                "--no-b64" => parsed.b64 = false,
                f if f.starts_with("--") => return Err(format!("unknown flag {f}")),
                _ => parsed.positional.push(arg.clone()),
            }
        }
        Ok(parsed)
    }

    fn run(args: &[String]) -> Res<()> {
        let Some((command, rest)) = args.split_first() else {
            return Err("expected a command: gen, show, sign, verify, seal or unseal".into());
        };
        let a = parse_args(rest)?;
        let p = |n: usize, what: &str| -> Res<&str> {
            a.positional
                .get(n)
                .map(String::as_str)
                .ok_or(format!("{command}: missing argument {what}"))
        };
        match command.as_str() {
            "gen" => gen_key(p(0, "type")?, &a),
            "show" => show(p(0, "key")?),
            "sign" => sign(p(0, "file")?, p(1, "key")?),
            "verify" => verify(p(0, "file")?, p(1, "signature")?, p(2, "key")?),
            "seal" | "encrypt" | "enc" => seal(p(0, "file")?, p(1, "key")?, p(2, "recipient")?, &a),
            "unseal" | "open" | "decrypt" | "dec" => {
                unseal(p(0, "file")?, p(1, "key")?, p(2, "sender")?, &a)
            }
            other => Err(format!("unknown command {other}")),
        }
    }

    fn read(path: &str) -> Res<Vec<u8>> {
        std::fs::read(path).map_err(|e| format!("{path}: {e}"))
    }

    fn key_file(path: &str) -> Res<SecretString> {
        read_key_file(path).map_err(|e| format!("could not find a valid key in {path}: {e}"))
    }

    fn write_out(output: Option<&str>, data: &[u8], newline: bool) -> Res<()> {
        match output {
            Some(path) => std::fs::write(path, data).map_err(|e| format!("{path}: {e}")),
            None => {
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                out.write_all(data).map_err(|e| e.to_string())?;
                if newline {
                    out.write_all(b"\n").map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
    }

    /// A key pair of either kind, as the NATS CLI's `nkeys.FromSeed` gives. One lives at a time,
    /// so the size difference between the variants does not matter.
    #[allow(clippy::large_enum_variant)]
    enum AnyKey {
        Ed25519(KeyPair),
        Curve(XKey),
    }

    impl AnyKey {
        fn from_seed(seed: &str) -> Res<AnyKey> {
            // A curve seed starts with SX; the typed constructors check the rest, so the seed is
            // never decoded into raw bytes here.
            if seed.starts_with("SX") {
                XKey::from_seed(seed)
                    .map(AnyKey::Curve)
                    .map_err(|e| e.to_string())
            } else {
                KeyPair::from_seed(seed)
                    .map(AnyKey::Ed25519)
                    .map_err(|e| e.to_string())
            }
        }

        fn seed(&self) -> Res<SecretString> {
            match self {
                AnyKey::Ed25519(k) => k.seed(),
                AnyKey::Curve(k) => k.seed(),
            }
            .map_err(|e| e.to_string())
        }

        fn public_key(&self) -> String {
            match self {
                AnyKey::Ed25519(k) => k.public_key(),
                AnyKey::Curve(k) => k.public_key(),
            }
        }
    }

    fn gen_key(kind: &str, a: &Args) -> Res<()> {
        let role: KeyPairType = match kind.to_ascii_lowercase().as_str() {
            "x25519" => KeyPairType::Curve,
            name => name
                .parse()
                .map_err(|_| format!("unknown prefix type {kind:?}"))?,
        };
        // The NATS CLI's `nats auth nkey gen` makes Ed25519 and X25519 keys, so this does too;
        // the crate picks no algorithm, so it is named here.
        let key = match &a.entropy {
            // The NATS CLI reads the 32 seed bytes from the entropy source.
            Some(path) => {
                let mut raw = zeroize::Zeroizing::new([0u8; 32]);
                std::fs::File::open(path)
                    .and_then(|mut f| f.read_exact(&mut raw[..]))
                    .map_err(|e| format!("could not use custom entropy source: {e}"))?;
                if role == KeyPairType::Curve {
                    AnyKey::Curve(
                        XKey::from_raw_seed(CurveAlgorithm::X25519, &raw)
                            .map_err(|e| e.to_string())?,
                    )
                } else {
                    AnyKey::Ed25519(
                        KeyPair::from_raw_seed(role, SigningAlgorithm::Ed25519, &raw)
                            .map_err(|e| e.to_string())?,
                    )
                }
            }
            None if role == KeyPairType::Curve => {
                AnyKey::Curve(XKey::new(CurveAlgorithm::X25519).map_err(|e| e.to_string())?)
            }
            None => AnyKey::Ed25519(
                KeyPair::new(role, SigningAlgorithm::Ed25519).map_err(|e| e.to_string())?,
            ),
        };
        // The seed goes from its wiped string into a buffer that is wiped too.
        let seed = key.seed()?;
        let mut text = zeroize::Zeroizing::new(Vec::with_capacity(seed.len() + 58));
        text.extend_from_slice(seed.as_bytes());
        text.push(b'\n');
        if a.public {
            text.extend_from_slice(key.public_key().as_bytes());
            text.push(b'\n');
        }
        write_out(a.output.as_deref(), &text, false)
    }

    fn show(keyfile: &str) -> Res<()> {
        let seed = key_file(keyfile)?;
        println!("{}", AnyKey::from_seed(&seed)?.public_key());
        Ok(())
    }

    fn sign(file: &str, keyfile: &str) -> Res<()> {
        let seed = key_file(keyfile)?;
        let kp = KeyPair::from_seed(&seed).map_err(|e| e.to_string())?;
        let sig = kp.sign(&read(file)?).map_err(|e| e.to_string())?;
        println!("{}", b64::encode_url_nopad(&sig));
        Ok(())
    }

    fn verify(file: &str, sigfile: &str, keyfile: &str) -> Res<()> {
        let key = key_file(keyfile)?;
        // A public key, or else a seed, as the NATS CLI tries them.
        let kp = KeyPair::from_public_key(&key)
            .or_else(|_| KeyPair::from_seed(&key))
            .map_err(|e| e.to_string())?;
        let sig = b64::decode(&read(sigfile)?, b64::Alphabet::UrlNoPad)?;
        kp.verify(&read(file)?, &sig).map_err(|e| e.to_string())?;
        println!("Verified OK");
        Ok(())
    }

    fn seal(file: &str, keyfile: &str, recipient: &str, a: &Args) -> Res<()> {
        let seed = key_file(keyfile)?;
        let me = XKey::from_seed(&seed).map_err(|e| e.to_string())?;
        let to = XKey::from_public_key(recipient).map_err(|_| "invalid public key provided")?;
        let sealed = me.seal(&read(file)?, &to).map_err(|e| e.to_string())?;
        let out = if a.b64 {
            b64::encode_std(&sealed).into_bytes()
        } else {
            sealed
        };
        write_out(a.output.as_deref(), &out, true)
    }

    fn unseal(file: &str, keyfile: &str, sender: &str, a: &Args) -> Res<()> {
        let seed = key_file(keyfile)?;
        let me = XKey::from_seed(&seed).map_err(|e| e.to_string())?;
        let mut content = read(file)?;
        if a.b64 {
            content = b64::decode(&content, b64::Alphabet::Std)?;
        }
        let from = XKey::from_public_key(sender).map_err(|_| "invalid public key provided")?;
        let opened = me.open(&content, &from).map_err(|e| e.to_string())?;
        write_out(a.output.as_deref(), &opened, true)
    }

    /// Base64, as Go's `encoding/base64` writes and reads it: the standard alphabet with padding,
    /// and the URL alphabet without. Decoding skips CR and LF, as Go's does.
    mod b64 {
        const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        #[derive(Clone, Copy, PartialEq)]
        pub enum Alphabet {
            Std,
            UrlNoPad,
        }

        fn encode(data: &[u8], table: &[u8; 64], pad: bool) -> String {
            let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
            for chunk in data.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
                let symbols = chunk.len() + 1;
                for i in 0..4 {
                    if i < symbols {
                        out.push(char::from(table[((n >> (18 - 6 * i)) & 63) as usize]));
                    } else if pad {
                        out.push('=');
                    }
                }
            }
            out
        }

        pub fn encode_std(data: &[u8]) -> String {
            encode(data, STD, true)
        }

        pub fn encode_url_nopad(data: &[u8]) -> String {
            encode(data, URL, false)
        }

        pub fn decode(text: &[u8], alphabet: Alphabet) -> Result<Vec<u8>, String> {
            let table = if alphabet == Alphabet::Std { STD } else { URL };
            let mut symbols: Vec<u8> = text
                .iter()
                .copied()
                .filter(|&c| c != b'\r' && c != b'\n')
                .collect();
            if alphabet == Alphabet::Std {
                // As Go's StdEncoding: whole groups of four, at most two `=`, only at the end,
                // and only as many as the last group needs.
                if !symbols.len().is_multiple_of(4) {
                    return Err("illegal base64 data: length".into());
                }
                let pad = symbols.iter().rev().take_while(|&&c| c == b'=').count();
                let tail = (symbols.len() - pad) % 4;
                if pad > 2 || (pad == 1 && tail != 3) || (pad == 2 && tail != 2) {
                    return Err("illegal base64 data: padding".into());
                }
                symbols.truncate(symbols.len() - pad);
            }
            if symbols.len() % 4 == 1 {
                return Err("illegal base64 data: length".into());
            }
            let mut out = Vec::with_capacity(symbols.len() * 3 / 4);
            let (mut acc, mut bits) = (0u32, 0u32);
            for &c in &symbols {
                let v = table
                    .iter()
                    .position(|&t| t == c)
                    .ok_or("illegal base64 data: character")?;
                acc = (acc << 6) | v as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                    acc &= (1 << bits) - 1;
                }
            }
            Ok(out)
        }
    }
}
