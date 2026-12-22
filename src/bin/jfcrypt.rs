//! jfcrypt command-line interface.
//!
//! Matches the Go CLI's flags and subcommands; see `printUsage` in
//! `cmd/jfcrypt/main.go`. Uses manual argv parsing (rather than clap's
//! derive) so the command-first style and both `--opt=VALUE` and
//! `--opt VALUE` forms are preserved.

use std::fs;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

use jfcrypt::{
    decrypt, encrypt, fingerprint, generate_key_pair, parse_header, verify_file, verify_serial,
    EncryptingWriter, Format, KeySource, Options, DEFAULT_ARGON2_MEMORY, DEFAULT_ARGON2_THREADS,
    DEFAULT_ARGON2_TIME, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_TIME, VERSION, XWING_PRIVATE_KEY_LEN,
};

const SEALED_EXT: &str = ".jfc";
mod keyring_cli;
mod signing_cli;
const PASSPHRASE_ENV_VAR: &str = "JFCRYPT_PASSPHRASE";
/// Upper bound on passphrase length accepted from `--pass-fd` (or any
/// source). Real passphrases are far shorter; the cap bounds memory use
/// when a descriptor is accidentally pointed at a large non-newline file.
const MAX_PASSPHRASE_LEN: usize = 64 * 1024;

fn main() -> ExitCode {
    // Prevent core dumps that could leak passphrase/key material.
    #[cfg(unix)]
    {
        use libc::{rlimit, setrlimit, RLIMIT_CORE};
        let zero = rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe {
            setrlimit(RLIMIT_CORE, &zero);
        }
    }

    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::from(1)
        }
    }
}

#[derive(Default)]
struct CliOpts {
    use_base64: bool,
    memory: Option<u32>,
    iterations: Option<u32>,
    keyfile: Option<String>,
    pubkey_file: Option<String>,
    pubkey_fingerprint: Option<String>,
    privkey_file: Option<String>,
    no_passphrase: bool,
    passphrase_fd: Option<i32>,
    output_file: Option<String>,
    signing_key_file: Option<String>,
    signature_output: Option<String>,
    signed_output: Option<String>,
    signature_armor: bool,
    verify_key_file: Option<String>,
    verify_key_fingerprint: Option<String>,
    require_signature: bool,
    signature_file: Option<String>,
    keyring_home: Option<String>,
    local_user: Option<String>,
    positional: Vec<String>,
    provided: Vec<String>,
}

fn canonical_command(command: &str) -> &str {
    match command {
        "-e" => "--encrypt",
        "-d" => "--decrypt",
        "-V" => "--verify",
        "-h" => "--help",
        "-v" => "--version",
        "--generate-key" => "--keyring-keygen",
        other => other,
    }
}

fn canonical_option(option: &str) -> &str {
    match option {
        "-b" | "--armor" | "-a" => "--base64",
        "-m" => "--memory",
        "-i" => "--iterations",
        "-k" => "--keyfile",
        "-u" => "--local-user",
        "-o" => "--output",
        "--pass-fd" => "--passphrase-fd",
        other => other,
    }
}

fn allowed_options(command: &str) -> Option<&'static [&'static str]> {
    let allowed: &[&str] = match canonical_command(command) {
        "--encrypt" => &[
            "--base64",
            "--memory",
            "--iterations",
            "--keyfile",
            "--pubkey",
            "--pubkey-fingerprint",
            // Checked below for a more specific error.
            "--privkey",
            "--passphrase-fd",
            "--output",
            "--signing-key",
            "--local-user",
            "--signature-output",
            "--signed-output",
            "--signature-armor",
            "--jfcrypt-home",
        ],
        "--decrypt" => &[
            "--privkey",
            "--keyfile",
            "--passphrase-fd",
            // Checked below for a more specific error.
            "--pubkey",
            "--output",
            "--require-signature",
            "--signature",
            "--verify-key",
            "--verify-key-fingerprint",
            "--jfcrypt-home",
        ],
        "--verify" => &[
            "--privkey",
            "--keyfile",
            "--passphrase-fd",
            // These have command-specific diagnostics below.
            "--pubkey",
            "--output",
            "--require-signature",
            "--signature",
            "--verify-key",
            "--verify-key-fingerprint",
            "--jfcrypt-home",
        ],
        "--verify-aead" => &[
            "--privkey",
            "--keyfile",
            "--passphrase-fd",
            // These have command-specific diagnostics below.
            "--output",
            "--require-signature",
            "--signature",
            "--verify-key",
            "--verify-key-fingerprint",
        ],
        "--verify-signature" => &[
            "--verify-key",
            "--verify-key-fingerprint",
            "--jfcrypt-home",
            // Checked below for a more specific error.
            "--output",
        ],
        "--detach-sign" => &[
            "--signing-key",
            "--local-user",
            "--signature-output",
            "--base64",
            "--signature-armor",
            "--passphrase-fd",
            "--jfcrypt-home",
        ],
        "--sign" => &[
            "--signing-key",
            "--local-user",
            "--signed-output",
            // Checked below for a more specific error.
            "--signature-output",
            "--base64",
            "--signature-armor",
            "--passphrase-fd",
            "--jfcrypt-home",
        ],
        "--info" | "--version" => &[],
        "--keygen" | "--signing-keygen" => &[
            "--memory",
            "--iterations",
            "--no-passphrase",
            "--passphrase-fd",
        ],
        "--keyring-keygen" | "--import" => &[
            "--memory",
            "--iterations",
            "--passphrase-fd",
            "--jfcrypt-home",
        ],
        "--export" | "--export-secret-key" => &["--base64", "--output", "--jfcrypt-home"],
        "--list-keys"
        | "--list-secret-keys"
        | "--fingerprint"
        | "--trust-key"
        | "--untrust-key"
        | "--default-key"
        | "--clear-default-key"
        | "--delete-key"
        | "--delete-secret-key" => &["--jfcrypt-home"],
        _ => return None,
    };
    Some(allowed)
}

fn validate_command_options(command: &str, co: &CliOpts) -> Result<(), Box<dyn std::error::Error>> {
    let Some(allowed) = allowed_options(command) else {
        return Ok(());
    };
    for provided in &co.provided {
        let option = canonical_option(provided);
        if !allowed.contains(&option) {
            return Err(format!(
                "{option} cannot be used with {}",
                canonical_command(command)
            )
            .into());
        }
    }
    Ok(())
}

fn print_command_help(command: &str) -> Result<(), Box<dyn std::error::Error>> {
    let (usage, description) = match canonical_command(command) {
        "--encrypt" => (
            "jfcrypt --encrypt [options] [file]",
            "Encrypt a file or STDIN.",
        ),
        "--decrypt" => (
            "jfcrypt --decrypt [options] [file]",
            "Decrypt; attached containers are signature-verified.",
        ),
        "--verify" => (
            "jfcrypt --verify [options] [ATTACHED | SIG DATA | FILE]",
            "Verify attached, detached, or legacy AEAD input.",
        ),
        "--verify-aead" => (
            "jfcrypt --verify-aead [options] [file]",
            "Explicitly verify legacy whole-file AEAD input.",
        ),
        "--verify-signature" => (
            "jfcrypt --verify-signature [options] ATTACHED | SIG DATA",
            "Verify an attached container or detached signature.",
        ),
        "--detach-sign" => (
            "jfcrypt --detach-sign [options] FILE",
            "Create a detached ML-DSA signature.",
        ),
        "--sign" => (
            "jfcrypt --sign [options] FILE",
            "Create an attached signed ciphertext.",
        ),
        "--info" => (
            "jfcrypt --info [file]",
            "Show the header metadata of an encrypted file as JSON.",
        ),
        "--keygen" => (
            "jfcrypt --keygen [options] [name]",
            "Generate an X-Wing hybrid KEM keypair.",
        ),
        "--signing-keygen" => (
            "jfcrypt --signing-keygen [options] [name]",
            "Generate standalone ML-DSA-87 signing keys.",
        ),
        "--keyring-keygen" | "--generate-key" => (
            "jfcrypt --keyring-keygen [options]",
            "Generate a protected keyring signing key (--generate-key is an alias).",
        ),
        "--import" => (
            "jfcrypt --import [options] FILE",
            "Import binary or armored signing keys as untrusted.",
        ),
        "--export" => (
            "jfcrypt --export [options] FP",
            "Export a public signing key.",
        ),
        "--export-secret-key" => (
            "jfcrypt --export-secret-key [options] FP",
            "Export a protected private signing key.",
        ),
        "--list-keys" | "--fingerprint" => (
            "jfcrypt --list-keys [options]",
            "List signing keys and trust.",
        ),
        "--list-secret-keys" => (
            "jfcrypt --list-secret-keys [options]",
            "List fingerprints with private material.",
        ),
        "--trust-key" => (
            "jfcrypt --trust-key [options] FP",
            "Explicitly trust a full signing fingerprint.",
        ),
        "--untrust-key" => (
            "jfcrypt --untrust-key [options] FP",
            "Revoke local signing trust.",
        ),
        "--default-key" => (
            "jfcrypt --default-key [options] FP",
            "Set the default private signing key.",
        ),
        "--clear-default-key" => (
            "jfcrypt --clear-default-key [options]",
            "Clear the default signing-key selection.",
        ),
        "--delete-key" => (
            "jfcrypt --delete-key [options] FP",
            "Delete public/trust state without deleting private material.",
        ),
        "--delete-secret-key" => (
            "jfcrypt --delete-secret-key [options] FP",
            "Delete private signing material.",
        ),
        "--help" => (
            "jfcrypt --help [command]",
            "Show global or command-specific help.",
        ),
        "--version" => ("jfcrypt --version", "Show version information."),
        "--completions" => (
            "jfcrypt --completions SHELL",
            "Print shell completions (bash, zsh, fish).",
        ),
        "--man" => ("jfcrypt --man", "Print the man page (troff)."),
        "help" => (
            "jfcrypt help [command]",
            "Show global or command-specific help.",
        ),
        _ => return Err(format!("unknown command: {command}").into()),
    };
    println!("{usage}\n\n{description}\n\nRun 'jfcrypt --help' for the complete option reference.");
    Ok(())
}

fn takes_separate_value(arg: &str) -> bool {
    matches!(
        arg,
        "--memory"
            | "-m"
            | "--iterations"
            | "-i"
            | "--keyfile"
            | "-k"
            | "--pubkey"
            | "--pubkey-fingerprint"
            | "--privkey"
            | "--signature-output"
            | "--signed-output"
            | "--signing-key"
            | "--verify-key"
            | "--verify-key-fingerprint"
            | "--signature"
            | "--jfcrypt-home"
            | "--local-user"
            | "-u"
            | "--output"
            | "-o"
            | "--passphrase-fd"
            | "--pass-fd"
    )
}

fn normalize_option_values(args: &[String]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut normalized = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if takes_separate_value(arg) {
            let Some(value) = args.get(index + 1) else {
                return Err(format!("{arg} requires a value").into());
            };
            normalized.push(format!("{arg}={value}"));
            index += 2;
        } else {
            normalized.push(arg.clone());
            index += 1;
        }
    }
    Ok(normalized)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        print_usage(false);
        return Err("no command specified".into());
    }

    let command = argv[1].clone();

    if command == "help" {
        if argv.len() > 3 {
            return Err("help accepts at most one command".into());
        }
        if let Some(name) = argv.get(2) {
            print_command_help(name)?;
        } else {
            print_usage(true);
        }
        return Ok(());
    }
    if command == "--help" || command == "-h" {
        if argv.len() > 3 {
            return Err("--help accepts at most one command".into());
        }
        if let Some(name) = argv.get(2) {
            print_command_help(name)?;
        } else {
            print_usage(true);
        }
        return Ok(());
    }
    if argv
        .iter()
        .skip(2)
        .any(|arg| arg == "--help" || arg == "-h")
    {
        print_command_help(&command)?;
        return Ok(());
    }

    // Hidden subcommands handled before normal parsing.
    if command == "--completions" {
        if argv.len() < 3 {
            return Err("--completions requires a shell argument (bash, zsh, fish)".into());
        }
        if argv.len() > 3 {
            return Err("--completions takes exactly one shell argument".into());
        }
        let shell = argv.get(2).map(|s| s.as_str()).unwrap_or("");
        let script = match shell {
            "bash" => BASH_COMPLETION,
            "zsh" => ZSH_COMPLETION,
            "fish" => FISH_COMPLETION,
            "" => return Err("--completions requires a shell argument (bash, zsh, fish)".into()),
            other => return Err(format!("unsupported shell: {}", other).into()),
        };
        io::stdout().write_all(script.as_bytes())?;
        return Ok(());
    }
    if command == "--man" {
        if argv.len() != 2 {
            return Err("--man takes no arguments".into());
        }
        io::stdout().write_all(MAN_PAGE.as_bytes())?;
        return Ok(());
    }

    let mut co = CliOpts::default();
    let normalized = normalize_option_values(&argv[2..])?;

    for arg in &normalized {
        if arg.starts_with('-') {
            let name = arg.split('=').next().unwrap_or(arg.as_str());
            co.provided.push(name.to_string());
        }
        if arg == "--base64" || arg == "-b" || arg == "--armor" || arg == "-a" {
            co.use_base64 = true;
        } else if let Some(v) = arg.strip_prefix("--memory=") {
            co.memory = Some(parse_memory(v)?);
        } else if let Some(v) = arg.strip_prefix("-m=") {
            co.memory = Some(parse_memory(v)?);
        } else if let Some(v) = arg.strip_prefix("--iterations=") {
            co.iterations = Some(parse_iterations(v)?);
        } else if let Some(v) = arg.strip_prefix("-i=") {
            co.iterations = Some(parse_iterations(v)?);
        } else if let Some(v) = arg.strip_prefix("--keyfile=") {
            co.keyfile = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("-k=") {
            co.keyfile = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--pubkey=") {
            co.pubkey_file = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--pubkey-fingerprint=") {
            co.pubkey_fingerprint = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--privkey=") {
            co.privkey_file = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--signature-output=") {
            co.signature_output = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--signed-output=") {
            co.signed_output = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--signing-key=") {
            co.signing_key_file = Some(v.to_string());
        } else if arg == "--signature-armor" {
            co.signature_armor = true;
        } else if let Some(v) = arg.strip_prefix("--verify-key=") {
            co.verify_key_file = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--verify-key-fingerprint=") {
            co.verify_key_fingerprint = Some(v.to_string());
        } else if arg == "--require-signature" {
            co.require_signature = true;
        } else if let Some(v) = arg.strip_prefix("--signature=") {
            co.signature_file = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--jfcrypt-home=") {
            co.keyring_home = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--local-user=") {
            co.local_user = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("-u=") {
            co.local_user = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--output=") {
            co.output_file = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("-o=") {
            co.output_file = Some(v.to_string());
        } else if arg == "--no-passphrase" {
            co.no_passphrase = true;
        } else if let Some(v) = arg.strip_prefix("--passphrase-fd=") {
            let fd: i32 = v
                .parse()
                .map_err(|e| format!("invalid file descriptor: {}", e))?;
            co.passphrase_fd = Some(fd);
        } else if let Some(v) = arg.strip_prefix("--pass-fd=") {
            let fd: i32 = v
                .parse()
                .map_err(|e| format!("invalid file descriptor: {}", e))?;
            co.passphrase_fd = Some(fd);
        } else if !arg.starts_with('-') {
            co.positional.push(arg.clone());
        } else {
            return Err(format!("unknown option: {}", arg).into());
        }
    }

    let format = if co.use_base64 {
        Format::Base64
    } else {
        Format::Binary
    };
    let opts = Options {
        format,
        argon2_memory: co.memory.unwrap_or(DEFAULT_ARGON2_MEMORY),
        argon2_time: co.iterations.unwrap_or(DEFAULT_ARGON2_TIME),
        argon2_threads: DEFAULT_ARGON2_THREADS,
    };

    let key_flag_count = [&co.keyfile, &co.pubkey_file, &co.privkey_file]
        .iter()
        .filter(|x| x.is_some())
        .count();
    if key_flag_count > 1 {
        return Err("--keyfile, --pubkey, and --privkey are mutually exclusive".into());
    }
    if co.pubkey_fingerprint.is_some() && co.pubkey_file.is_none() {
        return Err("--pubkey-fingerprint requires --pubkey".into());
    }
    if matches!(command.as_str(), "--verify" | "-V" | "--verify-aead")
        && (co.require_signature || co.signature_file.is_some())
    {
        return Err(
            "--require-signature and --signature are decryption options; use --verify SIGNATURE DATA for signature verification"
                .into(),
        );
    }
    validate_command_options(&command, &co)?;

    match command.as_str() {
        "--encrypt" | "-e" => {
            if co.positional.len() > 1 {
                return Err("--encrypt accepts at most one input file".into());
            }
            if co.privkey_file.is_some() {
                return Err("--privkey cannot be used with --encrypt, use --pubkey".into());
            }
            let input_file = co.positional.first().cloned();
            let ciphertext_path = co.output_file.clone().or_else(|| {
                input_file
                    .as_ref()
                    .map(|path| format!("{path}{SEALED_EXT}"))
            });
            if co.signing_key_file.is_some() && co.local_user.is_some() {
                return Err("--signing-key and --local-user are mutually exclusive".into());
            }
            let signing_requested = co.signing_key_file.is_some() || co.local_user.is_some();
            if let Some(signed_output) = &co.signed_output {
                if !signing_requested {
                    return Err("--signed-output requires --signing-key or --local-user".into());
                }
                if co.output_file.is_some() || co.signature_output.is_some() {
                    return Err(
                        "--signed-output cannot be combined with --output or --signature-output"
                            .into(),
                    );
                }
                signing_cli::preflight_new_output(signed_output, "attached signature output")?;
                let signing_key = if let Some(path) = &co.signing_key_file {
                    signing_cli::load_signing_private_key(path, co.passphrase_fd)?
                } else {
                    keyring_cli::selected_private_key(&co)?
                        .ok_or("--local-user did not select a private signing key")?
                };
                let (mut src, mut dst) = open_io(input_file.as_deref(), Some(signed_output), true)?;
                let result = signing_cli::encrypt_attached(
                    &mut src,
                    &signing_key,
                    &mut dst,
                    co.signature_armor,
                    &co,
                    &opts,
                );
                if result.is_err() {
                    dst.remove_failed_output();
                }
                return result;
            }
            let mut signature_path: Option<String> = None;
            let signing_key = if signing_requested {
                let resolved_signature = co
                    .signature_output
                    .clone()
                    .or_else(|| ciphertext_path.as_ref().map(|path| format!("{path}.sig")));
                let resolved_signature = resolved_signature.ok_or(
                    "--signature-output is required when encrypt-and-sign writes ciphertext to stdout",
                )?;
                if ciphertext_path.as_deref() == Some(resolved_signature.as_str()) {
                    return Err("ciphertext and signature outputs must be different paths".into());
                }
                signing_cli::preflight_new_output(&resolved_signature, "signature output")?;
                if let Some(path) = &ciphertext_path {
                    signing_cli::preflight_new_output(path, "ciphertext output")?;
                }
                signature_path = Some(resolved_signature);
                let key = if let Some(path) = &co.signing_key_file {
                    signing_cli::load_signing_private_key(path, co.passphrase_fd)?
                } else {
                    keyring_cli::selected_private_key(&co)?
                        .ok_or("--local-user did not select a private signing key")?
                };
                Some(key)
            } else {
                if co.signature_output.is_some() || co.signature_armor {
                    return Err("signature options require --signing-key for encryption".into());
                }
                None
            };

            let (src, mut dst) = open_io(input_file.as_deref(), co.output_file.as_deref(), true)?;
            let res = if let Some(signing_key) = signing_key {
                let mut rng = getrandom::SysRng;
                let mut encryption_error: Option<Box<dyn std::error::Error>> = None;
                let result = jfcrypt::signing::sign_with_writer(
                    &signing_key,
                    &mut dst,
                    |tee| {
                        do_encrypt(src, tee, &co, &opts).map_err(|error| {
                            encryption_error = Some(error);
                            jfcrypt::Error::crypto("encryption operation failed")
                        })
                    },
                    &mut rng,
                );
                if let Some(error) = encryption_error {
                    Err(error)
                } else {
                    match result {
                        Ok(packet) => signing_cli::write_detached_packet(
                            signature_path
                                .as_deref()
                                .expect("signature path is set with a signing key"),
                            &packet,
                            co.signature_armor,
                        ),
                        Err(error) => {
                            let boxed: Box<dyn std::error::Error> = Box::new(error);
                            Err(boxed)
                        }
                    }
                }
            } else {
                do_encrypt(src, &mut dst, &co, &opts)
            };
            if res.is_err() {
                dst.remove_failed_output();
            }
            res?;
        }
        "--decrypt" | "-d" => {
            if co.positional.len() > 1 {
                return Err("--decrypt accepts at most one input file".into());
            }
            if co.pubkey_file.is_some() {
                return Err("--pubkey cannot be used with --decrypt, use --privkey".into());
            }
            let input_file = co.positional.first().cloned();
            if input_file
                .as_deref()
                .is_some_and(signing_cli::is_attached_path)
            {
                if co.signature_file.is_some() {
                    return Err(
                        "attached containers carry their signature; do not pass --signature".into(),
                    );
                }
                let input = input_file.as_deref().expect("attached input path");
                let output = co
                    .output_file
                    .clone()
                    .or_else(|| auto_plaintext_name(input));
                let output = output.ok_or("attached plaintext output requires --output=PATH")?;
                signing_cli::preflight_new_output(&output, "plaintext output")?;
                let (mut data, inspection, public_key) = match (
                    co.verify_key_file.as_deref(),
                    co.verify_key_fingerprint.as_deref(),
                ) {
                    (Some(verifying_key), Some(fingerprint)) => signing_cli::open_attached_verified(
                        input,
                        verifying_key,
                        fingerprint,
                    )?,
                    (None, None) => {
                        let ring = keyring_cli::keyring(&co)?;
                        signing_cli::open_attached_verified_trusted(input, &ring)?
                    }
                    _ => return Err("explicit verification requires both --verify-key and --verify-key-fingerprint".into()),
                };
                let mut key = acquire_decrypt_key(&co)?;
                let mut destination = create_output_file(&output, false)
                    .map_err(|error| format!("failed to create output file: {error}"))?;
                let result = signing_cli::decrypt_attached_verified(
                    &mut data,
                    &inspection,
                    &public_key,
                    &mut destination,
                    &mut key,
                );
                if result.is_err() {
                    remove_failed_output(Some(&output));
                }
                result?;
            } else if co.require_signature {
                if co.positional.len() != 1 {
                    return Err("--require-signature requires exactly one ciphertext file path; stdin/stdout are not supported".into());
                }
                let signature = co
                    .signature_file
                    .as_deref()
                    .ok_or("--require-signature requires --signature=PATH")?;
                let input = input_file.as_deref().expect("one required positional path");
                let output = co
                    .output_file
                    .clone()
                    .or_else(|| auto_plaintext_name(input));
                let output =
                    output.ok_or("cannot determine plaintext output name; use --output=PATH")?;
                signing_cli::preflight_new_output(&output, "plaintext output")?;

                let (mut data, packet, public_key) = match (
                    co.verify_key_file.as_deref(),
                    co.verify_key_fingerprint.as_deref(),
                ) {
                    (Some(verifying_key), Some(fingerprint)) => signing_cli::open_verified_ciphertext(
                        input,
                        signature,
                        verifying_key,
                        fingerprint,
                    )?,
                    (None, None) => {
                        let ring = keyring_cli::keyring(&co)?;
                        signing_cli::open_verified_ciphertext_trusted(input, signature, &ring)?
                    }
                    _ => return Err("explicit verification requires both --verify-key and --verify-key-fingerprint".into()),
                };
                let mut key = acquire_decrypt_key(&co)?;
                let mut destination = create_output_file(&output, false)
                    .map_err(|error| format!("failed to create output file: {error}"))?;
                let result = signing_cli::decrypt_verified(
                    &mut data,
                    &packet,
                    &public_key,
                    &mut destination,
                    &mut key,
                );
                if result.is_err() {
                    remove_failed_output(Some(&output));
                }
                result?;
            } else {
                if co.signature_file.is_some() {
                    return Err("--signature requires --require-signature during decryption".into());
                }
                if co.verify_key_file.is_some() || co.verify_key_fingerprint.is_some() {
                    return Err(
                        "offline signer options require --require-signature for detached ciphertext"
                            .into(),
                    );
                }
                let (src, mut dst) =
                    open_io(input_file.as_deref(), co.output_file.as_deref(), false)?;
                let res = do_decrypt(src, &mut dst, &co);
                if res.is_err() {
                    dst.remove_failed_output();
                }
                res?;
            }
        }
        "--verify" | "-V" => {
            if co.pubkey_file.is_some() {
                return Err(
                    "--pubkey cannot be used with --verify; use --privkey, --keyfile, or a passphrase"
                        .into(),
                );
            }
            if co.output_file.is_some() {
                return Err("--output cannot be used with --verify (verify writes nothing)".into());
            }
            if co.positional.len() > 2 {
                return Err("--verify accepts ATTACHED, SIG DATA, or one legacy AEAD file".into());
            }
            if co.positional.len() == 2 {
                match (co.verify_key_file.as_deref(), co.verify_key_fingerprint.as_deref()) {
                    (Some(key), Some(pin)) => signing_cli::run_verify_detached(
                        &co.positional[0],
                        &co.positional[1],
                        key,
                        pin,
                    )?,
                    (None, None) => {
                        let ring = keyring_cli::keyring(&co)?;
                        signing_cli::run_verify_detached_trusted(
                            &co.positional[0],
                            &co.positional[1],
                            &ring,
                        )?;
                    }
                    _ => return Err("explicit verification requires both --verify-key and --verify-key-fingerprint".into()),
                }
            } else if co.positional.len() == 1
                && signing_cli::is_detached_signature_path(&co.positional[0])
            {
                return Err("detached --verify requires SIGNATURE and DATA paths".into());
            } else if co.positional.len() == 1
                && signing_cli::is_attached_container_path(&co.positional[0])
            {
                match (co.verify_key_file.as_deref(), co.verify_key_fingerprint.as_deref()) {
                    (Some(key), Some(pin)) => signing_cli::run_verify_attached(
                        &co.positional[0],
                        key,
                        pin,
                    )?,
                    (None, None) => {
                        let ring = keyring_cli::keyring(&co)?;
                        signing_cli::run_verify_attached_trusted(&co.positional[0], &ring)?;
                    }
                    _ => return Err("explicit verification requires both --verify-key and --verify-key-fingerprint".into()),
                }
            } else {
                if co.verify_key_file.is_some() || co.verify_key_fingerprint.is_some() {
                    return Err(
                        "offline signer options require an attached container or SIGNATURE and DATA paths"
                            .into(),
                    );
                }
                run_verify(&co)?;
            }
        }
        "--verify-aead" => {
            if co.positional.len() > 1 {
                return Err("--verify-aead accepts at most one file".into());
            }
            if co.output_file.is_some() {
                return Err("--verify-aead writes no output".into());
            }
            if co.verify_key_file.is_some() || co.verify_key_fingerprint.is_some() {
                return Err("offline signer options cannot be used with --verify-aead".into());
            }
            run_verify(&co)?;
        }
        "--info" => {
            if co.positional.len() > 1 {
                return Err("--info accepts at most one input file".into());
            }
            let input_file = co.positional.first().cloned();
            run_info(input_file.as_deref())?;
        }
        "--keygen" => {
            if co.positional.len() > 1 {
                return Err("--keygen accepts at most one key name".into());
            }
            let key_name = co
                .positional
                .first()
                .cloned()
                .unwrap_or_else(|| "jfcrypt".to_string());
            run_keygen(&key_name, &opts, co.no_passphrase, co.passphrase_fd)?;
        }
        "--signing-keygen" => {
            if co.positional.len() > 1 {
                return Err("--signing-keygen accepts at most one key name".into());
            }
            let key_name = co
                .positional
                .first()
                .cloned()
                .unwrap_or_else(|| "signing".to_string());
            signing_cli::run_signing_keygen(&key_name, &opts, co.no_passphrase, co.passphrase_fd)?;
        }
        "--sign" => {
            if co.positional.len() != 1 {
                return Err("--sign requires exactly one ciphertext path".into());
            }
            if co.signature_output.is_some() {
                return Err("use --signed-output for attached containers".into());
            }
            if co.signing_key_file.is_some() && co.local_user.is_some() {
                return Err("--signing-key and --local-user are mutually exclusive".into());
            }
            let signing_key = if let Some(path) = &co.signing_key_file {
                signing_cli::load_signing_private_key(path, co.passphrase_fd)?
            } else {
                keyring_cli::selected_private_key(&co)?
                    .ok_or("--sign requires --signing-key, --local-user, or a default-key")?
            };
            signing_cli::run_attached_sign_with_key(
                &co.positional[0],
                &signing_key,
                co.signed_output.as_deref(),
                co.use_base64 || co.signature_armor,
            )?;
        }
        "--detach-sign" => {
            if co.positional.len() != 1 {
                return Err("--detach-sign requires exactly one ciphertext path".into());
            }
            if co.signing_key_file.is_some() && co.local_user.is_some() {
                return Err("--signing-key and --local-user are mutually exclusive".into());
            }
            if let Some(path) = co.signing_key_file.as_deref() {
                signing_cli::run_detach_sign(
                    &co.positional[0],
                    path,
                    co.signature_output.as_deref(),
                    co.use_base64 || co.signature_armor,
                    co.passphrase_fd,
                )?;
            } else {
                let signing_key = keyring_cli::selected_private_key(&co)?.ok_or(
                    "--detach-sign requires --signing-key, --local-user, or a default-key",
                )?;
                signing_cli::run_detach_sign_with_key(
                    &co.positional[0],
                    &signing_key,
                    co.signature_output.as_deref(),
                    co.use_base64 || co.signature_armor,
                )?;
            }
        }
        "--verify-signature" => {
            if co.positional.len() != 1 && co.positional.len() != 2 {
                return Err("--verify-signature requires ATTACHED or SIG DATA".into());
            }
            if co.output_file.is_some() {
                return Err("--verify-signature does not create output files".into());
            }
            match (
                co.verify_key_file.as_deref(),
                co.verify_key_fingerprint.as_deref(),
            ) {
                (Some(verifying_key), Some(fingerprint)) => {
                    if co.positional.len() == 1 {
                        signing_cli::run_verify_attached(
                            &co.positional[0],
                            verifying_key,
                            fingerprint,
                        )?;
                    } else {
                        signing_cli::run_verify_detached(
                            &co.positional[0],
                            &co.positional[1],
                            verifying_key,
                            fingerprint,
                        )?;
                    }
                }
                (None, None) => {
                    let ring = keyring_cli::keyring(&co)?;
                    if co.positional.len() == 1 {
                        signing_cli::run_verify_attached_trusted(&co.positional[0], &ring)?;
                    } else {
                        signing_cli::run_verify_detached_trusted(
                            &co.positional[0],
                            &co.positional[1],
                            &ring,
                        )?;
                    }
                }
                _ => return Err(
                    "explicit verification requires both --verify-key and --verify-key-fingerprint"
                        .into(),
                ),
            }
        }
        "--keyring-keygen"
        | "--generate-key"
        | "--import"
        | "--export"
        | "--export-secret-key"
        | "--list-keys"
        | "--list-secret-keys"
        | "--fingerprint"
        | "--trust-key"
        | "--untrust-key"
        | "--default-key"
        | "--clear-default-key"
        | "--delete-key"
        | "--delete-secret-key" => {
            keyring_cli::run_command(&command, &co, &opts)?;
        }
        "--help" | "-h" => {
            print_usage(true);
        }
        "--version" | "-v" => {
            if !co.positional.is_empty() {
                return Err("--version takes no positional arguments".into());
            }
            println!("jfcrypt version {}", VERSION);
        }
        other => {
            print_usage(false);
            return Err(format!("unknown command: {}", other).into());
        }
    }
    Ok(())
}

enum In {
    Stdin,
    File(std::fs::File),
}
impl Read for In {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            In::Stdin => io::stdin().read(b),
            In::File(f) => f.read(b),
        }
    }
}

enum Out {
    Stdout,
    File {
        path: String,
        encrypting: bool,
        file: Option<std::fs::File>,
    },
}

impl Out {
    fn pending_file(path: String, encrypting: bool) -> Self {
        Out::File {
            path,
            encrypting,
            file: None,
        }
    }

    /// Close and remove this output only if this invocation created it.
    /// Closing first is required for unlink to work on Windows.
    fn remove_failed_output(&mut self) {
        if let Out::File { path, file, .. } = self {
            if file.is_some() {
                drop(file.take());
                let _ = fs::remove_file(path);
            }
        }
    }
}

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Out::Stdout => io::stdout().write(b),
            Out::File {
                path,
                encrypting,
                file,
            } => {
                if file.is_none() {
                    *file = Some(create_output_file(path, *encrypting).map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("failed to create output file: {error}"),
                        )
                    })?);
                }
                file.as_ref().expect("pending file initialized").write(b)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Out::Stdout => io::stdout().flush(),
            Out::File {
                path,
                encrypting,
                file,
            } => {
                // A successful empty decryption performs no writes, but must
                // still publish its empty plaintext output.
                if file.is_none() {
                    *file = Some(create_output_file(path, *encrypting).map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("failed to create output file: {error}"),
                        )
                    })?);
                }
                file.as_ref().expect("pending file initialized").flush()
            }
        }
    }
}

fn auto_plaintext_name(input: &str) -> Option<String> {
    for suffix in [".jfc.signed.asc", ".jfc.signed", SEALED_EXT] {
        if let Some(stripped) = input.strip_suffix(suffix) {
            return Some(stripped.to_string());
        }
    }
    None
}

/// Open the input and prepare output streams without creating an output file.
/// File outputs are materialized on their first write (or successful flush),
/// after credential acquisition and other preflight work has completed.
fn open_io(
    input_file: Option<&str>,
    output_file: Option<&str>,
    encrypting: bool,
) -> Result<(In, Out), Box<dyn std::error::Error>> {
    if input_file.is_none() {
        if let Some(path) = output_file {
            preflight_output_absent(path)?;
            return Ok((In::Stdin, Out::pending_file(path.to_string(), encrypting)));
        }
        return Ok((In::Stdin, Out::Stdout));
    }
    let input_file = input_file.unwrap();
    let src =
        std::fs::File::open(input_file).map_err(|e| format!("failed to open input file: {}", e))?;
    let out_path: String = if let Some(o) = output_file {
        o.to_string()
    } else if encrypting {
        format!("{}{}", input_file, SEALED_EXT)
    } else if let Some(stripped) = input_file.strip_suffix(SEALED_EXT) {
        stripped.to_string()
    } else {
        return Err(format!(
            "cannot determine output name for \"{}\" (no {} extension), use -o=PATH",
            input_file, SEALED_EXT
        )
        .into());
    };
    preflight_output_absent(&out_path)?;
    Ok((In::File(src), Out::pending_file(out_path, encrypting)))
}

/// Fail before prompting when the destination is already occupied. The real
/// write still uses atomic `create_new`, closing this check's TOCTOU window.
fn preflight_output_absent(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(format!("failed to create output file: {path} already exists").into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("failed to inspect output file {path}: {error}").into()),
    }
}

/// Create the output file with `create_new` semantics (never clobber an
/// existing file, never write through a symlink). Decrypting produces
/// *plaintext*, so those outputs are created owner-only (mode 0600 on
/// Unix); ciphertext outputs follow the process umask like any ordinary
/// file.
fn create_output_file(path: &str, encrypting: bool) -> std::io::Result<std::fs::File> {
    if !encrypting {
        return create_file_mode(path, 0o600);
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Open a new file with an explicit permission mode (Unix only; the mode
/// is ignored elsewhere). Companion to [`write_file_mode`].
#[cfg(unix)]
fn create_file_mode(path: &str, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

#[cfg(not(unix))]
fn create_file_mode(path: &str, _mode: u32) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Remove the output file of a failed encrypt/decrypt. We created it with
/// `create_new`, so leaving it behind both blocks the retry ("File exists")
/// and leaves partial data on disk.
fn remove_failed_output(path: Option<&str>) {
    if let Some(p) = path {
        let _ = fs::remove_file(p);
    }
}

/// Accept only 32-byte X-Wing private key seeds.
fn keysource_from_priv_bytes(bytes: &[u8]) -> Result<KeySource, Box<dyn std::error::Error>> {
    if bytes.len() != XWING_PRIVATE_KEY_LEN {
        return Err(format!(
            "private key has unexpected length {} (expected {} for X-Wing)",
            bytes.len(),
            XWING_PRIVATE_KEY_LEN,
        )
        .into());
    }
    let mut sk: [u8; 32] = bytes.try_into().unwrap();
    let result = KeySource::from_xwing_private_key(&sk);
    sk.zeroize();
    Ok(result?)
}

fn do_encrypt<R: Read, W: Write>(
    mut src: R,
    mut dst: W,
    co: &CliOpts,
    opts: &Options,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = &co.pubkey_file {
        let data = fs::read(path).map_err(|e| format!("failed to read public key: {}", e))?;
        let s = std::str::from_utf8(trim_ascii(&data))
            .map_err(|e| format!("failed to decode public key: {}", e))?;
        let decoded = B64
            .decode(s.trim())
            .map_err(|e| format!("failed to decode public key: {}", e))?;
        // Fingerprint pinning: if the user supplied an expected fingerprint,
        // construct the key source via the pinned constructor -- it fails
        // (before any encryption happens) if the decoded key's fingerprint
        // doesn't match. This closes the "swapped key file" gap -- a
        // --pubkey file is not itself authenticated, but a pinned
        // fingerprint turns key substitution into a hard failure.
        let mut ks = if let Some(pinned) = &co.pubkey_fingerprint {
            let ks = KeySource::from_xwing_public_key_pinned(&decoded, pinned)?;
            eprintln!(
                "Public key fingerprint matches pinned value: {}",
                fingerprint(&decoded)
            );
            ks
        } else {
            KeySource::from_xwing_public_key(&decoded)?
        };
        encrypt(&mut dst, &mut src, &mut ks, Some(opts))?;
        if co.pubkey_fingerprint.is_some() {
            eprintln!(
                "Encrypted to pinned public key with fingerprint: {}",
                fingerprint(&decoded)
            );
        } else {
            eprintln!(
                "Encrypted to public key with fingerprint: {}",
                fingerprint(&decoded)
            );
            eprintln!("Verify this fingerprint matches the intended recipient.");
        }
        return Ok(());
    }
    if let Some(path) = &co.keyfile {
        let mut ks = KeySource::from_keyfile(path)?;
        encrypt(&mut dst, &mut src, &mut ks, Some(opts))?;
        return Ok(());
    }
    let mut pass = get_passphrase_with_confirm(
        "Enter passphrase: ",
        "Confirm passphrase: ",
        co.passphrase_fd,
    )?;
    let mut ks = KeySource::from_passphrase(&pass);
    pass.zeroize();
    encrypt(&mut dst, &mut src, &mut ks, Some(opts))?;
    Ok(())
}

/// Same warn-only convention as the library's keyfile loader, applied to
/// private key files the CLI reads directly (the seed inside is the most
/// sensitive material in the tool).
#[cfg(unix)]
fn warn_if_permissive_privkey(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "jfcrypt: warning: private key file {} is group/world-accessible ({:04o}); consider chmod 600",
                path, mode
            );
        }
    }
}

fn do_decrypt<R: Read, W: Write>(
    src: R,
    mut dst: W,
    co: &CliOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ks = acquire_decrypt_key(co)?;
    decrypt(&mut dst, src, &mut ks)?;
    // Flush only after full authentication. For a deferred file output this
    // also publishes the required empty file when plaintext had zero length.
    dst.flush()?;
    Ok(())
}

/// Build the KeySource for decryption-side commands (decrypt / verify),
/// shared so both paths accept exactly the same key options: --privkey
/// (optionally passphrase-encrypted), --keyfile, or an interactive /
/// env / fd passphrase.
fn acquire_decrypt_key(co: &CliOpts) -> Result<KeySource, Box<dyn std::error::Error>> {
    if let Some(path) = &co.privkey_file {
        #[cfg(unix)]
        warn_if_permissive_privkey(path);
        // Zeroizing owns every private-key-bearing buffer from immediately
        // after reading/decoding through every success and early-error path.
        let data = Zeroizing::new(
            fs::read(path).map_err(|e| format!("failed to read private key: {}", e))?,
        );
        // Encrypted private key file starts with '{' (JSON header).
        let is_encrypted = {
            let trimmed = trim_ascii(&data);
            !trimmed.is_empty() && trimmed[0] == b'{'
        };
        if is_encrypted {
            let mut pass = get_passphrase("Enter passphrase for private key: ", co.passphrase_fd)?;
            let mut ks = KeySource::from_passphrase(&pass);
            pass.zeroize();

            let mut dec = Zeroizing::new(Vec::new());
            decrypt(&mut *dec, Cursor::new(&*data), &mut ks)
                .map_err(|e| format!("failed to decrypt private key: {}", e))?;

            let pk = keysource_from_priv_bytes(&dec)?;
            return Ok(pk);
        }
        let decoded = Zeroizing::new({
            let trimmed = trim_ascii(&data);
            let s = std::str::from_utf8(trimmed)
                .map_err(|e| format!("failed to decode private key: {}", e))?;
            B64.decode(s.trim())
                .map_err(|e| format!("failed to decode private key: {}", e))?
        });
        let pk = keysource_from_priv_bytes(&decoded)?;
        return Ok(pk);
    }
    if let Some(path) = &co.keyfile {
        return Ok(KeySource::from_keyfile(path)?);
    }
    let mut pass = get_passphrase("Enter passphrase: ", co.passphrase_fd)?;
    let ks = KeySource::from_passphrase(&pass);
    pass.zeroize();
    Ok(ks)
}

/// `--verify` / `-V`: authenticate a file (or stdin) without producing
/// plaintext. Exit semantics match decrypt: 0 = every segment
/// authenticated through the final one, 1 = failure. Parallel for
/// binary-format files, serial for base64 files and stdin.
fn run_verify(co: &CliOpts) -> Result<(), Box<dyn std::error::Error>> {
    match co.positional.first() {
        Some(p) => {
            let mut ks = acquire_decrypt_key(co)?;
            let report = verify_file(Path::new(p), &mut ks)?;
            eprintln!(
                "OK: verified {} segment{}, {} bytes of ciphertext authenticated",
                report.segments,
                if report.segments == 1 { "" } else { "s" },
                report.ciphertext_bytes
            );
        }
        None => {
            let mut ks = acquire_decrypt_key(co)?;
            verify_serial(io::stdin(), &mut ks)?;
            eprintln!("OK: stream verified (all segments authenticated)");
        }
    }
    Ok(())
}

fn run_info(input_file: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let data: Box<dyn Read> = match input_file {
        None => Box::new(io::stdin()),
        Some(p) => {
            Box::new(std::fs::File::open(p).map_err(|e| format!("failed to open file: {}", e))?)
        }
    };
    let mut br = BufReader::with_capacity(1024 * 1024, data);
    let header = parse_header(&mut br).map_err(|e| format!("failed to read header: {}", e))?;
    // Pretty-print with 2-space indent, matching Go's json.MarshalIndent.
    let pretty = serde_json::to_string_pretty(&header)
        .map_err(|e| format!("failed to format header: {}", e))?;
    println!("{}", pretty);
    match header.kdf.algorithm.as_str() {
        "x-wing" => {
            if let Ok(ct) = B64.decode(header.kdf.kem_ciphertext.as_bytes()) {
                println!("KEM ciphertext fingerprint: {}", fingerprint(&ct));
            }
        }
        "argon2id" => {
            if let Ok(salt) = B64.decode(header.kdf.salt.as_bytes()) {
                println!("Salt fingerprint: {}", fingerprint(&salt));
            }
        }
        _ => {}
    }
    Ok(())
}

fn run_keygen(
    key_name: &str,
    opts: &Options,
    no_passphrase: bool,
    passphrase_fd: Option<i32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut sk, pub_bytes) = generate_key_pair()?;
    let pub_path = format!("{}.pub", key_name);
    let priv_path = format!("{}.key", key_name);

    for p in [&pub_path, &priv_path] {
        if Path::new(p).exists() {
            sk.zeroize();
            return Err(format!(
                "{} already exists, remove it first to generate a new keypair",
                p
            )
            .into());
        }
    }

    // Build the private-key file contents before touching the filesystem,
    // so passphrase-entry or sealing failures leave nothing behind.
    let priv_contents: Result<Vec<u8>, Box<dyn std::error::Error>> = if no_passphrase {
        let mut line = B64.encode(sk).into_bytes();
        line.push(b'\n');
        Ok(line)
    } else {
        (|| {
            let mut pass = get_passphrase_with_confirm(
                "Enter passphrase for private key: ",
                "Confirm passphrase: ",
                passphrase_fd,
            )?;
            let mut ks = KeySource::from_passphrase(&pass);
            pass.zeroize();

            let enc_opts = Options {
                format: Format::Base64,
                argon2_memory: opts.argon2_memory,
                argon2_time: opts.argon2_time,
                argon2_threads: opts.argon2_threads,
            };
            let mut sealed = Vec::new();
            let mut w = EncryptingWriter::new(&mut sealed, &mut ks, Some(&enc_opts))?;
            w.write_all(&sk)?;
            w.finish()?;
            Ok(sealed)
        })()
    };
    let mut priv_contents = match priv_contents {
        Ok(v) => v,
        Err(e) => {
            sk.zeroize();
            return Err(e);
        }
    };
    sk.zeroize();

    // Store the pair with ownership-aware rollback: a create_new collision
    // must never delete a file won by another invocation. The private key is
    // written first so a usable public key cannot be left without its private
    // half; a later public-write failure removes only our new private file.
    let mut pub_b64 = B64.encode(&pub_bytes).into_bytes();
    pub_b64.push(b'\n');
    if let Err(e) = write_keypair_files(&priv_path, &pub_path, &priv_contents, &pub_b64) {
        priv_contents.zeroize();
        return Err(format!("failed to write keypair: {}", e).into());
    }
    priv_contents.zeroize();

    eprintln!("Public key:  {}", pub_path);
    if no_passphrase {
        eprintln!("Private key: {} (unencrypted)", priv_path);
    } else {
        eprintln!("Private key: {} (passphrase-encrypted)", priv_path);
    }
    eprintln!("Fingerprint: {}", fingerprint(&pub_bytes));
    Ok(())
}

/// Write a newly generated keypair without ever deleting a pre-existing
/// file on a create_new collision. The private half uses 0600; the public
/// half uses the ordinary 0666-before-umask default. Each lower-level write
/// removes its own partial file only after a successful create; on a public
/// failure, roll back only the private file created by this invocation.
fn write_keypair_files(
    priv_path: &str,
    pub_path: &str,
    priv_contents: &[u8],
    pub_contents: &[u8],
) -> io::Result<()> {
    write_file_mode(priv_path, 0o600, |f| f.write_all(priv_contents))?;
    if let Err(e) = write_file_mode(pub_path, 0o666, |f| f.write_all(pub_contents)) {
        let _ = fs::remove_file(priv_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn write_file_mode<F: FnOnce(&mut std::fs::File) -> io::Result<()>>(
    path: &str,
    mode: u32,
    f: F,
) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    let result = f(&mut file);
    drop(file);
    if result.is_err() {
        // We reach cleanup only after create_new succeeded. An open failure
        // returns above and must leave somebody else's existing file alone.
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(not(unix))]
fn write_file_mode<F: FnOnce(&mut std::fs::File) -> io::Result<()>>(
    path: &str,
    _mode: u32,
    f: F,
) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let result = f(&mut file);
    drop(file);
    if result.is_err() {
        // We reach cleanup only after create_new succeeded. An open failure
        // returns above and must leave somebody else's existing file alone.
        let _ = fs::remove_file(path);
    }
    result
}

fn parse_memory(s: &str) -> Result<u32, String> {
    let s = s.trim().to_ascii_uppercase();
    if s == "AUTO" {
        let target_kib = auto_argon2_memory_kib();
        eprintln!("Using Argon2 memory: {} MiB (auto)", target_kib / 1024);
        return Ok(target_kib);
    }
    let (num_part, multiplier): (&str, u64) = if let Some(n) = s.strip_suffix("GB") {
        (n, 1024 * 1024)
    } else if let Some(n) = s.strip_suffix('G') {
        (n, 1024 * 1024)
    } else if let Some(n) = s.strip_suffix("MB") {
        (n, 1024)
    } else if let Some(n) = s.strip_suffix('M') {
        (n, 1024)
    } else if let Some(n) = s.strip_suffix("KB") {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('K') {
        (n, 1)
    } else {
        (s.as_str(), 1024)
    };
    let v: u64 = num_part.parse().map_err(|e| format!("{}", e))?;
    let result = v.saturating_mul(multiplier);
    // Mirror the decrypt-side header limits: anything outside them would
    // produce a file jfcrypt itself refuses to read back.
    if result > MAX_ARGON2_MEMORY_KIB as u64 {
        return Err("memory exceeds the 16GB maximum".into());
    }
    if result < 1024 {
        return Err("memory must be at least 1MB".into());
    }
    Ok(result as u32)
}

fn parse_iterations(v: &str) -> Result<u32, String> {
    let n: u32 = v
        .parse()
        .map_err(|e| format!("invalid iterations value: {}", e))?;
    if n < 1 {
        return Err("iterations must be at least 1".into());
    }
    // Mirror the decrypt-side header limit.
    if n > MAX_ARGON2_TIME {
        return Err(format!(
            "iterations exceeds the {} maximum",
            MAX_ARGON2_TIME
        ));
    }
    Ok(n)
}

fn read_passphrase_from_fd(fd: i32) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::mem::ManuallyDrop;
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return Err(format!("invalid file descriptor: {}", fd).into());
    }
    // ManuallyDrop: we borrow the fd from the caller, we don't own it.
    // Letting the File close it would break later reads when the same fd is
    // also the data source (e.g. --pass-fd=0 with plaintext on stdin).
    let mut file = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    // Read one byte at a time so we consume exactly the passphrase line and
    // leave any following bytes (e.g. piped plaintext on fd 0) unread.
    // Buffered reads would slurp and silently discard them.
    let mut pass = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match file.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                // Cap the read so a misdirected descriptor pointing at a
                // large file without newlines can't grow `pass` unboundedly.
                if pass.len() >= MAX_PASSPHRASE_LEN {
                    pass.zeroize();
                    return Err(format!(
                        "passphrase from fd {} exceeds maximum length of {} bytes",
                        fd, MAX_PASSPHRASE_LEN
                    )
                    .into());
                }
                pass.push(byte[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                pass.zeroize();
                return Err(format!("failed to read passphrase from fd {}: {}", fd, e).into());
            }
        }
    }
    while pass.last() == Some(&b'\r') {
        pass.pop();
    }
    Ok(pass)
}

fn get_passphrase(
    prompt: &str,
    passphrase_fd: Option<i32>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if let Some(fd) = passphrase_fd {
        // The fd takes priority; scrub any env-provided passphrase so it
        // doesn't linger in /proc/PID/environ for the rest of the run.
        std::env::remove_var(PASSPHRASE_ENV_VAR);
        return read_passphrase_from_fd(fd);
    }
    if let Ok(env_val) = std::env::var(PASSPHRASE_ENV_VAR) {
        // Remove from environment so it's not visible in /proc/self/environ
        // for the rest of the process lifetime.
        std::env::remove_var(PASSPHRASE_ENV_VAR);
        if !env_val.is_empty() {
            return Ok(env_val.into_bytes());
        }
    }
    let p = rpassword::prompt_password(prompt).map_err(|e| format!("{}", e))?;
    Ok(p.into_bytes())
}

fn get_passphrase_with_confirm(
    prompt: &str,
    confirm_prompt: &str,
    passphrase_fd: Option<i32>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if let Some(fd) = passphrase_fd {
        // The fd takes priority; scrub any env-provided passphrase so it
        // doesn't linger in /proc/PID/environ for the rest of the run.
        std::env::remove_var(PASSPHRASE_ENV_VAR);
        return read_passphrase_from_fd(fd);
    }
    if let Ok(env_val) = std::env::var(PASSPHRASE_ENV_VAR) {
        // Remove from environment so it's not visible in /proc/self/environ
        // for the rest of the process lifetime.
        std::env::remove_var(PASSPHRASE_ENV_VAR);
        if !env_val.is_empty() {
            return Ok(env_val.into_bytes());
        }
    }
    let p1 = get_passphrase(prompt, None)?;
    let p2 = get_passphrase(confirm_prompt, None)?;
    if p1 != p2 {
        let mut p1 = p1;
        let mut p2 = p2;
        p1.zeroize();
        p2.zeroize();
        return Err("passphrases do not match".into());
    }
    let mut p2 = p2;
    p2.zeroize();
    Ok(p1)
}

fn auto_argon2_memory_kib() -> u32 {
    use sysinfo::System;
    let mut sys = System::new();
    sys.refresh_memory();
    let available_bytes = sys.available_memory();
    let available_kib = available_bytes / 1024;
    let quarter = available_kib / 4;
    let clamped = quarter.clamp(262_144u64, 1_048_576u64);
    clamped as u32
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    match (
        b.iter().position(|c| !c.is_ascii_whitespace()),
        b.iter().rposition(|c| !c.is_ascii_whitespace()),
    ) {
        (Some(s), Some(e)) => &b[s..=e],
        _ => &[],
    }
}

fn print_usage(to_stdout: bool) {
    let usage = r#"jfcrypt - Streaming authenticated encryption for large files

USAGE:
    jfcrypt <command> [options] [file]

    The command must be first. Value options accept --option=VALUE or --option VALUE.

COMMANDS:
    --encrypt, -e       Encrypt (file or STDIN)
    --decrypt, -d       Decrypt; attached containers are signature-verified
    --verify, -V        Verify ATTACHED, SIG DATA, or legacy AEAD input
    --verify-aead       Explicit legacy whole-file AEAD verification
    --verify-signature  Verify ATTACHED or SIG DATA with signature trust
    --detach-sign FILE  Write FILE.sig (or FILE.asc with -a)
    --sign FILE         Write attached FILE.signed (or .signed.asc with -a)
    --info              Show header info (file or STDIN)
    --keygen [name]     Generate an X-Wing hybrid KEM keypair
    --signing-keygen [name]
                        Generate standalone ML-DSA-87 signing keys
    --keyring-keygen    Generate a protected keyring signing key
    --generate-key      Alias for --keyring-keygen
    --import FILE         Import binary/armored signing keys (untrusted)
    --trust-key FP      Explicitly trust a full 128-hex fingerprint
    --untrust-key FP    Revoke local signing trust
    --default-key FP    Set the default private signing key
    --clear-default-key Clear the default signing-key selection
    --list-keys         List signing keys and trust
    --fingerprint       Alias for --list-keys
    --list-secret-keys  List fingerprints with private material
    --export FP         Export a public signing key
    --export-secret-key FP
                        Export a protected private signing key
    --delete-key FP     Delete public/trust state (never implicit secret deletion)
    --delete-secret-key FP
                        Explicitly delete private signing material
    --help, -h          Show this help message
    --version, -v       Show version information

OPTIONS:
    Value options accept both --option=VALUE and --option VALUE (short forms too).
    --base64, -b              Use base64 encoding (text-safe but 33% larger)
    --armor, -a               Alias for --base64; standalone signing armor
    --signature-armor         Armor detached/attached signature output only
    --memory=SIZE, -m=SIZE    Argon2 memory cost (default: 1G)
                              Accepts: 64M, 256M, 1G, or "auto"
    --iterations=N, -i=N      Argon2 iterations (default: 3)
    --keyfile=PATH, -k=PATH   Use a 32-byte keyfile instead of a passphrase
    --pubkey=PATH             Encrypt with a hybrid public key (from --keygen)
    --pubkey-fingerprint=FP   Require the --pubkey key to have fingerprint FP
                              (as printed by --keygen); mismatch aborts
    --privkey=PATH            Decrypt with a hybrid private key (from --keygen)
    --signing-key=PATH        Standalone ML-DSA private key (DER/container/armor)
    --local-user=FP, -u=FP    Select a keyring signing key by full fingerprint
    --verify-key=PATH         Offline SPKI verification key (DER/armor)
    --verify-key-fingerprint=FP
                              Full 128-hex pin for --verify-key (required)
    --signature-output=PATH   Detached signature destination
    --signed-output=PATH      Attached signature destination during encryption
    --require-signature       Bound detached verification to decryption
    --signature=PATH          Detached signature for --require-signature
    --jfcrypt-home=PATH       Override JFCRYPT_HOME (~/.config/jfcrypt default)
    --output=PATH, -o=PATH    Output file (overrides auto-naming)
    --no-passphrase           Skip private-key passphrase only where supported
    --passphrase-fd=N         Read passphrase from file descriptor N
    --pass-fd=N               (same as --passphrase-fd)
    --completions SHELL       Print shell completions (bash, zsh, fish)
    --man                     Print man page (troff)

FILE ARGUMENTS:
    When a file is given, output is auto-named:
      jfcrypt -e backup.tar          -> backup.tar.jfc
      jfcrypt -d backup.tar.jfc      -> backup.tar
      jfcrypt -d backup.tar.jfc.signed -> backup.tar
    Without a file, reads STDIN and writes STDOUT (for piping).

PASSPHRASE:
    Set JFCRYPT_PASSPHRASE environment variable, or enter interactively.

EXAMPLES:
    # Encrypt a file (output: backup.tar.jfc)
    jfcrypt -e backup.tar

    # Decrypt a file (output: backup.tar)
    jfcrypt -d backup.tar.jfc

    # Verify a file's integrity without writing any plaintext
    jfcrypt --verify backup.tar.jfc

    # Encrypt with explicit output
    jfcrypt -e -o=encrypted.bin backup.tar

    # Pipe mode (stdin/stdout)
    cat backup.tar | jfcrypt -e > backup.tar.jfc

    # Generate an X-Wing hybrid post-quantum keypair (private key encrypted by default)
    jfcrypt --keygen

    # Generate a named keypair
    jfcrypt --keygen backup

    # Generate keypair with unencrypted private key (for automation)
    jfcrypt --keygen --no-passphrase

    # Encrypt with public key (no passphrase needed)
    jfcrypt -e --pubkey=jfcrypt.pub backup.tar

    # Encrypt with public key, pinning its fingerprint (from --keygen output)
    jfcrypt -e --pubkey=backup.pub --pubkey-fingerprint=ab:cd:... backup.tar

    # Decrypt with private key
    jfcrypt -d --privkey=jfcrypt.key backup.tar.jfc

    # Inspect a file's encryption metadata
    jfcrypt --info backup.tar.jfc

    # Read passphrase from a pipe (avoids shell history)
    echo -n "secret" | jfcrypt -e --pass-fd=0 backup.tar

    # Create standalone ML-DSA-87 keys and a detached ciphertext signature
    jfcrypt --signing-keygen backup-signing
    jfcrypt --detach-sign backup.tar.jfc --signing-key=backup-signing.key

    # Import, explicitly trust, then verify with keyring key-ID lookup
    jfcrypt --import backup-signing.pub
    jfcrypt --trust-key FULL_128_HEX_SPKI_SHA512
    jfcrypt --verify backup.tar.jfc.sig backup.tar.jfc

    # Create an attached signed envelope during encryption
    jfcrypt -e backup.tar --signing-key=backup-signing.key \
        --signed-output=backup.tar.jfc.signed

    # Bound detached restore: no plaintext before two signature checks
    jfcrypt -d backup.tar.jfc --require-signature \
        --signature=backup.tar.jfc.sig --output=backup.tar

    # Offline verification without keyring trust
    jfcrypt --verify backup.tar.jfc.signed \
        --verify-key=backup-signing.pub --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512

SECURITY:
    - AES-256-GCM with 1MB segments (Tink Streaming AEAD)
    - Passphrase key derivation using Argon2id
    - Hybrid post-quantum: X-Wing KEM (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-10)
    - Each segment is independently authenticated
    - Safe for files of any size (streams with constant memory)
    - Always verify the public key fingerprint out-of-band before encrypting
    - --verify checks a whole file's integrity in parallel without
      producing plaintext; exit 0 means every segment authenticated
    - --pubkey-fingerprint pins the expected key: a substituted key file
      aborts encryption instead of encrypting to the attacker's key
    - Public key files (.pub) are not authenticated -- verify fingerprints
    - ML-DSA-87 signing keys are independent of X-Wing encryption keys;
      importing a signer never grants trust, and attached restores always verify
    - Signature-required file restores verify before plaintext creation and
      verify the exact consumed ciphertext again before accepting output
    - Native JFCRYPT armor is not OpenPGP armor; gpg cannot verify it
    - Legacy AEAD paths reject signature requirements and offline signer options
      instead of silently ignoring them; use --verify SIGNATURE DATA for signatures

"#;
    if to_stdout {
        print!("{}", usage);
    } else {
        eprint!("{}", usage);
    }
}

const BASH_COMPLETION: &str = r#"# bash completion for jfcrypt
_jfcrypt() {
    local cur prev words cword
    _init_completion || return

    local commands="--encrypt -e --decrypt -d --verify -V --verify-aead --verify-signature --detach-sign --sign --info --keygen --signing-keygen --keyring-keygen --generate-key --import --export --export-secret-key --list-keys --list-secret-keys --fingerprint --trust-key --untrust-key --default-key --clear-default-key --delete-key --delete-secret-key --help -h --version -v"
    local opts="--base64 -b --armor -a --signature-armor --memory= -m= --iterations= -i= --keyfile= -k= --pubkey= --pubkey-fingerprint= --privkey= --signing-key= --local-user= -u= --verify-key= --verify-key-fingerprint= --signature-output= --signed-output= --require-signature --signature= --jfcrypt-home= --output= -o= --no-passphrase --passphrase-fd= --pass-fd= --completions --man"

    case "$prev" in
        --completions)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") )
            return 0
            ;;
        --memory|-m)
            COMPREPLY=( $(compgen -W "auto 64M 256M 512M 1G 2G" -- "$cur") )
            return 0
            ;;
        --iterations|-i|--passphrase-fd|--pass-fd|--pubkey-fingerprint|--verify-key-fingerprint|--local-user|-u)
            return 0
            ;;
        --keyfile|-k|--pubkey|--privkey|--signing-key|--verify-key|--signature-output|--signed-output|--signature|--jfcrypt-home|--output|-o)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0
            ;;
    esac

    case "$cur" in
        --keyfile=*|--pubkey=*|--pubkey-fingerprint=*|--privkey=*|--signing-key=*|--local-user=*|--verify-key=*|--verify-key-fingerprint=*|--signature-output=*|--signed-output=*|--signature=*|--jfcrypt-home=*|--output=*|-k=*|-o=*|-u=*)
            local prefix="${cur%%=*}="
            local path="${cur#*=}"
            COMPREPLY=( $(compgen -f -- "$path") )
            COMPREPLY=( "${COMPREPLY[@]/#/$prefix}" )
            return 0
            ;;
        --memory=*|-m=*)
            local prefix="${cur%%=*}="
            COMPREPLY=( $(compgen -W "auto 64M 256M 512M 1G 2G" -- "${cur#*=}") )
            COMPREPLY=( "${COMPREPLY[@]/#/$prefix}" )
            return 0
            ;;
        -*)
            COMPREPLY=( $(compgen -W "$commands $opts" -- "$cur") )
            return 0
            ;;
    esac

    # Default: file completion for positional arguments.
    COMPREPLY=( $(compgen -f -- "$cur") )
    return 0
}
complete -F _jfcrypt jfcrypt
"#;

const ZSH_COMPLETION: &str = r#"#compdef jfcrypt
# zsh completion for jfcrypt

_jfcrypt() {
    local -a commands opts
    commands=(
        '--encrypt[Encrypt (file or STDIN)]'
        '-e[Encrypt (file or STDIN)]'
        '--decrypt[Decrypt (file or STDIN)]'
        '-d[Decrypt (file or STDIN)]'
        '--verify[Verify attached, detached, or legacy AEAD input]'
        '-V[Verify attached, detached, or legacy AEAD input]'
        '--verify-aead[Explicit legacy AEAD verification]'
        '--verify-signature[Verify attached or detached signature]'
        '--detach-sign[Create detached ML-DSA signature]'
        '--sign[Create attached signed ciphertext]'
        '--info[Show header info]'
        '--keygen[Generate hybrid X25519+ML-KEM-768 keypair]'
        '--signing-keygen[Generate standalone ML-DSA-87 keypair]'
        '--keyring-keygen[Generate protected keyring signing key]'
        '--generate-key[Alias for --keyring-keygen]'
        '--import[Import a signing key as untrusted]'
        '--trust-key[Trust a full signing fingerprint]'
        '--untrust-key[Revoke signing trust]'
        '--default-key[Set the default private signing key]'
        '--clear-default-key[Clear the default signing-key selection]'
        '--list-keys[List signing keys]'
        '--list-secret-keys[List private signing fingerprints]'
        '--export[Export public signing key]'
        '--export-secret-key[Export protected private signing key]'
        '--delete-key[Delete public/trust state]'
        '--delete-secret-key[Delete private signing key]'
        '--fingerprint[List signing fingerprints]'
        '--help[Show help]'
        '-h[Show help]'
        '--version[Show version]'
        '-v[Show version]'
    )
    opts=(
        '--base64[Use base64 encoding]'
        '-b[Use base64 encoding]'
        '--armor[Alias for --base64]'
        '-a[Alias for --base64]'
        '--signature-armor[Armor signature or attached envelope]'
        '--memory=[Argon2 memory cost]:size:(auto 64M 256M 512M 1G 2G)'
        '-m=[Argon2 memory cost]:size:(auto 64M 256M 512M 1G 2G)'
        '--iterations=[Argon2 iterations]:n:'
        '-i=[Argon2 iterations]:n:'
        '--keyfile=[32-byte keyfile]:file:_files'
        '-k=[32-byte keyfile]:file:_files'
        '--pubkey=[Hybrid public key]:file:_files'
        '--pubkey-fingerprint=[Required public key fingerprint (aborts on mismatch)]'
        '--privkey=[Hybrid private key]:file:_files'
        '--signing-key=[Standalone ML-DSA private key]:file:_files'
        '--local-user=[Keyring signing fingerprint]'
        '-u=[Keyring signing fingerprint]'
        '--verify-key=[Offline SPKI verification key]:file:_files'
        '--verify-key-fingerprint=[Full 128-hex verification pin]'
        '--signature-output=[Detached signature output]:file:_files'
        '--signed-output=[Attached signature output]:file:_files'
        '--require-signature[Require bound detached verification]'
        '--signature=[Detached signature for bound restore]:file:_files'
        '--jfcrypt-home=[Keyring root]:directory:_files'
        '--output=[Output file]:file:_files'
        '-o=[Output file]:file:_files'
        '--no-passphrase[Skip private-key encryption during key generation]'
        '--completions[Print shell completions]:shell:(bash zsh fish)'
        '--man[Print man page]'
    )
    _arguments -s $commands $opts '*:file:_files'
}

_jfcrypt "$@"
"#;

const FISH_COMPLETION: &str = r#"# fish completion for jfcrypt
complete -c jfcrypt -n '__fish_use_subcommand' -l encrypt -s e -d 'Encrypt (file or STDIN)'
complete -c jfcrypt -n '__fish_use_subcommand' -l decrypt -s d -d 'Decrypt (file or STDIN)'
complete -c jfcrypt -n '__fish_use_subcommand' -l verify -s V -d 'Verify attached, detached, or legacy AEAD input'
complete -c jfcrypt -n '__fish_use_subcommand' -l verify-aead -d 'Explicit legacy AEAD verification'
complete -c jfcrypt -n '__fish_use_subcommand' -l verify-signature -d 'Verify signature'
complete -c jfcrypt -n '__fish_use_subcommand' -l detach-sign -d 'Create detached ML-DSA signature'
complete -c jfcrypt -n '__fish_use_subcommand' -l sign -d 'Create attached signed ciphertext'
complete -c jfcrypt -n '__fish_use_subcommand' -l signing-keygen -d 'Generate standalone ML-DSA keypair'
complete -c jfcrypt -n '__fish_use_subcommand' -l keyring-keygen -d 'Generate keyring signing key'
complete -c jfcrypt -n '__fish_use_subcommand' -l generate-key -d 'Alias for keyring-keygen'
complete -c jfcrypt -n '__fish_use_subcommand' -l import -d 'Import signing key as untrusted' -r
complete -c jfcrypt -n '__fish_use_subcommand' -l trust-key -d 'Trust signing fingerprint'
complete -c jfcrypt -n '__fish_use_subcommand' -l untrust-key -d 'Revoke signing trust'
complete -c jfcrypt -n '__fish_use_subcommand' -l default-key -d 'Set default private signing key'
complete -c jfcrypt -n '__fish_use_subcommand' -l clear-default-key -d 'Clear default signing-key selection'
complete -c jfcrypt -n '__fish_use_subcommand' -l list-keys -d 'List signing keys'
complete -c jfcrypt -n '__fish_use_subcommand' -l list-secret-keys -d 'List private signing fingerprints'
complete -c jfcrypt -n '__fish_use_subcommand' -l export -d 'Export public signing key'
complete -c jfcrypt -n '__fish_use_subcommand' -l export-secret-key -d 'Export protected private key'
complete -c jfcrypt -n '__fish_use_subcommand' -l delete-key -d 'Delete public/trust state'
complete -c jfcrypt -n '__fish_use_subcommand' -l delete-secret-key -d 'Delete private signing key'
complete -c jfcrypt -n '__fish_use_subcommand' -l fingerprint -d 'List signing fingerprints'
complete -c jfcrypt -n '__fish_use_subcommand' -l info -d 'Show header info'
complete -c jfcrypt -n '__fish_use_subcommand' -l keygen -d 'Generate hybrid keypair'
complete -c jfcrypt -n '__fish_use_subcommand' -l help -s h -d 'Show help'
complete -c jfcrypt -n '__fish_use_subcommand' -l version -s v -d 'Show version'
complete -c jfcrypt -n '__fish_use_subcommand' -l completions -d 'Print shell completions' -xa 'bash zsh fish'
complete -c jfcrypt -n '__fish_use_subcommand' -l man -d 'Print man page'

complete -c jfcrypt -l base64 -s b -d 'Use base64 encoding'
complete -c jfcrypt -l armor -s a -d 'Alias for --base64'
complete -c jfcrypt -l signature-armor -d 'Armor signature or attached envelope'
complete -c jfcrypt -l no-passphrase -d 'Skip private-key encryption during key generation'

# Option-with-value completions (fish treats =VALUE as arg).
complete -c jfcrypt -l memory -d 'Argon2 memory cost' -xa 'auto 64M 256M 512M 1G 2G'
complete -c jfcrypt -s m -d 'Argon2 memory cost' -xa 'auto 64M 256M 512M 1G 2G'
complete -c jfcrypt -l iterations -d 'Argon2 iterations' -x
complete -c jfcrypt -s i -d 'Argon2 iterations' -x
complete -c jfcrypt -l keyfile -d '32-byte keyfile' -r
complete -c jfcrypt -s k -d '32-byte keyfile' -r
complete -c jfcrypt -l pubkey -d 'Hybrid public key' -r
complete -c jfcrypt -l pubkey-fingerprint -d 'Required public key fingerprint (aborts on mismatch)'
complete -c jfcrypt -l privkey -d 'Hybrid private key' -r
complete -c jfcrypt -l signing-key -d 'Standalone ML-DSA private key' -r
complete -c jfcrypt -l local-user -d 'Keyring signing fingerprint' -x
complete -c jfcrypt -s u -d 'Keyring signing fingerprint' -x
complete -c jfcrypt -l verify-key -d 'Offline SPKI verification key' -r
complete -c jfcrypt -l verify-key-fingerprint -d 'Full 128-hex verification pin' -x
complete -c jfcrypt -l signature-output -d 'Detached signature output' -r
complete -c jfcrypt -l signed-output -d 'Attached signature output' -r
complete -c jfcrypt -l require-signature -d 'Require bound detached verification'
complete -c jfcrypt -l signature -d 'Detached signature for bound restore' -r
complete -c jfcrypt -l jfcrypt-home -d 'Keyring root' -r
complete -c jfcrypt -l output -d 'Output file' -r
complete -c jfcrypt -s o -d 'Output file' -r
"#;

const MAN_PAGE: &str = r#".TH JFCRYPT 1 "2026-12-22" "jfcrypt 1.0.0" "User Commands"
.SH NAME
jfcrypt \- streaming authenticated encryption for large files
.SH SYNOPSIS
.B jfcrypt
.I command
.RI [ options ]
.RI [ file ]
.SH DESCRIPTION
.B jfcrypt
is a streaming authenticated-encryption tool using AES-256-GCM with 1 MiB
segments (Tink Streaming AEAD). It supports passphrase-based key derivation
via Argon2id and hybrid post-quantum public-key encryption via X25519
combined with ML-KEM-768 (FIPS 203). It also provides independent ML-DSA-87
(FIPS 204) creator signatures over exact ciphertext, with detached and attached
containers, explicit trust, and verified-before-plaintext restoration.
.PP
When a file is provided, output is auto-named by appending or stripping the
.I .jfc
extension. Attached restores also strip .jfc.signed or .jfc.signed.asc when
using the conventional names. Without a file, jfcrypt reads STDIN and writes
STDOUT.
.PP
Value options accept both --option=VALUE and --option VALUE, including
short forms.
.SH COMMANDS
.TP
.B \-\-encrypt, \-e
Encrypt a file or STDIN.
.TP
.B \-\-decrypt, \-d
Decrypt a file or STDIN.
.TP
.B \-\-verify, \-V
With two paths, verify a detached SIGNATURE against DATA. With one attached
container, verify its embedded signature. Ordinary single encrypted files and
STDIN retain legacy whole-file AES-GCM verification without producing plaintext.
Detached signatures are never discovered from sibling filenames.
.TP
.B \-\-verify-aead
Explicitly select legacy whole-file AEAD verification for one encrypted file or
STDIN. This never performs signature verification.
.TP
.B \-\-verify-signature
Explicit signature verification for ATTACHED or SIG DATA. Uses the explicitly
pinned offline key or a trusted keyring entry.
.TP
.B \-\-detach-sign FILE
Sign exact ciphertext FILE into FILE.sig, or FILE.asc with signature armor.
.TP
.B \-\-sign FILE
Create attached FILE.signed, or FILE.signed.asc with signature armor.
.TP
.BI \-\-signing-keygen " [name]"
Generate standalone ML-DSA-87 seed-only private and SPKI public key files.
.TP
.B \-\-keyring-keygen
Generate a passphrase-protected private signing key in the local keyring.
.TP
.B \-\-generate-key
Alias for
.BR \-\-keyring-keygen .
.TP
.B \-\-import FILE
Import public or protected private signing material in binary DER/container form
or corresponding strict native key armor. Import is always untrusted.
.TP
.B \-\-trust-key FP
Explicitly trust a full 128-hex SPKI SHA-512 fingerprint.
.TP
.B \-\-untrust-key FP
Revoke local trust. Verification fails closed.
.TP
.B \-\-default-key FP
Set the default private signing key. Requires the corresponding
protected private blob but does not decrypt it. Use \-\-local-user for a
one-operation override.
.TP
.B \-\-clear-default-key
Clear the configured default signing-key selection.
.TP
.B \-\-list-keys, \-\-list-secret-keys, \-\-fingerprint
List public/trust or private-key fingerprints without exposing private material.
.TP
.B \-\-export FP, \-\-export-secret-key FP
Export canonical public SPKI or protected private key material.
.TP
.B \-\-delete-key FP, \-\-delete-secret-key FP
Delete public/trust state and private material only through their separate,
explicit operations.
.TP
.B \-\-info
Show the header metadata of an encrypted file as JSON.
.TP
.BI \-\-keygen " [name]"
Generate a hybrid X25519 + ML-KEM-768 keypair. Writes
.IB name .pub
and
.IB name .key
(default name: jfcrypt).
.TP
.B \-\-help, \-h
Show usage.
.TP
.B \-\-version, \-v
Show version.
.SH OPTIONS
.TP
.B \-\-base64, \-b
Use base64 encoding for the ciphertext body (text-safe but ~33% larger).
.TP
.B \-\-armor, \-a
Alias for
.BR \-\-base64 .
During standalone signing, -a also selects signature armor. During encryption,
it continues to armor only the inner ciphertext.
.TP
.B \-\-signature-armor
Independently armor the detached packet or attached envelope.
.TP
.BI \-\-signing-key= PATH
Select a standalone ML-DSA private key (54-byte seed-only DER,
jfcrypt-protected, or corresponding native private-key armor).
.TP
.BI \-\-local-user= FP
Select a keyring private signing key by full fingerprint. Mutually exclusive
with
.BR \-\-signing-key .
.TP
.BI \-\-verify-key= PATH
Select an offline SPKI verification key in canonical DER or native public-key
armor. Requires the matching full fingerprint.
.TP
.BI \-\-verify-key-fingerprint= FP
Full 128-hex SHA-512 pin for the offline verification key.
.TP
.BI \-\-signature-output= PATH
Detached signature destination. Required when signed ciphertext goes to STDOUT.
.TP
.BI \-\-signed-output= PATH
Attached envelope destination during encryption.
.TP
.B \-\-require-signature
Require bound detached verification during file decryption. No plaintext is
created before the first signature check, and consumed ciphertext is verified
again after AEAD authentication.
.TP
.BI \-\-signature= PATH
Detached signature used with --require-signature. Never inferred from siblings.
.TP
.BI \-\-jfcrypt-home= PATH
Override JFCRYPT_HOME and the default ~/.config/jfcrypt keyring root.
.TP
.BI \-\-memory= SIZE ", \-m=" SIZE
Argon2 memory cost. Accepts suffixes (e.g.
.IR 64M ", " 1G )
or the literal
.I auto
to pick a value based on available RAM (clamped to [256 MiB, 1 GiB]).
Default: 1G.
.TP
.BI \-\-iterations= N ", \-i=" N
Argon2 iterations. Default: 3.
.TP
.BI \-\-keyfile= PATH ", \-k=" PATH
Use a 32-byte keyfile instead of a passphrase.
.TP
.BI \-\-pubkey= PATH
Encrypt with a hybrid public key produced by
.BR \-\-keygen .
.TP
.BI \-\-pubkey\-fingerprint= FINGERPRINT
Require the key loaded via the \-\-pubkey=PATH key to have exactly this
fingerprint (the Fingerprint value printed by \-\-keygen). Colons and case
are ignored when comparing. If the key file has been substituted for another
key, encryption aborts with an error instead of encrypting to the attacker's
key. Requires \-\-pubkey.
.TP
.BI \-\-privkey= PATH
Decrypt with a hybrid private key produced by
.BR \-\-keygen .
.TP
.BI \-\-output= PATH ", \-o=" PATH
Override the auto-named output file.
.TP
.B \-\-no\-passphrase
Used with
.BR \-\-keygen :
write the private key unencrypted.
.TP
.BI \-\-passphrase\-fd= FD
Read the passphrase from file descriptor FD. Preferred for scripts because it
avoids exposing the passphrase through shell history or the process
environment.
.TP
.BI \-\-pass\-fd= FD
Alias for
.BR \-\-passphrase\-fd .
.TP
.BI \-\-completions " SHELL"
Print a shell completion script (bash, zsh, or fish) to stdout.
.TP
.B \-\-man
Print this man page (troff) to stdout.
.SH EXAMPLES
Generate a signing keypair and detached signature:
.PP
.RS
.nf
jfcrypt --signing-keygen backup-signing
jfcrypt --detach-sign backup.tar.jfc --signing-key=backup-signing.key
jfcrypt --verify backup.tar.jfc.sig backup.tar.jfc \
    --verify-key=backup-signing.pub \
    --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
.fi
.RE
.PP
Import, explicitly trust, and use keyring key-ID lookup:
.PP
.RS
.nf
jfcrypt --import backup-signing.pub
jfcrypt --trust-key FULL_128_HEX_SPKI_SHA512
jfcrypt --verify backup.tar.jfc.sig backup.tar.jfc
.fi
.RE
.PP
Create an attached envelope during encryption and restore it:
.PP
.RS
.nf
jfcrypt -e backup.tar --signing-key=backup-signing.key \
    --signed-output=backup.tar.jfc.signed
jfcrypt -d backup.tar.jfc.signed --output=backup.tar \
    --verify-key=backup-signing.pub \
    --verify-key-fingerprint=FULL_128_HEX_SPKI_SHA512
.fi
.RE
.PP
Bind a detached signature to file restoration:
.PP
.RS
.nf
jfcrypt -d backup.tar.jfc --require-signature \
    --signature=backup.tar.jfc.sig --output=backup.tar
.fi
.RE
.PP
Encrypt a file with a passphrase:
.PP
.RS
.nf
jfcrypt -e backup.tar
.fi
.RE
.PP
Decrypt a file:
.PP
.RS
.nf
jfcrypt -d backup.tar.jfc
.fi
.RE
.PP
Verify a file without writing plaintext anywhere:
.PP
.RS
.nf
jfcrypt --verify backup.tar.jfc
.fi
.RE
.PP
Generate a hybrid keypair and encrypt to it:
.PP
.RS
.nf
jfcrypt --keygen backup
jfcrypt -e --pubkey=backup.pub data.tar
jfcrypt -d --privkey=backup.key data.tar.jfc
.fi
.RE
.PP
Stream over a pipe with ASCII armor:
.PP
.RS
.nf
tar c dir | jfcrypt -a -e > dir.tar.jfc
.fi
.RE
.PP
Low-memory Argon2 on a small VM:
.PP
.RS
.nf
jfcrypt -e --memory=auto backup.tar
.fi
.RE
.SH ENVIRONMENT
.TP
.B JFCRYPT_PASSPHRASE
If set and non-empty, used as the passphrase instead of prompting. The
variable is removed from the environment after being read. For scripts,
prefer
.BR \-\-pass\-fd
to avoid environment exposure.
.TP
.B JFCRYPT_HOME
Signing-keyring root when --jfcrypt-home is absent. Defaults to
~/.config/jfcrypt. The root must be owner-only and free of symlink traversal.
keyring.sqlite must be a regular non-symlink owner-only file. Legacy public,
private, and trust subdirectories are validated during one-time migration only.
.SH FILES
.TP
.I *.jfc
Conventional extension for jfcrypt-encrypted files. When encrypting,
.I file
becomes
.IR file .jfc ;
when decrypting,
.I file.jfc
becomes
.IR file .
.TP
.I *.sig, *.asc
Detached binary and armored ML-DSA signature packets.
.TP
.I *.signed, *.signed.asc
Attached binary and armored signed-ciphertext envelopes.
.TP
.I ~/.config/jfcrypt/keyring.sqlite
Default local signing keyring. Stores canonical public SPKI,
independently sealed private-key containers, explicit trust, and default-key
metadata. Public listing
and verification need no private-key passphrase; a private key is decrypted only
when an operation needs that private key.
.TP
.I ~/.config/jfcrypt/public, private, trust, config
Legacy file-keyring sources. Their contents are imported into SQLite in one
transaction on first use and left unchanged; SQLite is authoritative afterward.
Protected private containers are structurally validated before migration
commits. Once migration-complete exists, automatic legacy re-import is
prohibited. An empty or migration-incomplete replacement fails closed;
restore a valid completed SQLite backup deliberately. Normal key deletion does
not erase legacy copies.
.TP
.I ~/.config/jfcrypt/migration-complete
Sentinel written after successful migration. Its presence requires a valid
SQLite database with legacy-migrated = 1. A missing database or
missing/incomplete migration metadata is a hard error rather than an automatic
stale-state restoration.
.SH SECURITY NOTES
.IP \(bu 2
Passphrase-based encryption uses Argon2id. Defaults are time=3,
memory=1 GiB, threads=4. On constrained hosts use
.B \-\-memory=auto
or a smaller explicit value; decryption requires the same memory cost.
.IP \(bu 2
Public-key mode uses a hybrid KEM: X25519 combined with ML-KEM-768 (FIPS
203). The derived secret is fed through HKDF-SHA-256 before AEAD use.
.IP \(bu 2
Passphrases and key material are zeroized in memory when possible, but
swap and core dumps may persist secrets. Disable swap/coredumps or use
an encrypted swap device when handling sensitive data.
.IP \(bu 2
Each 1 MiB segment is independently authenticated; truncation and
re-ordering are detected.
.IP \(bu 2
When decrypting to STDOUT, each authenticated segment may be emitted before
later segments and the final marker are checked. A truncated file can thus
produce a plaintext prefix even though jfcrypt exits nonzero. Failed file
outputs are deleted, but stdout cannot be recalled. When whole-file
completeness is required before processing, run
.BR \-\-verify
successfully first and do not replace the file between passes.
.IP \(bu 2
jfcrypt warns (on stderr) when a keyfile or private key file is group- or
world-accessible; keep secret key material at mode 600.
.IP \(bu 2
Decrypted output files are created with mode 0600 (owner-only) on Unix;
ciphertext outputs follow the process umask.
.IP \(bu 2
Ordinary file outputs are checked before passphrase entry but created lazily
on the first output write, so cancelling credential acquisition leaves no
placeholder file. Ordinary error returns delete only partial outputs created
by that invocation. An external signal after output writing has begun can
bypass normal cleanup and leave a partial file; remove it before retrying.
.IP \(bu 2
Passphrases read from a file descriptor are capped at 64 KiB; longer input
is rejected.
.IP \(bu 2
The file header carries a format version, pinned to the set of versions
this build understands; files claiming an unknown version are refused
rather than mis-read.
.IP \(bu 2
ML-DSA-87 signing is independent of X-Wing encryption. Importing a signing key
never grants trust; offline verification requires both canonical SPKI and its
full 128-hex SHA-512 pin. Native JFCRYPT armor is not OpenPGP armor.
.IP \(bu 2
Signature-required file restores reject stdin/stdout, verify before creating
plaintext, and verify the exact consumed ciphertext again after AEAD
authentication. Attached containers are always verified before decryption.
Standalone public verification is only a precheck, not a bound restore.
Legacy unsigned/AEAD operations reject detached-signature requirements and
offline signer options instead of silently ignoring them. Detached public
verification uses --verify SIGNATURE DATA.
.IP \(bu 2
The ml-dsa provider has passed NIST vectors and OpenSSL interoperability tests
but has not received an independent cryptographic audit; see docs/SIGNATURES.md.
.SH SEE ALSO
.BR gpg (1),
.BR age (1)
.SH AUTHORS
The jfcrypt authors.
"#;

#[cfg(test)]
mod keypair_write_tests {
    use super::*;

    #[test]
    fn preexisting_private_key_survives_create_collision() {
        let dir = tempfile::tempdir().unwrap();
        let priv_path = dir.path().join("pair.key");
        let pub_path = dir.path().join("pair.pub");
        std::fs::write(&priv_path, b"original-private").unwrap();

        let result = write_keypair_files(
            priv_path.to_str().unwrap(),
            pub_path.to_str().unwrap(),
            b"replacement-private",
            b"new-public",
        );

        assert!(result.is_err(), "create_new must reject the existing key");
        assert_eq!(std::fs::read(&priv_path).unwrap(), b"original-private");
        assert!(
            !pub_path.exists(),
            "a failed private write must not create a public key"
        );
    }

    #[test]
    fn raced_public_key_survives_and_new_private_is_cleaned_up() {
        let dir = tempfile::tempdir().unwrap();
        let priv_path = dir.path().join("pair.key");
        let pub_path = dir.path().join("pair.pub");
        // Simulates another creator winning the public-path race after the
        // caller's exists() pre-check but before its public create_new.
        std::fs::write(&pub_path, b"other-creators-public").unwrap();

        let result = write_keypair_files(
            priv_path.to_str().unwrap(),
            pub_path.to_str().unwrap(),
            b"our-private",
            b"our-public",
        );

        assert!(
            result.is_err(),
            "create_new must reject the raced public path"
        );
        assert_eq!(std::fs::read(&pub_path).unwrap(), b"other-creators-public");
        assert!(
            !priv_path.exists(),
            "only this invocation's new private key is removed"
        );
    }
}
