//! jfcrypt command-line interface.
//!
//! Uses clap subcommands for the public verb grammar. The operation dispatch
//! below retains internal command IDs so the cryptographic and keyring code
//! can remain unchanged.

use std::fs;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::parser::ValueSource;
use clap::{Arg, ArgAction, ArgMatches};
use zeroize::{Zeroize, Zeroizing};

use jfcrypt::identity::{looks_like_private_identity_json, Identity, PublicIdentity};
use jfcrypt::{
    decrypt, encrypt, fingerprint, generate_key_pair, parse_header, verify_file, verify_serial,
    EncryptingWriter, Format, KeySource, Options, DEFAULT_ARGON2_MEMORY, DEFAULT_ARGON2_THREADS,
    DEFAULT_ARGON2_TIME, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_TIME, XWING_PRIVATE_KEY_LEN,
};

const SEALED_EXT: &str = ".jfc";
// Direct X-Wing key documents are small, fixed-format files. Keep the same
// bounded, non-symlink loading discipline as keyfile and signing-key loads.
const XWING_PUBLIC_KEY_FILE_CAP: usize = 16 * 1024;
const XWING_PRIVATE_KEY_FILE_CAP: usize = 1024 * 1024;
// The parent extends this grammar with the M3 policy option. Keep the
// submodule's original entry points available without dead-code warnings.
#[allow(dead_code)]
mod cli;
mod identity_cli;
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
    recipient: Option<String>,
    no_passphrase: bool,
    encryption_mode: bool,
    passphrase_fd: Option<i32>,
    output_file: Option<String>,
    signing_key_file: Option<String>,
    signature_output: Option<String>,
    signed_output: Option<String>,
    signature_armor: bool,
    verify_key_file: Option<String>,
    verify_key_fingerprint: Option<String>,
    require_signature: bool,
    allow_unsigned: bool,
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

fn display_command(command: &str) -> &str {
    match command {
        "--encrypt" => "encrypt",
        "--decrypt" => "decrypt",
        "--verify" => "verify",
        "--verify-aead" => "verify --aead",
        "--verify-signature" => "verify --signature",
        "--sign" => "sign --attached",
        "--detach-sign" => "sign --detach",
        "--info" => "inspect",
        "--keygen" => "keygen",
        "--signing-keygen" => "keygen --signing",
        "--keyring-keygen" | "--generate-key" => "keygen --keyring",
        "--import" => "import-key",
        "--export" => "export-key",
        "--export-secret-key" => "export-key --secret",
        "--list-keys" | "--fingerprint" => "list-keys",
        "--list-secret-keys" => "list-keys --secret",
        "--trust-key" => "trust-key",
        "--untrust-key" => "untrust-key",
        "--default-key" => "default-key",
        "--clear-default-key" => "clear-default-key",
        "--delete-key" => "delete-key",
        "--delete-secret-key" => "delete-key --secret",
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
        "--encryption-mode" => "--encryption",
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
            "--recipient",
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
            "--local-user",
            "--output",
            "--require-signature",
            "--allow-unsigned",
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
            "--local-user",
            "--output",
            "--require-signature",
            "--allow-unsigned",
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
            "--local-user",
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
            "--encryption",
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
            return Err(
                format!("{option} cannot be used with {}", display_command(command)).into(),
            );
        }
    }
    Ok(())
}

const PARSER_OPTION_IDS: &[&str] = &[
    "base64",
    "memory",
    "iterations",
    "keyfile",
    "pubkey",
    "pubkey-fingerprint",
    "privkey",
    "recipient",
    "no-passphrase",
    "encryption-mode",
    "passphrase-fd",
    "output",
    "signing-key",
    "local-user",
    "signature-output",
    "signed-output",
    "signature-armor",
    "verify-key",
    "verify-key-fingerprint",
    "require-signature",
    "allow-unsigned",
    "signature",
    "jfcrypt-home",
];

fn allow_unsigned_arg() -> Arg {
    Arg::new("allow-unsigned")
        .long("allow-unsigned")
        .action(ArgAction::SetTrue)
        .help("Allow legacy AEAD-only operation; no creator signature is checked")
}

/// Extend the shared clap grammar without changing the parser submodule.
/// The parent owns the legacy policy, while the submodule remains the source
/// of all pre-existing commands and options.
fn parser_command() -> clap::Command {
    cli::cli().mut_subcommands(|command| match command.get_name() {
        "decrypt" | "verify" => command.arg(allow_unsigned_arg()),
        _ => command,
    })
}

fn cli_string(matches: &ArgMatches, id: &str) -> Option<String> {
    matches.try_get_one::<String>(id).ok().flatten().cloned()
}

fn cli_fd(matches: &ArgMatches, id: &str) -> Option<i32> {
    matches.try_get_one::<i32>(id).ok().flatten().copied()
}

fn cli_flag(matches: &ArgMatches, id: &str) -> bool {
    matches
        .try_get_one::<bool>(id)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn cli_positional(matches: &ArgMatches) -> Vec<String> {
    matches
        .try_get_many::<String>("files")
        .ok()
        .flatten()
        .map(|values| values.cloned().collect())
        .unwrap_or_default()
}

fn parser_opts(matches: &ArgMatches) -> Result<CliOpts, String> {
    let mut co = CliOpts {
        use_base64: cli_flag(matches, "base64"),
        memory: cli_string(matches, "memory")
            .map(|value| parse_memory(&value))
            .transpose()?,
        iterations: cli_string(matches, "iterations")
            .map(|value| parse_iterations(&value))
            .transpose()?,
        keyfile: cli_string(matches, "keyfile"),
        pubkey_file: cli_string(matches, "pubkey"),
        pubkey_fingerprint: cli_string(matches, "pubkey-fingerprint"),
        privkey_file: cli_string(matches, "privkey"),
        recipient: cli_string(matches, "recipient"),
        no_passphrase: cli_flag(matches, "no-passphrase"),
        encryption_mode: cli_flag(matches, "encryption-mode"),
        passphrase_fd: cli_fd(matches, "passphrase-fd"),
        output_file: cli_string(matches, "output"),
        signing_key_file: cli_string(matches, "signing-key"),
        signature_output: cli_string(matches, "signature-output"),
        signed_output: cli_string(matches, "signed-output"),
        signature_armor: cli_flag(matches, "signature-armor"),
        verify_key_file: cli_string(matches, "verify-key"),
        verify_key_fingerprint: cli_string(matches, "verify-key-fingerprint"),
        require_signature: cli_flag(matches, "require-signature"),
        allow_unsigned: cli_flag(matches, "allow-unsigned"),
        signature_file: cli_string(matches, "signature"),
        keyring_home: cli_string(matches, "jfcrypt-home"),
        local_user: cli_string(matches, "local-user"),
        positional: cli_positional(matches),
        ..Default::default()
    };
    for id in matches.ids() {
        if PARSER_OPTION_IDS.contains(&id.as_str())
            && matches.value_source(id.as_str()) == Some(ValueSource::CommandLine)
        {
            co.provided.push(format!("--{}", id.as_str()));
        }
    }
    Ok(co)
}

fn parser_command_name(name: &str, matches: &ArgMatches) -> String {
    let command = match name {
        "encrypt" => "--encrypt",
        "decrypt" => "--decrypt",
        "verify" => {
            if cli_flag(matches, "aead-mode") {
                "--verify-aead"
            } else if cli_flag(matches, "signature-mode") {
                "--verify-signature"
            } else {
                "--verify"
            }
        }
        "sign" => {
            if cli_flag(matches, "detach-mode") {
                "--detach-sign"
            } else {
                "--sign"
            }
        }
        "inspect" => "--info",
        "keygen" => {
            if cli_flag(matches, "keyring-mode") {
                "--keyring-keygen"
            } else if cli_flag(matches, "signing-mode") {
                "--signing-keygen"
            } else {
                "--keygen"
            }
        }
        "import-key" => "--import",
        "export-key" => {
            if cli_flag(matches, "secret-mode") {
                "--export-secret-key"
            } else {
                "--export"
            }
        }
        "list-keys" => {
            if cli_flag(matches, "secret-mode") {
                "--list-secret-keys"
            } else {
                "--list-keys"
            }
        }
        "trust-key" => "--trust-key",
        "untrust-key" => "--untrust-key",
        "default-key" => "--default-key",
        "clear-default-key" => "--clear-default-key",
        "delete-key" => {
            if cli_flag(matches, "secret-mode") {
                "--delete-secret-key"
            } else {
                "--delete-key"
            }
        }
        other => unreachable!("clap returned unknown subcommand {other}"),
    };
    command.to_string()
}

fn parse_cli() -> Result<cli::ParsedCli, String> {
    let matches = parser_command().get_matches();
    let meta = if matches.get_flag("man") {
        Some(cli::Meta::Man)
    } else {
        matches
            .get_one::<cli::Shell>("completions")
            .copied()
            .map(cli::Meta::Completions)
    };
    if let Some((name, subcommand)) = matches.subcommand() {
        let command = parser_command_name(name, subcommand);
        let opts = parser_opts(subcommand)?;
        Ok(cli::ParsedCli {
            command: Some(command),
            opts,
            meta,
        })
    } else {
        Ok(cli::ParsedCli {
            command: None,
            opts: CliOpts::default(),
            meta,
        })
    }
}

fn parser_write_completions(shell: cli::Shell) -> io::Result<()> {
    let mut command = parser_command();
    let mut stdout = io::stdout();
    match shell {
        cli::Shell::Bash => clap_complete::generate(
            clap_complete::shells::Bash,
            &mut command,
            "jfcrypt",
            &mut stdout,
        ),
        cli::Shell::Zsh => clap_complete::generate(
            clap_complete::shells::Zsh,
            &mut command,
            "jfcrypt",
            &mut stdout,
        ),
        cli::Shell::Fish => clap_complete::generate(
            clap_complete::shells::Fish,
            &mut command,
            "jfcrypt",
            &mut stdout,
        ),
    }
    stdout.flush()
}

fn keyring_root_has_state(root: &Path) -> bool {
    for name in [
        "keyring.sqlite",
        "keyring.sqlite-journal",
        "keyring.sqlite-wal",
    ] {
        match fs::symlink_metadata(root.join(name)) {
            Ok(_) => return true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

fn keyring_workflow_requested(co: &CliOpts) -> bool {
    if co.keyring_home.is_some() {
        return true;
    }
    if std::env::var_os("JFCRYPT_HOME").is_some_and(|path| !path.is_empty()) {
        return true;
    }
    // Empty legacy directories are not an active keyring workflow. Actual
    // database or retained keyring state still selects the secure default.
    std::env::home_dir().is_some_and(|home| {
        keyring_root_has_state(&Path::new(&home).join(".config").join("jfcrypt"))
    })
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let parsed = parse_cli()?;
    if let Some(meta) = parsed.meta {
        if parsed.command.is_some() {
            return Err("--man and --completions cannot be combined with a command".into());
        }
        match meta {
            cli::Meta::Man => {
                io::stdout().write_all(MAN_PAGE.as_bytes())?;
            }
            cli::Meta::Completions(shell) => {
                parser_write_completions(shell)?;
            }
        }
        return Ok(());
    }

    let command = parsed.command.ok_or("no command specified")?;
    let co = parsed.opts;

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
    if co.recipient.is_some()
        && (co.pubkey_file.is_some() || co.keyfile.is_some() || co.privkey_file.is_some())
    {
        return Err("--recipient cannot be combined with --pubkey, --keyfile, or --privkey".into());
    }
    if co.pubkey_fingerprint.is_some() && co.pubkey_file.is_none() {
        return Err("--pubkey-fingerprint requires --pubkey".into());
    }
    if matches!(command.as_str(), "--decrypt" | "--verify" | "--verify-aead")
        && co.local_user.is_some()
        && (co.privkey_file.is_some() || co.keyfile.is_some())
    {
        return Err("--local-user cannot be combined with --privkey or --keyfile".into());
    }
    if matches!(command.as_str(), "--verify" | "-V" | "--verify-aead")
        && (co.require_signature || co.signature_file.is_some())
    {
        return Err(
            "--require-signature and --signature are decryption options; use verify SIGNATURE DATA for signature verification"
                .into(),
        );
    }
    validate_command_options(&command, &co)?;
    if command == "--decrypt" && co.allow_unsigned && co.require_signature {
        return Err("--allow-unsigned cannot be combined with --require-signature".into());
    }

    match command.as_str() {
        "--encrypt" | "-e" => {
            if co.positional.len() > 1 {
                return Err("encrypt accepts at most one input file".into());
            }
            if co.privkey_file.is_some() {
                return Err("--privkey cannot be used with encrypt, use --pubkey".into());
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
                return Err("decrypt accepts at most one input file".into());
            }
            if co.pubkey_file.is_some() {
                return Err("--pubkey cannot be used with decrypt, use --privkey".into());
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
                if !co.allow_unsigned
                    && input_file.as_deref().is_some_and(|path| {
                        path.ends_with(".signed") || path.ends_with(".signed.asc")
                    })
                {
                    return Err(
                        "unsigned .signed input requires an attached creator signature; use --allow-unsigned for legacy AEAD-only decryption"
                            .into(),
                    );
                }
                if !co.allow_unsigned && keyring_workflow_requested(&co) {
                    return Err(
                        "keyring restore requires a creator signature; unsigned input needs --allow-unsigned for legacy AEAD-only decryption"
                            .into(),
                    );
                }
                if co.signature_file.is_some() {
                    return Err("--signature requires --require-signature during decryption".into());
                }
                if co.verify_key_file.is_some() || co.verify_key_fingerprint.is_some() {
                    return Err(
                        "offline signer options require --require-signature for detached ciphertext"
                            .into(),
                    );
                }
                let output = co
                    .output_file
                    .clone()
                    .or_else(|| input_file.as_deref().and_then(auto_plaintext_name));
                let (src, mut dst) = open_io(input_file.as_deref(), output.as_deref(), false)?;
                let res = do_decrypt(src, &mut dst, &co);
                if res.is_err() {
                    dst.remove_failed_output();
                }
                res?;
                eprintln!("AEAD only; no creator signature checked");
            }
        }
        "--verify" | "-V" => {
            if co.pubkey_file.is_some() {
                return Err(
                    "--pubkey cannot be used with verify; use --privkey, --keyfile, or a passphrase"
                        .into(),
                );
            }
            if co.output_file.is_some() {
                return Err("--output cannot be used with verify (verify writes nothing)".into());
            }
            if co.positional.len() > 2 {
                return Err("verify accepts ATTACHED, SIG DATA, or one legacy AEAD file".into());
            }
            if co.positional.len() == 2 {
                if co.allow_unsigned {
                    return Err(
                        "--allow-unsigned cannot be combined with detached SIGNATURE and DATA verification"
                            .into(),
                    );
                }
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
                return Err("detached verify requires SIGNATURE and DATA paths".into());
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
                let signed_name = co
                    .positional
                    .first()
                    .is_some_and(|path| path.ends_with(".signed") || path.ends_with(".signed.asc"));
                if !co.allow_unsigned && (signed_name || keyring_workflow_requested(&co)) {
                    return Err(
                        "keyring/attached verification requires a creator signature; unsigned input needs --allow-unsigned for legacy AEAD-only verification"
                            .into(),
                    );
                }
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
                return Err("verify --aead accepts at most one file".into());
            }
            if co.output_file.is_some() {
                return Err("verify --aead writes no output".into());
            }
            if co.verify_key_file.is_some() || co.verify_key_fingerprint.is_some() {
                return Err("offline signer options cannot be used with verify --aead".into());
            }
            run_verify(&co)?;
        }
        "--info" => {
            if co.positional.len() > 1 {
                return Err("inspect accepts at most one input file".into());
            }
            let input_file = co.positional.first().cloned();
            run_info(input_file.as_deref())?;
        }
        "--keygen" => {
            if co.positional.len() > 1 {
                return Err("keygen accepts at most one key name".into());
            }
            let key_name = co
                .positional
                .first()
                .cloned()
                .unwrap_or_else(|| "jfcrypt".to_string());
            if co.encryption_mode {
                run_keygen(&key_name, &opts, co.no_passphrase, co.passphrase_fd)?;
            } else {
                identity_cli::run_identity_keygen(
                    &key_name,
                    &opts,
                    co.no_passphrase,
                    co.passphrase_fd,
                )?;
            }
        }
        "--signing-keygen" => {
            if co.positional.len() > 1 {
                return Err("keygen --signing accepts at most one key name".into());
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
                return Err("sign --attached requires exactly one ciphertext path".into());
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
                keyring_cli::selected_private_key(&co)?.ok_or(
                    "sign --attached requires --signing-key, --local-user, or a default-key",
                )?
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
                return Err("sign --detach requires exactly one ciphertext path".into());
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
                    "sign --detach requires --signing-key, --local-user, or a default-key",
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
                return Err("verify --signature requires ATTACHED or SIG DATA".into());
            }
            if co.output_file.is_some() {
                return Err("verify --signature does not create output files".into());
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
        other => {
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
    if let Some(recipient) = &co.recipient {
        let (identity_id, public) = keyring_cli::recipient_public_identity(co, recipient)?;
        let mut ks = public.encryption_key_source()?;
        encrypt(&mut dst, &mut src, &mut ks, Some(opts))?;
        eprintln!(
            "Encrypted to identity {identity_id} with encryption fingerprint {}",
            public.encryption_fingerprint()
        );
        return Ok(());
    }
    if let Some(path) = &co.pubkey_file {
        let data = signing_cli::read_capped_regular_file(path, XWING_PUBLIC_KEY_FILE_CAP)
            .map_err(|e| format!("failed to read public key: {e}"))?;
        let trimmed = trim_ascii(&data);
        if trimmed.first() == Some(&b'{') {
            let public = PublicIdentity::parse(trimmed)?;
            if let Some(pinned) = &co.pubkey_fingerprint {
                public.verify_fingerprint(pinned)?;
                eprintln!(
                    "Identity fingerprint matches pinned value: {}",
                    public.fingerprint()
                );
            }
            let mut ks = public.encryption_key_source()?;
            encrypt(&mut dst, &mut src, &mut ks, Some(opts))?;
            if co.pubkey_fingerprint.is_some() {
                eprintln!(
                    "Encrypted to pinned identity {} with encryption fingerprint {}",
                    public.fingerprint(),
                    public.encryption_fingerprint()
                );
            } else {
                eprintln!(
                    "Encrypted to identity {} with encryption fingerprint {}",
                    public.fingerprint(),
                    public.encryption_fingerprint()
                );
                eprintln!("Verify this identity fingerprint matches the intended recipient.");
            }
            return Ok(());
        }
        let s = std::str::from_utf8(trimmed)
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
/// (identity bundle, optionally passphrase-encrypted; or a legacy X-Wing
/// private key), --keyfile, --local-user for a keyring identity, or an
/// interactive / env / fd passphrase.
fn acquire_decrypt_key(co: &CliOpts) -> Result<KeySource, Box<dyn std::error::Error>> {
    if co.local_user.is_some() {
        return keyring_cli::selected_decryption_key(co)?
            .ok_or_else(|| "--local-user did not select a private identity".into());
    }
    if co.privkey_file.is_none() && co.keyfile.is_none() {
        if let Some(key_source) = keyring_cli::default_decryption_key(co)? {
            return Ok(key_source);
        }
    }
    if let Some(path) = &co.privkey_file {
        #[cfg(unix)]
        warn_if_permissive_privkey(path);
        // The capped reader returns a Zeroizing buffer, so private-key
        // material is wiped on every success and early-error path.
        let data = signing_cli::read_capped_regular_file(path, XWING_PRIVATE_KEY_FILE_CAP)
            .map_err(|e| format!("failed to read private key: {e}"))?;
        let trimmed = trim_ascii(&data);
        if looks_like_private_identity_json(trimmed) {
            let identity = Identity::parse_private_document(trimmed)?;
            return Ok(identity.encryption_key_source()?);
        }
        if trimmed.first() == Some(&b'{') {
            let mut pass = get_passphrase("Enter passphrase for private key: ", co.passphrase_fd)?;
            let mut ks = KeySource::from_passphrase(&pass);
            pass.zeroize();

            let mut dec = Zeroizing::new(Vec::new());
            decrypt(&mut *dec, Cursor::new(&*data), &mut ks)
                .map_err(|e| format!("failed to decrypt private key: {}", e))?;

            if looks_like_identity_json_or_private(&dec) {
                let identity = Identity::parse_private_document(&dec)?;
                return Ok(identity.encryption_key_source()?);
            }
            let pk = keysource_from_priv_bytes(&dec)?;
            return Ok(pk);
        }
        let decoded = Zeroizing::new({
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

fn looks_like_identity_json_or_private(data: &[u8]) -> bool {
    looks_like_private_identity_json(data)
}

/// `verify`: authenticate a file (or stdin) without producing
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
    eprintln!("AEAD only; no creator signature checked");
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

const MAN_PAGE: &str = include_str!("../../jfcrypt.1");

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
