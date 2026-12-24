//! Clap command-line definition and conversion into the existing CLI options.
//!
//! The cryptographic and keyring operations deliberately remain in the parent
//! module. This module owns only argument parsing and the public verb grammar.

use clap::parser::ValueSource;
use clap::{value_parser, Arg, ArgAction, ArgGroup, ArgMatches, Command, ValueEnum};
use clap_complete::{
    generate,
    shells::{Bash, Fish, Zsh},
};
use std::io::{self, Write};

use super::{parse_iterations, parse_memory, CliOpts};
use jfcrypt::VERSION;

#[derive(Copy, Clone, Debug, ValueEnum)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
}

pub(crate) enum Meta {
    Man,
    Completions(Shell),
}

pub(crate) struct ParsedCli {
    pub(crate) command: Option<String>,
    pub(crate) opts: CliOpts,
    pub(crate) meta: Option<Meta>,
}

const OPTION_IDS: &[&str] = &[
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
    "signature",
    "jfcrypt-home",
];

fn flag(id: &'static str, long: &'static str) -> Arg {
    Arg::new(id).long(long).action(ArgAction::SetTrue)
}

fn value(id: &'static str, long: &'static str) -> Arg {
    Arg::new(id).long(long).action(ArgAction::Set)
}

fn files(max: usize, required: bool) -> Arg {
    let mut arg = Arg::new("files")
        .action(ArgAction::Append)
        .value_parser(value_parser!(String));
    if required {
        arg = arg.required(true).num_args(1..=max);
    } else {
        arg = arg.num_args(0..=max);
    }
    arg
}

fn base64_arg() -> Arg {
    Arg::new("base64")
        .long("base64")
        .short('b')
        .visible_alias("armor")
        .visible_short_alias('a')
        .action(ArgAction::SetTrue)
}

fn memory_arg() -> Arg {
    value("memory", "memory").short('m')
}

fn iterations_arg() -> Arg {
    value("iterations", "iterations").short('i')
}

fn keyfile_arg() -> Arg {
    value("keyfile", "keyfile").short('k')
}

fn output_arg() -> Arg {
    value("output", "output").short('o')
}

fn local_user_arg() -> Arg {
    value("local-user", "local-user").short('u')
}

fn passphrase_fd_arg() -> Arg {
    value("passphrase-fd", "passphrase-fd")
        .visible_alias("pass-fd")
        .value_parser(value_parser!(i32))
}

fn string_option(matches: &ArgMatches, id: &str) -> Option<String> {
    matches.try_get_one::<String>(id).ok().flatten().cloned()
}

fn fd_option(matches: &ArgMatches, id: &str) -> Option<i32> {
    matches.try_get_one::<i32>(id).ok().flatten().copied()
}

fn flag_option(matches: &ArgMatches, id: &str) -> bool {
    matches
        .try_get_one::<bool>(id)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn positional(matches: &ArgMatches) -> Vec<String> {
    matches
        .try_get_many::<String>("files")
        .ok()
        .flatten()
        .map(|values| values.cloned().collect())
        .unwrap_or_default()
}

fn opts_from_matches(matches: &ArgMatches) -> Result<CliOpts, String> {
    let mut co = CliOpts {
        use_base64: flag_option(matches, "base64"),
        memory: string_option(matches, "memory")
            .map(|value| parse_memory(&value))
            .transpose()?,
        iterations: string_option(matches, "iterations")
            .map(|value| parse_iterations(&value))
            .transpose()?,
        keyfile: string_option(matches, "keyfile"),
        pubkey_file: string_option(matches, "pubkey"),
        pubkey_fingerprint: string_option(matches, "pubkey-fingerprint"),
        privkey_file: string_option(matches, "privkey"),
        recipient: string_option(matches, "recipient"),
        no_passphrase: flag_option(matches, "no-passphrase"),
        encryption_mode: flag_option(matches, "encryption-mode"),
        passphrase_fd: fd_option(matches, "passphrase-fd"),
        output_file: string_option(matches, "output"),
        signing_key_file: string_option(matches, "signing-key"),
        signature_output: string_option(matches, "signature-output"),
        signed_output: string_option(matches, "signed-output"),
        signature_armor: flag_option(matches, "signature-armor"),
        verify_key_file: string_option(matches, "verify-key"),
        verify_key_fingerprint: string_option(matches, "verify-key-fingerprint"),
        require_signature: flag_option(matches, "require-signature"),
        signature_file: string_option(matches, "signature"),
        keyring_home: string_option(matches, "jfcrypt-home"),
        local_user: string_option(matches, "local-user"),
        positional: positional(matches),
        ..Default::default()
    };

    // Keep the existing command-specific validation and diagnostics. Clap
    // records the canonical argument IDs, including when an alias was used.
    for id in matches.ids() {
        if OPTION_IDS.contains(&id.as_str())
            && matches.value_source(id.as_str()) == Some(ValueSource::CommandLine)
        {
            co.provided.push(format!("--{}", id.as_str()));
        }
    }
    Ok(co)
}

fn command_name(name: &str, matches: &ArgMatches) -> String {
    let command = match name {
        "encrypt" => "--encrypt",
        "decrypt" => "--decrypt",
        "verify" => {
            if flag_option(matches, "aead-mode") {
                "--verify-aead"
            } else if flag_option(matches, "signature-mode") {
                "--verify-signature"
            } else {
                "--verify"
            }
        }
        "sign" => {
            if flag_option(matches, "detach-mode") {
                "--detach-sign"
            } else {
                "--sign"
            }
        }
        "inspect" => "--info",
        "keygen" => {
            if flag_option(matches, "keyring-mode") {
                "--keyring-keygen"
            } else if flag_option(matches, "signing-mode") {
                "--signing-keygen"
            } else {
                "--keygen"
            }
        }
        "import-key" => "--import",
        "export-key" => {
            if flag_option(matches, "secret-mode") {
                "--export-secret-key"
            } else {
                "--export"
            }
        }
        "list-keys" => {
            if flag_option(matches, "secret-mode") {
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
            if flag_option(matches, "secret-mode") {
                "--delete-secret-key"
            } else {
                "--delete-key"
            }
        }
        other => unreachable!("clap returned unknown subcommand {other}"),
    };
    command.to_string()
}

pub(crate) fn parse() -> Result<ParsedCli, String> {
    let matches = cli().get_matches();
    let meta = if matches.get_flag("man") {
        Some(Meta::Man)
    } else {
        matches
            .get_one::<Shell>("completions")
            .copied()
            .map(Meta::Completions)
    };

    if let Some((name, subcommand)) = matches.subcommand() {
        let command = command_name(name, subcommand);
        let opts = opts_from_matches(subcommand)?;
        Ok(ParsedCli {
            command: Some(command),
            opts,
            meta,
        })
    } else {
        Ok(ParsedCli {
            command: None,
            opts: CliOpts::default(),
            meta,
        })
    }
}

pub(crate) fn write_completions(shell: Shell) -> io::Result<()> {
    let mut command = cli();
    let mut stdout = io::stdout();
    match shell {
        Shell::Bash => generate(Bash, &mut command, "jfcrypt", &mut stdout),
        Shell::Zsh => generate(Zsh, &mut command, "jfcrypt", &mut stdout),
        Shell::Fish => generate(Fish, &mut command, "jfcrypt", &mut stdout),
    }
    stdout.flush()
}

pub(crate) fn cli() -> Command {
    Command::new("jfcrypt")
        .version(VERSION)
        .about("Streaming authenticated encryption for large files")
        .arg_required_else_help(true)
        .disable_version_flag(true)
        .arg(
            Arg::new("version")
                .short('v')
                .long("version")
                .action(ArgAction::Version),
        )
        .arg(flag("man", "man").conflicts_with("completions"))
        .arg(
            value("completions", "completions")
                .value_parser(value_parser!(Shell))
                .conflicts_with("man"),
        )
        .subcommand(
            Command::new("encrypt")
                .about("Encrypt a file or STDIN")
                .args(vec![
                    base64_arg(),
                    memory_arg(),
                    iterations_arg(),
                    keyfile_arg(),
                    value("pubkey", "pubkey"),
                    value("pubkey-fingerprint", "pubkey-fingerprint"),
                    value("privkey", "privkey"),
                    value("recipient", "recipient"),
                    passphrase_fd_arg(),
                    output_arg(),
                    value("signing-key", "signing-key"),
                    local_user_arg(),
                    value("signature-output", "signature-output"),
                    value("signed-output", "signed-output"),
                    flag("signature-armor", "signature-armor"),
                    value("jfcrypt-home", "jfcrypt-home"),
                ])
                .arg(files(1, false)),
        )
        .subcommand(
            Command::new("decrypt")
                .about("Decrypt a file or STDIN")
                .args(vec![
                    value("privkey", "privkey"),
                    keyfile_arg(),
                    passphrase_fd_arg(),
                    value("pubkey", "pubkey"),
                    local_user_arg(),
                    output_arg(),
                    flag("require-signature", "require-signature"),
                    value("signature", "signature"),
                    value("verify-key", "verify-key"),
                    value("verify-key-fingerprint", "verify-key-fingerprint"),
                    value("jfcrypt-home", "jfcrypt-home"),
                ])
                .arg(files(1, false)),
        )
        .subcommand(
            Command::new("verify")
                .about("Verify attached, detached, or legacy AEAD input")
                .args(vec![
                    value("privkey", "privkey"),
                    keyfile_arg(),
                    passphrase_fd_arg(),
                    value("pubkey", "pubkey"),
                    local_user_arg(),
                    output_arg(),
                    flag("require-signature", "require-signature"),
                    value("verify-key", "verify-key"),
                    value("verify-key-fingerprint", "verify-key-fingerprint"),
                    value("jfcrypt-home", "jfcrypt-home"),
                    flag("aead-mode", "aead"),
                    flag("signature-mode", "signature"),
                ])
                .group(
                    ArgGroup::new("verify-mode")
                        .args(["aead-mode", "signature-mode"])
                        .multiple(false),
                )
                .arg(files(2, false)),
        )
        .subcommand(
            Command::new("sign")
                .about("Create an attached or detached ML-DSA signature")
                .args(vec![
                    flag("attached-mode", "attached"),
                    flag("detach-mode", "detach"),
                    value("signing-key", "signing-key"),
                    local_user_arg(),
                    value("signature-output", "signature-output"),
                    value("signed-output", "signed-output"),
                    base64_arg(),
                    flag("signature-armor", "signature-armor"),
                    passphrase_fd_arg(),
                    value("jfcrypt-home", "jfcrypt-home"),
                ])
                .group(
                    ArgGroup::new("sign-mode")
                        .args(["attached-mode", "detach-mode"])
                        .required(true),
                )
                .arg(files(1, true)),
        )
        .subcommand(
            Command::new("inspect")
                .about("Show encrypted-file header metadata as JSON")
                .arg(files(1, false)),
        )
        .subcommand(
            Command::new("keygen")
                .about("Generate an identity (ML-DSA-87 signing + X-Wing encryption keypairs)")
                .args(vec![
                    memory_arg(),
                    iterations_arg(),
                    flag("no-passphrase", "no-passphrase"),
                    passphrase_fd_arg(),
                    flag("signing-mode", "signing"),
                    flag("keyring-mode", "keyring"),
                    flag("encryption-mode", "encryption"),
                    value("jfcrypt-home", "jfcrypt-home"),
                ])
                .group(
                    ArgGroup::new("keygen-mode")
                        .args(["signing-mode", "keyring-mode", "encryption-mode"])
                        .multiple(false),
                )
                .arg(files(1, false)),
        )
        .subcommand(
            Command::new("import-key")
                .about("Import a public or private identity bundle into the local keyring")
                .args(vec![
                    memory_arg(),
                    iterations_arg(),
                    passphrase_fd_arg(),
                    value("jfcrypt-home", "jfcrypt-home"),
                ])
                .arg(files(1, true)),
        )
        .subcommand(
            Command::new("export-key")
                .about("Export a public or protected private identity bundle")
                .args(vec![
                    output_arg(),
                    value("jfcrypt-home", "jfcrypt-home"),
                    flag("secret-mode", "secret"),
                ])
                .arg(files(1, true)),
        )
        .subcommand(
            Command::new("list-keys")
                .about("List identities and verification trust")
                .args(vec![
                    value("jfcrypt-home", "jfcrypt-home"),
                    flag("secret-mode", "secret"),
                ]),
        )
        .subcommand(
            Command::new("trust-key")
                .about("Explicitly trust an identity for signature verification")
                .arg(value("jfcrypt-home", "jfcrypt-home"))
                .arg(files(1, true)),
        )
        .subcommand(
            Command::new("untrust-key")
                .about("Revoke local identity verification trust")
                .arg(value("jfcrypt-home", "jfcrypt-home"))
                .arg(files(1, true)),
        )
        .subcommand(
            Command::new("default-key")
                .about("Set the default private identity")
                .arg(value("jfcrypt-home", "jfcrypt-home"))
                .arg(files(1, true)),
        )
        .subcommand(
            Command::new("clear-default-key")
                .about("Clear the default identity selection")
                .arg(value("jfcrypt-home", "jfcrypt-home")),
        )
        .subcommand(
            Command::new("delete-key")
                .about("Delete public or private identity material")
                .args(vec![
                    value("jfcrypt-home", "jfcrypt-home"),
                    flag("secret-mode", "secret"),
                ])
                .arg(files(1, true)),
        )
}
