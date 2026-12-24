# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_jfcrypt_global_optspecs
    string join \n v/version man completions= h/help
end

function __fish_jfcrypt_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_jfcrypt_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_jfcrypt_using_subcommand
    set -l cmd (__fish_jfcrypt_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -l completions -r -f -a "bash\t''
zsh\t''
fish\t''"
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -s v -l version
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -l man
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "encrypt" -d 'Encrypt a file or STDIN'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "decrypt" -d 'Decrypt a file or STDIN'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "verify" -d 'Verify attached, detached, or legacy AEAD input'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "sign" -d 'Create an attached or detached ML-DSA signature'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "inspect" -d 'Show encrypted-file header metadata as JSON'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "keygen" -d 'Generate an identity (ML-DSA-87 signing + X-Wing encryption keypairs)'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "import-key" -d 'Import a public or private identity bundle into the local keyring'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "export-key" -d 'Export a public or protected private identity bundle'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "list-keys" -d 'List identities and verification trust'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "trust-key" -d 'Explicitly trust an identity for signature verification'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "untrust-key" -d 'Revoke local identity verification trust'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "default-key" -d 'Set the default private identity'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "clear-default-key" -d 'Clear the default identity selection'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "delete-key" -d 'Delete public or private identity material'
complete -c jfcrypt -n "__fish_jfcrypt_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s m -l memory -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s i -l iterations -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s k -l keyfile -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l pubkey -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l pubkey-fingerprint -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l privkey -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l recipient -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l passphrase-fd -l pass-fd -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s o -l output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l signing-key -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s u -l local-user -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l signature-output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l signed-output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s b -s a -l base64 -l armor
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -l signature-armor
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand encrypt" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l privkey -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -s k -l keyfile -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l passphrase-fd -l pass-fd -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l pubkey -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -s u -l local-user -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -s o -l output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l signature -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l verify-key -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l verify-key-fingerprint -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l require-signature
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -l allow-unsigned -d 'Allow legacy AEAD-only operation; no creator signature is checked'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand decrypt" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l privkey -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -s k -l keyfile -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l passphrase-fd -l pass-fd -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l pubkey -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -s u -l local-user -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -s o -l output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l verify-key -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l verify-key-fingerprint -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l require-signature
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l aead
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l signature
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -l allow-unsigned -d 'Allow legacy AEAD-only operation; no creator signature is checked'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand verify" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l signing-key -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -s u -l local-user -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l signature-output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l signed-output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l passphrase-fd -l pass-fd -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l attached
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l detach
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -s b -s a -l base64 -l armor
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -l signature-armor
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand sign" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand inspect" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -s m -l memory -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -s i -l iterations -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -l passphrase-fd -l pass-fd -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -l no-passphrase
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -l signing
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -l keyring
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -l encryption
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand keygen" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand import-key" -s m -l memory -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand import-key" -s i -l iterations -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand import-key" -l passphrase-fd -l pass-fd -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand import-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand import-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand export-key" -s o -l output -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand export-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand export-key" -l secret
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand export-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand list-keys" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand list-keys" -l secret
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand list-keys" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand trust-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand trust-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand untrust-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand untrust-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand default-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand default-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand clear-default-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand clear-default-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand delete-key" -l jfcrypt-home -r
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand delete-key" -l secret
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand delete-key" -s h -l help -d 'Print help'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "encrypt" -d 'Encrypt a file or STDIN'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "decrypt" -d 'Decrypt a file or STDIN'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "verify" -d 'Verify attached, detached, or legacy AEAD input'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "sign" -d 'Create an attached or detached ML-DSA signature'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "inspect" -d 'Show encrypted-file header metadata as JSON'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "keygen" -d 'Generate an identity (ML-DSA-87 signing + X-Wing encryption keypairs)'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "import-key" -d 'Import a public or private identity bundle into the local keyring'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "export-key" -d 'Export a public or protected private identity bundle'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "list-keys" -d 'List identities and verification trust'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "trust-key" -d 'Explicitly trust an identity for signature verification'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "untrust-key" -d 'Revoke local identity verification trust'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "default-key" -d 'Set the default private identity'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "clear-default-key" -d 'Clear the default identity selection'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "delete-key" -d 'Delete public or private identity material'
complete -c jfcrypt -n "__fish_jfcrypt_using_subcommand help; and not __fish_seen_subcommand_from encrypt decrypt verify sign inspect keygen import-key export-key list-keys trust-key untrust-key default-key clear-default-key delete-key help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
