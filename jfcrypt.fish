# fish completion for jfcrypt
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
