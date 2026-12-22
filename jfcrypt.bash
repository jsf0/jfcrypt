# bash completion for jfcrypt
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
