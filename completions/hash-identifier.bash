# bash completion for hash-identifier
_hash_identifier() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}
    COMPREPLY=()
    if [[ $prev == -f || $prev == --f ]]; then
        compopt -o filenames 2>/dev/null
        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
    elif [[ $cur == -* ]]; then
        mapfile -t COMPREPLY < <(compgen -W '-f --json --summary --explain --no-color --version --help' -- "$cur")
    fi
}
complete -F _hash_identifier hash-identifier
