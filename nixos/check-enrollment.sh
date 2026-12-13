# Check existing paths as well as proposed paths before a NixOS switch.
# The old deployment marker contains two paths, never executable code.
set -euo pipefail
root=$1 state=$2
shift 2
shopt -s nullglob

check_address() {
    local address=$1 candidate
    shift
    for candidate in "$@"; do
        if [[ $candidate == "$address" ]]; then
            return 0
        fi
    done
    echo "Mailseal would strand an enrolled mailbox ($address). Keep the account and its storage configured." >&2
    exit 1
}

check_paths() {
    local mail=$1 keys=$2 record dir home domain
    shift 2
    for record in "$keys"/*.json; do
        record=${record##*/}
        check_address "${record%.json}" "$@"
    done
    for dir in "$mail"/*/*/sealed "$mail"/*/*/mail.plain; do
        home=${dir%/*}
        domain=${home%/*}
        check_address "${home##*/}@${domain##*/}" "$@"
    done
}

if [[ -f /etc/mailseal/paths ]]; then
    mapfile -t previous </etc/mailseal/paths
    [[ ${#previous[@]} == 2 && ${previous[0]} == /* && ${previous[1]} == /* ]]
    if [[ ${previous[0]} != "$root" || ${previous[1]} != "$state" ]]; then
        # A new location must not hide an enrolled tree at the old paths.
        check_paths "${previous[0]}" "${previous[1]}"
    fi
fi
if [[ -n $root && -n $state ]]; then
    check_paths "$root" "$state" "$@"
fi
