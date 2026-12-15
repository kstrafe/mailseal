# Connected stream on fd 0. Only the mail UID processes credentials.
# Do not let doveadm inherit the client connection or run a client command.
set -eu
ulimit -c 0
mail_user=$1 mail_group=$2 doveadm=$3
shift 3
name=$(setpriv --reuid="$mail_user" --regid="$mail_group" --clear-groups "$@" password)
# The worker has already replied to unsuccessful requests.
[[ -n "$name" ]] || exit 0
[[ "$name" =~ ^[a-z0-9_+][a-z0-9_.+-]*@[a-z0-9][a-z0-9.-]*$ ]] || exit 1
if "$doveadm" kick "$name" </dev/null >/dev/null; then
  printf 'ok\n' >&0
else
  # The credential was committed. Never advise retrying with the old one.
  printf 'changed-kick-failed\n' >&0
  echo "Mailseal changed the password but could not disconnect sessions" >&2
  exit 1
fi
