#!/usr/bin/env bash
set -euo pipefail
[[ $UID == 0 && -n ${TESTS:-} ]]
# The auth loader uses a compiled-in module path. Overlay that directory
# inside the private mount namespace only. Never write to the Nix store.
auth="$TOOLS/dovecot/lib/dovecot/modules/auth"
mkdir /tmp/auth-modules
cp -a "$auth/." /tmp/auth-modules/
ln -s "$TOOLS/binaries/lib/libauthdb_mailseal.so" /tmp/auth-modules/
mount --bind /tmp/auth-modules "$auth"
install -d -m700 -o5000 -g5000 /run/mailseal
mkdir /run/dovecot2
install -d -m700 -o5000 -g5000 /tmp/{keys,vmail}
mount -t tmpfs -o size=128m,uid=5000,gid=5000,mode=0700 tmpfs /tmp/vmail
sed "s|@tools@|$TOOLS|g" "$TESTS/dovecot.conf" >/tmp/dove.conf
echo 'require ["fileinto", "mailbox"]; if header :is "Subject" "filter" { fileinto :create "Filtered"; }' >/tmp/test.sieve
trap 'tail -n 5 /tmp/pgtest/errors.log /tmp/pgtest/web.log || true; tail -10 /tmp/log' ERR
for name in alice@example.test bob@example.test carol@family.test quiet@example.test; do
  echo "$name:{PLAIN}synthetic-test-password::::::"
done >/run/dovecot2/passwd
sed -e "/^passdb browser {/,/^}/d" -e "/^userdb browser {/,/^}/d" -e "/username_filter/d" /tmp/dove.conf >/tmp/plain.conf
dovecot -c /tmp/plain.conf
python3 "$TESTS/dovecot.py"
