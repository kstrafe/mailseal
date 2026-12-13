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
mkdir /run/dovecot2 /tmp/{keys,vmail}
chown 5000:5000 /tmp/{keys,vmail}
cat >/tmp/dove.conf <<CONF
dovecot_config_version = 2.4.4
dovecot_storage_version = 2.3.21.1
base_dir = /run/dovecot2
state_dir = /tmp/state
default_internal_user = nobody
default_login_user = nobody
default_internal_group = nogroup
log_path = /tmp/log
ssl = no
listen = 127.0.0.1
protocols = imap pop3 lmtp
mail_uid = 5000
mail_gid = 5000
mail_driver = maildir
mail_path = ~/mail
mail_plugin_dir = $TOOLS/modules
mail_plugins {
  quota = yes
}
quota user {
  driver = count
}
sieve_script default {
  type = default
  path = /tmp/test.sieve
}
protocol lmtp {
  mail_plugins {
    sieve = yes
  }
}
protocol imap {
  mail_plugins {
    imap_quota = yes
    imap_sieve = yes
  }
}
service lmtp {
  user = pilotmail
  restart_request_count = 1
  unix_listener /tmp/lmtp {
    mode = 0600
  }
}
passdb browser {
  driver = mailseal
  username_filter = alice@example.test carol@family.test
  use_worker = yes
  result_failure = return
  result_internalfail = return
}
passdb declarative {
  username_filter = !alice@example.test !carol@family.test
  driver = passwd-file
  passwd_file_path = /run/dovecot2/passwd
}
userdb a_prefetch {
  driver = prefetch
}
userdb browser {
  driver = mailseal
  use_worker = yes
  result_internalfail = return
}
userdb declarative {
  driver = passwd-file
  passwd_file_path = /run/dovecot2/passwd
  fields {
    uid = 5000
    gid = 5000
    home = /tmp/vmail/%{user | domain}/%{user | username}
  }
}
CONF
echo 'require ["fileinto", "mailbox"]; if header :is "Subject" "filter" { fileinto :create "Filtered"; }' >/tmp/test.sieve
trap 'tail -n 5 /tmp/pgtest/errors.log /tmp/pgtest/web.log || true; tail -10 /tmp/log' ERR
for name in alice@example.test bob@example.test carol@family.test; do
  echo "$name:{PLAIN}synthetic-test-password::::::"
done >/run/dovecot2/passwd
sed -e "/^passdb browser {/,/^}/d" -e "/^userdb browser {/,/^}/d" -e "/username_filter/d" /tmp/dove.conf >/tmp/plain.conf
dovecot -c /tmp/plain.conf
python3 "$TESTS/dovecot.py"
