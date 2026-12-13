#!/usr/bin/env bash
set -euo pipefail
# Namespace init. Exiting PID 1 tears down all children even on a test failure.
[[ $$ == 1 && $UID == 0 && -n ${TOOLS:-} ]] || exit 1
for dir in /tmp /run /etc; do
    mount -t tmpfs -o "mode=0755,nosuid,nodev" tmpfs "$dir"
done
chmod 1777 /tmp
cd /tmp
cat >/etc/passwd <<'PASSWD'
root:x:0:0::/tmp:/bin/false
pilotmail:x:5000:5000::/tmp/vmail:/bin/false
pgtest:x:5001:5001::/tmp/pgtest:/bin/false
browser:x:5002:5002::/tmp:/bin/false
nobody:x:65534:65534::/tmp:/bin/false
PASSWD
cat >/etc/group <<'GROUP'
root:x:0:
pilotmail:x:5000:
pgtest:x:5001:
nogroup:x:65534:
GROUP
printf 'passwd: files\ngroup: files\nhosts: files dns\n' >/etc/nsswitch.conf
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' >/etc/resolv.conf
echo '127.0.0.1 localhost' >/etc/hosts
ip link set lo up
[[ $(ip -o link show | wc -l) == 1 ]]
[[ -z $(ip route show default) ]]
dnsmasq --conf-file=/dev/null --no-hosts --no-resolv --no-poll --local=/#/ \
    --listen-address=127.0.0.1 --bind-interfaces --user=nobody --group=nogroup \
    --host-record=mail.example.test,127.0.0.1 --mx-host=example.test,mail.example.test,10
[[ $(dig +short MX example.test) == '10 mail.example.test.' ]]
[[ $(dig +short A mail.example.test) == 127.0.0.1 ]]
dig +noall +comments A unknown.invalid | grep 'status: NXDOMAIN' >/dev/null
echo 'PASS loopback only, local MX and A records, unknown names rejected'

mkdir -p /run/current-system/sw/lib/dovecot
ln -s "$TOOLS/modules" /run/current-system/sw/lib/dovecot/modules
export PATH="$TOOLS/dovecot/bin:$PATH"
mkdir -m 700 /tmp/pgtest
chown 5001:5001 /tmp/pgtest
setpriv --reuid=5001 --regid=5001 --clear-groups bash "$TESTS/roundcube.sh"
bash "$TESTS/dovecot.sh"
