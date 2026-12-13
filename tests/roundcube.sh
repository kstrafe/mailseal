#!/usr/bin/env bash
set -euo pipefail
[[ $UID == 5001 && -n ${TESTS:-} ]]
export PATH="$TOOLS/postgres/bin:$PATH" HOME=/tmp/pgtest
cd "$HOME"
export PGHOST="$HOME" PGDATABASE=postgres PGUSER=pgtest STATE_DIRECTORY="$HOME"
initdb -D db -A trust --no-locale >/dev/null
pg_ctl -D db -l log -o "-k $PGHOST -c listen_addresses=''" start
trap 'pg_ctl -D db -m fast stop >/dev/null' EXIT
psql -Xq -v ON_ERROR_STOP=1 -f "$TOOLS/roundcube/SQL/postgres.initial.sql"
psql -Xq -v ON_ERROR_STOP=1 -f "$SCHEMA"
printf 'legacy-key' > des_key
psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
  INSERT INTO session(sess_id, ip, vars) VALUES ('old', '127.0.0.1', 'legacy');
  INSERT INTO users(user_id, username) VALUES (2, 'old@example.test');
  INSERT INTO persistent_login_tokens(token,expires,user_id,user_name,user_pass,host)
    VALUES ('old', now(), 2, 'old', 'legacy', 'mail.example.test');
SQL
db=postgres bash -eu "$UPGRADE"
test "$(psql -XAtc 'SELECT count(*) FROM session')" = 0
test "$(psql -XAtc 'SELECT count(*) FROM persistent_login_tokens')" = 0
test "$(cat des_key)" != legacy-key
cp des_key original
psql -Xq -c "INSERT INTO session(sess_id, ip, vars) VALUES ('new', '127.0.0.1', 'new')"
db=postgres bash -eu "$UPGRADE"
cmp original des_key
test "$(psql -XAtc 'SELECT count(*) FROM session')" = 1
echo 'PASS one-time key rotation and invalidation of old credentials'
export TEST_ROUNDCUBE_PACKAGE="$TOOLS/roundcube" TEST_ROUNDCUBE_CONFIG="$TESTS/config.php"
export TEST_ROUNDCUBE_DSN="pgsql:host=$PGHOST;dbname=postgres"
REDIRECT_STATUS=200 REQUEST_METHOD=GET SCRIPT_FILENAME="$TESTS/roundcube.php" \
    "$TOOLS/php/bin/php-cgi" -d display_errors=1 > result || { cat result; exit 1; }
cat result
grep -q '^PASS: .*replay rejection' result
# Serve the real login route on isolated loopback. PostgreSQL and the PHP
# process are reaped with the test PID namespace, even on assertion failure.
trap - EXIT
psql -Xq -v ON_ERROR_STOP=1 -c "ALTER SEQUENCE users_seq RESTART WITH 10"
ln -s "$TOOLS/roundcube/config/defaults.inc.php" defaults.inc.php
ln -s "$TESTS/web-config.php" config.inc.php
export ROUNDCUBE_CONFIG_DIR="$HOME"
"$TOOLS/php/bin/php" -d session.save_path="$HOME" -S 127.0.0.1:8080 \
    -t "$TOOLS/roundcube/public_html" "$TESTS/router.php" >web.log 2>&1 &
