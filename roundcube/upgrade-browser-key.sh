# Run once as the Roundcube database owner before the new PHP pool starts.
# Replace the old disk-only key as well as purging its encrypted credentials.
marker=$(psql -XAt --set=ON_ERROR_STOP=1 --dbname="$db" \
  -c "SELECT value FROM system WHERE name = 'browser-key-v1'")
if [ "$marker" != 1 ]; then
  key=$(mktemp "$STATE_DIRECTORY/des_key.XXXXXX")
  head -c 18 /dev/urandom | base64 | tr -d '\n' > "$key"
  test "$(wc -c < "$key")" -eq 24
  mv -f "$key" "$STATE_DIRECTORY/des_key"
  psql -X --set=ON_ERROR_STOP=1 --dbname="$db" <<'SQL'
    BEGIN;
    TRUNCATE TABLE session, persistent_login_tokens;
    INSERT INTO system (name, value) VALUES ('browser-key-v1', '1');
    COMMIT;
SQL
fi
