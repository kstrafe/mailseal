# Mailserver add-ons

This repository develops mailbox encryption and webmail credential protection
against upstream Dovecot and Roundcube. It contains no production configuration.
The initial compatibility reference comes from the stravps-2 integration
through NixOS commit `7bd8548`.

- `dovecot/` holds the Lua authentication adapter, Python key and migration
  worker and a small C helper using Dovecot's own encrypted streams.
- `roundcube/` holds the browser-key helper, persistent_login patch and
  one-time database upgrade. The patch applies to the plugin only.

These experimental components are for local testing. Do not run the upgrade
script on an existing database. It clears remembered logins and sessions.
