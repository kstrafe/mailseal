{ pkgs, rustc ? pkgs.rustc, accounts, root, state, socket }:
let
  dovecot = pkgs.dovecot.override { withLua = true; };
  python = pkgs.python3.withPackages (p: [ p.cryptography ]);
  seal = pkgs.runCommandCC "maildir-seal" { } ''
    $CC -std=gnu11 -O2 -Wall -I${dovecot}/include/dovecot -DHAVE_CONFIG_H \
      ${./seal.c} -L${dovecot}/lib/dovecot -ldovecot -o $out
  '';
  # No third-party Rust dependencies. Build and test the formatter offline.
  notice = pkgs.runCommandCC "mailseal-notice" { nativeBuildInputs = [ rustc ]; } ''
    rustc --edition 2024 --test ${./notice}/src/main.rs -o tests
    ./tests
    rustc --edition 2024 -O ${./notice}/src/main.rs -o $out
  '';
  settings = pkgs.writeText "mail-pilot.json" (builtins.toJSON {
    inherit root state socket accounts;
    seal = toString seal;
    notice = toString notice;
  });
  lua = pkgs.replaceVars ./auth.lua {
    unix = "${pkgs.lua5_3.pkgs.luasocket}/lib/lua/5.3/socket/unix.so";
    inherit socket;
    users = pkgs.lib.concatMapStrings (u: ''["${u}"]=true,'') (builtins.attrNames accounts);
  };
  worker = pkgs.writeShellScriptBin "mail-pilot" ''
    exec ${python}/bin/python3 -I ${./pilot.py} ${settings} "$@"
  '';
in { inherit dovecot worker lua seal python; }
