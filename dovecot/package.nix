{ pkgs, rust ? pkgs, dovecot ? pkgs.dovecot.override { withLua = true; }, accounts, root, state, socket, passwd ? "/run/dovecot2/passwd", wrapSeal ? (program: program) }:
let
  python = pkgs.python3.withPackages (p: [ p.cryptography ]);
  seal = pkgs.runCommandCC "maildir-seal" { } ''
    $CC -std=gnu11 -O2 -Wall -I${dovecot}/include/dovecot -DHAVE_CONFIG_H \
      ${./seal.c} -L${dovecot}/lib/dovecot -ldovecot -o $out
  '';
  binaries = pkgs.runCommandCC "mailseal" {
    nativeBuildInputs = [ rust.rustc rust.cargo rust.rustPlatform.cargoSetupHook pkgs.pkg-config ];
    buildInputs = [ pkgs.openssl ];
    MAILSEAL_PASSWD = passwd;
    MAILSEAL_SOCKET = socket;
    cargoDeps = rust.rustPlatform.importCargoLock { lockFile = ../Cargo.lock; };
  } ''
    mkdir -p source/dovecot source/roundcube/mailseal_password
    cp ${../roundcube/mailseal_password/blocked.txt} source/roundcube/mailseal_password/blocked.txt
    cp ${../Cargo.toml} source/Cargo.toml
    cp ${../Cargo.lock} source/Cargo.lock
    cp -r ${./worker} source/dovecot/worker
    cp -r ${./notice} source/dovecot/notice
    cp -r ${./auth} source/dovecot/auth
    cd source
    cargoSetupPostUnpackHook
    cargo test --offline --locked --workspace -j 4
    cargo build --offline --locked --release --workspace -j 4
    mkdir -p $out/bin $out/lib
    $CC -O2 -shared -fPIC -Wall -Werror -DHAVE_CONFIG_H -I${dovecot}/include/dovecot \
      dovecot/auth/module.c target/release/libmailseal_auth.a -ldl -lpthread -lm \
      -o $out/lib/libauthdb_mailseal.so
    mkdir -p $out/modules
    $CC -O2 -shared -fPIC -Wall -Werror -DHAVE_CONFIG_H -I${dovecot}/include/dovecot \
      -DMAILSEAL_STATE=${pkgs.lib.escapeShellArg (builtins.toJSON state)} \
      dovecot/auth/guard.c -o $out/modules/lib01_mailseal_guard_plugin.so
    cp target/release/mailseal-{notice,worker} $out/bin/
  '';
  settings = pkgs.writeText "mail-pilot.json" (builtins.toJSON {
    inherit root state socket accounts;
    runtime = "/run/mailseal";
    seal = toString (wrapSeal seal);
    notice = "${binaries}/bin/mailseal-notice";
    date = "${pkgs.coreutils}/bin/date";
  });
  lua = pkgs.replaceVars ./auth.lua {
    unix = "${pkgs.lua5_3.pkgs.luasocket}/lib/lua/5.3/socket/unix.so";
    inherit socket;
    users = pkgs.lib.concatMapStrings (u: ''["${u}"]=true,'') (builtins.attrNames accounts);
  };
  reference = pkgs.writeShellScriptBin "mail-pilot" ''
    exec ${python}/bin/python3 -I ${./pilot.py} ${settings} "$@"
  '';
  exporter = pkgs.writeShellScriptBin "mailseal-export" ''
    exec ${binaries}/bin/mailseal-worker --offline-export ${seal} "$@"
  '';
  worker = pkgs.writeShellScriptBin "mail-pilot" ''
    exec ${binaries}/bin/mailseal-worker ${settings} "$@"
  '';
in { inherit exporter dovecot worker reference lua seal python binaries settings; }
