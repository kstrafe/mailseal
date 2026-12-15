{ pkgs }:
let
  # Ship only the sources needed to rebuild the plugins and offline tests.
  # Select source types explicitly to keep build outputs and credentials out.
  fs = pkgs.lib.fileset;
  sources = fs.toSource {
    root = ./.;
    fileset = fs.unions [
      ./Cargo.lock ./Cargo.toml ./README.md ./flake.lock ./flake.nix ./vm.nix ./release.nix
      ./dovecot/auth.lua ./dovecot/pilot.py ./dovecot/package.nix ./dovecot/seal.c
      (fs.fileFilter (file: file.name == "Cargo.toml" || file.hasExt "rs" || file.hasExt "c") ./dovecot/auth)
      ./dovecot/worker/Cargo.toml ./dovecot/notice/Cargo.toml ./dovecot/notice/body.txt
      (fs.fileFilter (file: file.hasExt "rs") ./dovecot/worker/src)
      (fs.fileFilter (file: file.hasExt "rs") ./dovecot/notice/src)
      ./nixos/module.nix ./nixos/check-enrollment.sh ./nixos/change-password.sh ./nixos/README.md
      ./roundcube/README.md ./roundcube/package.nix ./roundcube/browser-key.php
      ./roundcube/schema.sql ./roundcube/upgrade-browser-key.sh
      ./roundcube/mailseal/mailseal.php ./roundcube/mailseal/progress.php
      ./roundcube/mailseal_remember/mailseal_remember.php ./roundcube/mailseal_password
      (fs.fileFilter (file: builtins.any file.hasExt [ "php" "py" "sh" "conf" "cjs" ]) ./tests)
    ];
  };
  version = (builtins.fromTOML (builtins.readFile ./dovecot/worker/Cargo.toml)).package.version;
in pkgs.runCommand "mailseal-${version}-archives" {} ''
  set -euo pipefail
  mkdir "$out"
  sourceDir=mailseal-${version}-source
  webDir=mailseal-${version}-roundcube
  cp -r ${sources} "$sourceDir"
  mkdir -p "$webDir/plugins"
  cp -r "$sourceDir"/roundcube/{mailseal,mailseal_remember,mailseal_password} "$webDir/plugins/"
  cp "$sourceDir"/roundcube/{README.md,browser-key.php,schema.sql} "$webDir/"
  for file in "$webDir"/*.php "$webDir"/plugins/*/*.php; do
    ${pkgs.php85}/bin/php -n -l "$file"
  done
  for dir in "$sourceDir" "$webDir"; do
    tar --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner \
      --mode='u+rwX,go+rX,go-w' -cf - "$dir" | gzip -n > "$out/$dir.tar.gz"
  done
  cd "$out"
  sha256sum *.tar.gz > SHA256SUMS
''
