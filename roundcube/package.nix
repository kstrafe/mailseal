{ pkgs }:
pkgs.roundcube.withPlugins (_: [
  (pkgs.runCommand "roundcube-mailseal" { } ''
    mkdir -p $out/plugins
    cp -r ${./mailseal} $out/plugins/mailseal
    cp -r ${./mailseal_password} $out/plugins/mailseal_password
    cp -r ${./mailseal_remember} $out/plugins/mailseal_remember
  '')
])
