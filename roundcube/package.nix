{ pkgs }:
pkgs.roundcube.withPlugins (plugins: [
  (pkgs.runCommand "roundcube-mailseal" { } ''
    mkdir -p $out/plugins
    cp -r ${./mailseal} $out/plugins/mailseal
  '')
  (plugins.persistent_login.overrideAttrs (old: {
    buildCommand = old.buildCommand + ''
      chmod u+w $out/plugins/persistent_login{,/persistent_login.php}
      substituteInPlace $out/plugins/persistent_login/persistent_login.php \
        --replace-fail 'mt_rand($min, $max)' 'random_int($min, $max)'
      ${pkgs.patch}/bin/patch --fuzz=0 -d "$out/plugins/persistent_login" -p0 < ${./browser-key.patch}
    '';
  }))
])
