{
  description = "Mailseal mailbox encryption and Roundcube add-ons";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  # Keep Rust updates independent of the Dovecot ABI and Roundcube version.
  inputs.rustPkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, rustPkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      module = import ./nixos/module.nix { inherit rustPkgs; };
      pilotArgs = {
        inherit pkgs;
        rust = rustPkgs.legacyPackages.${system};
        root = "/tmp/vmail";
        state = "/tmp/keys";
        socket = "/tmp/auth.sock";
        # Hold the fixture at a real progress boundary on request.
        wrapSeal = program: pkgs.writeShellScript "test-seal" ''
          if [[ -e /tmp/hold-message ]]; then
            for i in {1..900}; do
              [[ -e /tmp/hold-message ]] || break
              ${pkgs.coreutils}/bin/sleep 0.05
            done
          fi
          if [[ -e /tmp/hold-notice && $(${pkgs.coreutils}/bin/readlink "/proc/self/fd/$1") == *memfd:mailseal* ]]; then
            for i in {1..900}; do
              [[ -e /tmp/hold-notice ]] || break
              ${pkgs.coreutils}/bin/sleep 0.05
            done
          fi
          exec ${program} "$@"
        '';
        accounts = pkgs.lib.genAttrs [ "alice@example.test" "carol@family.test" "quiet@example.test" ] (user: {
          quota = if user == "alice@example.test" then "512K" else "3G";
          enroll = true;
          recoveryNotice = user != "quiet@example.test";
        });
      };
      # Changing the account set should only regenerate settings and wrappers.
      pilot = let
        configured = import ./dovecot/package.nix pilotArgs;
        empty = import ./dovecot/package.nix (pilotArgs // { accounts = {}; });
      in assert configured.binaries.drvPath == empty.binaries.drvPath;
         assert configured.settings.drvPath != empty.settings.drvPath;
         configured;
      standalone = import ./dovecot/package.nix {
        inherit pkgs;
        rust = rustPkgs.legacyPackages.${system};
        accounts = {};
        root = "";
        state = "";
        socket = "";
      };
      tools = pkgs.linkFarm "mailserver-test-tools" {
        inherit (standalone) exporter;
        passwordSupervisor = ./nixos/change-password.sh;
        kick = pkgs.writeShellScript "test-doveadm" ''
          exec "${pilot.dovecot}/bin/doveadm" -c /tmp/dove.conf "$@"
        '';
        inherit (pilot) worker reference binaries dovecot settings;
        modules = pkgs.symlinkJoin {
          name = "test-plugins";
          paths = [
            "${pilot.binaries}/modules"
            "${pilot.dovecot}/lib/dovecot/modules"
            "${pilot.dovecot.dovecot_pigeonhole}/lib/dovecot/modules"
          ];
        };
        roundcube = import ./roundcube/package.nix { inherit pkgs; };
        php = pkgs.php85.withExtensions ({ enabled, all }: [ all.pspell ] ++ enabled);
        postgres = pkgs.postgresql_15;
        fail2ban = pkgs.fail2ban;
      };
      path = pkgs.lib.makeBinPath (with pkgs; [
        bash coreutils diffutils gnugrep gnused util-linux iproute2 dnsmasq dnsutils python3 openssl
      ]);
      test = mkTest "test";
      browsers = pkgs.playwright-driver.selectBrowsers {
        withChromium = false;
        withWebkit = false;
        withFirefox = false;
        withFfmpeg = false;
      };
      mkTest = mode: pkgs.writeShellScriptBin "test-mailserver" ''
        set -eu
        if [[ $UID == 0 ]]; then
          echo 'Run as an unprivileged user with subordinate UID and GID mappings.' >&2
          exit 1
        fi
        # Map the caller to root only inside the namespace. newuidmap and
        # newgidmap must come from the host before we clear the environment.
        exec ${pkgs.util-linux}/bin/unshare --map-auto --map-root-user \
          --mount --propagation private --net --uts --pid --fork --kill-child --mount-proc \
          ${pkgs.coreutils}/bin/env -i PATH=${path} HOME=/tmp LC_ALL=C \
          MAILSEAL_MODE=${mode} \
          ${pkgs.lib.optionalString (mode == "browser") ''
            BROWSER_FONTS=${pkgs.dejavu_fonts}/share/fonts PLAYWRIGHT_BROWSERS_PATH=${browsers} \
            NODE=${pkgs.nodejs}/bin/node PLAYWRIGHT=${pkgs.playwright-driver} \
          ''}TOOLS=${tools} TESTS=${./tests} BROWSER_KEY=${./roundcube/browser-key.php} \
          SCHEMA=${./roundcube/schema.sql} UPGRADE=${./roundcube/upgrade-browser-key.sh} \
          ${pkgs.bash}/bin/bash ${./tests}/run.sh
      '';
    in {
      nixosModules.default = module;
      packages.${system} = {
        inherit test;
        default = test;
        release = import ./release.nix { inherit pkgs; };
        mailseal-export = standalone.exporter;
        scale = mkTest "scale";
        stress = mkTest "stress";
        browser = mkTest "browser";
        vm = import ./vm.nix { inherit pkgs pilot module; };
      };
      apps.${system} = {
        scale = {
          type = "app";
          meta.description = "Migrate and verify a synthetic 2 GiB Maildir in a private 5 GiB tmpfs";
          program = "${mkTest "scale"}/bin/test-mailserver";
        };
        stress = {
          type = "app";
          meta.description = "Exercise migration interruption and storage failures on a larger mailbox";
          program = "${mkTest "stress"}/bin/test-mailserver";
        };
        browser = {
          type = "app";
          meta.description = "Run Roundcube login and progress tests with Chromium over HTTPS";
          program = "${mkTest "browser"}/bin/test-mailserver";
        };
        test = {
          type = "app";
          meta.description = "Run the isolated Dovecot and Roundcube integration suite";
          program = "${test}/bin/test-mailserver";
        };
      };
    };
}
