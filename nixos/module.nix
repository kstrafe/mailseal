{ rustPkgs }:
{ config, lib, pkgs, ... }:
let
  inherit (lib) mkIf mkOption types;
  cfg = config.services.mailseal;
  dc = config.services.dovecot2;
  rc = config.services.roundcube;
  users = builtins.attrNames cfg.accounts;
  web = cfg.roundcube;
  socket = "/run/mailseal.sock";
  pilot = import ../dovecot/package.nix {
    inherit pkgs socket;
    inherit (cfg) accounts root;
    state = cfg.stateDir;
    passwd = cfg.passwdFile;
    dovecot = dc.package;
    rust = rustPkgs.legacyPackages.${pkgs.stdenv.hostPlatform.system};
  };
  # Dovecot locates auth modules through its compiled-in path.
  auth = pkgs.runCommand "mailseal-auth-modules" {} ''
    mkdir "$out"
    cp -a ${dc.package}/lib/dovecot/modules/auth/. "$out/"
    chmod u+w "$out"
    ln -s ${pilot.binaries}/lib/libauthdb_mailseal.so "$out/"
  '';
  guard = pkgs.runCommand "mailseal-guard" {} ''
    mkdir -p $out/lib/dovecot
    ln -s ${pilot.binaries}/modules $out/lib/dovecot/modules
  '';
  checkEnrollment = pkgs.writeShellScript "mailseal-check-enrollment"
    (builtins.readFile ./check-enrollment.sh);
  checkArgs = if cfg.enable then [ cfg.root cfg.stateDir ] ++ users else [ "" "" ];
  worker = action: {
    serviceConfig = {
      User = cfg.user;
      Group = cfg.group;
      ExecStart = "${pilot.worker}/bin/mail-pilot ${action}";
      StandardInput = "socket";
      StandardOutput = "journal";
      UMask = "0077";
      LimitCORE = 0;
      NoNewPrivileges = true;
      PrivateDevices = true;
      PrivateTmp = true;
      ProtectHome = true;
      ProtectSystem = "strict";
      ReadWritePaths = lib.optionals (action == "serve") [ cfg.root cfg.stateDir "/run/mailseal" ];
      RestrictAddressFamilies = [ "AF_UNIX" ];
      CapabilityBoundingSet = "";
      RestrictSUIDSGID = true;
      LockPersonality = true;
    };
  };
  pathType = types.strMatching "/[a-zA-Z0-9_+.-]+(/[a-zA-Z0-9_+.-]+)*";
  nameType = types.strMatching "[a-zA-Z_][a-zA-Z0-9_-]*";
in {
  options.services.mailseal = {
    enable = lib.mkEnableOption "Mailseal for a virtual-user Dovecot 2.4 Maildir server";
    root = mkOption { type = pathType; default = "/var/vmail"; description = "Existing mail root containing DOMAIN/USER/mail."; };
    stateDir = mkOption { type = pathType; default = "/var/lib/mailseal"; description = "Dedicated private directory for wrapped keys and locks."; };
    passwdFile = mkOption { type = pathType; default = "/run/dovecot2/passwd"; description = "Runtime passwd file containing ADDRESS:{SCHEME}hash entries."; };
    user = mkOption { type = nameType; default = "vmail"; description = "Unix mail owner."; };
    group = mkOption { type = nameType; default = "vmail"; description = "Unix mail group."; };
    accounts = mkOption {
      default = {};
      description = "Lowercase addresses routed through Mailseal. Keep migrated accounts listed.";
      type = types.attrsOf (types.submodule {
        options = {
          enroll = lib.mkEnableOption "first-login migration for this mailbox";
          recoveryNotice = mkOption { type = types.bool; default = true; description = "Insert one encrypted recovery email at cutover."; };
          quota = mkOption { type = types.nullOr (types.strMatching "[0-9]+[KMGT]?"); default = null; description = "Optional storage limit for the Dovecot user quota."; };
        };
      });
    };
    roundcube = {
      enable = lib.mkEnableOption "Roundcube progress and browser-bound sessions on an HTTPS webmail host";
      passwordChange = lib.mkEnableOption "local password changes for sealed accounts in Roundcube";
      rememberSeconds = mkOption { type = types.ints.unsigned; default = 0; description = "Remembered login lifetime in seconds. Zero disables remembered logins."; };
    };
  };

  config = lib.mkMerge [
    {
      system.preSwitchChecks.mailseal = ''
        ${checkEnrollment} ${lib.escapeShellArgs checkArgs}
      '';
    }
    (mkIf cfg.enable {
      assertions = [
        { assertion = dc.enable && lib.versions.majorMinor dc.package.version == "2.4";
          message = "Mailseal requires services.dovecot2 on Dovecot 2.4."; }
        { assertion = cfg.user != "root" && cfg.group != "root" && cfg.root != cfg.stateDir
            && lib.all (path: lib.all (part: part != "." && part != "..") (lib.splitString "/" path))
              [ cfg.root cfg.stateDir cfg.passwdFile ];
          message = "Mailseal requires a dedicated non-root mail identity and distinct, absolute storage paths."; }
        { assertion = lib.all (user: builtins.match "[a-z0-9_+-][a-z0-9_.+-]*@[a-z0-9][a-z0-9.-]*" user != null) users;
          message = "Mailseal requires lowercase, literal mailbox addresses."; }
        { assertion = dc.settings.mail_plugin_dir == "/run/current-system/sw/lib/dovecot/modules";
          message = "Mailseal needs the NixOS system plugin directory to load its storage guard."; }
      ];
      environment.etc."mailseal/paths".text = "${cfg.root}\n${cfg.stateDir}\n";
      environment.systemPackages = [ guard pilot.worker pilot.exporter ];
      systemd.tmpfiles.rules = [
        "d ${cfg.stateDir} 0700 ${cfg.user} ${cfg.group} -"
        "d /run/mailseal 0700 ${cfg.user} ${cfg.group} -"
      ];
      systemd.sockets.mailseal = {
        wantedBy = [ "sockets.target" ];
        socketConfig = { ListenStream = socket; SocketMode = "0600"; Accept = true; MaxConnections = 16; };
      };
      systemd.services."mailseal@" = worker "serve";
      systemd.services.dovecot = {
        after = [ "mailseal.socket" ];
        requires = [ "mailseal.socket" ];
        restartTriggers = [ pilot.worker auth ];
        serviceConfig.BindReadOnlyPaths = [ "${auth}:${dc.package}/lib/dovecot/modules/auth" ];
      };
      services.dovecot2.settings = {
        auth_cache_size = 0;
        mail_uid = cfg.user;
        mail_gid = cfg.group;
        mail_driver = "maildir";
        mail_path = "~/mail";
        mail_plugins.mailseal_guard = true;
        "service lmtp".restart_request_count = 1;
        "passdb 00_mailseal" = mkIf (users != []) {
          driver = "mailseal";
          username_filter = lib.concatStringsSep " " users;
          use_worker = true;
          result_failure = "return";
          result_internalfail = "return";
        };
        "userdb 00_mailseal_prefetch" = mkIf (users != []) { driver = "prefetch"; };
        "userdb 01_mailseal" = mkIf (users != []) {
          driver = "mailseal";
          use_worker = true;
          result_internalfail = "return";
        };
      };
    })
    (mkIf (cfg.enable && web.enable && web.passwordChange) {
      systemd.sockets.mailseal-password = {
        wantedBy = [ "sockets.target" ];
        socketConfig = {
          ListenStream = "/run/mailseal-password.sock";
          SocketMode = "0660";
          SocketGroup = rc.database.username;
          Accept = true;
          MaxConnections = 4;
        };
      };
      systemd.services."mailseal-password@" = {
        path = [ pkgs.util-linux ];
        serviceConfig = {
          ExecStart = "${pkgs.bash}/bin/bash ${./change-password.sh} ${cfg.user} ${cfg.group} ${dc.package}/bin/doveadm ${pilot.worker}/bin/mail-pilot";
          StandardInput = "socket";
          StandardOutput = "journal";
          UMask = "0077";
          LimitCORE = 0;
          RuntimeMaxSec = "25s";
          MemorySwapMax = 0;
          NoNewPrivileges = true;
          PrivateDevices = true;
          PrivateTmp = true;
          ProtectHome = true;
          ProtectSystem = "strict";
          ReadWritePaths = [ cfg.stateDir "/run/mailseal" ];
          RestrictAddressFamilies = [ "AF_UNIX" ];
          RestrictSUIDSGID = true;
          LockPersonality = true;
        };
      };
      systemd.services.phpfpm-roundcube = {
        requires = [ "mailseal-password.socket" ];
        after = [ "mailseal-password.socket" ];
      };
      services.roundcube.plugins = lib.mkAfter [ "mailseal_password" ];
      services.roundcube.extraConfig = ''
        $config['mailseal_password_host'] = ${builtins.toJSON rc.hostName};
      '';
    })
    (mkIf (cfg.enable && web.enable) {
      assertions = [
        { assertion = rc.enable && rc.database.host == "localhost" && !(lib.elem "persistent_login" rc.plugins);
          message = "Enable Roundcube with local PostgreSQL and remove persistent_login before enabling Mailseal."; }
      ];
      systemd.sockets.mailseal-watch = {
        wantedBy = [ "sockets.target" ];
        socketConfig = {
          ListenStream = "/run/mailseal-watch.sock";
          SocketMode = "0660";
          SocketGroup = rc.database.username;
          Accept = true;
          MaxConnections = 8;
        };
      };
      systemd.services."mailseal-watch@" = worker "watch";
      services.roundcube = {
        package = import ../roundcube/package.nix { inherit pkgs; };
        plugins = lib.mkBefore [ "mailseal_remember" "mailseal" ];
        extraConfig = lib.mkAfter ''
          $config['log_logins'] = true;
          $config['mailseal_remember_seconds'] = ${toString web.rememberSeconds};
          require_once '${../roundcube/browser-key.php}';
          RoundcubeBrowserKey::configure($config);
        '';
      };
      systemd.services.roundcube-setup.postStart = ''
        psql -X --set=ON_ERROR_STOP=1 --dbname=${lib.escapeShellArg rc.database.dbname} -f ${../roundcube/schema.sql}
      '';
      systemd.services.phpfpm-roundcube.requires = [ "roundcube-setup.service" "mailseal-watch.socket" ];
      systemd.services.phpfpm-roundcube.after = [ "mailseal-watch.socket" ];
    })
  ];
}
