{ pkgs, pilot, tools }:
let
  auth = pkgs.runCommand "test-auth-modules" {} ''
    mkdir "$out"
    cp -a ${pilot.dovecot}/lib/dovecot/modules/auth/. "$out/"
    chmod u+w "$out"
    ln -s ${pilot.binaries}/lib/libauthdb_mailseal.so "$out/"
  '';
  conf = pkgs.writeText "test-dovecot.conf" (builtins.replaceStrings
    [ "@tools@" "/tmp/log" "ssl = no" ]
    [ "${tools}" "/var/log/mailseal.log" ''
      ssl = required
      ssl_server_cert_file = /run/test.crt
      ssl_server_key_file = /run/test.key
    '' ]
    (builtins.readFile ./tests/dovecot.conf));
in pkgs.testers.runNixOSTest {
  name = "mailseal-vm";
  nodes.mail = { ... }: {
    virtualisation.memorySize = 1536;
    networking.hosts."127.0.0.1" = [ "mail.example.test" ];
    users.groups.pilotmail.gid = 5000;
    users.users.pilotmail = { uid = 5000; isSystemUser = true; group = "pilotmail"; };
    users.users.trapmail = { isSystemUser = true; group = "nogroup"; };
    environment.systemPackages = [ pkgs.python3 pilot.dovecot pilot.dovecot.dovecot_pigeonhole ];
    services.postfix = {
      enable = true;
      settings.main = {
        myhostname = "mail.example.test";
        mydestination = [ "localhost" "mail.example.test" ];
        inet_interfaces = "loopback-only";
      };
      virtual = "alice@example.test trapmail@localhost";
    };
    services.fail2ban = {
      enable = true;
      jails.dovecot.settings = {
        backend = "polling";
        logpath = "/var/log/mailseal.log";
        maxretry = 1;
        ignoreself = false;
      };
    };
    systemd.tmpfiles.rules = [
      "d /tmp/keys 0700 pilotmail pilotmail -"
      "d /tmp/vmail 0700 pilotmail pilotmail -"
      "d /run/mailseal 0700 pilotmail pilotmail -"
      "f /var/log/mailseal.log 0600 root root -"
    ];
    systemd.sockets.mailseal = {
      wantedBy = [ "sockets.target" ];
      socketConfig = { ListenStream = "/tmp/auth.sock"; SocketMode = "0600"; Accept = true; };
    };
    systemd.services."mailseal@".serviceConfig = {
      User = "pilotmail";
      Group = "pilotmail";
      ExecStart = "${pilot.worker}/bin/mail-pilot serve";
      StandardInput = "socket";
      StandardOutput = "journal";
    };
    systemd.services.test-dovecot = {
      wantedBy = [ "multi-user.target" ];
      after = [ "mailseal.socket" ];
      requires = [ "mailseal.socket" ];
      preStart = ''
        mkdir -p /run/dovecot2
        echo 'alice@example.test:{PLAIN}synthetic-test-password::::::' >/run/dovecot2/passwd
        echo 'keep;' >/tmp/test.sieve
        if ! test -s /run/test.crt; then
          ${pkgs.openssl}/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
            -nodes -days 1 -subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test \
            -keyout /run/test.key -out /run/test.crt
        fi
      '';
      serviceConfig = {
        ExecStart = "${pilot.dovecot}/bin/dovecot -F -c ${conf}";
        BindReadOnlyPaths = [ "${auth}:${pilot.dovecot}/lib/dovecot/modules/auth" ];
      };
    };
  };
  testScript = ''
    from datetime import timedelta
    limit = timedelta(seconds=15)
    mail.wait_for_unit("multi-user.target")
    mail.wait_for_unit("test-dovecot.service")
    mail.wait_for_unit("postfix.service")
    mail.wait_for_unit("fail2ban.service")
    mail.wait_for_open_port(993, timeout=limit)
    mail.succeed("ip addr add 192.0.2.5/32 dev lo", "ip addr add 192.0.2.6/32 dev lo")
    mail.wait_until_succeeds("fail2ban-client status dovecot", timeout=limit)
    mail.succeed("echo canary | sendmail alice@example.test")
    mail.wait_until_succeeds("grep -q canary /var/spool/mail/trapmail/new/*", timeout=limit)
    mail.succeed("sha256sum /var/spool/mail/trapmail/new/* >/tmp/checksum")
    probe = "python3 ${./tests/vm.py} "
    mail.succeed(probe + "enroll")
    mail.wait_until_succeeds("fail2ban-client get dovecot banip | grep -F 192.0.2.5", timeout=limit)
    mail.fail("fail2ban-client get dovecot banip | grep -F 192.0.2.6")
    mail.succeed("systemctl stop test-dovecot",
                 "cd /tmp && tar --exclude=mail.plain -cf /root/mail.tar keys vmail && mv keys keys.old && mv vmail vmail.old",
                 "tar xf /root/mail.tar -C /tmp", "test ! -e /tmp/vmail/example.test/alice/mail.plain",
                 "systemctl start test-dovecot")
    mail.wait_for_open_port(993, timeout=limit)
    mail.succeed(probe + "restore")
    mail.wait_until_succeeds("postqueue -p | grep -q 'Mail queue is empty'", timeout=limit)
    mail.succeed("sha256sum /var/spool/mail/trapmail/new/* | diff /tmp/checksum -")
  '';
}
