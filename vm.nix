{ pkgs, pilot, module }:
pkgs.testers.runNixOSTest {
  name = "mailseal-vm";
  nodes.mail = { ... }: {
    imports = [ module ];
    virtualisation.memorySize = 1536;
    networking.hosts."127.0.0.1" = [ "mail.example.test" ];
    users.groups.virtualMail.gid = 5000;
    users.users.virtualMail = { uid = 5000; isSystemUser = true; group = "virtualMail"; };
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
      "d /var/vmail 0700 virtualMail virtualMail -"
      "f /var/log/mailseal.log 0600 root root -"
    ];
    services.roundcube = {
      enable = true;
      hostName = "mail.example.test";
      extraConfig = "$config['imap_host'] = 'ssl://mail.example.test:993';";
    };
    services.nginx.virtualHosts."mail.example.test" = {
      enableACME = false;
      sslCertificate = "/run/test.crt";
      sslCertificateKey = "/run/test.key";
    };
    systemd.services.nginx.after = [ "dovecot.service" ];
    services.mailseal = {
      roundcube = { enable = true; passwordChange = true; rememberSeconds = 3600; };
      enable = true;
      user = "virtualMail";
      group = "virtualMail";
      accounts."alice@example.test" = { enroll = true; quota = "512K"; };
      accounts."bob@example.test" = {};
    };
    services.dovecot2 = {
      enable = true;
      package = pilot.dovecot;
      createMailUser = false;
      settings = {
        dovecot_config_version = "2.4.4";
        dovecot_storage_version = "2.3.21.1";
        log_path = "/var/log/mailseal.log";
        ssl = "required";
        ssl_server_cert_file = "/run/test.crt";
        ssl_server_key_file = "/run/test.key";
        listen = "127.0.0.1";
        protocols = { imap = true; pop3 = true; lmtp = true; };
        mail_plugins.quota = true;
        "quota user" = { driver = "count"; storage_grace = 0; };
        "sieve_script default" = { type = "default"; path = "/run/test.sieve"; };
        "protocol lmtp".mail_plugins.sieve = true;
        "protocol imap".mail_plugins = { imap_quota = true; imap_sieve = true; };
        "service lmtp" = {
          user = "virtualMail";
          "unix_listener /run/lmtp".mode = "0600";
        };
      };
    };
    systemd.services.dovecot = {
      preStart = ''
        mkdir -p /run/dovecot2
        echo 'alice@example.test:{PLAIN}synthetic-test-password::::::' >/run/dovecot2/passwd
        echo 'bob@example.test:{PLAIN}synthetic-test-password::::::' >>/run/dovecot2/passwd
        echo 'keep;' >/run/test.sieve
        if ! test -s /run/test.crt; then
          ${pkgs.openssl}/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
            -nodes -days 1 -subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test \
            -keyout /run/test.key -out /run/test.crt
          chgrp nginx /run/test.key
          chmod 0640 /run/test.key
        fi
      '';
    };
  };
  testScript = ''
    from datetime import timedelta
    limit = timedelta(seconds=15)
    mail.wait_for_unit("multi-user.target")
    mail.wait_for_unit("dovecot.service")
    mail.wait_for_unit("nginx.service", timeout=limit)
    mail.wait_for_unit("phpfpm-roundcube.service", timeout=limit)
    mail.succeed("curl -fsS --cacert /run/test.crt https://mail.example.test/ | grep -q _mailseal_remember")
    mail.succeed("runuser -u roundcube -- psql -d roundcube -c 'SELECT count(*) FROM persistent_login_tokens'")
    mail.wait_for_unit("postfix.service")
    mail.wait_for_unit("fail2ban.service")
    mail.wait_for_open_port(993, timeout=limit)
    mail.succeed("ip addr add 192.0.2.5/32 dev lo", "ip addr add 192.0.2.6/32 dev lo", "ip addr add 192.0.2.7/32 dev lo")
    mail.wait_until_succeeds("fail2ban-client status dovecot", timeout=limit)
    mail.succeed("echo canary | sendmail alice@example.test")
    mail.wait_until_succeeds("grep -q canary /var/spool/mail/trapmail/new/*", timeout=limit)
    mail.succeed("sha256sum /var/spool/mail/trapmail/new/* >/tmp/checksum")
    probe = "python3 ${./tests/vm.py} "
    try:
        mail.succeed(probe + "enroll")
    except Exception:
        print(mail.succeed("tail -30 /var/log/mailseal.log"))
        raise
    mail.wait_until_succeeds("fail2ban-client get dovecot banip | grep -F 192.0.2.5", timeout=limit)
    mail.succeed("runuser -u roundcube -- " + probe + "progress")
    guard = "bash ${./nixos/check-enrollment.sh} "
    mail.succeed(guard + "/var/vmail /var/lib/mailseal alice@example.test")
    mail.fail(guard + "/var/vmail /var/lib/mailseal bob@example.test")
    mail.fail(guard + "/var/vmail /var/lib/other alice@example.test")
    mail.fail(guard + '"" ""')
    mail.fail("runuser -u trapmail -- test -w /run/mailseal-watch.sock")
    mail.fail("runuser -u roundcube -- test -w /run/mailseal.sock")
    mail.fail("fail2ban-client get dovecot banip | grep -F 192.0.2.6")
    mail.succeed("systemctl stop dovecot",
                 "cd /var && tar --exclude=mail.plain -cf /root/mail.tar lib/mailseal vmail && mv lib/mailseal lib/mailseal.old && mv vmail vmail.old",
                 "tar xf /root/mail.tar -C /var", "test ! -e /var/vmail/example.test/alice/mail.plain",
                 "systemctl start dovecot")
    mail.wait_for_open_port(993, timeout=limit)
    mail.succeed(probe + "restore")
    mail.fail("runuser -u trapmail -- test -w /run/mailseal-password.sock")
    mail.succeed(probe + "password")
    mail.succeed("systemctl restart dovecot")
    mail.wait_for_open_port(993, timeout=limit)
    mail.succeed(probe + "after-change")
    mail.wait_until_succeeds("postqueue -p | grep -q 'Mail queue is empty'", timeout=limit)
    mail.succeed("sha256sum /var/spool/mail/trapmail/new/* | diff /tmp/checksum -")
  '';
}
