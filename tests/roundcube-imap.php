<?php
// Exercise the real Roundcube IMAP client against the test Dovecot.
require getenv('TOOLS') . '/roundcube/program/lib/Roundcube/bootstrap.php';
$imap = new rcube_imap_generic();
$ok = $imap->connect('mail.example.test', 'carol@family.test', 'synthetic-test-password',
    ['auth_type' => 'PLAIN', 'port' => 143, 'timeout' => 10]);
if ($argv[1] === 'enroll') {
    if ($ok) {
        throw new RuntimeException('The first login bypassed enrollment');
    }
    // The caller independently checks that this login published a key.
    exit(0);
}
if (!$ok || !$imap->select('INBOX') || $imap->countMessages('INBOX') !== 2) {
    throw new RuntimeException('Could not open the migrated test inbox');
}
$notices = $imap->search('INBOX', 'FROM "postmaster@family.test" SUBJECT "save your recovery key"');
if ($notices->count() !== 1) {
    throw new RuntimeException('Expected a single notice from the second domain');
}
$imap->closeConnection();
echo "PASS Roundcube IMAP enrollment and domain-specific notice\n";
