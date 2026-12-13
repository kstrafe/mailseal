<?php
if (!isset($status['stage'])) {
    exit;
}
$stage = $status['stage'];
$done = max(0, (int) ($status['done'] ?? 0));
$total = max(0, (int) ($status['total'] ?? 0));
$running = in_array($stage, ['preparing', 'encrypting', 'switching'], true);
$title = match ($stage) {
    'preparing' => 'Preparing your mailbox',
    'encrypting' => 'Encrypting your mailbox',
    'switching' => 'Checking your new mailbox',
    'complete' => 'Your mailbox is ready',
    default => 'Encryption paused',
};
?>
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<?php if ($running): ?><meta http-equiv="refresh" content="4"><?php endif ?>
<title><?= $title ?> · Webmail</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#eff4f6;color:#18394a;font:16px/1.55 system-ui,sans-serif}
main{margin:10vh auto;width:min(570px,94%);background:white;border:1px solid #dae4eb;border-radius:16px;padding:clamp(20px,5vw,40px)}
small{font-weight:700;color:#007062;letter-spacing:1.2px;text-transform:uppercase}
h1{font-size:clamp(24px,5vw,32px);line-height:1.2;letter-spacing:-.8px}
section{background:#e8f6f4;border-radius:12px;padding:20px;margin:24px 0}
progress{width:100%;height:16px;accent-color:#00766c;display:block;margin-top:10px}
a{display:inline-block;padding:11px 18px;border-radius:8px;color:white;background:#006679;text-decoration:none;font-weight:600}
details{padding-top:16px;border-top:1px solid #dae4eb}summary{cursor:pointer;color:#005c76}
</style>
<main>
<small>Webmail · Mailbox security</small>
<h1><?= $title ?></h1>
<?php if ($running): ?>
<p>You can close this page. Encryption will continue on the server.</p>
<section>
<?php if ($stage === 'encrypting' && $total > 0): ?>
<strong><?= number_format($done) ?> of <?= number_format($total) ?> messages verified</strong>
<progress aria-label="Messages verified" max="<?= $total ?>" value="<?= $done ?>"></progress>
<?php else: ?>
<?= $stage === 'preparing' ? 'Counting messages and checking available space.' : 'Finishing the switch to encrypted storage.' ?>
<progress aria-label="Working"></progress>
<?php endif ?>
</section>
<p>Please wait before signing in again. This page checks progress automatically. Incoming mail will wait for delivery.</p>
<?php elseif ($stage === 'complete'): ?>
<p>Sign in with your usual password.</p>
<?php if (($status['recovery_notice'] ?? false) === true): ?>
<p>Open the message from Mailbox Security and save your recovery key outside this mailbox.</p>
<section>If you forget your password, you’ll need that key to read your encrypted mail. A password reset alone cannot restore access.</section>
<?php else: ?>
<section>No recovery email was issued. Ask your mail administrator about setting up a recovery key before you lose access. A password reset alone cannot restore your mail.</section>
<?php endif ?>
<p><a href="./">Return to sign in</a></p>
<?php else: ?>
<p>We couldn’t confirm that your mailbox is ready. Please contact your mail administrator before trying to sign in again.</p>
<?php endif ?>
<details><summary>What does encryption protect?</summary>
<p>Encryption protects stored messages and attachments if a server drive is stolen or retired without being wiped. Older backups and the temporary original copy may still be readable. A compromised running server or an unlocked device can still expose your mail.</p></details>
</main>
</html>
