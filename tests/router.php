<?php
if (parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH) !== "/") {
    return false;
}
// Keep the composed Nix package path when PHP resolves the index.php symlink.
$_SERVER['SCRIPT_FILENAME'] = getenv('TOOLS') . '/roundcube/public_html/index.php';
$_SERVER['SCRIPT_NAME'] = '/index.php';
require $_SERVER['SCRIPT_FILENAME'];
