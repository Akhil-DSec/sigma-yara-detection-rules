<?php
// Benign web page - synthetic lab sample.
// Simple contact form handler. No dynamic code execution, no shell commands.

$page = isset($_GET['page']) ? $_GET['page'] : 'home';
$allowed = ['home', 'about', 'contact'];
if (!in_array($page, $allowed, true)) {
    $page = 'home';
}

$name = isset($_POST['name']) ? trim($_POST['name']) : '';
$email = isset($_POST['email']) ? trim($_POST['email']) : '';

echo "<html><body>";
echo "<h1>" . htmlspecialchars(ucfirst($page)) . "</h1>";
if ($name !== '' && $email !== '') {
    echo "<p>Thanks, " . htmlspecialchars($name) . ". We will reply to " . htmlspecialchars($email) . ".</p>";
}
echo "</body></html>";
?>
