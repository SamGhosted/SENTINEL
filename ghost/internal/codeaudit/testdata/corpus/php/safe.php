<?php
$st = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$st->execute([$_GET['id']]);
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
$h = password_hash($_POST['password'], PASSWORD_ARGON2ID);
