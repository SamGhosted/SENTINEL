<?php
$id = $_GET['id'];
$r = mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
echo "Bonjour " . $_GET['name'];
system("ping " . $_GET['host']);
include($_GET['page']);
$o = unserialize($_COOKIE['data']);
header("Location: " . $_GET['next']);
$h = md5($_POST['password']);
