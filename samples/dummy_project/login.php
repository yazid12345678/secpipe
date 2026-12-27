<?php
$user = $_GET['user'];
$res = mysqli_query($conn, "SELECT * FROM users WHERE name='" . $_GET['user'] . "'");
eval($_GET['code']);
echo shell_exec("whoami " . $_GET['x']);
$hash = md5($_POST['password']);
$obj = unserialize($_COOKIE['data']);
