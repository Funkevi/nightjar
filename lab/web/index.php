<?php
// Intentionally vulnerable lab page: the host parameter reaches a shell
// unescaped (OS command injection, CWE-78). Only ever run inside the lab.
$host = $_GET['host'] ?? '127.0.0.1';
header('Content-Type: text/plain');
echo "ping " . $host . "\n";
system("ping -c 1 -W 1 " . $host);
