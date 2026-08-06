<?php
// Exec hop: receive the POSTed headline and shell out to the fetch script.
$headline = $_POST['headline'];
$out = shell_exec("./getnews.sh " . escapeshellarg($headline));
echo $out;
