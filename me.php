<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$user = webx_user();
webx_json([
    'authenticated' => $user !== null,
    'user' => $user,
]);
