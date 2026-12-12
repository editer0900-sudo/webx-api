<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$user = webx_user();
if ($user) {
    webx_security_log('logout', [
        'user' => webx_fingerprint((string) ($user['sub'] ?? '')),
        'email' => webx_fingerprint((string) ($user['email'] ?? '')),
    ]);
}

$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 42000,
        'path' => $params['path'] ?? '/',
        'domain' => $params['domain'] ?? '',
        'secure' => (bool) ($params['secure'] ?? false),
        'httponly' => (bool) ($params['httponly'] ?? true),
        'samesite' => $params['samesite'] ?? 'Lax',
    ]);
}
session_destroy();
webx_redirect('/?auth=signed_out#login');
