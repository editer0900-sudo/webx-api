<?php
declare(strict_types=1);

// Copy this file to auth/config.php on the server and fill in the values.
// Never commit the real config.php, and never put the client secret in the
// frontend. The real file is blocked by .htaccess and by the guard below.
if (!defined('WEBX_AUTH')) {
    http_response_code(404);
    exit;
}

return [
    'client_id' => 'YOUR_CLIENT_ID.apps.googleusercontent.com',
    'client_secret' => 'YOUR_CLIENT_SECRET',
    'redirect_uri' => 'https://webxtestai.xo.je/oauth-callback.php',
];
