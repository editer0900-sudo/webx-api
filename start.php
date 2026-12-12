<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

if (webx_user()) {
    webx_redirect('/#dashboard');
}

if (!webx_rate_limit('oauth_start', 10, 600)) {
    webx_security_log('login_rate_limited', ['bucket' => 'oauth_start']);
    webx_redirect('/?auth=error&reason=rate_limited#login');
}
webx_security_log('login_started');

$state = webx_random(32);
$nonce = webx_random(24);
$_SESSION['webx_oauth_state'] = $state;
$_SESSION['webx_oauth_nonce'] = $nonce;
$_SESSION['webx_oauth_started'] = time();

$params = [
    'client_id' => $config['client_id'],
    'redirect_uri' => $config['redirect_uri'],
    'response_type' => 'code',
    'scope' => 'openid email profile',
    'state' => $state,
    'nonce' => $nonce,
    'prompt' => 'select_account',
    'access_type' => 'online',
];
$url = 'https://accounts.google.com/o/oauth2/v2/auth?'
    . http_build_query($params, '', '&', PHP_QUERY_RFC3986);

webx_redirect($url);
