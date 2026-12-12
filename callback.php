<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

function webx_fail(string $reason): void
{
    $limited = !webx_rate_limit('oauth_fail', 8, 600);
    webx_security_log('login_failure', [
        'reason' => $reason,
        'rate_limited' => $limited,
    ]);
    unset(
        $_SESSION['webx_oauth_state'],
        $_SESSION['webx_oauth_nonce'],
        $_SESSION['webx_oauth_started']
    );
    if ($limited) {
        $reason = 'rate_limited';
    }
    webx_redirect('/?auth=error&reason=' . rawurlencode($reason) . '#login');
}

if (isset($_GET['error'])) {
    $reason = preg_replace('/[^a-z_]/', '', (string) $_GET['error']);
    webx_fail($reason !== '' ? $reason : 'access_denied');
}

$state = isset($_GET['state']) ? (string) $_GET['state'] : '';
$code = isset($_GET['code']) ? (string) $_GET['code'] : '';
$expectedState = isset($_SESSION['webx_oauth_state']) ? (string) $_SESSION['webx_oauth_state'] : '';
$expectedNonce = isset($_SESSION['webx_oauth_nonce']) ? (string) $_SESSION['webx_oauth_nonce'] : '';
$started = isset($_SESSION['webx_oauth_started']) ? (int) $_SESSION['webx_oauth_started'] : 0;

if (
    $expectedState === ''
    || $state === ''
    || !hash_equals($expectedState, $state)
    || $code === ''
) {
    webx_fail('invalid_state');
}
if ($started > 0 && time() - $started > 900) {
    webx_fail('expired');
}

$body = http_build_query([
    'code' => $code,
    'client_id' => $config['client_id'],
    'client_secret' => $config['client_secret'],
    'redirect_uri' => $config['redirect_uri'],
    'grant_type' => 'authorization_code',
], '', '&', PHP_QUERY_RFC3986);

$tokenResponse = webx_http_post('https://oauth2.googleapis.com/token', $body);
if ($tokenResponse['status'] !== 200 || $tokenResponse['body'] === '') {
    webx_fail('token_exchange');
}

$tokens = json_decode($tokenResponse['body'], true);
if (!is_array($tokens) || empty($tokens['id_token'])) {
    webx_fail('missing_id_token');
}

$idToken = (string) $tokens['id_token'];
$parts = explode('.', $idToken);
if (count($parts) !== 3) {
    webx_fail('invalid_id_token');
}

$payload = json_decode(webx_b64url_decode($parts[1]), true);
if (!is_array($payload)) {
    webx_fail('invalid_id_token');
}

$issuer = (string) ($payload['iss'] ?? '');
if (!in_array($issuer, ['accounts.google.com', 'https://accounts.google.com'], true)) {
    webx_fail('invalid_issuer');
}
if (($payload['aud'] ?? '') !== $config['client_id']) {
    webx_fail('invalid_audience');
}
if (isset($payload['azp']) && $payload['azp'] !== $config['client_id']) {
    webx_fail('invalid_authorized_party');
}
if ($expectedNonce === '' || !hash_equals($expectedNonce, (string) ($payload['nonce'] ?? ''))) {
    webx_fail('invalid_nonce');
}
if (!isset($payload['exp']) || (int) $payload['exp'] < time() - 60) {
    webx_fail('expired_token');
}
$emailVerified = $payload['email_verified'] ?? false;
if ($emailVerified !== true && $emailVerified !== 'true') {
    webx_fail('email_not_verified');
}
if (empty($payload['sub']) || empty($payload['email'])) {
    webx_fail('missing_profile');
}

$verification = webx_http_get_json(
    'https://oauth2.googleapis.com/tokeninfo?id_token=' . rawurlencode($idToken)
);
if ($verification['status'] !== 200 || !is_array($verification['data'])) {
    webx_fail('token_verification');
}
$verified = $verification['data'];
if (
    ($verified['aud'] ?? '') !== $config['client_id']
    || ($verified['sub'] ?? '') !== (string) $payload['sub']
) {
    webx_fail('token_verification');
}

session_regenerate_id(true);
$_SESSION['webx_user'] = [
    'sub' => (string) $payload['sub'],
    'email' => (string) $payload['email'],
    'email_verified' => true,
    'name' => (string) ($payload['name'] ?? ''),
    'picture' => (string) ($payload['picture'] ?? ''),
];
unset(
    $_SESSION['webx_oauth_state'],
    $_SESSION['webx_oauth_nonce'],
    $_SESSION['webx_oauth_started'],
    $_SESSION['webx_rate_oauth_fail']
);
webx_security_log('login_success', [
    'user' => webx_fingerprint((string) $payload['sub']),
    'email' => webx_fingerprint((string) $payload['email']),
    'method' => 'google',
]);

webx_redirect('/#dashboard');
