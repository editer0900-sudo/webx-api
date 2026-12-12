<?php
declare(strict_types=1);

if (!defined('WEBX_AUTH')) {
    define('WEBX_AUTH', true);
}

$configPath = __DIR__ . '/config.php';
if (!is_file($configPath)) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Google sign-in is not configured on this host.';
    exit;
}

$config = require $configPath;
if (
    !is_array($config)
    || empty($config['client_id'])
    || empty($config['client_secret'])
    || empty($config['redirect_uri'])
) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Google sign-in configuration is incomplete.';
    exit;
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.gc_maxlifetime', '86400');
    session_name('webx_session');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function webx_json(array $payload, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function webx_redirect(string $location, int $status = 302): void
{
    header('Location: ' . $location, true, $status);
    exit;
}

function webx_random(int $bytes = 32): string
{
    return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
}

function webx_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    return is_string($ip) ? substr($ip, 0, 64) : '';
}

function webx_fingerprint(string $value): string
{
    if ($value === '') {
        return '';
    }
    return substr(hash('sha256', 'webx-auth-log:' . $value), 0, 16);
}

function webx_security_log(string $event, array $fields = []): void
{
    try {
        $file = __DIR__ . '/security.log';
        if (is_link($file)) {
            return;
        }
        if (is_file($file) && (int) filesize($file) > 524288) {
            @rename($file, __DIR__ . '/security.log.1');
        }
        $clean = [];
        foreach ($fields as $key => $value) {
            if (!is_string($key) || preg_match('/token|secret|password|authorization|cookie|code/i', $key)) {
                continue;
            }
            $clean[$key] = is_bool($value) ? $value : substr((string) $value, 0, 120);
        }
        $record = $clean;
        $record['event'] = substr($event, 0, 60);
        $record['at'] = gmdate('c');
        $record['ip'] = webx_client_ip();
        $record['ua'] = webx_fingerprint((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''));
        $line = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($line)) {
            return;
        }
        $handle = @fopen($file, 'ab');
        if (is_resource($handle)) {
            if (@flock($handle, LOCK_EX)) {
                @fwrite($handle, $line . "\n");
                @flock($handle, LOCK_UN);
            } else {
                // Some Android/container filesystems do not support flock.
                @fwrite($handle, $line . "\n");
            }
            @fclose($handle);
            @chmod($file, 0600);
        }
    } catch (Throwable $error) {
        // Auditing must never block authentication.
    }
}

function webx_rate_limit(string $bucket, int $max, int $windowSeconds): bool
{
    $key = 'webx_rate_' . preg_replace('/[^a-z0-9_]/', '', strtolower($bucket));
    $now = time();
    $attempts = $_SESSION[$key] ?? [];
    if (!is_array($attempts)) {
        $attempts = [];
    }
    $attempts = array_values(array_filter(
        $attempts,
        static fn ($timestamp) => is_int($timestamp) && $now - $timestamp < $windowSeconds
    ));
    if (count($attempts) >= $max) {
        $_SESSION[$key] = $attempts;
        return false;
    }
    $attempts[] = $now;
    $_SESSION[$key] = $attempts;
    return true;
}

function webx_b64url_decode(string $value): string
{
    $remainder = strlen($value) % 4;
    if ($remainder) {
        $value .= str_repeat('=', 4 - $remainder);
    }
    $decoded = base64_decode(strtr($value, '-_', '+/'), true);
    return $decoded === false ? '' : $decoded;
}

function webx_stream_post(string $url, string $body, array $headers): array
{
    $context = stream_context_create([
        'http' => [
            'method' => 'POST',
            'header' => implode("\r\n", $headers),
            'content' => $body,
            'timeout' => 20,
            'ignore_errors' => true,
            'follow_location' => 0,
        ],
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true,
        ],
    ]);
    $raw = @file_get_contents($url, false, $context);
    $responseHeaders = function_exists('http_get_last_response_headers')
        ? http_get_last_response_headers()
        : ($http_response_header ?? []);
    $status = 0;
    if (is_array($responseHeaders) && isset($responseHeaders[0]) && preg_match('/\s(\d{3})\s/', $responseHeaders[0], $match)) {
        $status = (int) $match[1];
    }
    return [
        'status' => $status,
        'body' => is_string($raw) ? $raw : '',
        'error' => $raw === false ? 'request failed' : '',
    ];
}

function webx_http_post(string $url, string $body, array $headers = []): array
{
    $headers = array_merge(['Content-Type: application/x-www-form-urlencoded'], $headers);
    if (function_exists('curl_init')) {
        $handle = curl_init($url);
        curl_setopt_array($handle, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 20,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $raw = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);
        if (is_string($raw) && $status > 0) {
            return ['status' => $status, 'body' => $raw, 'error' => ''];
        }
    }
    return webx_stream_post($url, $body, $headers);
}

function webx_stream_get(string $url): array
{
    $context = stream_context_create([
        'http' => [
            'method' => 'GET',
            'timeout' => 20,
            'ignore_errors' => true,
            'follow_location' => 0,
        ],
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true,
        ],
    ]);
    $raw = @file_get_contents($url, false, $context);
    $responseHeaders = function_exists('http_get_last_response_headers')
        ? http_get_last_response_headers()
        : ($http_response_header ?? []);
    $status = 0;
    if (is_array($responseHeaders) && isset($responseHeaders[0]) && preg_match('/\s(\d{3})\s/', $responseHeaders[0], $match)) {
        $status = (int) $match[1];
    }
    return [
        'status' => $status,
        'body' => is_string($raw) ? $raw : '',
    ];
}

function webx_http_get_json(string $url): array
{
    if (function_exists('curl_init')) {
        $handle = curl_init($url);
        curl_setopt_array($handle, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 20,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $raw = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);
        if (is_string($raw) && $status > 0) {
            $data = json_decode($raw, true);
            return ['status' => $status, 'data' => is_array($data) ? $data : null];
        }
    }
    $response = webx_stream_get($url);
    $data = json_decode($response['body'], true);
    return ['status' => $response['status'], 'data' => is_array($data) ? $data : null];
}

function webx_user(): ?array
{
    $user = $_SESSION['webx_user'] ?? null;
    return is_array($user) ? $user : null;
}
