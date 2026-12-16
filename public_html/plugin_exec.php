<?php
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Auth-Token');
header('Access-Control-Allow-Methods: POST, OPTIONS');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }

$body = json_decode(file_get_contents('php://input') ?: '{}', true) ?: [];
$url = trim((string)($body['url'] ?? ''));
$method = strtoupper(trim((string)($body['method'] ?? 'POST')));
$payload = $body['payload'] ?? ['query' => (string)($body['query'] ?? '')];

if ($url === '' || !preg_match('#^https?://#i', $url)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'URL inválida (use http:// ou https://)']);
    exit;
}

// Block private/loopback SSRF targets
$host = parse_url($url, PHP_URL_HOST);
$ip = $host ? gethostbyname($host) : '';
if (!$ip || preg_match('#^(127\.|10\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)#', $ip)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Host local/privado bloqueado por segurança']);
    exit;
}

$ch = curl_init($url);
$opts = [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 20,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_MAXREDIRS => 3,
    CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'User-Agent: AfricaClaw-PluginRunner/1.0'],
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_SSL_VERIFYHOST => 0,
];
if ($method === 'GET') {
    $opts[CURLOPT_HTTPGET] = true;
} else {
    $opts[CURLOPT_POST] = true;
    $opts[CURLOPT_POSTFIELDS] = json_encode($payload);
}
curl_setopt_array($ch, $opts);
$out = curl_exec($ch);
$code = curl_getinfo($ch, CURLINFO_HTTP_CODE) ?: 502;
$err = curl_error($ch);
curl_close($ch);

echo json_encode([
    'ok' => ($out !== false && $code >= 200 && $code < 400),
    'status' => $code,
    'error' => $err ?: null,
    'data' => $out !== false ? mb_substr($out, 0, 12000) : '',
]);
