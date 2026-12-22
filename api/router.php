<?php
declare(strict_types=1);

/**
 * روتر سرور داخلی PHP برای توسعه:
 *   php -S 127.0.0.1:8787 api/router.php
 * فقط فایل‌های PHP داخل پوشه api را اجرا می‌کند و دسترسی به storage را می‌بندد.
 */

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$uri = is_string($uri) ? $uri : '/';

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

if (!str_starts_with($uri, '/api/') || str_contains($uri, '..') || str_contains($uri, '/storage')) {
    http_response_code(404);
    echo json_encode(['ok' => false, 'message' => 'مسیر پیدا نشد.'], JSON_UNESCAPED_UNICODE);
    return true;
}

$relative = substr($uri, strlen('/api/'));
$file = __DIR__ . '/' . $relative;

if (is_file($file) && pathinfo($file, PATHINFO_EXTENSION) === 'php') {
    require $file;
    return true;
}

http_response_code(404);
echo json_encode(['ok' => false, 'message' => 'مسیر پیدا نشد.'], JSON_UNESCAPED_UNICODE);
return true;
