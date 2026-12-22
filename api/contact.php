<?php
declare(strict_types=1);

/**
 * دریافت پیام فرم تماس و ذخیره امن آن در SQLite.
 * نیازمندی‌ها: PHP 8.1 یا بالاتر با افزونه‌های pdo_sqlite و mbstring.
 * این فایل فقط با درخواست POST و بدنه JSON کار می‌کند.
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store, max-age=0');

/** پاسخ JSON را برمی‌گرداند و اجرا را پایان می‌دهد. */
function respond(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/** ورودی رشته‌ای را از تگ‌ها و کاراکترهای کنترلی پاک می‌کند و طول آن را محدود می‌سازد. */
function clean_text(mixed $value, int $maxLength): string
{
    if (!is_string($value)) {
        return '';
    }
    $value = strip_tags($value);
    $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $value) ?? '';
    $value = preg_replace('/[ \t]+/u', ' ', $value) ?? '';
    $value = trim($value);
    return mb_substr($value, 0, $maxLength);
}

/** ارقام فارسی و عربی و فاصله‌ها را برای بررسی شماره تلفن یکدست می‌کند. */
function normalize_phone(string $value): string
{
    $value = strtr($value, [
        '۰' => '0', '۱' => '1', '۲' => '2', '۳' => '3', '۴' => '4',
        '۵' => '5', '۶' => '6', '۷' => '7', '۸' => '8', '۹' => '9',
        '٠' => '0', '١' => '1', '٢' => '2', '٣' => '3', '٤' => '4',
        '٥' => '5', '٦' => '6', '٧' => '7', '٨' => '8', '٩' => '9',
    ]);
    $value = preg_replace('/[\s\-()]/u', '', $value) ?? '';
    $value = preg_replace('/^(?:\+98|0098)/', '0', $value) ?? $value;
    return $value;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(405, ['ok' => false, 'message' => 'فقط درخواست POST پذیرفته می‌شود.']);
}

$contentType = $_SERVER['CONTENT_TYPE'] ?? '';
if (stripos($contentType, 'application/json') !== 0) {
    respond(415, ['ok' => false, 'message' => 'نوع محتوای درخواست باید JSON باشد.']);
}

$rawBody = file_get_contents('php://input', false, null, 0, 20000);
if ($rawBody === false || strlen($rawBody) > 16384) {
    respond(413, ['ok' => false, 'message' => 'حجم درخواست بیش از حد مجاز است.']);
}

$data = json_decode($rawBody, true);
if (!is_array($data)) {
    respond(400, ['ok' => false, 'message' => 'ساختار درخواست معتبر نیست.']);
}

// فیلد مخفی ضدربات: اگر پر شده باشد، درخواست ربات است و بی‌صدا نادیده گرفته می‌شود.
$honeypot = is_string($data['website'] ?? null) ? trim($data['website']) : '';
if ($honeypot !== '') {
    respond(200, ['ok' => true, 'message' => 'پیام شما با موفقیت ثبت شد.']);
}

$name = clean_text($data['name'] ?? '', 80);
$phone = normalize_phone(clean_text($data['phone'] ?? '', 32));
$subject = clean_text($data['subject'] ?? '', 80);
$message = clean_text($data['message'] ?? '', 2000);

$allowedSubjects = [
    'مشاوره خرید',
    'ثبت سفارش',
    'پیگیری سفارش',
    'گارانتی و خدمات پس از فروش',
    'همکاری و نمایندگی',
    'سایر موارد',
];
if (!in_array($subject, $allowedSubjects, true)) {
    $subject = 'سایر موارد';
}

$errors = [];
if (mb_strlen($name) < 3) {
    $errors['name'] = 'نام و نام خانوادگی را کامل وارد کنید.';
}
if (!preg_match('/^(?:09\d{9}|0\d{9,10})$/', $phone)) {
    $errors['phone'] = 'شماره تماس معتبر وارد کنید.';
}
if (mb_strlen($message) < 10) {
    $errors['message'] = 'متن پیام باید حداقل ۱۰ حرف باشد.';
}
if ($errors !== []) {
    respond(422, [
        'ok' => false,
        'message' => 'لطفاً خطاهای فرم را بررسی کنید.',
        'errors' => $errors,
    ]);
}

$storageDir = __DIR__ . '/storage';
$dbPath = $storageDir . '/contact.sqlite';

try {
    if (!is_dir($storageDir) && !mkdir($storageDir, 0700, true) && !is_dir($storageDir)) {
        throw new RuntimeException('Unable to create storage directory.');
    }

    $pdo = new PDO('sqlite:' . $dbPath, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA journal_mode = WAL');
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT NOT NULL,
            subject TEXT NOT NULL,
            message TEXT NOT NULL,
            ip_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )'
    );
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_messages_created ON messages (created_at)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_messages_ip_created ON messages (ip_hash, created_at)');

    $ipHash = hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? 'unknown') . '|pakhshe-sin-contact');
    $since = time() - 3600;

    // محدودیت ساده: حداکثر ۵ پیام از هر نشانی در ساعت
    $rate = $pdo->prepare(
        'SELECT COUNT(*) FROM messages WHERE ip_hash = :ip_hash AND created_at > :since'
    );
    $rate->execute([':ip_hash' => $ipHash, ':since' => $since]);
    if ((int) $rate->fetchColumn() >= 5) {
        respond(429, [
            'ok' => false,
            'message' => 'تعداد پیام‌های شما زیاد بوده است. لطفاً کمی بعد دوباره تلاش کنید.',
        ]);
    }

    $insert = $pdo->prepare(
        'INSERT INTO messages (name, phone, subject, message, ip_hash, created_at)
         VALUES (:name, :phone, :subject, :message, :ip_hash, :created_at)'
    );
    $insert->execute([
        ':name' => $name,
        ':phone' => $phone,
        ':subject' => $subject,
        ':message' => $message,
        ':ip_hash' => $ipHash,
        ':created_at' => time(),
    ]);
    $pdo = null;
} catch (Throwable $exception) {
    error_log('contact.php: ' . $exception->getMessage());
    respond(500, [
        'ok' => false,
        'message' => 'ثبت پیام با خطا روبه‌رو شد. لطفاً دوباره تلاش کنید.',
    ]);
}

respond(200, ['ok' => true, 'message' => 'پیام شما با موفقیت ثبت شد.']);
