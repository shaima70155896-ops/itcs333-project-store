<?php
declare(strict_types=1);

function m1_find_by_username(PDO $pdo, string $username): ?array
{
    $query = $pdo->prepare('SELECT id, username, password_hash, is_admin FROM users WHERE username = ?');
    $query->execute([$username]);
    return $query->fetch() ?: null;
}

function m1_user_response(array $user): array
{
    return [
        'id' => (int) $user['id'],
        'username' => $user['username'],
        'is_admin' => (int) $user['is_admin'],
    ];
}

function m1_valid_password(string $password): bool
{
    // Bcrypt uses at most 72 bytes and does not accept NUL bytes.
    return $password !== '' && strlen($password) <= 72 && !str_contains($password, "\0");
}

function m1_register(): void
{
    $body = json_body();
    $username = is_string($body['username'] ?? null) ? trim($body['username']) : '';
    $password = is_string($body['password'] ?? null) ? $body['password'] : '';
    $fields = [];
    if ($username === '') {
        $fields['username'] = 'required';
    } elseif (mb_strlen($username, 'UTF-8') > 50 || str_contains($username, "\0")) {
        $fields['username'] = 'invalid';
    }
    if (!m1_valid_password($password)) {
        $fields['password'] = $password === '' ? 'required' : 'invalid';
    }
    if ($fields !== []) {
        send_error(422, 'VALIDATION', ['fields' => $fields]);
    }

    $pdo = db();
    try {
        // Public registration always creates a shopper account.
        $id = db_insert_and_get_id($pdo, 'users', [
            'username' => $username,
            'password_hash' => password_hash($password, PASSWORD_BCRYPT),
            'is_admin' => 0,
        ]);
    } catch (PDOException $error) {
        // The database constraint also catches concurrent registrations.
        if (in_array((string) $error->getCode(), ['23000', '23505'], true)
            && m1_find_by_username($pdo, $username) !== null) {
            send_error(409, 'USERNAME_TAKEN');
        }
        throw $error;
    }
    send_json(201, ['id' => $id, 'username' => $username, 'is_admin' => 0]);
}

function m1_login(): void
{
    $body = json_body();
    $username = is_string($body['username'] ?? null) ? trim($body['username']) : '';
    $password = is_string($body['password'] ?? null) ? $body['password'] : '';
    $user = $username === '' ? null : m1_find_by_username(db(), $username);
    if ($user === null || !m1_valid_password($password) || !password_verify($password, $user['password_hash'])) {
        send_error(401, 'INVALID_CREDENTIALS');
    }
    if (!session_regenerate_id(true)) {
        send_error(500, 'INTERNAL_ERROR');
    }

    $marker = bin2hex(random_bytes(32));
    $_SESSION = [
        'user_id' => (int) $user['id'],
        'username' => $user['username'],
        'auth_token' => $marker,
    ];
    send_json(200, m1_user_response($user) + ['token' => $marker]);
}

function m1_logout(): void
{
    $_SESSION = [];
    if (!session_destroy()) {
        send_error(500, 'INTERNAL_ERROR');
    }
    if (ini_get('session.use_cookies')) {
        $cookie = session_get_cookie_params();
        unset($cookie['lifetime']);
        setcookie(session_name(), '', ['expires' => time() - 3600] + $cookie);
    }
    send_json(200, ['ok' => true]);
}

function m1_me(): void
{
    $id = $_SESSION['user_id'] ?? null;
    if ($id === null) {
        send_error(401, 'AUTH_REQUIRED');
    }

    $query = db()->prepare('SELECT id, username, is_admin FROM users WHERE id = ?');
    $query->execute([(int) $id]);
    $user = $query->fetch();
    if (!$user) {
        send_error(401, 'AUTH_REQUIRED');
    }
    send_json(200, m1_user_response($user));
}

header('Cache-Control: no-store');

try {
    $route = http_method() . ' ' . ($GLOBALS['__route']['rest'] ?? '');
    switch ($route) {
        case 'POST /register':
            m1_register();
            break;
        case 'POST /login':
            m1_login();
            break;
        case 'POST /logout':
            m1_logout();
            break;
        case 'GET /me':
            m1_me();
            break;
        default:
            send_error(404, 'NOT_FOUND');
    }
} catch (PDOException $error) {
    error_log('Authentication database error: ' . $error->getCode());
    send_error(500, 'INTERNAL_ERROR');
}
