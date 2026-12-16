<?php
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Auth-Token');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }

$dataDir = dirname(__DIR__) . '/.data';
if (!is_dir($dataDir)) {
    @mkdir($dataDir, 0755, true);
}
if (!file_exists($dataDir . '/.htaccess')) {
    @file_put_contents($dataDir . '/.htaccess', "Order allow,deny\nDeny from all\nRequire all denied\n");
}

$dbFile = $dataDir . '/africa_claw.sqlite';
try {
    $pdo = new PDO('sqlite:' . $dbFile);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS user_state (
            user_id INTEGER PRIMARY KEY,
            api_cfg TEXT,
            skills TEXT,
            plugins TEXT,
            chats TEXT,
            gh_cfg TEXT,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
    ");
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'SQL init error: ' . $e->getMessage()]);
    exit;
}

function get_token() {
    $t = trim($_SERVER['HTTP_X_AUTH_TOKEN'] ?? '');
    if ($t === '' && !empty($_SERVER['HTTP_AUTHORIZATION'])) {
        if (preg_match('/Bearer\s+(.+)/i', $_SERVER['HTTP_AUTHORIZATION'], $m)) {
            $t = trim($m[1]);
        }
    }
    return $t;
}

function require_user(PDO $pdo) {
    $token = get_token();
    if ($token === '') {
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Não autenticado']);
        exit;
    }
    $stmt = $pdo->prepare("SELECT u.id, u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?");
    $stmt->execute([$token]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$user) {
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'Sessão inválida ou expirada']);
        exit;
    }
    return $user;
}

function get_user_meta(PDO $pdo, int $uid) {
    $cols = array_column($pdo->query("PRAGMA table_info(users)")->fetchAll(PDO::FETCH_ASSOC), 'name');
    foreach (['role' => "TEXT DEFAULT 'user'", 'plan_id' => "INTEGER DEFAULT 1", 'status' => "TEXT DEFAULT 'active'", 'license_key' => "TEXT DEFAULT ''", 'expires_at' => "TEXT DEFAULT ''"] as $c => $def) {
        if (!in_array($c, $cols, true)) {
            $pdo->exec("ALTER TABLE users ADD COLUMN $c $def");
        }
    }
    $pdo->prepare("UPDATE users SET role = 'admin' WHERE lower(email) = 'agenciaafricaweb@gmail.com'")->execute();
    $stmt = $pdo->prepare("SELECT id, name, email, role, plan_id, status, license_key, expires_at, created_at FROM users WHERE id = ?");
    $stmt->execute([$uid]);
    $u = $stmt->fetch(PDO::FETCH_ASSOC);
    $isAdmin = (strtolower($u['email']) === 'agenciaafricaweb@gmail.com' || ($u['role'] ?? 'user') === 'admin');
    $isPaid = ((int)($u['plan_id'] ?? 1) > 1);
    $createdTs = strtotime($u['created_at'] . ' UTC') ?: time();
    $elapsed = max(0, time() - $createdTs);
    $trialRem = ($isAdmin || $isPaid) ? 999999 : max(0, 3600 - $elapsed);
    $u['is_admin'] = $isAdmin;
    $u['is_paid'] = $isPaid;
    $u['trial_remaining_sec'] = $trialRem;
    $u['trial_expired'] = (!$isAdmin && !$isPaid && $trialRem <= 0);
    return $u;
}

function load_user_state(PDO $pdo, int $uid) {
    $stmt = $pdo->prepare("SELECT api_cfg, skills, plugins, chats, gh_cfg, updated_at FROM user_state WHERE user_id = ?");
    $stmt->execute([$uid]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        return ['api_cfg' => null, 'skills' => null, 'plugins' => null, 'chats' => null, 'gh_cfg' => null];
    }
    return [
        'api_cfg' => $row['api_cfg'] ? json_decode($row['api_cfg'], true) : null,
        'skills'  => $row['skills']  ? json_decode($row['skills'], true)  : null,
        'plugins' => $row['plugins'] ? json_decode($row['plugins'], true) : null,
        'chats'   => $row['chats']   ? json_decode($row['chats'], true)   : null,
        'gh_cfg'  => $row['gh_cfg']  ? json_decode($row['gh_cfg'], true)  : null,
        'updated_at' => $row['updated_at'],
    ];
}

$action = $_GET['action'] ?? '';
$body = json_decode(file_get_contents('php://input') ?: '{}', true) ?: [];

if ($action === 'ping') {
    echo json_encode(['ok' => true, 'db' => 'sqlite']);
    exit;
}

if ($action === 'register') {
    $name = trim($body['name'] ?? '');
    $email = strtolower(trim($body['email'] ?? ''));
    $pass = (string)($body['password'] ?? '');
    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($pass) < 6) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Informe nome, e-mail válido e senha com no mínimo 6 caracteres.']);
        exit;
    }
    $hash = password_hash($pass, PASSWORD_DEFAULT);
    try {
        $stmt = $pdo->prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)");
        $stmt->execute([$name, $email, $hash]);
        $uid = (int)$pdo->lastInsertId();
    } catch (PDOException $e) {
        http_response_code(409);
        echo json_encode(['ok' => false, 'error' => 'Este e-mail já está cadastrado.']);
        exit;
    }
    $token = bin2hex(random_bytes(32));
    $pdo->prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)")->execute([$token, $uid]);
    echo json_encode([
        'ok' => true,
        'token' => $token,
        'user' => get_user_meta($pdo, $uid),
        'state' => load_user_state($pdo, $uid),
    ]);
    exit;
}

if ($action === 'login') {
    $email = strtolower(trim($body['email'] ?? ''));
    $pass = (string)($body['password'] ?? '');
    $stmt = $pdo->prepare("SELECT id, name, email, password_hash FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $u = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$u || !password_verify($pass, $u['password_hash'])) {
        http_response_code(401);
        echo json_encode(['ok' => false, 'error' => 'E-mail ou senha incorretos.']);
        exit;
    }
    $token = bin2hex(random_bytes(32));
    $pdo->prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)")->execute([$token, (int)$u['id']]);
    echo json_encode([
        'ok' => true,
        'token' => $token,
        'user' => get_user_meta($pdo, (int)$u['id']),
        'state' => load_user_state($pdo, (int)$u['id']),
    ]);
    exit;
}

if ($action === 'me') {
    $u = require_user($pdo);
    echo json_encode(['ok' => true, 'user' => get_user_meta($pdo, (int)$u['id']), 'state' => load_user_state($pdo, (int)$u['id'])]);
    exit;
}

if ($action === 'redeem_license') {
    $u = require_user($pdo);
    $code = strtoupper(trim((string)($body['code'] ?? '')));
    if ($code === '') { http_response_code(400); echo json_encode(['ok' => false, 'error' => 'Informe o código da licença.']); exit; }
    $stmt = $pdo->prepare("SELECT * FROM licenses WHERE code = ? AND status != 'revoked'");
    $stmt->execute([$code]);
    $lic = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$lic) { http_response_code(404); echo json_encode(['ok' => false, 'error' => 'Licença inválida ou revogada.']); exit; }
    if (!empty($lic['user_email']) && strtolower($lic['user_email']) !== strtolower($u['email'])) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Esta licença já está vinculada a outro e-mail.']);
        exit;
    }
    $pdo->prepare("UPDATE licenses SET user_email = ?, status = 'active' WHERE id = ?")->execute([strtolower($u['email']), $lic['id']]);
    $pdo->prepare("UPDATE users SET plan_id = ?, license_key = ?, expires_at = ?, status = 'active' WHERE id = ?")->execute([$lic['plan_id'], $code, $lic['expires_at'], (int)$u['id']]);
    echo json_encode(['ok' => true, 'user' => get_user_meta($pdo, (int)$u['id'])]);
    exit;
}

if ($action === 'save_state') {
    $u = require_user($pdo);
    $uid = (int)$u['id'];
    $apiCfg  = isset($body['api_cfg']) ? json_encode($body['api_cfg']) : null;
    $skills  = isset($body['skills'])  ? json_encode($body['skills'])  : null;
    $plugins = isset($body['plugins']) ? json_encode($body['plugins']) : null;
    $chats   = isset($body['chats'])   ? json_encode($body['chats'])   : null;
    $ghCfg   = isset($body['gh_cfg'])  ? json_encode($body['gh_cfg'])  : null;

    $stmt = $pdo->prepare("
        INSERT INTO user_state (user_id, api_cfg, skills, plugins, chats, gh_cfg, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id) DO UPDATE SET
            api_cfg = COALESCE(excluded.api_cfg, user_state.api_cfg),
            skills  = COALESCE(excluded.skills, user_state.skills),
            plugins = COALESCE(excluded.plugins, user_state.plugins),
            chats   = COALESCE(excluded.chats, user_state.chats),
            gh_cfg  = COALESCE(excluded.gh_cfg, user_state.gh_cfg),
            updated_at = CURRENT_TIMESTAMP
    ");
    $stmt->execute([$uid, $apiCfg, $skills, $plugins, $chats, $ghCfg]);
    echo json_encode(['ok' => true]);
    exit;
}

if ($action === 'logout') {
    $token = get_token();
    if ($token !== '') {
        $pdo->prepare("DELETE FROM sessions WHERE token = ?")->execute([$token]);
    }
    echo json_encode(['ok' => true]);
    exit;
}

http_response_code(400);
echo json_encode(['ok' => false, 'error' => 'Ação inválida']);
