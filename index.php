<?php
// ============================================
// ЗАЩИТА: Information Disclosure - отключаем вывод ошибок
// ============================================
ini_set('display_errors', 0);
ini_set('display_startup_errors', 0);
error_reporting(E_ALL);
ini_set('log_errors', 1);
ini_set('error_log', '/home/u82669/logs/php_errors.log');

session_start();
header('Content-Type: text/html; charset=UTF-8');

// ============================================
// ЗАЩИТА: CSRF - генерация токена
// ============================================
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Подключение к БД
$db_user = 'u82669';
$db_pass = '9085380'; 
try {
    $db = new PDO('mysql:host=localhost;dbname=u82669', $db_user, $db_pass,
        [PDO::ATTR_PERSISTENT => true, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
} catch (PDOException $e) {
    // ЗАЩИТА: Information Disclosure - не выводим детали ошибки
    error_log($e->getMessage());
    die("Ошибка подключения к базе данных. Пожалуйста, попробуйте позже.");
}

if ($_SERVER['REQUEST_METHOD'] == 'GET') {
    $messages = array();

    if (!empty($_COOKIE['save'])) {
        setcookie('save', '', 100000);
        $messages[] = '<div class="success-message">Спасибо, результаты сохранены.</div>';
        
        if (!empty($_COOKIE['login']) && !empty($_COOKIE['pass'])) {
            // ЗАЩИТА: XSS - экранирование вывода
            $messages[] = sprintf('<div class="success-message">
                Ваш логин: <strong>%s</strong><br>
                Ваш пароль: <strong>%s</strong><br>
                Вы можете <a href="login.php">войти</a> для изменения данных.
            </div>', 
            htmlspecialchars(strip_tags($_COOKIE['login']), ENT_QUOTES, 'UTF-8'), 
            htmlspecialchars(strip_tags($_COOKIE['pass']), ENT_QUOTES, 'UTF-8'));
            setcookie('login', '', 100000);
            setcookie('pass', '', 100000);
        }
    }

    $errors = array();
    $values = array();

    $fields = ['full_name', 'phone', 'email', 'birth_date', 'gender', 'languages', 'biography', 'agreed'];

    foreach ($fields as $field) {
        $errors[$field] = !empty($_COOKIE[$field . '_error']);
        // ЗАЩИТА: XSS - экранирование при выводе
        $values[$field] = isset($_COOKIE[$field . '_value']) ? htmlspecialchars($_COOKIE[$field . '_value'], ENT_QUOTES, 'UTF-8') : '';
        
        if ($errors[$field]) {
            setcookie($field . '_error', '', 100000);
            setcookie($field . '_value', '', 100000);
        }
    }

    // Проверяем, авторизован ли пользователь
    if (!empty($_COOKIE[session_name()]) && isset($_SESSION['login'])) {
        $messages[] = '<div class="success-message">Вы вошли как: ' . htmlspecialchars($_SESSION['login'], ENT_QUOTES, 'UTF-8') . '</div>';
        
        try {
            // ЗАЩИТА: SQL Injection - подготовленный запрос
            $stmt = $db->prepare("SELECT * FROM users WHERE user_id = ? ORDER BY id DESC LIMIT 1");
            $stmt->execute([$_SESSION['uid']]);
            $user_data = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($user_data) {
                // ЗАЩИТА: XSS - экранирование при выводе
                $values['full_name'] = htmlspecialchars($user_data['full_name'], ENT_QUOTES, 'UTF-8');
                $values['phone'] = htmlspecialchars($user_data['phone'], ENT_QUOTES, 'UTF-8');
                $values['email'] = htmlspecialchars($user_data['email'], ENT_QUOTES, 'UTF-8');
                $values['birth_date'] = htmlspecialchars($user_data['birth_date'], ENT_QUOTES, 'UTF-8');
                $values['gender'] = htmlspecialchars($user_data['gender'], ENT_QUOTES, 'UTF-8');
                $values['biography'] = htmlspecialchars($user_data['biography'] ?? '', ENT_QUOTES, 'UTF-8');
                $values['agreed'] = $user_data['agreed'];
                
                // ЗАЩИТА: SQL Injection - подготовленный запрос
                $stmt_lang = $db->prepare("SELECT pl.name FROM user_languages ul 
                                           JOIN programming_languages pl ON ul.language_id = pl.id 
                                           WHERE ul.user_id = ?");
                $stmt_lang->execute([$user_data['id']]);
                $langs = $stmt_lang->fetchAll(PDO::FETCH_COLUMN);
                $values['languages'] = htmlspecialchars(implode(',', $langs), ENT_QUOTES, 'UTF-8');
            }
        } catch (PDOException $e) {
            error_log($e->getMessage());
            $messages[] = '<div class="error-message">Ошибка загрузки данных.</div>';
        }
    }

    if ($errors['full_name']) {
        $messages[] = '<div class="error-message">Ошибка в поле "ФИО": ФИО должно содержать только буквы, пробелы и дефисы (не более 150 символов).</div>';
    }
    if ($errors['phone']) {
        $messages[] = '<div class="error-message">Ошибка в поле "Телефон": Телефон должен содержать только цифры, пробелы, +, (, ), - (5-20 символов).</div>';
    }
    if ($errors['email']) {
        $messages[] = '<div class="error-message">Ошибка в поле "E-mail": Введите корректный email (пример: name@domain.ru).</div>';
    }
    if ($errors['birth_date']) {
        $messages[] = '<div class="error-message">Ошибка в поле "Дата рождения": Дата рождения не может быть в будущем. Формат: ГГГГ-ММ-ДД.</div>';
    }
    if ($errors['gender']) {
        $messages[] = '<div class="error-message">Ошибка в поле "Пол": Выберите пол.</div>';
    }
    if ($errors['languages']) {
        $messages[] = '<div class="error-message">Ошибка в поле "Любимый язык программирования": Выберите хотя бы один язык из списка.</div>';
    }
    if ($errors['agreed']) {
        $messages[] = '<div class="error-message">Ошибка: Вы должны ознакомиться с контрактом.</div>';
    }

    include('form.php');
    exit();
}

// ============================================
// POST запрос - ЗАЩИТА: CSRF проверка токена
// ============================================
if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
    die('Ошибка безопасности: CSRF-атака обнаружена!');
}

$errors = false;

$full_name = trim($_POST['full_name'] ?? '');
$phone = trim($_POST['phone'] ?? '');
$email = trim($_POST['email'] ?? '');
$birth_date = $_POST['birth_date'] ?? '';
$gender = $_POST['gender'] ?? '';
$languages = $_POST['languages'] ?? [];
$biography = trim($_POST['biography'] ?? '');
$agreed = isset($_POST['agreed']) ? 1 : 0;

// 1. ФИО
if (empty($full_name)) {
    setcookie('full_name_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} elseif (strlen($full_name) > 150) {
    setcookie('full_name_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} elseif (!preg_match('/^[a-zA-Zа-яА-ЯёЁ\s\-]+$/u', $full_name)) {
    setcookie('full_name_error', '1', time() + 24 * 60 * 60);
    $errors = true;
}
setcookie('full_name_value', htmlspecialchars($full_name, ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 2. Телефон
if (empty($phone)) {
    setcookie('phone_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} elseif (!preg_match('/^[\d\s\+\(\)-]{5,20}$/', $phone)) {
    setcookie('phone_error', '1', time() + 24 * 60 * 60);
    $errors = true;
}
setcookie('phone_value', htmlspecialchars($phone, ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 3. Email
if (empty($email)) {
    setcookie('email_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    setcookie('email_error', '1', time() + 24 * 60 * 60);
    $errors = true;
}
setcookie('email_value', htmlspecialchars($email, ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 4. Дата рождения
if (empty($birth_date)) {
    setcookie('birth_date_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} elseif (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $birth_date)) {
    setcookie('birth_date_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} else {
    $birth_timestamp = strtotime($birth_date);
    $today_timestamp = strtotime(date('Y-m-d'));
    if ($birth_timestamp > $today_timestamp) {
        setcookie('birth_date_error', '1', time() + 24 * 60 * 60);
        $errors = true;
    }
}
setcookie('birth_date_value', htmlspecialchars($birth_date, ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 5. Пол
if (empty($gender) || !in_array($gender, ['male', 'female'])) {
    setcookie('gender_error', '1', time() + 24 * 60 * 60);
    $errors = true;
}
setcookie('gender_value', htmlspecialchars($gender, ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 6. Языки
$allowed_langs = ['Pascal', 'C', 'C++', 'JavaScript', 'PHP', 'Python', 'Java', 'Haskell', 'Clojure', 'Prolog', 'Scala', 'Go'];
if (empty($languages)) {
    setcookie('languages_error', '1', time() + 24 * 60 * 60);
    $errors = true;
} else {
    foreach ($languages as $lang) {
        if (!in_array($lang, $allowed_langs)) {
            setcookie('languages_error', '1', time() + 24 * 60 * 60);
            $errors = true;
            break;
        }
    }
}
setcookie('languages_value', htmlspecialchars(implode(',', $languages), ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 7. Биография
if (!empty($biography) && strlen($biography) > 5000) {
    setcookie('biography_error', '1', time() + 24 * 60 * 60);
    $errors = true;
}
setcookie('biography_value', htmlspecialchars($biography, ENT_QUOTES, 'UTF-8'), time() + 30 * 24 * 60 * 60);

// 8. Согласие
if (empty($agreed)) {
    setcookie('agreed_error', '1', time() + 24 * 60 * 60);
    $errors = true;
}
setcookie('agreed_value', $agreed, time() + 30 * 24 * 60 * 60);

if ($errors) {
    header('Location: index.php');
    exit();
}

$fields = ['full_name', 'phone', 'email', 'birth_date', 'gender', 'languages', 'biography', 'agreed'];
foreach ($fields as $field) {
    setcookie($field . '_error', '', 100000);
}

// ЗАЩИТА: SQL Injection - подготовленные запросы
try {
    if (!empty($_COOKIE[session_name()]) && isset($_SESSION['login'])) {
        $stmt = $db->prepare("UPDATE users SET full_name = ?, phone = ?, email = ?, birth_date = ?, gender = ?, biography = ?, agreed = ? WHERE user_id = ? ORDER BY id DESC LIMIT 1");
        $stmt->execute([$full_name, $phone, $email, $birth_date, $gender, $biography, $agreed, $_SESSION['uid']]);
        
        $stmt2 = $db->prepare("SELECT id FROM users WHERE user_id = ? ORDER BY id DESC LIMIT 1");
        $stmt2->execute([$_SESSION['uid']]);
        $record = $stmt2->fetch(PDO::FETCH_ASSOC);
        $record_id = $record['id'];
        
        $stmt_del = $db->prepare("DELETE FROM user_languages WHERE user_id = ?");
        $stmt_del->execute([$record_id]);
        
        $stmt_lang = $db->prepare("SELECT id FROM programming_languages WHERE name = ?");
        $stmt_insert = $db->prepare("INSERT INTO user_languages (user_id, language_id) VALUES (?, ?)");
        
        foreach ($languages as $lang_name) {
            $stmt_lang->execute([$lang_name]);
            $lang_id = $stmt_lang->fetchColumn();
            if ($lang_id) {
                $stmt_insert->execute([$record_id, $lang_id]);
            }
        }
    } else {
        $login = 'user_' . rand(10000, 99999);
        $pass = substr(md5(uniqid()), 0, 8);
        $password_hash = md5($pass);
        
        $stmt_auth = $db->prepare("INSERT INTO users_auth (login, password_hash) VALUES (?, ?)");
        $stmt_auth->execute([$login, $password_hash]);
        $auth_id = $db->lastInsertId();
        
        $stmt = $db->prepare("INSERT INTO users (full_name, phone, email, birth_date, gender, biography, agreed, user_id) 
                              VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
        $stmt->execute([$full_name, $phone, $email, $birth_date, $gender, $biography, $agreed, $auth_id]);
        $record_id = $db->lastInsertId();
        
        $stmt_lang = $db->prepare("SELECT id FROM programming_languages WHERE name = ?");
        $stmt_insert = $db->prepare("INSERT INTO user_languages (user_id, language_id) VALUES (?, ?)");
        
        foreach ($languages as $lang_name) {
            $stmt_lang->execute([$lang_name]);
            $lang_id = $stmt_lang->fetchColumn();
            if ($lang_id) {
                $stmt_insert->execute([$record_id, $lang_id]);
            }
        }
        
        setcookie('login', $login, time() + 30 * 24 * 60 * 60);
        setcookie('pass', $pass, time() + 30 * 24 * 60 * 60);
    }
} catch (PDOException $e) {
    error_log($e->getMessage());
    die("Ошибка сохранения данных. Пожалуйста, попробуйте позже.");
}

setcookie('save', '1', time() + 24 * 60 * 60);
header('Location: index.php');
?>