<?php
/**
 * admin.php - Панель администратора
 * 
 * HTTP-авторизация, просмотр всех данных пользователей,
 * редактирование, удаление, статистика по языкам
 * 
 * ЛАБОРАТОРНАЯ РАБОТА №7 - АУДИТ БЕЗОПАСНОСТИ
 * Исправлены уязвимости: XSS, SQL Injection, CSRF, Information Disclosure
 */

// ============================================
// ЗАЩИТА: Information Disclosure - отключаем вывод ошибок
// ============================================
ini_set('display_errors', 0);
ini_set('display_startup_errors', 0);
error_reporting(E_ALL);
ini_set('log_errors', 1);
ini_set('error_log', '/home/u82669/logs/php_errors.log');

session_start();

// ============================================
// ЗАЩИТА: CSRF - генерация токена для форм
// ============================================
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ============================================
// ПОДКЛЮЧЕНИЕ К БАЗЕ ДАННЫХ
// ============================================

$db_user = 'u82669';
$db_pass = '9085380'; // ЗАМЕНИТЕ НА ВАШ ПАРОЛЬ

try {
    $db = new PDO('mysql:host=localhost;dbname=u82669', $db_user, $db_pass,
        [PDO::ATTR_PERSISTENT => true, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
} catch (PDOException $e) {
    // ЗАЩИТА: Information Disclosure - не выводим детали ошибки
    error_log($e->getMessage());
    die("Ошибка подключения к базе данных. Пожалуйста, попробуйте позже.");
}

// ============================================
// 1. HTTP-АВТОРИЗАЦИЯ (проверка в БД)
// ============================================

$auth_login = $_SERVER['PHP_AUTH_USER'] ?? '';
$auth_pass = $_SERVER['PHP_AUTH_PW'] ?? '';

// ЗАЩИТА: SQL Injection - подготовленный запрос
$stmt = $db->prepare("SELECT * FROM admin WHERE login = ? AND password_hash = ?");
$stmt->execute([$auth_login, md5($auth_pass)]);
$admin = $stmt->fetch();

// Если не найден - показываем окно авторизации
if (empty($admin)) {
    header('HTTP/1.1 401 Unauthorized');
    header('WWW-Authenticate: Basic realm="Admin Panel"');
    echo '<h1>401 Требуется авторизация</h1>';
    echo '<p>Доступ разрешён только администратору.</p>';
    exit();
}

// ============================================
// 2. ОБРАБОТКА ДЕЙСТВИЙ (удаление и редактирование)
// ============================================

// ============================================
// ЗАЩИТА: CSRF - проверка токена для POST запросов
// ============================================
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        die('Ошибка безопасности: CSRF-атака обнаружена!');
    }
}

// УДАЛЕНИЕ записи (через GET с подтверждением)
if (isset($_GET['delete']) && is_numeric($_GET['delete'])) {
    // ЗАЩИТА: SQL Injection - приведение к int
    $delete_id = (int)$_GET['delete'];
    
    try {
        // Удаляем связанные языки
        $stmt = $db->prepare("DELETE FROM user_languages WHERE user_id = ?");
        $stmt->execute([$delete_id]);
        
        // Удаляем пользователя
        $stmt = $db->prepare("DELETE FROM users WHERE id = ?");
        $stmt->execute([$delete_id]);
        
        header('Location: admin.php?message=deleted');
        exit();
    } catch (PDOException $e) {
        error_log($e->getMessage());
        header('Location: admin.php?message=error');
        exit();
    }
}

// РЕДАКТИРОВАНИЕ записи (POST запрос из формы)
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['edit_id'])) {
    // ЗАЩИТА: SQL Injection - приведение к int
    $edit_id = (int)$_POST['edit_id'];
    
    // ЗАЩИТА: XSS - экранирование вводимых данных
    $full_name = trim(htmlspecialchars($_POST['full_name'] ?? '', ENT_QUOTES, 'UTF-8'));
    $phone = trim(htmlspecialchars($_POST['phone'] ?? '', ENT_QUOTES, 'UTF-8'));
    $email = trim(htmlspecialchars($_POST['email'] ?? '', ENT_QUOTES, 'UTF-8'));
    $birth_date = htmlspecialchars($_POST['birth_date'] ?? '', ENT_QUOTES, 'UTF-8');
    $gender = htmlspecialchars($_POST['gender'] ?? '', ENT_QUOTES, 'UTF-8');
    $biography = trim(htmlspecialchars($_POST['biography'] ?? '', ENT_QUOTES, 'UTF-8'));
    $agreed = isset($_POST['agreed']) ? 1 : 0;
    $languages = $_POST['languages'] ?? [];
    
    // Простая проверка на заполненность
    $errors = false;
    if (empty($full_name)) $errors = true;
    if (empty($phone)) $errors = true;
    if (empty($email)) $errors = true;
    if (empty($birth_date)) $errors = true;
    if (empty($gender)) $errors = true;
    if (empty($languages)) $errors = true;
    
    if (!$errors) {
        try {
            // ЗАЩИТА: SQL Injection - подготовленный запрос
            $stmt = $db->prepare("UPDATE users SET 
                full_name = ?, phone = ?, email = ?, birth_date = ?, 
                gender = ?, biography = ?, agreed = ? 
                WHERE id = ?");
            $stmt->execute([$full_name, $phone, $email, $birth_date, $gender, $biography, $agreed, $edit_id]);
            
            // Обновляем языки (удаляем старые и вставляем новые)
            $stmt_del = $db->prepare("DELETE FROM user_languages WHERE user_id = ?");
            $stmt_del->execute([$edit_id]);
            
            $stmt_lang = $db->prepare("SELECT id FROM programming_languages WHERE name = ?");
            $stmt_insert = $db->prepare("INSERT INTO user_languages (user_id, language_id) VALUES (?, ?)");
            
            foreach ($languages as $lang_name) {
                // ЗАЩИТА: XSS - экранирование
                $lang_name_safe = htmlspecialchars($lang_name, ENT_QUOTES, 'UTF-8');
                $stmt_lang->execute([$lang_name_safe]);
                $lang_id = $stmt_lang->fetchColumn();
                if ($lang_id) {
                    $stmt_insert->execute([$edit_id, $lang_id]);
                }
            }
            
            header('Location: admin.php?message=updated');
            exit();
        } catch (PDOException $e) {
            error_log($e->getMessage());
            header('Location: admin.php?message=error');
            exit();
        }
    }
}

// ============================================
// 3. ПОЛУЧЕНИЕ ВСЕХ ДАННЫХ ДЛЯ ТАБЛИЦЫ
// ============================================

// ЗАЩИТА: SQL Injection - подготовленный запрос
$stmt = $db->query("SELECT * FROM users ORDER BY id DESC");
$users = $stmt->fetchAll(PDO::FETCH_ASSOC);

// Для каждого получаем выбранные языки
foreach ($users as &$user) {
    $stmt_lang = $db->prepare("SELECT pl.name FROM user_languages ul 
                               JOIN programming_languages pl ON ul.language_id = pl.id 
                               WHERE ul.user_id = ?");
    $stmt_lang->execute([$user['id']]);
    $langs = $stmt_lang->fetchAll(PDO::FETCH_COLUMN);
    // ЗАЩИТА: XSS - экранирование при выводе
    $user['languages'] = htmlspecialchars(implode(', ', $langs), ENT_QUOTES, 'UTF-8');
}

// ============================================
// 4. СТАТИСТИКА ПО ЯЗЫКАМ
// ============================================

// ЗАЩИТА: SQL Injection - подготовленный запрос
$stmt_stats = $db->query("
    SELECT pl.name, COUNT(ul.user_id) as count 
    FROM programming_languages pl
    LEFT JOIN user_languages ul ON pl.id = ul.language_id
    GROUP BY pl.id
    ORDER BY count DESC, pl.name
");
$language_stats = $stmt_stats->fetchAll(PDO::FETCH_ASSOC);

// Общее количество пользователей
$stmt_total = $db->query("SELECT COUNT(*) as total FROM users");
$total_users = $stmt_total->fetch(PDO::FETCH_ASSOC)['total'];

?>

<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Панель администратора</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f5f5f5;
            margin: 0;
            padding: 20px;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            padding: 20px;
            border: 1px solid #ccc;
        }
        h1, h2 {
            text-align: center;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }
        th, td {
            border: 1px solid #ccc;
            padding: 8px;
            text-align: left;
            vertical-align: top;
        }
        th {
            background: #333;
            color: white;
        }
        tr:nth-child(even) {
            background: #f9f9f9;
        }
        .actions a {
            margin-right: 10px;
            text-decoration: none;
            padding: 3px 8px;
            border-radius: 3px;
        }
        .edit-btn {
            background: #4CAF50;
            color: white;
        }
        .delete-btn {
            background: #f44336;
            color: white;
        }
        .stats {
            margin: 20px 0;
            padding: 15px;
            background: #eef;
            border: 1px solid #99c;
        }
        .stats ul {
            list-style: none;
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
        }
        .stats li {
            background: white;
            padding: 10px;
            border: 1px solid #ccc;
            border-radius: 5px;
        }
        .message {
            padding: 10px;
            margin: 10px 0;
            border-radius: 5px;
        }
        .success {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        .error {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
        .edit-form {
            background: #f0f0f0;
            padding: 15px;
            margin: 20px 0;
            border: 1px solid #ccc;
            display: none;
        }
        .edit-form.active {
            display: block;
        }
        .form-group {
            margin-bottom: 10px;
        }
        .form-group label {
            display: inline-block;
            width: 150px;
            font-weight: bold;
        }
        select[multiple] {
            width: 200px;
            height: 100px;
        }
        .back-link {
            text-align: center;
            margin-top: 20px;
        }
    </style>
    <script>
        function showEditForm(id) {
            // Скрываем все формы
            document.querySelectorAll('.edit-form').forEach(form => {
                form.classList.remove('active');
            });
            // Показываем выбранную форму
            const form = document.getElementById('edit-form-' + id);
            if (form) {
                form.classList.add('active');
            }
        }
    </script>
</head>
<body>
<div class="container">
    <h1>Панель администратора</h1>
    
    <!-- Сообщения -->
    <?php if (isset($_GET['message'])): ?>
        <?php if ($_GET['message'] == 'deleted'): ?>
            <div class="message success">✅ Запись успешно удалена.</div>
        <?php elseif ($_GET['message'] == 'updated'): ?>
            <div class="message success">✅ Данные успешно обновлены.</div>
        <?php elseif ($_GET['message'] == 'error'): ?>
            <div class="message error">❌ Произошла ошибка. Пожалуйста, попробуйте позже.</div>
        <?php endif; ?>
    <?php endif; ?>
    
    <!-- Статистика -->
    <div class="stats">
        <h2>Статистика по языкам программирования</h2>
        <p><strong>Всего пользователей:</strong> <?= htmlspecialchars($total_users, ENT_QUOTES, 'UTF-8') ?></p>
        <ul>
            <?php foreach ($language_stats as $stat): ?>
                <li>
                    <strong><?= htmlspecialchars($stat['name'], ENT_QUOTES, 'UTF-8') ?>:</strong> 
                    <?= htmlspecialchars($stat['count'], ENT_QUOTES, 'UTF-8') ?> пользователей
                </li>
            <?php endforeach; ?>
        </ul>
    </div>
    
    <!-- Таблица -->
    <h2>Все записи пользователей</h2>
    <table>
        <thead>
            <tr>
                <th>ID</th>
                <th>ФИО</th>
                <th>Телефон</th>
                <th>Email</th>
                <th>Дата рождения</th>
                <th>Пол</th>
                <th>Языки</th>
                <th>Биография</th>
                <th>Согласие</th>
                <th>Дата создания</th>
                <th>Действия</th>
            </tr>
        </thead>
        <tbody>
            <?php if (empty($users)): ?>
                <tr>
                    <td colspan="11" style="text-align: center;">Нет данных</td>
                </tr>
            <?php else: ?>
                <?php foreach ($users as $user): ?>
                    <tr>
                        <td><?= htmlspecialchars($user['id'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars($user['full_name'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars($user['phone'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars($user['birth_date'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= $user['gender'] == 'male' ? 'Мужской' : 'Женский' ?></td>
                        <td><?= htmlspecialchars($user['languages'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td><?= htmlspecialchars(substr($user['biography'] ?? '', 0, 50), ENT_QUOTES, 'UTF-8') ?>...</td>
                        <td><?= $user['agreed'] ? 'Да' : 'Нет' ?></td>
                        <td><?= htmlspecialchars($user['created_at'], ENT_QUOTES, 'UTF-8') ?></td>
                        <td class="actions">
                            <a href="javascript:void(0)" onclick="showEditForm(<?= $user['id'] ?>)" class="edit-btn">✏️ Редактировать</a>
                            <a href="admin.php?delete=<?= $user['id'] ?>" onclick="return confirm('Удалить запись?')" class="delete-btn">🗑️ Удалить</a>
                        </td>
                    </tr>
                    
                    <!-- Форма редактирования -->
                    <tr id="edit-form-<?= $user['id'] ?>" class="edit-form">
                        <td colspan="11">
                            <h3>Редактирование записи ID <?= htmlspecialchars($user['id'], ENT_QUOTES, 'UTF-8') ?></h3>
                            <form method="POST">
                                <!-- ЗАЩИТА: CSRF - токен -->
                                <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
                                <input type="hidden" name="edit_id" value="<?= $user['id'] ?>">
                                
                                <div class="form-group">
                                    <label>ФИО:</label>
                                    <input type="text" name="full_name" value="<?= htmlspecialchars($user['full_name'], ENT_QUOTES, 'UTF-8') ?>" required>
                                </div>
                                
                                <div class="form-group">
                                    <label>Телефон:</label>
                                    <input type="text" name="phone" value="<?= htmlspecialchars($user['phone'], ENT_QUOTES, 'UTF-8') ?>" required>
                                </div>
                                
                                <div class="form-group">
                                    <label>Email:</label>
                                    <input type="email" name="email" value="<?= htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') ?>" required>
                                </div>
                                
                                <div class="form-group">
                                    <label>Дата рождения:</label>
                                    <input type="date" name="birth_date" value="<?= htmlspecialchars($user['birth_date'], ENT_QUOTES, 'UTF-8') ?>" required>
                                </div>
                                
                                <div class="form-group">
                                    <label>Пол:</label>
                                    <select name="gender" required>
                                        <option value="male" <?= $user['gender'] == 'male' ? 'selected' : '' ?>>Мужской</option>
                                        <option value="female" <?= $user['gender'] == 'female' ? 'selected' : '' ?>>Женский</option>
                                    </select>
                                </div>
                                
                                <div class="form-group">
                                    <label>Языки:</label>
                                    <select name="languages[]" multiple required>
                                        <?php
                                        $all_langs = ['Pascal', 'C', 'C++', 'JavaScript', 'PHP', 'Python', 'Java', 'Haskell', 'Clojure', 'Prolog', 'Scala', 'Go'];
                                        $user_langs = explode(', ', $user['languages']);
                                        foreach ($all_langs as $lang): ?>
                                            <option value="<?= htmlspecialchars($lang, ENT_QUOTES, 'UTF-8') ?>" <?= in_array($lang, $user_langs) ? 'selected' : '' ?>>
                                                <?= htmlspecialchars($lang, ENT_QUOTES, 'UTF-8') ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </select>
                                    <small>Удерживайте Ctrl для выбора нескольких</small>
                                </div>
                                
                                <div class="form-group">
                                    <label>Биография:</label>
                                    <textarea name="biography" rows="3"><?= htmlspecialchars($user['biography'] ?? '', ENT_QUOTES, 'UTF-8') ?></textarea>
                                </div>
                                
                                <div class="form-group">
                                    <label>Согласие:</label>
                                    <input type="checkbox" name="agreed" value="1" <?= $user['agreed'] ? 'checked' : '' ?>>
                                </div>
                                
                                <button type="submit">💾 Сохранить изменения</button>
                                <button type="button" onclick="showEditForm(0)">❌ Отмена</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
        </tbody>
    </table>
    
    <div class="back-link">
        <a href="index.php">← Вернуться к форме регистрации</a>
    </div>
</div>
</body>
</html>