<?php
/**
 * Database Configuration
 */

// الإعدادات تُقرأ من متغيّرات البيئة إن وُجدت، وإلا تستخدم قيم XAMPP الافتراضية.
// للنشر: اضبط IOMS_DB_HOST / IOMS_DB_PORT / IOMS_DB_NAME / IOMS_DB_USER / IOMS_DB_PASS
define('DB_HOST', getenv('IOMS_DB_HOST') ?: 'localhost');
define('DB_PORT', getenv('IOMS_DB_PORT') ?: '3306');
define('DB_NAME', getenv('IOMS_DB_NAME') ?: 'ioms_quickmart');
define('DB_USER', getenv('IOMS_DB_USER') ?: 'root');
define('DB_PASS', (getenv('IOMS_DB_PASS') !== false) ? getenv('IOMS_DB_PASS') : '');
define('DB_CHARSET', 'utf8mb4');

class Database {
    private static $instance = null;
    private $connection;

    private function __construct() {
        try {
            $dsn = "mysql:host=" . DB_HOST . ";port=" . DB_PORT . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
            $options = [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ];
            $this->connection = new PDO($dsn, DB_USER, DB_PASS, $options);
        } catch (PDOException $e) {
            $msg = $e->getMessage();
            if (stripos($msg, 'could not find driver') !== false) {
                die("خطأ: مُشغّل قاعدة البيانات pdo_mysql غير مفعّل في PHP. "
                    . "استخدم PHP من XAMPP، أو فعّل extension=pdo_mysql في php.ini.");
            }
            die("Error connecting to the database: " . $msg);
        }
    }

    public static function getInstance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function getConnection() {
        return $this->connection;
    }

    // Prevent cloning
    private function __clone() {}

    // Prevent unserialization
    public function __wakeup() {
        throw new Exception("Cannot unserialize singleton");
    }
}

// Helper function to get database connection
function getDB() {
    return Database::getInstance()->getConnection();
}
?>
