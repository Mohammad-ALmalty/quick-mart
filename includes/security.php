<?php
/**
 * Security Class – IOMS Project
 * 
 * Provides centralized protection against:
 *  - SQL Injection
 *  - XSS (Cross-Site Scripting)
 *  - Command / Shell Injection
 *  - LDAP Injection
 *  - XML / XPath Injection
 *  - NoSQL Injection
 * 
 * Also emits secure HTTP headers and validates file uploads.
 */

class Security {

    // ---------------------------------------------------------------
    // HTTP Security Headers
    // ---------------------------------------------------------------

    /**
     * Send security HTTP headers.
     * Call once at the top of every page / API file.
     */
    public static function init() {
        if (headers_sent()) {
            return;
        }

        // Prevent MIME-type sniffing
        header('X-Content-Type-Options: nosniff');

        // Block page from being embedded in iframes (clickjacking)
        header('X-Frame-Options: DENY');

        // Enable browser XSS filter (legacy browsers)
        header('X-XSS-Protection: 1; mode=block');

        // Control referrer information
        header('Referrer-Policy: strict-origin-when-cross-origin');

        // Content Security Policy
        // Allows: scripts/styles from same origin, inline scripts (needed for current pages),
        //         images from same origin and data URIs
        header("Content-Security-Policy: default-src 'self'; " .
               "script-src 'self' 'unsafe-inline'; " .
               "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; " .
               "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; " .
               "img-src 'self' data:; " .
               "connect-src 'self';");

        // Remove PHP version disclosure
        header_remove('X-Powered-By');
    }

    // ---------------------------------------------------------------
    // Input Sanitization
    // ---------------------------------------------------------------

    /**
     * Sanitize a single string input against all injection types.
     *
     * @param  mixed  $input     The raw user input
     * @param  string $context   'general' | 'name' | 'email' | 'numeric' | 'date'
     * @return string            Cleaned input safe to use in application logic
     */
    public static function sanitizeInput($input, string $context = 'general'): string {
        if ($input === null) {
            return '';
        }

        // Cast to string
        $input = (string) $input;

        // Remove null bytes (used to bypass filters)
        $input = str_replace("\0", '', $input);

        // Trim whitespace
        $input = trim($input);

        // Detect and log injection attempts BEFORE stripping
        self::detectInjection($input);

        // Strip SQL Injection patterns
        $input = self::stripSQLInjection($input);

        // Strip Command Injection characters
        $input = self::stripCommandInjection($input);

        // Strip LDAP Injection characters
        $input = self::stripLDAPInjection($input);

        // Strip XML / XPath Injection patterns
        $input = self::stripXMLInjection($input);

        // Strip NoSQL Injection patterns
        $input = self::stripNoSQLInjection($input);

        // Context-specific further filtering
        switch ($context) {
            case 'name':
                // Allow letters (including Arabic), spaces, hyphens, dots
                $input = preg_replace('/[^\p{L}\p{N}\s\-\.\']/u', '', $input);
                break;
            case 'email':
                $input = filter_var($input, FILTER_SANITIZE_EMAIL);
                break;
            case 'numeric':
                $input = preg_replace('/[^0-9\.\-]/', '', $input);
                break;
            case 'date':
                $input = preg_replace('/[^0-9\-\/]/', '', $input);
                break;
            case 'general':
            default:
                // No extra stripping; injection patterns already handled above
                break;
        }

        return $input;
    }

    /**
     * Sanitize an array of inputs (e.g., $_POST).
     *
     * @param  array  $data
     * @param  string $context
     * @return array
     */
    public static function sanitizeArray(array $data, string $context = 'general'): array {
        $clean = [];
        foreach ($data as $key => $value) {
            $cleanKey = self::sanitizeInput((string) $key);
            if (is_array($value)) {
                $clean[$cleanKey] = self::sanitizeArray($value, $context);
            } else {
                $clean[$cleanKey] = self::sanitizeInput($value, $context);
            }
        }
        return $clean;
    }

    // ---------------------------------------------------------------
    // Output Encoding (XSS Prevention)
    // ---------------------------------------------------------------

    /**
     * Encode output for safe HTML display.
     * Use this every time you echo user-supplied data into HTML.
     *
     * @param  mixed  $input
     * @return string
     */
    public static function sanitizeOutput($input): string {
        return htmlspecialchars((string) $input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /**
     * Encode output for use inside a JavaScript string literal.
     *
     * @param  mixed  $input
     * @return string
     */
    public static function sanitizeJS($input): string {
        return json_encode((string) $input, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT);
    }

    /**
     * Encode output for use in a URL parameter.
     *
     * @param  mixed  $input
     * @return string
     */
    public static function sanitizeURL($input): string {
        return urlencode((string) $input);
    }

    // ---------------------------------------------------------------
    // File Upload Validation
    // ---------------------------------------------------------------

    /**
     * Validate a file upload by BOTH extension AND MIME type.
     *
     * @param  array  $file          Entry from $_FILES (e.g., $_FILES['product_image'])
     * @param  array  $allowedExts   Lowercase extensions, e.g., ['jpg','jpeg','png','webp']
     * @return array  ['valid' => bool, 'error' => string|null, 'ext' => string]
     */
    public static function validateFileUpload(array $file, array $allowedExts = ['jpg','jpeg','png','webp']): array {
        if (!isset($file['tmp_name']) || $file['error'] !== UPLOAD_ERR_OK) {
            return ['valid' => false, 'error' => 'Upload error or no file provided', 'ext' => ''];
        }

        // Extension check
        $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
        if (!in_array($ext, $allowedExts, true)) {
            self::logAttack('FILE_UPLOAD', $file['name'], 'Disallowed extension: ' . $ext);
            return ['valid' => false, 'error' => 'File type not allowed', 'ext' => $ext];
        }

        // MIME type check using finfo (checks actual file content, not just name)
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime  = finfo_file($finfo, $file['tmp_name']);
        finfo_close($finfo);

        $allowedMimes = [
            'jpg'  => 'image/jpeg',
            'jpeg' => 'image/jpeg',
            'png'  => 'image/png',
            'webp' => 'image/webp',
            'gif'  => 'image/gif',
        ];

        $expectedMime = $allowedMimes[$ext] ?? null;
        if ($expectedMime === null || $mime !== $expectedMime) {
            self::logAttack('FILE_UPLOAD_MIME', $file['name'], "MIME mismatch: ext=$ext, mime=$mime");
            return ['valid' => false, 'error' => 'File content does not match its extension', 'ext' => $ext];
        }

        // File size limit: 5 MB
        if ($file['size'] > 5 * 1024 * 1024) {
            return ['valid' => false, 'error' => 'File size exceeds 5 MB limit', 'ext' => $ext];
        }

        return ['valid' => true, 'error' => null, 'ext' => $ext];
    }

    // ---------------------------------------------------------------
    // Private Helpers – Injection Pattern Stripping
    // ---------------------------------------------------------------

    /**
     * Detect likely injection attempt and log it.
     * Does NOT block here – stripping happens next.
     */
    private static function detectInjection(string $input): void {
        $patterns = [
            // SQL
            '/(\bUNION\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b|\bCREATE\b|\bALTER\b|\bTRUNCATE\b)/i',
            '/(\bOR\b|\bAND\b)\s+[\'\"]?\d/i',
            '/[\'\"]\s*(OR|AND)\s*[\'\"]?\d/i',
            '/--\s|\/\*.*\*\//s',
            // Command injection
            '/[;&|`$]/',
            // XML/XPath
            '/<[\/!?]/',
            // NoSQL
            '/\$\s*(where|gt|lt|ne|in|nin|exists|regex)/i',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $input)) {
                self::logAttack('INJECTION_ATTEMPT', $input, 'Pattern: ' . $pattern);
                break;
            }
        }
    }

    /** Strip SQL Injection patterns */
    private static function stripSQLInjection(string $input): string {
        // Remove comment sequences
        $input = preg_replace('/(--)|(\/\*[\s\S]*?\*\/)|(#)/', '', $input);

        // Remove dangerous SQL keywords (only when surrounded by spaces or at boundaries)
        $sqlKeywords = [
            'UNION', 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE',
            'ALTER', 'TRUNCATE', 'EXEC', 'EXECUTE', 'xp_cmdshell', 'sp_executesql',
            'CAST', 'CONVERT', 'CHAR', 'NCHAR', 'VARCHAR', 'DECLARE',
            'WAITFOR', 'DELAY', 'SLEEP', 'BENCHMARK',
        ];
        foreach ($sqlKeywords as $keyword) {
            $input = preg_replace('/\b' . preg_quote($keyword, '/') . '\b/i', '', $input);
        }

        // Remove stacked queries (semicolons used to chain queries)
        // Keep numbers with decimal and normal text, only strip dangerous ; context
        $input = preg_replace('/;\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE|EXEC)/i', '', $input);

        // Remove hex encoded SQL (0x...)
        $input = preg_replace('/0x[0-9A-Fa-f]+/', '', $input);

        // Strip quotes used in classic ' OR '1'='1 pattern
        // We keep single quotes for valid names like O'Brien by stripping only injection context
        $input = preg_replace('/[\'\"]\s*(OR|AND)\s*[\'\"]/i', '', $input);

        return $input;
    }

    /** Strip Command / Shell Injection characters */
    private static function stripCommandInjection(string $input): string {
        // Remove shell metacharacters: ; & | ` $ ( ) < > ! { }
        // We use a whitelist approach for shell-dangerous characters
        $shellChars = [';', '`', '$', '&&', '||'];
        foreach ($shellChars as $char) {
            $input = str_replace($char, '', $input);
        }

        // Remove command substitution patterns: $(cmd) and `cmd`
        $input = preg_replace('/\$\(.*?\)/s', '', $input);
        $input = preg_replace('/`[^`]*`/', '', $input);

        // Remove redirection operators that don't belong in user text
        $input = preg_replace('/\s+[><]{1,2}\s+/', ' ', $input);

        return $input;
    }

    /** Strip LDAP Injection characters */
    private static function stripLDAPInjection(string $input): string {
        // LDAP special chars: \ * ( ) NUL
        // Encode remaining as LDAP-safe (strip for simplicity)
        $ldapChars = ['\\', '*', '(', ')', "\x00"];
        foreach ($ldapChars as $char) {
            $input = str_replace($char, '', $input);
        }
        return $input;
    }

    /** Strip XML / XPath Injection patterns */
    private static function stripXMLInjection(string $input): string {
        // Remove XML tags and dangerous constructs
        $input = preg_replace('/<[^>]*>/', '', $input);            // Strip any HTML/XML tags
        $input = preg_replace('/<!(\[CDATA\[.*?\]\]|DOCTYPE[^>]*|ENTITY[^>]*)>/is', '', $input);
        $input = str_replace([']]>', '<?', '?>'], '', $input);

        // Remove XPath axis functions commonly used in XPath injection
        $xpathFuncs = ['string(', 'count(', 'doc(', 'document(', 'contains(', 'substring('];
        foreach ($xpathFuncs as $func) {
            $input = str_ireplace($func, '', $input);
        }

        return $input;
    }

    /** Strip NoSQL Injection patterns */
    private static function stripNoSQLInjection(string $input): string {
        // Remove MongoDB-style operators from string context
        $nosqlOperators = [
            '$where', '$gt', '$gte', '$lt', '$lte', '$ne', '$in', '$nin',
            '$exists', '$regex', '$or', '$and', '$not', '$nor', '$elemMatch',
        ];
        foreach ($nosqlOperators as $op) {
            $input = str_ireplace($op, '', $input);
        }

        // Remove JSON object delimiters that don't belong in plain text
        $input = preg_replace('/\{[^}]*\}/', '', $input);

        return $input;
    }

    // ---------------------------------------------------------------
    // Attack Logging
    // ---------------------------------------------------------------

    /**
     * Log a suspected attack attempt to logs/security.log
     *
     * @param string $type    Attack type label
     * @param string $input   The suspicious input
     * @param string $source  Additional context (file, pattern, etc.)
     */
    public static function logAttack(string $type, string $input, string $source = ''): void {
        $logDir  = __DIR__ . '/../logs/';
        $logFile = $logDir . 'security.log';

        // Create logs directory if missing
        if (!is_dir($logDir)) {
            mkdir($logDir, 0755, true);
        }

        $ip        = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        $uri       = $_SERVER['REQUEST_URI'] ?? 'unknown';
        $timestamp = date('Y-m-d H:i:s');
        $inputSnip = substr($input, 0, 200); // Limit logged input size

        $entry = "[{$timestamp}] [{$type}] IP:{$ip} URI:{$uri} Input:\"{$inputSnip}\" Source:{$source}" . PHP_EOL;

        file_put_contents($logFile, $entry, FILE_APPEND | LOCK_EX);
    }
}
?>
