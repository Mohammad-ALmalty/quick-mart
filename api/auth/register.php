<?php
/**
 * Registration API Handler – Security Hardened
 */
require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../includes/security.php';
require_once __DIR__ . '/../../includes/auth.php';

// Only accept POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: ../../pages/register.php?error=invalid');
    exit();
}

// Get form data and sanitize against injection
// $staff_id is now auto-generated
$full_name = Security::sanitizeInput(trim($_POST['full_name'] ?? ''), 'name');
$email = Security::sanitizeInput(trim($_POST['email'] ?? ''), 'email');
$password = $_POST['password'] ?? '';          // kept raw; hashed immediately below
$confirm_password = $_POST['confirm_password'] ?? '';

// Validate required fields
if (empty($full_name) || empty($email) || empty($password)) {
    header('Location: ../../pages/register.php?error=empty');
    exit();
}

// Validate email format
if (!isValidEmail($email)) {
    header('Location: ../../pages/register.php?error=invalid_email&field=email');
    exit();
}

// Validate password strength
if (!isValidPassword($password)) {
    header('Location: ../../pages/register.php?error=weak_password&field=password');
    exit();
}

// Check password confirmation
if ($password !== $confirm_password) {
    header('Location: ../../pages/register.php?error=password_mismatch');
    exit();
}

try {
    $db = getDB();

    // Generate Staff ID automatically
    $staff_id = generateStaffId($db);

    // Safety check: ensure unique (though logic handles sequence)
    $stmt = $db->prepare("SELECT staff_id FROM staff WHERE staff_id = ?");
    $stmt->execute([$staff_id]);
    if ($stmt->fetch()) {
        // Fallback: try one more time or fail gracefully
        $staff_id = generateStaffId($db);
    }

    // Check if email already exists
    $stmt = $db->prepare("SELECT staff_id FROM staff WHERE email = ?");
    $stmt->execute([$email]);
    if ($stmt->fetch()) {
        header('Location: ../../pages/register.php?error=email_exists&field=email');
        exit();
    }

    // Get registration code if provided and sanitize it
    $registration_code = Security::sanitizeInput(trim($_POST['registration_code'] ?? ''));

    $role = 'staff'; // Default role
    $is_active = 0;  // Default: pending approval

    // Verify registration code if provided
    if (!empty($registration_code)) {
        $stmt = $db->prepare("SELECT code_id, role, usage_count, max_usage FROM registration_codes WHERE code = ? AND is_active = 1");
        $stmt->execute([$registration_code]);
        $code_data = $stmt->fetch();

        if ($code_data) {
            // Check if usage limit reached
            if ($code_data['usage_count'] >= $code_data['max_usage']) {
                header('Location: ../../pages/register.php?error=code_expired&field=code');
                exit();
            }

            // Valid code: set role and activate immediately
            $role = $code_data['role'];
            $is_active = 1;

            // Update usage count and auto-disable if limit reached
            $new_usage = $code_data['usage_count'] + 1;
            $should_deactivate = ($new_usage >= $code_data['max_usage']) ? 0 : 1;

            $update_stmt = $db->prepare("UPDATE registration_codes SET usage_count = ?, is_active = ? WHERE code_id = ?");
            $update_stmt->execute([$new_usage, $should_deactivate, $code_data['code_id']]);
        } else {
            // Invalid code
            header('Location: ../../pages/register.php?error=invalid_code&field=code');
            exit();
        }
    }

    // Hash password
    $hashed_password = password_hash($password, PASSWORD_BCRYPT);

    // Insert new staff member with determined role and active status
    $stmt = $db->prepare("INSERT INTO staff (staff_id, full_name, email, password, role, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, NOW())");
    $stmt->execute([$staff_id, $full_name, $email, $hashed_password, $role, $is_active]);

    // Redirect based on registration type
    if ($is_active == 1) {
        // Direct activation: can login immediately
        header('Location: ../../pages/login.php?success=registered');
    } else {
        // Pending approval
        header('Location: ../../pages/login.php?success=pending_approval');
    }
    exit();

} catch (PDOException $e) {
    error_log("Registration error: " . $e->getMessage());
    header('Location: ../../pages/register.php?error=server');
    exit();
}
?>