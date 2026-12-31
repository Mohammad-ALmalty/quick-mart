-- Add Registration Codes Table and Default Codes
-- Run this script to add the registration codes feature to existing database

USE ioms_quickmart;

-- Create Registration Codes Table if not exists
CREATE TABLE IF NOT EXISTS registration_codes (
    code_id INT AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(50) UNIQUE NOT NULL,
    role ENUM('admin', 'staff') NOT NULL,
    description VARCHAR(200),
    is_active TINYINT(1) DEFAULT 1,
    usage_count INT DEFAULT 0,
    max_usage INT DEFAULT 10,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(50),
    FOREIGN KEY (created_by) REFERENCES staff(staff_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Insert default registration codes (ignore if already exists)
INSERT IGNORE INTO registration_codes (code, role, description, created_by) VALUES
('ADMIN2026', 'admin', 'Admin Registration Code', 'ADMIN001'),
('STAFF2026', 'staff', 'Staff Registration Code', 'ADMIN001');

-- Verify the codes were added
SELECT 'Registration Codes Created:' as Status;
SELECT code, role, usage_count, max_usage, is_active, description 
FROM registration_codes;


