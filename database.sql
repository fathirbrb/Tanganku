CREATE DATABASE IF NOT EXISTS dgsign_simple;
USE dgsign_simple;

CREATE TABLE IF NOT EXISTS users (
    id_user INT AUTO_INCREMENT PRIMARY KEY,
    nama VARCHAR(100) NOT NULL,
    email VARCHAR(100) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('user','admin') DEFAULT 'user',
    otp_secret VARCHAR(255) NULL,
    otp_enabled TINYINT(1) DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS digital_id_requests (
    id_request INT AUTO_INCREMENT PRIMARY KEY,
    id_user INT NOT NULL,
    role_digital_id VARCHAR(50) NOT NULL,
    passphrase_hash VARCHAR(255) NOT NULL,
    status ENUM('pending','approved','rejected','revoked') DEFAULT 'pending',
    certificate_path VARCHAR(255) NULL,
    p12_path VARCHAR(255) NULL,
    approved_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (id_user) REFERENCES users(id_user) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS documents (
    id_document INT AUTO_INCREMENT PRIMARY KEY,
    id_user INT NOT NULL,
    id_request INT NULL,
    original_filename VARCHAR(255) NOT NULL,
    original_file_path VARCHAR(255) NOT NULL,
    visual_file_path VARCHAR(255) NULL,
    signed_file_path VARCHAR(255) NOT NULL,
    signature_image_path VARCHAR(255) NULL,
    document_hash TEXT NOT NULL,
    signer_name VARCHAR(100) NOT NULL,
    signature_text TEXT NULL,
    status VARCHAR(50) DEFAULT 'Signed',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (id_user) REFERENCES users(id_user) ON DELETE CASCADE,
    FOREIGN KEY (id_request) REFERENCES digital_id_requests(id_request) ON DELETE SET NULL
);

INSERT INTO users (nama, email, password, role, otp_enabled)
SELECT 'Administrator', 'admin@gmail.com',
       'scrypt:32768:8:1$MQSiq1vehgxZlQCj$5d66d4fea9ef295030d56a35e8b54a245645629b4ee33af5ce0de86fa62fec3b0be5aca90b73ebb397a5d265812b857b9d85de12949bb351462ca7a9ed9e854e',
       'admin', 0
WHERE NOT EXISTS (SELECT 1 FROM users WHERE email = 'admin@gmail.com');
