-- =====================================================================
-- CIMP - schema.sql  (MySQL / MariaDB version for XAMPP)
-- 7 tables + seed data (roles, categories).
--
-- HOW TO RUN (XAMPP):
--   1. Start Apache and MySQL in the XAMPP Control Panel.
--   2. Open http://localhost/phpmyadmin
--   3. Click the "SQL" tab, paste this whole file, click "Go".
--      (or use Import -> choose this file -> Go)
--   4. Then do the "CREATE DEFAULT ADMIN" step at the bottom of this file.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS cimp
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE cimp;

-- Drop in reverse order so you can safely re-run this file from scratch
-- (WARNING: this deletes all existing CIMP data)
DROP TABLE IF EXISTS comments;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS attachments;
DROP TABLE IF EXISTS incidents;
DROP TABLE IF EXISTS categories;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS roles;

-- ---------------------------------------------------------------------
-- roles
-- ---------------------------------------------------------------------
CREATE TABLE roles (
  role_id      INT AUTO_INCREMENT PRIMARY KEY,
  role_name    VARCHAR(30) NOT NULL UNIQUE,
  permissions  TEXT
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------
CREATE TABLE users (
  user_id        INT AUTO_INCREMENT PRIMARY KEY,
  full_name      VARCHAR(100) NOT NULL,
  email          VARCHAR(150) NOT NULL UNIQUE,
  password_hash  VARCHAR(255) NOT NULL,
  role_id        INT NOT NULL,
  CONSTRAINT fk_users_role FOREIGN KEY (role_id) REFERENCES roles(role_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- categories
-- ---------------------------------------------------------------------
CREATE TABLE categories (
  category_id    INT AUTO_INCREMENT PRIMARY KEY,
  category_name  VARCHAR(50) NOT NULL UNIQUE
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- incidents  (description and updated_at are the two small additions)
-- ---------------------------------------------------------------------
CREATE TABLE incidents (
  incident_id  INT AUTO_INCREMENT PRIMARY KEY,
  title        VARCHAR(200) NOT NULL,
  description  TEXT,
  severity     VARCHAR(10) NOT NULL,
  status       VARCHAR(15) NOT NULL DEFAULT 'New',
  category_id  INT NOT NULL,
  reported_by  INT NOT NULL,
  assigned_to  INT NULL,
  created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

  CONSTRAINT chk_incident_severity CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
  CONSTRAINT chk_incident_status   CHECK (status IN ('New', 'In Progress', 'Resolved', 'Closed')),

  CONSTRAINT fk_incidents_category FOREIGN KEY (category_id) REFERENCES categories(category_id),
  CONSTRAINT fk_incidents_reporter FOREIGN KEY (reported_by) REFERENCES users(user_id),
  CONSTRAINT fk_incidents_assignee FOREIGN KEY (assigned_to) REFERENCES users(user_id),

  -- Indexes (the proposal asks for indexed incident tables)
  INDEX idx_incidents_status   (status),
  INDEX idx_incidents_severity (severity),
  INDEX idx_incidents_category (category_id),
  INDEX idx_incidents_assigned (assigned_to)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- attachments  (file_path is the addition: the stored filename on disk)
-- ---------------------------------------------------------------------
CREATE TABLE attachments (
  attachment_id  INT AUTO_INCREMENT PRIMARY KEY,
  incident_id    INT NOT NULL,
  file_name      VARCHAR(255) NOT NULL,
  file_path      VARCHAR(255) NOT NULL,
  uploaded_by    INT NOT NULL,
  CONSTRAINT fk_attach_incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
  CONSTRAINT fk_attach_user     FOREIGN KEY (uploaded_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- audit_logs  (incident_id is nullable: login/register are not tied to an incident)
-- ---------------------------------------------------------------------
CREATE TABLE audit_logs (
  log_id        INT AUTO_INCREMENT PRIMARY KEY,
  incident_id   INT NULL,
  performed_by  INT NOT NULL,
  action        VARCHAR(255) NOT NULL,
  `timestamp`   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_audit_incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE SET NULL,
  CONSTRAINT fk_audit_user     FOREIGN KEY (performed_by) REFERENCES users(user_id),
  INDEX idx_audit_incident (incident_id),
  INDEX idx_audit_time (`timestamp`)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- comments  (same definition as upgrade.sql)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS comments (
  comment_id   INT AUTO_INCREMENT PRIMARY KEY,
  incident_id  INT NOT NULL,
  user_id      INT NOT NULL,
  body         TEXT NOT NULL,
  created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_comments_incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
  CONSTRAINT fk_comments_user     FOREIGN KEY (user_id) REFERENCES users(user_id),
  INDEX idx_comments_incident (incident_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- SEED DATA
-- ---------------------------------------------------------------------
INSERT INTO roles (role_name, permissions) VALUES
  ('admin',      'Full access: manage users and roles, all incident actions, view audit logs'),
  ('analyst',    'Create incidents, upload evidence, update status of own assigned incidents'),
  ('manager',    'View all, change status, assign and reassign incidents'),
  ('compliance', 'Read-only access to incidents, dashboard and audit logs');

INSERT INTO categories (category_name) VALUES
  ('Phishing'),
  ('Malware'),
  ('Ransomware'),
  ('Data Breach'),
  ('Unauthorized Access'),
  ('DDoS'),
  ('Insider Threat'),
  ('Other');

-- =====================================================================
-- CREATE DEFAULT ADMIN  (do this AFTER running everything above)
--
-- The admin password must be stored as a bcrypt hash, so it cannot be
-- typed directly here. Do this once:
--
-- 1. Open PowerShell and run:
--      cd C:\Projects\CIMP\backend
--      node -e "console.log(require('bcryptjs').hashSync('Admin@123', 10))"
--    It prints a long text starting with $2a$10$...  Copy it.
--
-- 2. In phpMyAdmin (database "cimp", SQL tab), run this, replacing
--    PASTE_HASH_HERE with the text you copied (keep the quotes):
--
-- INSERT INTO users (full_name, email, password_hash, role_id)
-- VALUES ('System Admin', 'admin@cimp.local', 'PASTE_HASH_HERE',
--         (SELECT role_id FROM roles WHERE role_name = 'admin'));
--
-- 3. Log in with admin@cimp.local / Admin@123, then change the password.
-- =====================================================================
