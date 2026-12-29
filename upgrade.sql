-- =====================================================================
-- CIMP - upgrade.sql  (adds the "comments" table)
--
-- SAFE to run on your existing database: it does NOT delete or change
-- any existing data. Running it twice does no harm.
--
-- HOW TO RUN (XAMPP):
--   1. Start MySQL in the XAMPP Control Panel.
--   2. Open http://localhost/phpmyadmin
--   3. Click the "cimp" database on the left.
--   4. Click the "SQL" tab, paste this whole file, click "Go".
-- =====================================================================

USE cimp;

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
