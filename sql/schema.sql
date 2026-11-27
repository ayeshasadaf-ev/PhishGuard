-- Optional (Stage 3). The app also creates the table automatically.
CREATE DATABASE IF NOT EXISTS phishguard;
USE phishguard;

CREATE TABLE IF NOT EXISTS scans (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  scanned_at DATETIME NOT NULL,
  score INT NOT NULL,
  verdict VARCHAR(20) NOT NULL,
  text VARCHAR(700) NOT NULL,
  severity VARCHAR(10) NOT NULL,
  findings INT NOT NULL,
  tags VARCHAR(500) NOT NULL,
  domains VARCHAR(700) NOT NULL,
  status VARCHAR(20) NOT NULL
);
