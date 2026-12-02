-- RBAC database (SQLite). Runs automatically every time the server starts.

-- The roles, and the dashboard page each role is sent to after login
CREATE TABLE IF NOT EXISTS roles (
  name  TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  page  TEXT NOT NULL
);

-- Every account. role must be one of the rows in roles.
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  full_name     TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL REFERENCES roles(name),
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_login    TEXT
);
