-- The email list. confirmed_at is empty until the person says yes. id is the secret in their confirm and unsubscribe links.
CREATE TABLE IF NOT EXISTS subscribers (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL,
  asked_at INTEGER NOT NULL,
  sent_at INTEGER,
  confirmed_at INTEGER
);
-- Daily totals. Nothing in this table points to a person.
CREATE TABLE IF NOT EXISTS stats (day TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, source TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, kind, name, source)) WITHOUT ROWID;
-- Which link or site a customer came from before they made an account, such as tiktok.
CREATE TABLE IF NOT EXISTS user_source (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, source TEXT NOT NULL);
