-- Codes and session tokens are stored only as keyed hashes. No passwords and no card data are ever stored.
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  stripe_customer TEXT UNIQUE,
  open_checkout TEXT, -- the one Stripe checkout page this customer may have open
  checkout_lock INTEGER,
  created_at INTEGER NOT NULL
);

-- id is a hash of a secret kept by the browser that asked for the code.
CREATE TABLE login_codes (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

-- One row per purchase. exam is an exam id, or 'all' for a subscription.
CREATE TABLE access (
  source TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  exam TEXT NOT NULL,
  plan TEXT NOT NULL,
  active INTEGER NOT NULL,
  ends_at INTEGER,
  payment_intent TEXT,
  event_at INTEGER NOT NULL,
  renews INTEGER NOT NULL DEFAULT 0, -- 1 while Stripe may still charge the card again
  started_at INTEGER,
  closed INTEGER NOT NULL DEFAULT 0, -- 1 after Stripe deletes the subscription, for good
  live INTEGER NOT NULL DEFAULT 0 -- 1 for real money, 0 for Stripe test mode
);
CREATE INDEX access_user ON access(user_id);
CREATE INDEX access_payment ON access(payment_intent);

-- Emails about subscriptions. A row is written first and sent second, so a failed send is tried again later.
CREATE TABLE emails (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  claimed_at INTEGER,
  tries INTEGER NOT NULL DEFAULT 0,
  sent_at INTEGER
);

-- Refunded and disputed payments, kept so the order of Stripe's events doesn't matter. open = 0 after a dispute is won.
CREATE TABLE returned_payments (id TEXT PRIMARY KEY, payment_intent TEXT NOT NULL, open INTEGER NOT NULL);
CREATE INDEX returned_payment ON returned_payments(payment_intent);

CREATE TABLE stripe_events (id TEXT PRIMARY KEY, type TEXT NOT NULL, received_at INTEGER NOT NULL);
CREATE TABLE rate_limits (key TEXT PRIMARY KEY, hits INTEGER NOT NULL, resets_at INTEGER NOT NULL);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, user_id TEXT, action TEXT NOT NULL, detail TEXT);
CREATE TABLE banks (exam TEXT NOT NULL, part INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (exam, part));
