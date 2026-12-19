-- openGym Cloudflare self-host schema.
-- Auth and small documents are JSON rows; media bytes live in private R2; profile state is
-- chunked so no D1 row approaches the 2 MB row limit.
CREATE TABLE IF NOT EXISTS documents (
  scope TEXT NOT NULL,
  id TEXT NOT NULL,
  body TEXT NOT NULL,
  updated INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope, id)
);
CREATE INDEX IF NOT EXISTS documents_scope ON documents(scope);

-- Optimistic concurrency for multi-document mutations: compare the old body in the same D1
-- transaction (pattern adapted from linyuchao123/OpenGym cloudflare/).
CREATE TABLE IF NOT EXISTS document_checks (
  scope TEXT NOT NULL,
  id TEXT NOT NULL,
  expected TEXT
);
CREATE TRIGGER IF NOT EXISTS check_document BEFORE INSERT ON document_checks BEGIN
  SELECT CASE
    WHEN (SELECT body FROM documents WHERE scope = NEW.scope AND id = NEW.id) IS NOT NEW.expected
    THEN RAISE(ABORT, 'revision-conflict')
  END;
END;

CREATE TABLE IF NOT EXISTS states (
  uid TEXT PRIMARY KEY,
  rev INTEGER NOT NULL,
  wid TEXT,
  size INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS state_chunks (
  uid TEXT NOT NULL,
  idx INTEGER NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY (uid, idx)
);
CREATE TABLE IF NOT EXISTS state_checks (
  uid TEXT NOT NULL,
  expected_rev INTEGER NOT NULL,
  expected_wid TEXT,
  expected_exists INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS check_state BEFORE INSERT ON state_checks BEGIN
  SELECT CASE
    WHEN NEW.expected_exists = 0 AND EXISTS(SELECT 1 FROM states WHERE uid = NEW.uid)
      THEN RAISE(ABORT, 'revision-conflict')
    WHEN NEW.expected_exists = 1 AND NOT EXISTS(
      SELECT 1 FROM states
      WHERE uid = NEW.uid AND rev = NEW.expected_rev
        AND (NEW.expected_wid IS NULL OR wid = NEW.expected_wid)
    ) THEN RAISE(ABORT, 'revision-conflict')
  END;
END;

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  hits INTEGER NOT NULL,
  expires INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS media (
  owner TEXT NOT NULL,
  hash TEXT NOT NULL,
  mime TEXT NOT NULL,
  ext TEXT NOT NULL,
  size INTEGER NOT NULL CHECK(size > 0),
  r2_key TEXT NOT NULL UNIQUE,
  created INTEGER NOT NULL,
  PRIMARY KEY(owner, hash)
);
CREATE INDEX IF NOT EXISTS media_owner ON media(owner);
CREATE TABLE IF NOT EXISTS media_gc (
  owner TEXT NOT NULL,
  hash TEXT NOT NULL,
  since INTEGER NOT NULL,
  PRIMARY KEY(owner, hash)
);
