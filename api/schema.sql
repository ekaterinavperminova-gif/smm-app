CREATE TABLE IF NOT EXISTS content_actions (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  processed_at INTEGER,
  error TEXT
);

CREATE INDEX IF NOT EXISTS content_actions_status_created
  ON content_actions(status, created_at);

CREATE INDEX IF NOT EXISTS content_actions_code_action
  ON content_actions(code, action, created_at);
