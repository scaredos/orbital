-- Service accounts: non-interactive API callers. Permissions come from their groups through role bindings,
-- like any user. `sensitive` tokens may pass step-up checks (see auth.rs).
ALTER TABLE users ADD COLUMN service BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN created_by TEXT;
ALTER TABLE api_tokens ADD COLUMN sensitive BOOLEAN NOT NULL DEFAULT false;
