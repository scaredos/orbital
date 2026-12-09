-- HTTPS app access. The portal mints a single-use handoff code (60 s) for one app host; the app host
-- trades it for its own host-only cookie, so the portal session cookie never reaches an app.
CREATE TABLE app_tokens (
    token_hash TEXT PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('handoff', 'cookie')),
    grant_id   UUID NOT NULL REFERENCES grants ON DELETE CASCADE,
    host       TEXT NOT NULL,
    session_id UUID REFERENCES sessions ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

-- One http.request audit event per proxied request; the portal counts them per session.
CREATE INDEX audit_events_session ON audit_events ((data->>'session'));
