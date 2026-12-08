-- Remote agent updates: what each node runs, and staged rollouts of the bundled agent release.
ALTER TABLE nodes ADD COLUMN arch TEXT;

CREATE TABLE rollouts (
    id          UUID PRIMARY KEY,
    -- {"node": "<name>"} or {"labels": {...}}
    selector    JSONB NOT NULL,
    -- running | succeeded | failed | cancelled
    status      TEXT NOT NULL DEFAULT 'running',
    auto        BOOLEAN NOT NULL DEFAULT false,
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);

CREATE TABLE node_updates (
    rollout_id   UUID NOT NULL REFERENCES rollouts ON DELETE CASCADE,
    node_id      UUID REFERENCES nodes ON DELETE SET NULL,
    node_name    TEXT NOT NULL,
    -- 0 = one canary node, 1 = the next 10%, 2 = the rest; a wave starts once the one before it succeeded
    wave         INT NOT NULL,
    from_version TEXT,
    to_version   TEXT NOT NULL,
    -- queued | sent | succeeded | failed | skipped
    status       TEXT NOT NULL DEFAULT 'queued',
    sent_at      TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,
    error        TEXT,
    PRIMARY KEY (rollout_id, node_name)
);
CREATE INDEX node_updates_open ON node_updates (status) WHERE status IN ('queued', 'sent');

UPDATE roles SET permissions = permissions || ARRAY['nodes:update'] WHERE name IN ('admin', 'team-admin');
