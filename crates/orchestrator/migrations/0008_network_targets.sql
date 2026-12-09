-- Network targets: host:port endpoints on a node's network that the node proxies to, like its own services.
-- name -> {"kind": "ssh"|"http"|"https", "host": ..., "port": ...}; pushed to the agent over the control channel.
ALTER TABLE nodes ADD COLUMN targets jsonb NOT NULL DEFAULT '{}';
-- What the agent reported at its last handshake: the CIDRs it lets targets point into (NULL = an agent too old
-- for network targets) and the public half of its node SSH key (the private half never leaves the node).
ALTER TABLE nodes ADD COLUMN allow_networks jsonb;
ALTER TABLE nodes ADD COLUMN ssh_key text;
