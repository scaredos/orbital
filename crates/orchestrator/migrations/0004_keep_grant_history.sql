-- Removing a node used to cascade-delete its grants, and with them the reason and approver of every
-- past session on it. Grants now stay (node_id goes NULL); remove_node revokes the open ones.
ALTER TABLE grants ALTER COLUMN node_id DROP NOT NULL;
ALTER TABLE grants DROP CONSTRAINT grants_node_id_fkey;
ALTER TABLE grants ADD CONSTRAINT grants_node_id_fkey FOREIGN KEY (node_id) REFERENCES nodes ON DELETE SET NULL;
