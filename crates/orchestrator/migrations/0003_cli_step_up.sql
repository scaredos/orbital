-- CLI tokens carry the IdP's auth_time too (api_tokens.auth_time already exists), so step-up applies to them.
ALTER TABLE login_codes ADD COLUMN auth_time TIMESTAMPTZ;
