-- A refresh token of a login through a tenant's own identity provider
-- carries the provider's name, so that a session made of the token reads
-- that provider, as the login's session did, and not a provider of the
-- same name registered with the service. A row from before the column has
-- no name: the session made of it reads the registered providers, as it
-- did until now.
ALTER TABLE refresh_tokens ADD COLUMN tenant_provider TEXT;
