-- Several users, each with a vault (catalog, sources, settings) of their own. The user with the empty
-- vault is the owner of this database's catalog; the others' vaults are databases of their own, in
-- users/<vault>/. Whoever existed before is the owner, and an administrator.
ALTER TABLE users ADD COLUMN vault TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN admin INTEGER NOT NULL DEFAULT 1;

-- Who the user is at the single sign-on provider; '' for a user who never signed in with it.
ALTER TABLE users ADD COLUMN sso_id TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_sso_id ON users(sso_id) WHERE sso_id <> '';

-- An access token looks up one vault. The existing ones look up the owner's.
ALTER TABLE access_tokens ADD COLUMN vault TEXT NOT NULL DEFAULT '';
