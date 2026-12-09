-- Run once per database server as a superuser, before migrations.
-- Replace the passwords via your secrets manager / provisioning tool; never commit real ones.
--
--   ehs_owner : owns the schema, runs Alembic migrations, owns SECURITY DEFINER functions
--   ehs_app   : used by the API and workers; does NOT own tables, so RLS always applies
CREATE ROLE ehs_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE ehs_app   LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE DATABASE ehs OWNER ehs_owner;
\connect ehs
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO ehs_owner;
