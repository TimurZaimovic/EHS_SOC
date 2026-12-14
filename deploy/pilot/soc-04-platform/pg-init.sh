#!/usr/bin/env bash
# Runs once, on the first start of the postgres container (empty data volume).
# ehs_owner owns the schema and runs migrations; ehs_app is what the API and workers use
# (not the owner, so RLS always applies). Keycloak gets its own database and role.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U postgres \
  -v owner_password="$EHS_OWNER_PASSWORD" -v app_password="$EHS_APP_PASSWORD" \
  -v kc_password="$KEYCLOAK_DB_PASSWORD" \
  -f /dev/stdin <<'SQL'
CREATE ROLE ehs_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE ehs_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE DATABASE ehs OWNER ehs_owner;
CREATE ROLE keycloak LOGIN PASSWORD :'kc_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE keycloak OWNER keycloak;
\connect ehs
CREATE EXTENSION IF NOT EXISTS pgcrypto;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO ehs_owner;
SQL
