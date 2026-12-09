#!/usr/bin/env bash
# Dev only: runs once on first Postgres container start. Creates the owner and app roles.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U postgres \
  -v owner_password="$EHS_OWNER_PASSWORD" -v app_password="$EHS_APP_PASSWORD" \
  -f /dev/stdin <<'SQL'
CREATE ROLE ehs_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE ehs_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE DATABASE ehs OWNER ehs_owner;
\connect ehs
CREATE EXTENSION IF NOT EXISTS pgcrypto;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO ehs_owner;
SQL
