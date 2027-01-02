#!/bin/bash
# Executed by the official Postgres image only when initdb creates a cluster.
set -eu
umask 077
export REIGN_ROLE_PASSWORD
REIGN_ROLE_PASSWORD="$(cat /run/pg-owner/reign.pass)"
psql -X -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
\getenv role_password REIGN_ROLE_PASSWORD
CREATE ROLE reignops LOGIN CREATEROLE CREATEDB NOSUPERUSER PASSWORD :'role_password';
CREATE DATABASE reign OWNER reignops;
REVOKE ALL ON DATABASE reign FROM PUBLIC;
SQL
unset REIGN_ROLE_PASSWORD
touch /run/pg-owner/initialized
