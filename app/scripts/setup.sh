#!/bin/bash
# Creates the database, the least-privilege role, the keystore, and the demo accounts.
# Running it again deletes the ConfTrack database. It does not touch any other database.
set -euo pipefail
cd "$(dirname "$0")/.."

DB_PASS="$(openssl rand -hex 24)"
KS_PASS="$(openssl rand -hex 24)"

sudo -n -u postgres psql -v ON_ERROR_STOP=1 <<SQL
SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE datname = 'conftrack' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS conftrack;
DROP ROLE IF EXISTS conftrack_app;
CREATE ROLE conftrack_app LOGIN PASSWORD '${DB_PASS}';
CREATE DATABASE conftrack OWNER postgres;
SQL

sudo -n -u postgres psql -d conftrack -v ON_ERROR_STOP=1 -f sql/02-schema.sql

mkdir -p secrets
umask 077
cat > secrets/local.properties <<EOF
db.url=jdbc:postgresql://127.0.0.1:5432/conftrack?sslmode=disable
db.user=conftrack_app
db.password=${DB_PASS}
keystore.path=secrets/conftrack.p12
keystore.password=${KS_PASS}
EOF
chmod 600 secrets/local.properties

mvn -q -DskipTests exec:java -Dexec.args=init
mvn -q -DskipTests exec:java -Dexec.args=seed
echo "ConfTrack is ready. Demo password is in the README. Chair code: mvn -q exec:java -Dexec.args=totp"
