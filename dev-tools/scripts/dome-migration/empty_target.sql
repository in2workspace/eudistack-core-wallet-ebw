-- Antes de importar — Comprobar que el esquema del wallet del tenant destino no tiene
-- credenciales ni claves y, si lo que hay son pruebas descartables, vaciarlo.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=dome-dev2_business_wallet -f empty_target.sql
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=dome-dev2_business_wallet -v confirm=yes -f empty_target.sql
--
-- Sin confirm solo cuenta: credenciales y claves deben ser 0 para migrar. Con confirm=yes
-- borra, en una transacción, las credenciales y las claves de los titulares. Las cuentas
-- (wallet_user, con sus passkeys) no se borran: el recuento es informativo.
--
-- Solo para pruebas descartables, nunca en un tenant con datos reales.
--
-- El esquema es obligatorio (sin valor por defecto) para no vaciar otro tenant por error.

\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<esquema del wallet del tenant> (por ejemplo, dome-dev2_business_wallet)'; END $$;
\endif

\echo '== Filas en el destino: wallet_credential y holder_key a 0 para migrar'
SELECT 'wallet_user' AS table_name, COUNT(*) AS count FROM :"schema".wallet_user
UNION ALL
SELECT 'holder_key', COUNT(*) FROM :"schema".holder_key
UNION ALL
SELECT 'wallet_credential', COUNT(*) FROM :"schema".wallet_credential;

\if :{?confirm}
\if :confirm
BEGIN;

DELETE FROM :"schema".wallet_credential;
DELETE FROM :"schema".holder_key;

COMMIT;

\echo '== Después de vaciar: holder_key y wallet_credential a 0'
SELECT 'wallet_user' AS table_name, COUNT(*) AS count FROM :"schema".wallet_user
UNION ALL
SELECT 'holder_key', COUNT(*) FROM :"schema".holder_key
UNION ALL
SELECT 'wallet_credential', COUNT(*) FROM :"schema".wallet_credential;
\endif
\else
\echo 'Solo recuento. Para vaciar (pruebas descartables): -v confirm=yes'
\endif
