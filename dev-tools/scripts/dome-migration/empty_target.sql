-- Antes de importar — Comprobar que el esquema del wallet del tenant destino no tiene
-- credenciales ni claves.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<tenant>_business_wallet -f empty_target.sql
--
-- Por ejemplo, -v schema=dome_business_wallet o -v schema=dome-dev2_business_wallet (con
-- guion, tal cual y sin comillas: el script lo cita).
--
-- Solo lee. holder_key y wallet_credential deben ser 0 para migrar. Si alguno no es 0, la
-- migración se detiene y se investiga de dónde salen esas filas antes de seguir: este script
-- no borra nada. El recuento de cuentas (wallet_user) es informativo: puede haber usuarios
-- que se registraron antes de la migración, y la migración los reutiliza.
--
-- El esquema es obligatorio (sin valor por defecto) para no comprobar otro tenant por error.

\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<esquema del wallet del tenant> (por ejemplo, dome_business_wallet)'; END $$;
\endif

\echo '== Filas en el destino: holder_key y wallet_credential a 0 para migrar. Si no, detener la migración e investigar'
SELECT 'wallet_user' AS table_name, COUNT(*) AS count FROM :"schema".wallet_user
UNION ALL
SELECT 'holder_key', COUNT(*) FROM :"schema".holder_key
UNION ALL
SELECT 'wallet_credential', COUNT(*) FROM :"schema".wallet_credential;
