# Runbook: Migración de usuarios y credenciales DOME Wallet → EUDIStack EBW

**Sistema origen:** DOME Wallet (`in2-wallet-core-api` 2.0.7) del entorno de DOME que se migra (SBX, DEV2, PRD…) — login con Keycloak, credenciales en PostgreSQL, claves de holder en Vault
**Sistema destino:** EUDIStack EBW — schema `<tenant>_business_wallet` del tenant de destino (por ejemplo, `dome_business_wallet` para DOME SBX y PRD; `dome-dev2_business_wallet` para DOME DEV2)
**Tablas destino:** `wallet_user`, `holder_key`, `wallet_credential`
**Tipos de credencial:** `LEARCredentialEmployee`, `LEARCredentialMachine`, `gx:LabelCredential`
**Revisión:** 2.6 · 2026-12-23 — correcciones de la revisión: comprobar la versión 2.0.7 del wallet de origen (si no coincide, la migración se detiene); origen congelado desde la exportación; `empty_target.sql` otra vez justo antes de importar; carpeta de trabajo fuera del repositorio · 2.5 · 2026-12-22 — genérico para cualquier entorno de DOME y tenant de destino (`<tenant>`, valores de origen por entorno en 4.1); `empty_target.sql` solo cuenta: si el destino tiene claves o credenciales, la migración se detiene · 2.4 · 2026-12-11 — comprobación del destino con `empty_target.sql`; `\cd` antes de cada `\copy`; cada SQL con su propia llamada a `psql` y *keepalives* en la conexión · 2.3 · 2026-12-10 — se migran las `gx:LabelCredential` (sin clave, con los valores que guarda el EBW), metadatos del emisor de la label, motivos de skip y validación de las credenciales sin clave · 2.2 · 2026-12-10 — Keycloak en otra base de datos (`iam`) y realm del wallet (`dome-wallet`), no el de SBX (era `dome-issuer`); `\copy` en una sola línea · 2.1 · 2026-12-03 — exportación del Vault con `export_vault_keys.py` (KV v1, rutas `kv/data/<did>`) · 2.0 · 2026-12-03 — tenant destino como parámetro, paso de usuarios (`build_users.py`), consultas de exportación corregidas, token de Vault, `bound`/`custody_mode` del EBW actual. 1.x — migración DOME SBX → STG (julio de 2026)

---

## 1. Contexto

En el wallet de origen el usuario entra con Keycloak; sus credenciales están en PostgreSQL (`wallet.credential`) y la clave privada de cada credencial de persona, en Vault. En el EBW la cuenta se identifica por el email (email + código y después passkey) y cada credencial pertenece a una cuenta (`wallet_credential.user_id` y `holder_key.holder_id`, ambos `NOT NULL`). El EBW **no** asocia credenciales a una cuenta después de crearla.

Por eso la migración crea primero las cuentas, con el email de Keycloak, y después las claves y las credenciales de esas cuentas. Cuando el usuario entra en el EBW con ese email:

1. Pide el código y lo introduce: el EBW reconoce la cuenta (ya existe).
2. Crea su passkey (la cuenta migrada no tiene ninguna).
3. Ve sus credenciales migradas y puede presentarlas: la clave está en `holder_key` y el tenant tiene custodia en servidor (`wallet_mode = server`, `key_manager = db`).

Las credenciales `LEARCredentialMachine` y `gx:LabelCredential` no tienen clave de holder en el Vault: se migran solo a `wallet_credential`, con `holder_key_id = NULL`, `bound = FALSE`, `custody_mode = NULL` y `passkey_id = NULL` (sección 4.4). El EBW las lista en cualquier sesión del usuario, pero el wallet no puede presentarlas: para presentar necesita la clave del titular.

---

## 2. Archivos del proceso

| Archivo | Descripción |
|---|---|
| `empty_target.sql` | Antes de importar: cuenta cuentas, claves y credenciales del tenant destino. Solo lee |
| `export_vault_keys.py` | Exporta las claves del Vault de origen |
| `all_keys.txt` | `did:key` del Vault |
| `vault_keys.csv` | Export del Vault: `did_key` y componentes JWK (`d`, `x`, `y`, `kty`, `crv`, `alg`) |
| `credentials.csv` | Export de la BD del wallet de origen: `wallet.credential` |
| `user_entity.csv` | Export de la BD de Keycloak: usuarios del realm del wallet |
| `joiner.py` | Une vault_keys + credentials + user_entity en `unified_data.csv` |
| `build_users.py` | Selecciona los usuarios a migrar y genera sus cuentas |
| `generate_migration.py` | Genera los SQL de claves y credenciales de las cuentas migradas |
| `migration_target.py` | Tenant destino y esquema, común a los dos anteriores |
| `migration_users.sql` | INSERTs en `wallet_user` (una transacción) |
| `migrated_users.csv` | Emails de las cuentas migradas (entrada de `generate_migration.py`) |
| `users_skipped.csv` | Usuarios de Keycloak no migrados, con el motivo |
| `migration_private_keys.sql` | INSERTs en `holder_key` (una transacción) |
| `migration_credentials.sql` | INSERTs en `wallet_credential` (una transacción) |
| `skipped.csv` | Credenciales no migradas, con el motivo |
| `rollback.sql` | DELETEs exactos de las claves y credenciales migradas |
| `rollback_users.sql` | DELETE de las cuentas creadas por la migración que nadie ha usado |

> Los CSV y los SQL contienen claves privadas y datos personales. `.gitignore` los excluye: no se suben al repositorio y se borran al terminar (sección 10).

---

## 3. Prerrequisitos

- [ ] Python 3.10+ (`python --version`). Sin dependencias externas.
- [ ] Acceso de lectura a la BD del wallet de origen y a la BD de Keycloak; `kubectl` con el contexto del clúster de origen y permiso para leer el secreto `wallet-vault-unseal-secret` y hacer `exec` en el pod del Vault.
- [ ] Acceso de escritura a la BD destino (`psql`, pgAdmin o DBeaver). En `TARGET_DATABASE_URL`, *keepalives* (`&keepalives=1&keepalives_idle=30&keepalives_interval=10&keepalives_count=3`): el RDS corta las conexiones inactivas.
- [ ] **Versión del wallet de origen: `in2-wallet-core-api` 2.0.7.** Los scripts leen sus tablas y su Vault tal como los deja esa versión. Comprobar la imagen desplegada en el clúster de origen (o en `dome-gitops/<entorno>`):
  ```bash
  kubectl get deployments -n <namespace> -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.template.spec.containers[*].image}{"\n"}{end}' | grep -i wallet
  ```
  La etiqueta de la imagen del wallet debe ser `2.0.7`. **Si no coincide, la migración se detiene**: hay que revisar los scripts contra esa versión antes de seguir.
- [ ] Origen congelado durante la ventana (guía de la migración de platform-dev, `guia-migrar-datos-dome.md` §3.1): desde la exportación hasta el cambio de DNS no se emite, no se revoca y no se usa el wallet de origen. Lo que pase en el origen después de exportar no se migra.
- [ ] Sin claves ni credenciales en el tenant destino:
  ```bash
  psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<tenant>_business_wallet -f empty_target.sql
  ```
  `holder_key` y `wallet_credential` deben ser 0. **Si alguno no es 0, la migración se detiene** y se investiga de dónde salen esas filas: estos scripts no vacían el destino. El recuento de cuentas es informativo (sección 4.3).
- [ ] Tenant destino creado en el EBW, con Flyway aplicado y perfil `server` / `db`:
  ```sql
  SELECT wallet_mode, key_manager FROM "<tenant>_business_wallet".tenant_wallet_profile;
  -- server | db
  ```
- [ ] `realm_id` del realm del wallet en el Keycloak de origen (sección 4.2).
- [ ] Decidido qué usuarios se migran (sección 4.3).

---

## 4. Paso a paso

Todos los comandos se ejecutan desde el directorio donde están los CSV. Los scripts se pueden llamar con su ruta (`python <ruta>/joiner.py`): leen y escriben los ficheros del directorio actual.

**Ese directorio de trabajo va fuera del repositorio** (una carpeta del usuario, a poder ser cifrada), nunca dentro de `dome-migration/`: en él quedan claves privadas (`vault_keys.csv`), los `did:key` (`all_keys.txt`), las listas de correos de `--only` / `--exclude` y datos personales, y el `.gitignore` de esta carpeta no puede cubrir todos los nombres que se usen.

### 4.1 Exportar datos del sistema origen

Tres fuentes, de tres sistemas distintos. Los valores de origen dependen del entorno de DOME: se comprueban en su despliegue (`dome-gitops/<entorno>`) antes de empezar. Los ejemplos son los de DOME DEV2 (`dome-gitops/ionos_dev2`), que coinciden con SBX:

| Valor | Dónde se usa | Ejemplo (SBX, DEV2) |
|---|---|---|
| Namespace del Vault | `export_vault_keys.py --namespace` | `in2` |
| Pod del Vault | `export_vault_keys.py --pod` | `wallet-vault-server-0` |
| Secreto con el token raíz | `export_vault_keys.py --secret` | `wallet-vault-unseal-secret` |
| BD y usuario del wallet | exportación de `credentials.csv` | base `identity`, usuario `identity_wallet` |
| BD y usuario de Keycloak | exportación de `user_entity.csv` | base `iam`, usuario `iam_keycloak` |
| Realm del wallet | `joiner.py` y `build_users.py --realm` | `dome-wallet` (su `realm_id`, con la consulta de más abajo) |
| Issuer de origen | comparación de `_ISSUER_METADATA` (4.4) | `/.well-known/openid-credential-issuer` del Issuer de ese entorno |

#### vault_keys.csv — claves privadas del Vault

Cómo guarda las claves el wallet de origen (código de `in2-wallet-core-api` y despliegue del Vault, p. ej. `dome-gitops/ionos_dev2/in2/vault`):

- Vault en un pod del clúster de origen (en SBX y DEV2, `wallet-vault-server-0` del namespace `in2`), con el motor `kv` habilitado como **KV versión 1** (`vault secrets enable -version=1 kv`).
- El wallet escribe con rutas de estilo KV v2, así que en v1 `data/` es parte literal de la ruta: un secreto por clave en `kv/data/<did:key>`.
- Contenido de cada secreto: `{"data": {"<did:key>": "<JWK privado como texto>"}}`, con `kty`, `crv`, `x`, `y`, `d` y `alg` (`ES256`).
- El token raíz es el campo `root` del secreto de Kubernetes que desbloquea el Vault (en SBX y DEV2, `wallet-vault-unseal-secret`).
- El sistema de ficheros del pod es de solo lectura: no se puede dejar nada en él.

Cómo se hizo en SBX (según su autor): `vault login <token>` y `vault kv list kv/data/` en una sesión interactiva del pod, la lista copiada a mano a `all_keys.txt` (758 entradas) y un bucle local con un `kubectl exec … vault kv get` por clave, sin token, que daba filas vacías cuando faltaba la sesión. El script sustituye todo eso.

Con `kubectl` apuntando al clúster de origen:

```bash
python export_vault_keys.py
```

Hace dos `kubectl exec`: uno lista `kv/data/` (es el `vault kv list kv/data/` de SBX) y otro lee todas las claves. No escribe nada en el pod: la lista y las claves vuelven por la salida estándar. El token se pasa en cada llamada por la entrada estándar, nunca en la línea de comandos (como sí haría `sh -c "vault login <token> …"`), y el script no muestra ninguna clave. Con un token incorrecto se detiene (`permission denied`) en lugar de generar filas vacías. Escribe `all_keys.txt` (los `did:key`) y `vault_keys.csv`, y avisa de las claves sin `d` o que no son EC P-256 / ES256. Comparar el total con las entradas del Vault: en SBX eran 758. Si hay claves sin `d`, revisar esas entradas en el Vault: sin `d` la credencial no se puede usar y `generate_migration.py` la descarta. Los valores por defecto (`in2`, `wallet-vault-server-0`, `wallet-vault-unseal-secret`) son los de SBX y DEV2; en un entorno con otros valores: `--namespace`, `--pod`, `--secret`.

Equivalente manual, para una clave (dentro del pod, con el token en la sesión):

```bash
kubectl exec -it -n <namespace> <pod del Vault> -- sh
vault login                                   # pegar el token raíz (así lo hizo SBX)
# si no puede guardar el token: export VAULT_TOKEN=<token raíz>
vault kv list kv/data/
vault kv get -format=json kv/data/<did:key>   # .data.data["<did:key>"] es el JWK
```

#### credentials.csv — credenciales

BD del wallet de origen · schema `wallet` · tabla `credential` (p. ej. DEV2: base de datos `identity`, usuario `identity_wallet`). Los nombres de columna son los que lee `joiner.py`: no renombrarlos.

En `psql`, un comando con barra invertida (`\copy`, `\cd`…) termina al final de la línea: cada `\copy` va en una sola línea y se pega solo, sin más comandos detrás. `SET default_transaction_read_only = on;` al abrir la sesión impide escribir en el origen por error. `\copy` escribe en la carpeta de trabajo de `psql`, no en la de la shell: antes, `\cd` a la carpeta de trabajo (sin él, si `psql` está en `/`, falla con *Permission denied*).

```sql
\cd <carpeta de trabajo>
```
```sql
\copy (SELECT id, credential_id, user_id, credential_type, credential_status, credential_format, credential_data, json_vc, created_at, updated_at FROM wallet.credential) TO 'credentials.csv' WITH CSV HEADER
```

#### user_entity.csv — usuarios de Keycloak

BD de Keycloak · tabla `user_entity`, esquema `public`. Es **otra base de datos** que la del wallet, aunque esté en el mismo servidor (p. ej. DEV2: base de datos `iam`, usuario `iam_keycloak`; la del wallet y el Issuer es `identity`).

Keycloak tiene varios realms y hay que tomar el **del wallet**, no el del Issuer:

```sql
SELECT id, name FROM realm ORDER BY name;
```

| Realm (ejemplo, DEV2) | `realm_id` | Uso |
|---|---|---|
| `dome-wallet` | `1d7923ea-e8dc-4c82-9987-7ced04a507e1` | **El que se migra**: usuarios del wallet |
| `dome-issuer` | `bf013390-0d36-4d69-b775-b8b47a4df472` | Usuarios del Issuer legacy: no se migra |
| `master` | — | Administración de Keycloak: no se migra |

El valor que `joiner.py` tenía fijado en la migración de SBX (`bf013390-…`) es el del realm `dome-issuer`, no el del wallet (los realms se importan con los mismos identificadores en todos los entornos). En SBX no tuvo efecto práctico: el enlace se hace primero por `user_id` y el realm solo desempata por correo, con el mismo correo migrado. No reutilizarlo: consultar el `realm_id` en cada entorno.

Es otra sesión de `psql`: repetir el `\cd`.

```sql
\cd <carpeta de trabajo>
```
```sql
\copy (SELECT id, email, email_verified, enabled, username, first_name, last_name, realm_id, created_timestamp, service_account_client_link FROM user_entity WHERE realm_id = (SELECT id FROM realm WHERE name = 'dome-wallet')) TO 'user_entity.csv' WITH CSV HEADER
```

Colocar los tres CSV en el mismo directorio.

### 4.2 Generar unified_data.csv

```bash
python joiner.py --realm <realm_id>
```

`<realm_id>` es el del realm del wallet (`dome-wallet`, sección 4.1). `--realm` (o `$KEYCLOAK_REALM_ID`) desempata cuando un mismo email aparece en varios realms. La salida resume cuántas credenciales hay, cuántas son `VALID`, cuántas tienen clave en el Vault y a cuántas se les encontró usuario (por `user_id`, por email o por username).

Revisar `unified_data.csv`. Columnas clave:
- `vault_key_found` — `True` si existe clave en el Vault para esa credencial
- `user_found` — `True` si se localizó el usuario de Keycloak

### 4.3 Seleccionar usuarios y generar sus cuentas

```bash
python build_users.py --tenant <tenant> --realm <realm_id> [opciones]
```

| Opción | Efecto |
|---|---|
| `--exclude FICHERO` | No migra los emails de la lista (uno por línea, `#` para comentarios) |
| `--only FICHERO` | Migra solo los emails de la lista |
| `--with-credentials-only` | Migra solo usuarios con alguna credencial `VALID` en `unified_data.csv` |
| `--include-disabled` | Migra también los usuarios deshabilitados en Keycloak |

Siempre se descartan las cuentas de servicio y los usuarios sin email utilizable (columna `email`, o `username` si es un email). Si hay varios usuarios con el mismo email (sin distinguir mayúsculas), se crea una sola cuenta. Todos los descartes quedan en `users_skipped.csv` con el motivo.

**Qué usuarios migrar** es decisión del responsable del entorno de origen. Migrar de más se puede deshacer (sección 8). No migrar a alguien no: cuando se apague el entorno de origen, su clave en el Vault se pierde y sus credenciales ya no se pueden usar. Antes de decidir, conviene saber cuántos usuarios tienen alguna credencial `VALID`: es lo que realmente se migra (`--with-credentials-only` da esa cifra).

Si ya existe una cuenta con el mismo email (por ejemplo, alguien que se registró en el tenant antes de la migración), `migration_users.sql` no la duplica: las credenciales migradas se asocian a ella.

### 4.4 Generar SQL de claves y credenciales

Antes, comparar `_ISSUER_METADATA` de `generate_migration.py` con `credential_configurations_supported` del `/.well-known/openid-credential-issuer` del issuer de origen. Se copió del issuer de DOME SBX y de su código; en cada migración, comparar con el Issuer del entorno que se migra (`in2-issuer-core-api`, `CredentialIssuerMetadataServiceImpl`): `LEARCredentialEmployee`, `LEARCredentialMachine` y `gx:LabelCredential`. Si el de origen difiere, actualizarlo. Importa sobre todo `cryptographic_binding_methods_supported`: decide el `kid` de las credenciales sin clave (ver abajo).

```bash
python generate_migration.py --tenant <tenant>
```

Solo migra las credenciales `VALID` de usuarios con cuenta en `migrated_users.csv`:

| Credencial | Se escribe | `holder_key_id` | `bound` | `custody_mode` | `passkey_id` | `kid` |
|---|---|---|---|---|---|---|
| Con clave en el Vault (persona) | `holder_key` + `wallet_credential` | clave migrada | `TRUE` | `'server'` | `NULL` | `cnf.kid` → `sub` (`did:key`) → `did_key` |
| `LEARCredentialMachine` sin clave | solo `wallet_credential` | `NULL` | `FALSE` | `NULL` | `NULL` | `cnf.kid` → `sub` (`did:key`) → `did_key` |
| `gx:LabelCredential` sin clave | solo `wallet_credential` | `NULL` | `FALSE` | `NULL` | `NULL` | `''` (vacío, no `NULL`) |
| Cualquier otra sin clave | nada: `skipped.csv` | | | | | |

`credential_config_id` y `credential_type` son el tipo concreto (`LEARCredentialEmployee`, `LEARCredentialMachine`, `gx:LabelCredential`), que es también el identificador de configuración del issuer de DOME. `issuer_metadata` es la entrada de ese tipo en `_ISSUER_METADATA`.

Por qué la label va así: son los valores que guarda el EBW cuando recibe una label por la vía normal. Su configuración en el issuer no tiene métodos de vinculación (`cryptographic_binding_methods_supported`): el wallet la pide sin prueba de posesión y no envía `holderKid`, y el EBW guarda `kid = ''` y, como el JWT no tiene `cnf`, `bound = FALSE`, sin custodia ni passkey. El EBW la muestra en cualquier sesión del usuario, también con custodia por passkey. El wallet **no** puede presentarla: el flujo OID4VP exige la clave del titular (`cnf` o `did:key` del mandatario) y la label no tiene. En DOME la label se entrega a la `response_uri` del marketplace; en el wallet queda solo para consulta.

Revisar `skipped.csv` antes de continuar (sección 6).

### 4.5 Ejecutar los SQL, en este orden

**Justo antes**, volver a ejecutar `empty_target.sql` (sección 3): entre la comprobación inicial y la importación pueden pasar horas, y en ese tiempo algo puede haber escrito en el tenant. Claves y credenciales deben seguir a 0; si no, la migración se detiene.

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f migration_users.sql
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f migration_private_keys.sql
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f migration_credentials.sql
```

Cada fichero es una transacción: si falla una sentencia, no se escribe nada de ese fichero. Todos son re-ejecutables (las cuentas, claves y credenciales que ya existen no se duplican).

Cada fichero con **su propia llamada a `psql`**, como arriba, y no con `\i` desde una sesión abierta. En una sesión compartida, si un fichero falla o se cancela a medias (en la consola de Windows, Ctrl+C cancela la sentencia en curso), su transacción queda abortada y el fichero siguiente se ejecuta dentro de ella y falla también; y entre fichero y fichero la sesión queda inactiva y el RDS puede cortarla. Con `-f` y `ON_ERROR_STOP=1`, cada fichero abre su conexión, se para en el primer error y deshace lo suyo. La contraseña, en `PGPASSWORD` para no escribirla tres veces (en PowerShell: `$env:PGPASSWORD = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Contraseña')).Password`).

También se pueden abrir en pgAdmin o DBeaver y ejecutar el contenido completo.

---

## 5. Validación post-migración

`<tenant>_business_wallet` es el esquema del tenant de destino, entre comillas dobles (necesarias con guion, p. ej. `"dome-dev2_business_wallet"`).

```sql
-- 1. Cuentas creadas por la migración (debe coincidir con migration_users.sql, menos las que ya existían)
SELECT COUNT(*) FROM "<tenant>_business_wallet".migration_wallet_user;

-- 2. Integridad holder_key ↔ wallet_credential (credenciales de persona)
SELECT COUNT(*)
FROM "<tenant>_business_wallet".wallet_credential wc
LEFT JOIN "<tenant>_business_wallet".holder_key hk ON hk.key_id = wc.holder_key_id
WHERE wc.holder_key_id IS NOT NULL AND (hk.key_id IS NULL OR hk.holder_id <> wc.user_id::text);
-- Debe ser 0

-- 3. Custodia: persona → bound + server; sin clave (máquina y label) → sin custodia ni passkey
SELECT holder_key_id IS NOT NULL AS persona, bound, custody_mode, passkey_id IS NULL AS sin_passkey, COUNT(*)
FROM "<tenant>_business_wallet".wallet_credential
GROUP BY 1, 2, 3, 4;
-- Solo (true, true, server, true) y (false, false, NULL, true)

-- 3b. kid de las credenciales sin clave: '' en las label, un did:key en las de máquina
SELECT credential_config_id, kid = '' AS kid_vacio, kid LIKE 'did:key:%' AS kid_did_key, COUNT(*)
FROM "<tenant>_business_wallet".wallet_credential
WHERE holder_key_id IS NULL
GROUP BY 1, 2, 3;
-- gx:LabelCredential → (true, false); LEARCredentialMachine → (false, true)

-- 4. Claves del tenant y de 32 bytes
SELECT tenant_id, COUNT(*), COUNT(*) FILTER (WHERE octet_length(private_key) <> 32) AS mal_tamano
FROM "<tenant>_business_wallet".holder_key
GROUP BY tenant_id;
-- Un solo tenant_id (<tenant>) y mal_tamano = 0

-- 5. Distribución por tipo (debe cuadrar con el resumen de generate_migration.py)
SELECT credential_config_id, bound, COUNT(*)
FROM "<tenant>_business_wallet".wallet_credential
GROUP BY 1, 2
ORDER BY 1, 2;
```

Prueba funcional con un usuario migrado: entrar en el wallet del tenant con su email, introducir el código, crear la passkey y comprobar que ve sus credenciales y puede presentar una con clave. Con un usuario que tenga labels (p. ej., en DOME DEV2, usuarios de QA): comprobar que las ve y abre su detalle. No intentar presentarlas: el wallet responde que falta la clave del titular (sección 4.4).

---

## 6. Motivos de skip conocidos

`skipped.csv` (credenciales):

| Motivo | Descripción | Acción |
|---|---|---|
| `credential_status='EXPIRED'` | Credencial caducada — no se migra por diseño | Ninguna |
| `credential_status='REVOKED'` | Credencial revocada | Ninguna |
| `credential_status='ISSUED'` | En proceso de emisión, nunca completada | Revisar si alguna debe migrarse |
| `Usuario sin cuenta migrada` | Su usuario no está en `migrated_users.csv` (excluido, sin email, o no encontrado en Keycloak) | Confirmar que es intencionado |
| `vault_key_found=False (tipo con clave del titular)` | Credencial de un tipo que necesita la clave del titular (no es `LEARCredentialMachine` ni `gx:LabelCredential`) sin clave en el Vault | Investigar si debería tenerla; sin clave no se puede presentar |
| `jwk_d vacío` | Entrada en el Vault sin clave privada (datos corruptos) | Revisar en el Vault de origen |
| `Campos NOT NULL vacíos: credential_raw` | Sin JWT en `credential_data` (credenciales v1 pre-JWT) | No migrable sin JWT |
| `Campos NOT NULL vacíos: kid,issuer,...` | JWT no parseable o campos no extraíbles | Revisar JWT en BD origen |
| `Campos NOT NULL vacíos (<tipo>): ...` | Credencial sin clave (`LEARCredentialMachine` o `gx:LabelCredential`) con campos no extraíbles. En la label no se exige `kid` (es `''`); sí `issuer` e `issuance_date` | Revisar JWT en BD origen |

`users_skipped.csv` (usuarios): otro realm, cuenta de servicio, deshabilitado, sin email utilizable, fuera de `--only`, en `--exclude`, sin credenciales `VALID` (`--with-credentials-only`) o email duplicado.

---

## 7. Errores frecuentes y soluciones

### ERROR: null value in column "user_id" / "holder_id" violates not-null constraint
**Causa:** falta la cuenta del usuario: no se ejecutó `migration_users.sql`, o se ejecutó en otro tenant.
**Solución:** ejecutar `migration_users.sql` del mismo `--tenant` y repetir. Con ficheros generados por estos scripts no debería ocurrir: solo se migran credenciales de usuarios con cuenta.

### ERROR: relation "<tenant>_business_wallet.wallet_user" does not exist
**Causa:** el tenant no existe en la BD destino o el `--tenant` no es el correcto.
**Solución:** revisar el slug del tenant y que el EBW haya aplicado su Flyway en ese esquema.

### ERROR: value too long for type character varying(512) — columna kid
**Causa:** El `did:key` del JWT supera 512 caracteres.
**Solución:** Revisar el JWT de esa credencial. En condiciones normales los `did:key` de P-256 no superan 150 chars.

### ERROR: invalid input syntax for type uuid
**Causa:** El `credential_id` tiene un formato inesperado (no UUID ni `urn:uuid:`).
**Solución:** Revisar el valor en `unified_data.csv`. Si tiene otro prefijo, añadirlo a `_clean_uuid()` en `generate_migration.py`.

### 0 filas insertadas al ejecutar un SQL
**Causa:** las filas ya existen (re-ejecución).
**Solución:** si es la primera ejecución, el destino no estaba vacío: detener e investigar (sección 3). Si es una re-ejecución, ignorar.

### ERROR: X no encontrado: ejecuta Y antes
**Causa:** falta el fichero de un paso anterior en el directorio actual.
**Solución:** ejecutar los pasos en orden (sección 9) desde el directorio de los CSV.

### Un usuario migrado entra y no ve sus credenciales
**Causa probable:** ha entrado con otro email (las cuentas se buscan por email, sin distinguir mayúsculas), o su credencial está en `skipped.csv`.
**Solución:** buscar su email en `migrated_users.csv`, `users_skipped.csv` y `skipped.csv`.

---

## 8. Rollback

Siempre por identificadores, nunca con `TRUNCATE`: el tenant puede tener datos creados por usuarios reales después de la migración.

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f rollback.sql         # credenciales y claves migradas
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f rollback_users.sql   # cuentas migradas sin usar
```

`rollback_users.sql` borra solo las cuentas que creó `migration_users.sql` (registradas en `migration_wallet_user`) y que no tienen passkey ni credenciales. Las cuentas que ya existían antes de la migración y las que un usuario ya ha empezado a usar se conservan; quedan listadas en `migration_wallet_user`.

Para quitar después a un grupo de usuarios migrados de más (por ejemplo, usuarios de prueba), regenerar con `build_users.py --only <esos emails>` y `generate_migration.py`, y ejecutar los dos rollbacks generados.

Cuando la migración se da por buena, eliminar la tabla de seguimiento:

```sql
DROP TABLE "<tenant>_business_wallet".migration_wallet_user;
```

---

## 9. Orden de ejecución resumido

```
0. Versión 2.0.7 del wallet de origen (3); psql: empty_target.sql → claves y credenciales del tenant destino a 0; si no, detener e investigar (3)
1. Valores de origen del entorno (4.1); python export_vault_keys.py; exportar credentials.csv y user_entity.csv (4.1)
2. python joiner.py --realm <realm_id>                         → unified_data.csv
3. Decidir qué usuarios migrar (4.3)
4. python build_users.py --tenant <slug> --realm <realm_id> …  → migration_users.sql, migrated_users.csv
5. Comprobar _ISSUER_METADATA, también la entrada de gx:LabelCredential (4.4)
6. python generate_migration.py --tenant <slug>                → migration_private_keys.sql, migration_credentials.sql, rollback.sql
7. Revisar users_skipped.csv y skipped.csv
8. psql: empty_target.sql otra vez, justo antes (4.5); después migration_users.sql → migration_private_keys.sql → migration_credentials.sql
9. Validación (sección 5) y prueba con un usuario migrado
10. Borrar CSV, SQL y all_keys.txt (sección 10)
```

---

## 10. Al terminar

- Borrar de la máquina `all_keys.txt`, los tres CSV de origen, `unified_data.csv`, los SQL generados y los CSV de salida: contienen claves privadas y datos personales.
- Guardar fuera de la máquina, si hace falta, solo los resúmenes de los scripts y los recuentos de validación.
- Eliminar `migration_wallet_user` cuando la migración se dé por buena (sección 8).
