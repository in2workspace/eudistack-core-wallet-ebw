#!/usr/bin/env python3
"""
generate_migration.py
Reads unified_data.csv (written by joiner.py) and migrated_users.csv (written by
build_users.py) and writes, for the destination tenant <tenant>_business_wallet:
  migration_private_keys.sql — INSERTs for holder_key (one transaction)
  migration_credentials.sql  — INSERTs for wallet_credential (one transaction)
  rollback.sql               — exact DELETEs of the rows above
  skipped.csv                — rows that could not be processed

Only credentials whose user gets an account (migrated_users.csv) are migrated:
user_id and holder_id are NOT NULL and resolved from the account by email, so
a credential of a user left out would make its whole file fail.

Credentials with their holder key in the Vault get a holder_key and a bound
wallet_credential (custody_mode 'server'). Keyless types (_KEYLESS_TYPES:
LEARCredentialMachine, gx:LabelCredential) get only an unbound wallet_credential;
any other credential without a Vault key is skipped.

Usage:
  python generate_migration.py --tenant <tenant>       # e.g. dome, dome-dev2
"""

import argparse
import base64
import csv
import json
import os
import sys
from datetime import datetime

from migration_target import Target, add_tenant_argument, escape_sql, normalize_email, target_from

UNIFIED_DATA_CSV  = 'unified_data.csv'
MIGRATED_USERS    = 'migrated_users.csv'
OUTPUT_SQL        = 'migration_private_keys.sql'
OUTPUT_CREDS_SQL  = 'migration_credentials.sql'
OUTPUT_ROLLBACK   = 'rollback.sql'
SKIPPED_CSV       = 'skipped.csv'
BATCH_SIZE        = 50

# Credential types that are too generic to be the primary type identifier
_GENERIC_VC_TYPES = {'VerifiableCredential', 'VerifiablePresentation',
                     'VerifiableAttestation'}

# issuer_metadata per credential configuration id — copied from the DOME SBX issuer:
# GET <source issuer>/.well-known/openid-credential-issuer
# Field: credential_configurations_supported.<id>
# The keys are the configuration ids of the DOME v2 issuer (in2-issuer-core-api,
# CredentialIssuerMetadataServiceImpl), serialized with NON_NULL: a configuration
# without binding has no cryptographic_binding_methods_supported nor
# proof_types_supported at all.
# Check it against the source environment's issuer before each migration (runbook §4.4).
_ISSUER_METADATA: dict[str, dict] = {
    'LEARCredentialEmployee': {
        'format': 'jwt_vc_json',
        'scope': 'lear_credential_employee',
        'cryptographic_binding_methods_supported': ['did:key'],
        'credential_signing_alg_values_supported': ['ES256'],
        'credential_definition': {
            'type': ['VerifiableCredential', 'LEARCredentialEmployee'],
        },
        'proof_types_supported': {
            'jwt': {'proof_signing_alg_values_supported': ['ES256']},
        },
    },
    'LEARCredentialMachine': {
        'format': 'jwt_vc_json',
        'scope': 'lear_credential_machine',
        'cryptographic_binding_methods_supported': ['did:key'],
        'credential_signing_alg_values_supported': ['ES256'],
        'credential_definition': {
            'type': ['VerifiableCredential', 'LEARCredentialMachine'],
        },
        'proof_types_supported': {
            'jwt': {'proof_signing_alg_values_supported': ['ES256']},
        },
    },
    'gx:LabelCredential': {
        'format': 'jwt_vc_json',
        'scope': 'gx:LabelCredential',
        'credential_signing_alg_values_supported': ['ES256'],
        'credential_definition': {
            'type': ['VerifiableCredential', 'gx:LabelCredential'],
        },
    },
}

# Credential types migrated without a holder key: they have no key in the Vault by
# design, so only their wallet_credential row is written (holder_key_id NULL,
# bound FALSE, custody_mode NULL, passkey_id NULL), as the EBW stores an
# attestation without cnf and without holder key (StoreCredentialWorkflow).
#   LEARCredentialMachine — the key belongs to the machine, not to the wallet.
#   gx:LabelCredential    — issued without holder binding (its configuration has
#                           no binding methods): the wallet requests it without
#                           proof, so it sends no holderKid and the EBW stores kid ''.
# Any other type without a Vault key is skipped (vault_key_found=False).
_KEYLESS_TYPES = ('LEARCredentialMachine', 'gx:LabelCredential')

# ─── helpers ─────────────────────────────────────────────────────────────────

def base64url_to_b64std(b64url: str) -> str:
    """Convert Base64url (no padding) to standard Base64 with padding."""
    b64 = b64url.replace('-', '+').replace('_', '/')
    rem = len(b64) % 4
    if rem:
        b64 += '=' * (4 - rem)
    return b64


def _clean_uuid(value: str) -> str:
    """Strip 'urn:uuid:' prefix if present, returning the bare UUID."""
    return value.removeprefix('urn:uuid:')


def _sql_str(value: str) -> str:
    """Return SQL string literal or NULL."""
    return f"'{escape_sql(value)}'" if value else 'NULL'


def _sql_ts(value: str) -> str:
    """Return timestamptz cast or NULL."""
    return f"'{escape_sql(value)}'::timestamptz" if value else 'NULL'


def _sql_user_lookup(target: Target, email: str) -> str:
    """
    Return a SQL subquery that resolves an email to the wallet_user UUID of the
    destination tenant. The EBW looks accounts up by lower(email).
    Returns NULL when email is empty.
    """
    if email:
        return (
            f"(SELECT id FROM {target.table('wallet_user')}"
            f" WHERE lower(email) = '{escape_sql(normalize_email(email))}'"
            f" ORDER BY created_at LIMIT 1)"
        )
    return 'NULL'


# ─── EC private key encoding ─────────────────────────────────────────────────

def ec_jwk_d_to_raw_hex(d_b64url: str) -> str:
    """
    Decode a JWK EC 'd' value (Base64url) to the raw 32-byte EC private scalar
    and return it as a lowercase hex string.

    EBW HolderKeyFactory stores private_key as raw BYTEA and reconstructs it
    with new BigInteger(1, rawBytes) — it expects the bare 32-byte scalar, not
    a PKCS#8 / DER wrapper.

    Used in SQL as:  decode('<hex>', 'hex')
    """
    d_bytes = base64.b64decode(base64url_to_b64std(d_b64url))
    if len(d_bytes) < 32:
        d_bytes = d_bytes.rjust(32, b'\x00')
    elif len(d_bytes) > 32:
        raise ValueError(f'EC P-256 d is {len(d_bytes)} bytes, expected ≤ 32')
    return d_bytes.hex()


# ─── JWT helpers ──────────────────────────────────────────────────────────────

def decode_jwt_payload(jwt_str: str) -> dict:
    """
    Decode and return the payload of a compact JWT (three base64url parts
    separated by '.') without signature verification.
    Returns {} on any error.
    (Intentionally self-contained — this script has no imports from joiner.py)
    """
    try:
        parts = (jwt_str or '').strip().split('.')
        if len(parts) != 3:
            return {}
        b64 = parts[1].replace('-', '+').replace('_', '/')
        rem = len(b64) % 4
        if rem:
            b64 += '=' * (4 - rem)
        return json.loads(base64.b64decode(b64).decode('utf-8'))
    except Exception:
        return {}


def _keyless_type(row: dict) -> str:
    """
    Return the keyless type (see _KEYLESS_TYPES) among the credential types of
    the row, or '' when it has none.
    """
    raw = (row.get('credential_type') or '').strip()
    types = {t.strip() for t in raw.strip('{}').split(',') if t.strip()}
    return next((t for t in _KEYLESS_TYPES if t in types), '')


def _binds_holder(credential_config_id: str) -> bool:
    """
    Whether the issuer configuration of this type declares holder binding.
    Without it the wallet requests the credential without proof and sends no
    holderKid, so the EBW stores kid '' (CredentialIssuanceController).
    Unknown types are treated as bound, so their kid stays required.
    """
    metadata = _ISSUER_METADATA.get(credential_config_id)
    if metadata is None:
        return True
    return bool(metadata.get('cryptographic_binding_methods_supported'))


def _resolve_kid(row: dict, jwt_f: dict, credential_config_id: str) -> str:
    """
    kid as the EBW would store it: '' for a type issued without holder binding;
    otherwise the JWT cnf.kid → sub (did:key) → did_key column.
    """
    if not _binds_holder(credential_config_id):
        return ''
    return jwt_f['kid'] or (row.get('did_key') or '').strip()


def extract_credential_type(types) -> str:
    """
    Return the first non-generic type from a VC type list.
    Accepts a Python list or a PostgreSQL array literal: {T1,T2,...}.
    Falls back to 'LEARCredentialEmployee' if nothing specific is found.
    """
    if isinstance(types, str):
        types = [t.strip() for t in types.strip('{}').split(',') if t.strip()]
    for t in (types or []):
        if t.strip() not in _GENERIC_VC_TYPES:
            return t.strip()
    return (types[0].strip() if types else '') or 'LEARCredentialEmployee'


def extract_credential_jwt_fields(credential_data: str, json_vc_str: str) -> dict:
    """
    Extract credential table fields from two sources (JWT payload preferred,
    json_vc as fallback for old credentials that have no raw JWT).

    JWT payload fields used:
      iss → issuer         sub → subject & kid fallback
      vc.validFrom / vc.issuanceDate → issuance_date
      vc.validUntil / vc.expirationDate → expiration_date
      vc.type → credential_type

    Note: these JWTs do NOT contain a 'cnf' claim.  'sub' (the holder's
    did:key) is used as the kid fallback.

    Returns a dict with keys:
      kid, issuer, subject, issuance_date, expiration_date, credential_type
    All values default to ''.
    """
    result = {
        'kid': '', 'issuer': '', 'subject': '',
        'issuance_date': '', 'expiration_date': '', 'credential_type': '',
    }

    # ── Source 1: JWT payload ──────────────────────────────────────────
    payload = decode_jwt_payload(credential_data or '')
    if payload:
        cnf = payload.get('cnf') or {}
        kid = (cnf.get('kid') or '').strip()
        if not kid:
            kid = ((cnf.get('jwk') or {}).get('kid') or '').strip()
        if not kid:
            sub = (payload.get('sub') or '').strip()
            kid = sub if sub.startswith('did:key:') else ''
        result['kid']     = kid
        result['issuer']  = (payload.get('iss') or '').strip()
        result['subject'] = (payload.get('sub') or '').strip()

        vc_obj = payload.get('vc') or {}
        result['issuance_date']   = (
            vc_obj.get('validFrom')   or vc_obj.get('issuanceDate')   or '').strip()
        result['expiration_date'] = (
            vc_obj.get('validUntil')  or vc_obj.get('expirationDate') or '').strip()
        result['credential_type'] = extract_credential_type(vc_obj.get('type', []))
        return result

    # ── Source 2: json_vc fallback ────────────────────────────────────
    raw = (json_vc_str or '').strip()
    if not raw:
        return result
    try:
        vc = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return result

    issuer_raw = vc.get('issuer', '')
    result['issuer'] = (
        issuer_raw.get('id', '') if isinstance(issuer_raw, dict)
        else str(issuer_raw or '')
    ).strip()

    try:
        cs = vc.get('credentialSubject') or {}
        if isinstance(cs, list): cs = cs[0] if cs else {}
        did = cs['mandate']['mandatee']['id'].strip()
        result['subject'] = did
        result['kid']     = did
    except (KeyError, TypeError):
        pass

    result['issuance_date']   = str(
        vc.get('issuanceDate')   or vc.get('validFrom')  or '').strip()
    result['expiration_date'] = str(
        vc.get('expirationDate') or vc.get('validUntil') or '').strip()
    result['credential_type'] = extract_credential_type(vc.get('type', []))
    return result


# ─── NOT NULL pre-flight check ───────────────────────────────────────────────

def _missing_not_null_fields(row: dict) -> list[str]:
    """
    Return a list of wallet_credential NOT NULL columns that would be NULL for
    this row.  An empty list means the INSERT is safe to generate.
    """
    cred_data = (row.get('credential_data') or '').strip()
    if not cred_data:
        return ['credential_raw']

    jwt_f = extract_credential_jwt_fields(cred_data, row.get('json_vc') or '')
    issuer        = jwt_f['issuer']
    issuance_date = jwt_f['issuance_date']
    checks = [('issuer', issuer), ('issuance_date', issuance_date)]
    # kid is NOT NULL but '' is a valid value: it is only missing when the type
    # binds the holder and no key id can be extracted.
    config_id = _credential_config_id(row, jwt_f)
    if _binds_holder(config_id):
        checks.insert(0, ('kid', _resolve_kid(row, jwt_f, config_id)))

    return [name for name, val in checks if not val]


def _credential_config_id(row: dict, jwt_f: dict) -> str:
    """
    credential_config_id (and credential_type) of the row: the first non-generic
    type of the JWT vc.type, else of the source credential_type column.
    For DOME it is also the configuration id of the v2 issuer (_ISSUER_METADATA).
    """
    return (jwt_f['credential_type']
            or extract_credential_type(row.get('credential_type') or '')
            or 'LEARCredentialEmployee')


def load_unified_data(filepath: str) -> list[dict]:
    """Load a CSV file and return all rows as a list of dicts."""
    rows: list[dict] = []
    with open(filepath, newline='', encoding='utf-8-sig') as f:
        for row in csv.DictReader(f):
            rows.append(dict(row))
    return rows


def build_insert(target: Target, credential_id: str, key: dict, user_email: str) -> str:
    """
    Build INSERT for <tenant>_business_wallet.holder_key.
    private_key is the raw 32-byte EC scalar (HolderKeyFactory.reconstructEcPrivateKey
    expects new BigInteger(1, rawBytes) — no PKCS#8 wrapper).
    public_jwk never contains the private 'd' field.
    holder_id is resolved at INSERT time via a subquery on wallet_user.email;
    tenant_id is the tenant slug, as the EBW key manager stamps it.
    """
    credential_id = _clean_uuid(credential_id)
    raw_hex       = ec_jwk_d_to_raw_hex(key['d'])
    holder_id_sql = _sql_user_lookup(target, user_email)
    public_jwk = json.dumps(
        {'kty': key['kty'], 'crv': key['crv'],
         'x': key['x'], 'y': key['y'], 'alg': key['alg']},
        ensure_ascii=False, separators=(',', ':'),
    )
    return (
        f"INSERT INTO {target.table('holder_key')}\n"
        "  (key_id, holder_id, credential_id, tenant_id,"
        " private_key, public_jwk, algorithm, format)\n"
        "VALUES (\n"
        "  gen_random_uuid(),\n"
        f"  {holder_id_sql}::text,\n"
        f"  '{escape_sql(credential_id)}',\n"
        f"  '{escape_sql(target.tenant)}',\n"
        f"  decode('{raw_hex}', 'hex'),\n"
        f"  '{escape_sql(public_jwk)}',\n"
        f"  '{escape_sql(key['alg'])}',\n"
        "  'jwt_vc_json'\n"
        ") ON CONFLICT DO NOTHING;"
    )


def build_wallet_credential_insert(target: Target, row: dict, holder_key_sql: str = '') -> str:
    """
    Build INSERT for <tenant>_business_wallet.wallet_credential.

    Field sources:
      id              ← credential_id
      user_id         ← subquery SELECT id FROM wallet_user WHERE email = '...'
      holder_key_id   ← subquery on holder_key.credential_id (resolved at run time)
      credential_raw  ← credential_data JWT string, or NULL for old credentials
      format          ← 'jwt_vc_json'
      credential_config_id ← first non-generic type from vc.type, the configuration id
                        of the DOME v2 issuer (LEARCredentialEmployee,
                        LEARCredentialMachine, gx:LabelCredential)
      kid             ← '' when the type's configuration has no holder binding
                        (gx:LabelCredential); else JWT cnf.kid → sub → did_key column
      credential_type ← first non-generic type from vc.type
      vct             ← NULL
      issuer          ← JWT payload iss → json_vc issuer
      subject         ← JWT payload sub → mandatee.id
      issuance_date   ← JWT vc.validFrom / issuanceDate
      expiration_date ← JWT vc.validUntil / expirationDate
      status          ← 'VALID'
      issuer_metadata ← _ISSUER_METADATA[credential_config_id], NULL for unknown types
      created_at      ← real credential creation date
      updated_at      ← NOW()
      bound           ← TRUE with a holder key (person), FALSE without (keyless types)
      custody_mode    ← 'server' when bound: the key is in holder_key (db key manager);
                        NULL when not bound, as the EBW stores it
      passkey_id      ← NULL (column default): server custody binds no passkey and
                        the EBW records no passkey for an unbound attestation
    """
    cred_id    = _clean_uuid((row.get('credential_id') or '').strip())
    user_email = (row.get('user_email')            or row.get('mandatee_email') or '').strip().lower()
    cred_data  = (row.get('credential_data')        or '').strip()
    created_at = (row.get('credential_created_at')  or '').strip()

    user_id_sql = _sql_user_lookup(target, user_email)

    jwt_f = extract_credential_jwt_fields(cred_data, row.get('json_vc') or '')

    cred_type       = _credential_config_id(row, jwt_f)
    kid             = _resolve_kid(row, jwt_f, cred_type)
    issuer          = jwt_f['issuer']          or (row.get('issuer')          or '').strip()
    subject         = jwt_f['subject']         or (row.get('did_key')         or '').strip()
    issuance_date   = jwt_f['issuance_date']   or (row.get('issuance_date')   or '').strip()
    expiration_date = jwt_f['expiration_date'] or (row.get('expiration_date') or '').strip()
    # kid is NOT NULL: an empty kid is the literal '' (as the EBW stores it), never NULL
    kid_sql         = f"'{escape_sql(kid)}'"

    credential_raw_sql = f"'{escape_sql(cred_data)}'" if cred_data else 'NULL'
    created_at_sql     = f"'{escape_sql(created_at)}'" if created_at else 'NOW()'

    bound = holder_key_sql != 'NULL'
    if not bound:
        hk_id_sql = 'NULL'
    else:
        hk_id_sql = (
            f"(SELECT key_id FROM {target.table('holder_key')}"
            f" WHERE credential_id = '{escape_sql(cred_id)}'"
            f" AND tenant_id = '{escape_sql(target.tenant)}' LIMIT 1)"
        )
    bound_sql        = 'TRUE' if bound else 'FALSE'
    custody_mode_sql = "'server'" if bound else "NULL"

    metadata = _ISSUER_METADATA.get(cred_type)
    issuer_metadata_sql = (
        f"'{escape_sql(json.dumps(metadata, separators=(',', ':')))}'::jsonb"
        if metadata else 'NULL'
    )

    return (
        f"INSERT INTO {target.table('wallet_credential')}\n"
        "  (id, user_id, holder_key_id, credential_raw, format, credential_config_id,\n"
        "   kid, credential_type, vct, issuer, subject,\n"
        "   issuance_date, expiration_date, status, issuer_metadata,\n"
        "   created_at, updated_at, bound, custody_mode)\n"
        "VALUES (\n"
        f"  '{escape_sql(cred_id)}',\n"
        f"  {user_id_sql},\n"
        f"  {hk_id_sql},\n"
        f"  {credential_raw_sql},\n"
        "  'jwt_vc_json',\n"
        f"  '{escape_sql(cred_type)}',\n"
        f"  {kid_sql},\n"
        f"  '{escape_sql(cred_type)}',\n"
        "  NULL,\n"
        f"  {_sql_str(issuer)},\n"
        f"  {_sql_str(subject)},\n"
        f"  {_sql_ts(issuance_date)},\n"
        f"  {_sql_ts(expiration_date)},\n"
        "  'VALID',\n"
        f"  {issuer_metadata_sql},\n"
        f"  {created_at_sql},\n"
        "  NOW(),\n"
        f"  {bound_sql},\n"
        f"  {custody_mode_sql}\n"
        ") ON CONFLICT DO NOTHING;"
    )


# ─── output writers ──────────────────────────────────────────────────────────

def write_sql(inserts: list[str], filepath: str, title: str) -> None:
    total         = len(inserts)
    total_batches = max(1, (total + BATCH_SIZE - 1) // BATCH_SIZE)

    with open(filepath, 'w', encoding='utf-8') as f:
        f.write('-- ==============================================================\n')
        f.write(f'-- {title}\n')
        f.write(f'-- Generated : {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
        f.write(f'-- Total INSERTs: {total}\n')
        f.write('-- ==============================================================\n')
        f.write('\nBEGIN;\n')

        for idx, stmt in enumerate(inserts):
            if idx % BATCH_SIZE == 0:
                batch_num = idx // BATCH_SIZE + 1
                f.write(f'\n-- Tanda {batch_num}/{total_batches}\n\n')
            f.write(stmt + '\n')

        f.write('\nCOMMIT;\n')


def write_rollback_sql(target: Target, cred_ids: list[str], hk_cred_ids: list[str],
                       n_keyless: dict[str, int]) -> None:
    """
    Write rollback.sql with exact DELETE statements for rows inserted by this
    migration run.  Uses the actual UUIDs so no manual extraction is needed.
    Keyless credentials (_KEYLESS_TYPES) are in Step 1 only: they have no holder_key.
    """
    def _id_list(ids: list[str]) -> str:
        return ',\n    '.join(f"'{escape_sql(i)}'" for i in ids) or "''"

    keyless_summary = ', '.join(f'{t}: {n}' for t, n in n_keyless.items())
    with open(OUTPUT_ROLLBACK, 'w', encoding='utf-8') as f:
        f.write('-- ==============================================================\n')
        f.write('-- rollback.sql\n')
        f.write(f'-- Generated : {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
        f.write('-- Reverts ONLY the rows inserted by this migration run.\n')
        f.write('-- Execute holder_key DELETE after wallet_credential DELETE.\n')
        f.write('-- Then rollback_users.sql (build_users.py) removes the unused accounts.\n')
        f.write(f'-- Credentials: {len(cred_ids)} (with holder key: {len(hk_cred_ids)};'
                f' without holder key: {keyless_summary})\n')
        f.write('-- ==============================================================\n\n')
        f.write('BEGIN;\n\n')

        f.write('-- Step 1: remove migrated credentials (with and without holder key)\n')
        f.write(f"DELETE FROM {target.table('wallet_credential')}\nWHERE id IN (\n    ")
        f.write(_id_list(cred_ids))
        f.write('\n);\n\n')

        f.write('-- Step 2: remove migrated holder keys\n')
        f.write(f"DELETE FROM {target.table('holder_key')}\n"
                f"WHERE tenant_id = '{escape_sql(target.tenant)}'\n  AND credential_id IN (\n    ")
        f.write(_id_list(hk_cred_ids))
        f.write('\n);\n\nCOMMIT;\n')


def write_skipped(rows: list[dict], base_fieldnames: list[str]) -> None:
    fieldnames = base_fieldnames + ['skip_reason']
    with open(SKIPPED_CSV, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


# ─── summary ─────────────────────────────────────────────────────────────────

def _print_summary(total_rows: int, valid_rows: int, n_hk: int,
                   n_cred: int, n_keyless: dict[str, int], n_skipped: int,
                   skip_reasons: dict) -> None:
    n_person = n_cred - sum(n_keyless.values())
    print()
    print('=' * 62)
    print('RESUMEN DE MIGRACIÓN')
    print('=' * 62)
    print(f'  Total filas leídas                        : {total_rows:>6}')
    print(f'  Credenciales migradas (VALID)             : {valid_rows:>6}')
    print(f'  INSERTs holder_key (migration_private_keys.sql) : {n_hk:>6}')
    print(f'  INSERTs wallet_credential (total)         : {n_cred:>6}')
    print(f'    · con clave del titular (bound, server) : {n_person:>6}')
    for keyless_type, count in n_keyless.items():
        label = f'sin clave: {keyless_type}'
        print(f'    · {label:<36}  : {count:>6}')
    print(f'  Total skipped                             : {n_skipped:>6}')
    if skip_reasons:
        print()
        print('  Desglose de motivos de skip:')
        for reason, count in sorted(skip_reasons.items(), key=lambda kv: -kv[1]):
            print(f'    {count:5d}  {reason}')
    print('=' * 62)


# ─── unified_data.csv mode ─────────────────────────────────────────────────────────

def load_migrated_users(filepath: str) -> set[str]:
    """Emails of the accounts build_users.py creates."""
    with open(filepath, newline='', encoding='utf-8-sig') as f:
        return {normalize_email(r.get('email') or '') for r in csv.DictReader(f)} - {''}


def run_from_unified_data(target: Target) -> None:
    print(f'[tenant] {target.tenant} -> {target.schema}')
    unified_rows = load_unified_data(UNIFIED_DATA_CSV)
    migrated_users = load_migrated_users(MIGRATED_USERS)
    print(f'[users] {len(migrated_users)} cuentas en {MIGRATED_USERS}.')

    hk_inserts:   list[str]      = []
    cred_inserts: list[str]      = []
    skipped_rows: list[dict]     = []
    skip_reasons: dict[str, int] = {}
    rollback_cred_ids: list[str] = []
    rollback_hk_ids:   list[str] = []
    total_rows = len(unified_rows)
    valid_rows = 0
    n_keyless: dict[str, int] = {t: 0 for t in _KEYLESS_TYPES}

    for row in unified_rows:
        status = (row.get('credential_status') or '').strip()

        if status != 'VALID':
            reason = f'credential_status={status!r}'
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            skipped_rows.append({**row, 'skip_reason': f'Estado no es VALID ({status!r})'})
            continue

        row_email = normalize_email(row.get('user_email') or row.get('mandatee_email') or '')
        if row_email not in migrated_users:
            reason = 'Usuario sin cuenta migrada (no está en migrated_users.csv)'
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            skipped_rows.append({**row, 'skip_reason': reason})
            continue

        has_vault_key = (
            (row.get('vault_key_found') or '').strip() == 'True'
            and bool((row.get('jwk_d') or '').strip())
        )

        if not has_vault_key:
            keyless = _keyless_type(row)
            if keyless:
                # Keyless types never have a vault key: only the credential row, holder_key_id = NULL
                missing = _missing_not_null_fields(row)
                if missing:
                    reason = f'Campos NOT NULL vacíos ({keyless}): {", ".join(missing)}'
                    skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
                    skipped_rows.append({**row, 'skip_reason': reason})
                    continue
                valid_rows += 1
                n_keyless[keyless] += 1
                cred_id_clean = _clean_uuid((row.get('credential_id') or '').strip())
                cred_inserts.append(build_wallet_credential_insert(target, row, holder_key_sql='NULL'))
                rollback_cred_ids.append(cred_id_clean)
                continue

            # Any other type needs its holder key: without it, skip with explanation
            if (row.get('vault_key_found') or '').strip() != 'True':
                reason = 'vault_key_found=False (tipo con clave del titular)'
            else:
                reason = 'jwk_d vacío (entrada en vault sin clave privada)'
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            skipped_rows.append({**row, 'skip_reason': reason})
            continue

        missing = _missing_not_null_fields(row)
        if missing:
            reason = f'Campos NOT NULL vacíos: {", ".join(missing)}'
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            skipped_rows.append({**row, 'skip_reason': reason})
            continue

        valid_rows += 1
        credential_id = (row.get('credential_id') or '').strip()
        user_email    = (row.get('user_email') or row.get('mandatee_email') or '').strip().lower()

        key = {
            'd':   (row.get('jwk_d',   '') or '').strip(),
            'x':   (row.get('jwk_x',   '') or '').strip(),
            'y':   (row.get('jwk_y',   '') or '').strip(),
            'kty': (row.get('jwk_kty', '') or '').strip(),
            'crv': (row.get('jwk_crv', '') or '').strip(),
            'alg': (row.get('jwk_alg', '') or '').strip(),
        }
        hk_inserts.append(build_insert(target, credential_id, key, user_email))
        cred_inserts.append(build_wallet_credential_insert(target, row))
        clean_id = _clean_uuid(credential_id)
        rollback_cred_ids.append(clean_id)
        rollback_hk_ids.append(clean_id)

    write_sql(hk_inserts, OUTPUT_SQL,
              f"Migration: vault keys → {target.table('holder_key')}")
    print(f'[output] {OUTPUT_SQL} escrito con {len(hk_inserts)} INSERT(s).')

    write_sql(cred_inserts, OUTPUT_CREDS_SQL,
              f"Migration: credentials → {target.table('wallet_credential')}")
    print(f'[output] {OUTPUT_CREDS_SQL} escrito con {len(cred_inserts)} INSERT(s).')

    write_rollback_sql(target, rollback_cred_ids, rollback_hk_ids, n_keyless)
    print(f'[output] {OUTPUT_ROLLBACK} escrito con {len(rollback_cred_ids)} credencial(es).')

    if skipped_rows:
        fieldnames = list(unified_rows[0].keys()) if unified_rows else []
        write_skipped(skipped_rows, fieldnames)
        print(f'[output] {SKIPPED_CSV} escrito con {len(skipped_rows)} fila(s).')

    _print_summary(total_rows, valid_rows, len(hk_inserts),
                   len(cred_inserts), n_keyless, len(skipped_rows), skip_reasons)


# ─── entry point ─────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description='Genera los SQL de claves y credenciales del tenant destino.')
    add_tenant_argument(parser)
    target = target_from(parser.parse_args())

    for path, producer in ((UNIFIED_DATA_CSV, 'joiner.py'), (MIGRATED_USERS, 'build_users.py')):
        if not os.path.exists(path):
            sys.exit(f'ERROR: {path} no encontrado: ejecuta {producer} antes.')
    run_from_unified_data(target)


if __name__ == '__main__':
    main()
