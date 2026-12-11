#!/usr/bin/env python3
"""
build_users.py
Builds the EBW accounts (wallet_user) of the migrated users from the Keycloak
export of the source wallet (user_entity.csv).

Why: in the source wallet the user logs in with Keycloak; in the EBW the account
is identified by its email (email + code, then passkey). wallet_credential.user_id
and holder_key.holder_id must point to an existing account, and the EBW never
links credentials to an account afterwards. So the accounts are created before
the credentials, with the Keycloak email; when the user enters the EBW with that
email, the account is recognized and the migrated credentials are already there.
The account carries no passkey: the user creates one on the first login.

Input  : user_entity.csv (required); unified_data.csv (only with --with-credentials-only)
Output :
  migration_users.sql   INSERTs into <tenant>_business_wallet.wallet_user (one transaction);
                        the accounts created are recorded in migration_wallet_user
  migrated_users.csv    emails of the accounts created — generate_migration.py only
                        migrates credentials whose user is in this list
  users_skipped.csv     Keycloak users left out, with the reason
  rollback_users.sql    deletes the accounts the migration created and nobody has used
                        yet (run after rollback.sql)

Selection, in order (each user left out is reported with its reason):
  1. --realm            only users of that Keycloak realm (realm_id)
  2. service accounts   never migrated (service_account_client_link or service-account-*)
  3. disabled users     left out unless --include-disabled
  4. no usable email    email column, else username when it is an email
  5. --only FILE        whitelist of emails (one per line, # comments)
  6. --exclude FILE     blacklist of emails (one per line, # comments)
  7. --with-credentials-only  only users owning a VALID credential in unified_data.csv
  8. duplicated email   one account per email (case-insensitive): the oldest user wins

Usage:
  python build_users.py --tenant dome-dev2 --realm <realm_id>
  python build_users.py --tenant dome-dev2 --realm <realm_id> --exclude excluded_emails.txt
"""

import argparse
import csv
import os
import re
import sys
from datetime import datetime

from migration_target import Target, add_tenant_argument, escape_sql, normalize_email, target_from

USERS_FILE        = 'user_entity.csv'
UNIFIED_DATA_CSV  = 'unified_data.csv'
OUTPUT_SQL        = 'migration_users.sql'
OUTPUT_EMAILS     = 'migrated_users.csv'
OUTPUT_SKIPPED    = 'users_skipped.csv'
OUTPUT_ROLLBACK   = 'rollback_users.sql'

# wallet_user.email is VARCHAR(254). Deliberately loose: Keycloak already
# validated the address, this only rejects values that cannot be an email.
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
_MAX_EMAIL = 254

SKIP_REALM       = 'otro realm'
SKIP_SERVICE     = 'cuenta de servicio'
SKIP_DISABLED    = 'usuario deshabilitado'
SKIP_NO_EMAIL    = 'sin email utilizable'
SKIP_NOT_LISTED  = 'no está en --only'
SKIP_EXCLUDED    = 'en --exclude'
SKIP_NO_CREDS    = 'sin credenciales VALID (--with-credentials-only)'
SKIP_DUPLICATE   = 'email duplicado (se migra el usuario más antiguo)'


# ─── input ───────────────────────────────────────────────────────────────────

def read_email_list(path: str) -> set[str]:
    emails: set[str] = set()
    with open(path, encoding='utf-8-sig') as f:
        for line in f:
            value = line.split('#', 1)[0].strip()
            if value:
                emails.add(normalize_email(value))
    return emails


def emails_with_valid_credentials(path: str) -> set[str]:
    """Emails that own at least one VALID credential, as generate_migration.py resolves them."""
    if not os.path.exists(path):
        sys.exit(f'ERROR: {path} no encontrado (requerido por --with-credentials-only): ejecuta joiner.py antes.')
    emails: set[str] = set()
    with open(path, newline='', encoding='utf-8-sig') as f:
        for row in csv.DictReader(f):
            if (row.get('credential_status') or '').strip() != 'VALID':
                continue
            email = normalize_email(row.get('user_email') or row.get('mandatee_email') or '')
            if email:
                emails.add(email)
    return emails


def usable_email(row: dict) -> str:
    email = normalize_email(row.get('email') or '')
    if not email:
        username = normalize_email(row.get('username') or '')
        email = username if '@' in username else ''
    if not email or len(email) > _MAX_EMAIL or not _EMAIL_RE.match(email):
        return ''
    return email


def is_service_account(row: dict) -> bool:
    return bool((row.get('service_account_client_link') or '').strip()) \
        or (row.get('username') or '').strip().lower().startswith('service-account-')


def is_disabled(row: dict) -> bool:
    # Keycloak exports booleans as t/f (psql) or true/false; an absent column counts as enabled.
    value = (row.get('enabled') or '').strip().lower()
    return value in ('f', 'false', '0')


def created_ms(row: dict) -> int:
    try:
        return int(row.get('created_timestamp') or '0')
    except ValueError:
        return 0


# ─── selection ───────────────────────────────────────────────────────────────

def select_users(rows: list[dict], realm: str, include_disabled: bool,
                 only: set[str] | None, exclude: set[str],
                 with_credentials: set[str] | None) -> tuple[list[dict], list[dict]]:
    """Return (selected, skipped). Each selected row carries 'migrated_email'."""
    candidates: list[dict] = []
    skipped: list[dict] = []

    def skip(row: dict, reason: str, email: str = '') -> None:
        skipped.append({'keycloak_id': row.get('id', ''), 'email': email or row.get('email', ''),
                        'username': row.get('username', ''), 'realm_id': row.get('realm_id', ''),
                        'skip_reason': reason})

    for row in rows:
        if realm and (row.get('realm_id') or '').strip() != realm:
            skip(row, SKIP_REALM)
            continue
        if is_service_account(row):
            skip(row, SKIP_SERVICE)
            continue
        if is_disabled(row) and not include_disabled:
            skip(row, SKIP_DISABLED)
            continue
        email = usable_email(row)
        if not email:
            skip(row, SKIP_NO_EMAIL)
            continue
        if only is not None and email not in only:
            skip(row, SKIP_NOT_LISTED, email)
            continue
        if email in exclude:
            skip(row, SKIP_EXCLUDED, email)
            continue
        if with_credentials is not None and email not in with_credentials:
            skip(row, SKIP_NO_CREDS, email)
            continue
        candidates.append({**row, 'migrated_email': email})

    selected: dict[str, dict] = {}
    for row in sorted(candidates, key=created_ms):
        email = row['migrated_email']
        if email in selected:
            skip(row, SKIP_DUPLICATE, email)
        else:
            selected[email] = row
    return list(selected.values()), skipped


# ─── output ──────────────────────────────────────────────────────────────────

TRACKING_TABLE = 'migration_wallet_user'


def build_user_insert(target: Target, email: str) -> str:
    """
    Create the account unless one with that email (any case) already exists,
    e.g. a user who registered in the tenant before the migration, and record
    the accounts actually created in the tracking table, so that the rollback
    never touches an account the migration did not create.
    webauthn_user_handle, created_at and updated_at take their column defaults.
    """
    users = target.table('wallet_user')
    literal = escape_sql(email)
    return (
        "WITH created AS (\n"
        f"  INSERT INTO {users} (id, email)\n"
        f"  SELECT gen_random_uuid(), '{literal}'\n"
        f"  WHERE NOT EXISTS (SELECT 1 FROM {users} WHERE lower(email) = '{literal}')\n"
        "  RETURNING id, email)\n"
        f"INSERT INTO {target.table(TRACKING_TABLE)} (user_id, email) SELECT id, email FROM created;"
    )


def write_users_sql(target: Target, emails: list[str]) -> None:
    tracking = target.table(TRACKING_TABLE)
    with open(OUTPUT_SQL, 'w', encoding='utf-8') as f:
        f.write('-- ==============================================================\n')
        f.write(f'-- Migration: Keycloak users → {target.table("wallet_user")}\n')
        f.write(f'-- Generated : {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
        f.write(f'-- Accounts  : {len(emails)} (an existing account with the same email is kept)\n')
        f.write('-- Run BEFORE migration_private_keys.sql and migration_credentials.sql.\n')
        f.write(f'-- {tracking} records the accounts created, for rollback_users.sql;\n')
        f.write('-- drop it once the migration is accepted (runbook §8).\n')
        f.write('-- ==============================================================\n\n')
        f.write('BEGIN;\n\n')
        f.write(f'CREATE TABLE IF NOT EXISTS {tracking} (\n'
                '    user_id     UUID         PRIMARY KEY,\n'
                '    email       VARCHAR(254) NOT NULL,\n'
                '    migrated_at TIMESTAMPTZ  NOT NULL DEFAULT now()\n'
                ');\n\n')
        for email in emails:
            f.write(build_user_insert(target, email) + '\n')
        f.write('\nCOMMIT;\n')


def write_rollback_users_sql(target: Target, emails: list[str]) -> None:
    """
    Delete the accounts of this run's users that the migration created
    (tracking table) and nobody has used yet: no passkey (a session needs one)
    and no credential left (rollback.sql removes the migrated ones). An account
    in use belongs to a real user now and is kept, as is any account that
    existed before. The other tables that point to an account delete in cascade.
    """
    users = target.table('wallet_user')
    tracking = target.table(TRACKING_TABLE)
    email_list = ',\n      '.join(f"'{escape_sql(e)}'" for e in emails) or "''"
    with open(OUTPUT_ROLLBACK, 'w', encoding='utf-8') as f:
        f.write('-- ==============================================================\n')
        f.write('-- rollback_users.sql\n')
        f.write(f'-- Generated : {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
        f.write('-- Run AFTER rollback.sql (credentials and keys first).\n')
        f.write('-- Deletes only accounts of this run created by migration_users.sql\n')
        f.write('-- that have no passkey and no credential.\n')
        f.write('-- ==============================================================\n\n')
        f.write('BEGIN;\n\n')
        f.write('WITH deleted AS (\n'
                f'  DELETE FROM {users} u\n'
                f'  WHERE u.id IN (SELECT user_id FROM {tracking} WHERE email IN (\n      {email_list}))\n'
                f'    AND NOT EXISTS (SELECT 1 FROM {target.table("user_passkey")} p WHERE p.user_id = u.id)\n'
                f'    AND NOT EXISTS (SELECT 1 FROM {target.table("wallet_credential")} c WHERE c.user_id = u.id)\n'
                '  RETURNING u.id)\n'
                f'DELETE FROM {tracking} t USING deleted d WHERE t.user_id = d.id;\n\n')
        f.write('COMMIT;\n\n')
        f.write('-- Accounts kept because they are in use:\n')
        f.write(f'-- SELECT email FROM {tracking};\n')


def write_emails(emails: list[str]) -> None:
    with open(OUTPUT_EMAILS, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['email'])
        for email in emails:
            writer.writerow([email])


def write_skipped(skipped: list[dict]) -> None:
    with open(OUTPUT_SKIPPED, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['keycloak_id', 'email', 'username', 'realm_id', 'skip_reason'])
        writer.writeheader()
        writer.writerows(skipped)


# ─── main ────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description='Genera las cuentas wallet_user a partir de user_entity.csv.')
    add_tenant_argument(parser)
    parser.add_argument('--realm', default=os.environ.get('KEYCLOAK_REALM_ID', ''),
                        help='realm_id del Keycloak origen (SELECT id, name FROM realm). Por defecto, $KEYCLOAK_REALM_ID.')
    parser.add_argument('--only', help='Fichero con los emails a migrar (lista blanca).')
    parser.add_argument('--exclude', help='Fichero con los emails a no migrar (lista negra).')
    parser.add_argument('--with-credentials-only', action='store_true',
                        help='Migra solo usuarios con alguna credencial VALID en unified_data.csv.')
    parser.add_argument('--include-disabled', action='store_true',
                        help='Migra también los usuarios deshabilitados en Keycloak.')
    args = parser.parse_args()
    target = target_from(args)

    if not os.path.exists(USERS_FILE):
        sys.exit(f'ERROR: {USERS_FILE} no encontrado.')
    if not args.realm:
        print('[aviso] Sin --realm: se toman los usuarios de todos los realms del export.')

    with open(USERS_FILE, newline='', encoding='utf-8-sig') as f:
        rows = [dict(r) for r in csv.DictReader(f)]

    only = read_email_list(args.only) if args.only else None
    exclude = read_email_list(args.exclude) if args.exclude else set()
    with_credentials = emails_with_valid_credentials(UNIFIED_DATA_CSV) if args.with_credentials_only else None

    selected, skipped = select_users(rows, args.realm, args.include_disabled, only, exclude, with_credentials)
    emails = sorted(r['migrated_email'] for r in selected)

    write_users_sql(target, emails)
    write_emails(emails)
    write_skipped(skipped)
    write_rollback_users_sql(target, emails)

    reasons: dict[str, int] = {}
    for s in skipped:
        reasons[s['skip_reason']] = reasons.get(s['skip_reason'], 0) + 1
    listed_missing = sorted((only or set()) - set(emails))

    print()
    print('=' * 62)
    print(f'RESUMEN DE USUARIOS - tenant {target.tenant}')
    print('=' * 62)
    print(f'  Usuarios en {USERS_FILE:<22}: {len(rows):>6}')
    print(f'  Cuentas a crear ({OUTPUT_SQL})   : {len(emails):>6}')
    print(f'  Usuarios no migrados ({OUTPUT_SKIPPED}): {len(skipped):>6}')
    for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1]):
        print(f'    {count:5d}  {reason}')
    if listed_missing:
        print()
        print(f'  [aviso] {len(listed_missing)} email(s) de --only sin usuario migrable:')
        for email in listed_missing:
            print(f'    · {email}')
    print('=' * 62)


if __name__ == '__main__':
    main()
