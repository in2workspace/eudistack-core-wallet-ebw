"""
migration_target.py
Destination tenant of the migration, shared by build_users.py and generate_migration.py.

The EBW keeps each tenant in its own schema, <tenant>_business_wallet, and stamps
holder_key.tenant_id with the tenant slug (the X-Tenant value the EBW resolves).
Tenant slugs may carry hyphens (dome-dev2), so the schema is always quoted.
"""

import argparse
import os
import re
import sys

# Same rule as the EBW and the Issuer for tenant slugs. No quote is admitted,
# so quoting the schema cannot be escaped.
_TENANT_RE = re.compile(r'^[a-z][a-z0-9_-]{0,62}$')
TENANT_ENV = 'MIGRATION_TENANT'


class Target:
    def __init__(self, tenant: str):
        if not _TENANT_RE.match(tenant):
            sys.exit(f'ERROR: tenant no válido: {tenant!r}')
        self.tenant = tenant
        self.schema = f'"{tenant}_business_wallet"'

    def table(self, name: str) -> str:
        return f'{self.schema}.{name}'


def add_tenant_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--tenant',
        default=os.environ.get(TENANT_ENV, ''),
        help=f'Slug del tenant destino (p. ej. dome-dev2). Por defecto, ${TENANT_ENV}.',
    )


def target_from(args: argparse.Namespace) -> Target:
    if not args.tenant:
        sys.exit(f'ERROR: indica el tenant destino con --tenant o ${TENANT_ENV} (p. ej. dome-dev2).')
    return Target(args.tenant)


def escape_sql(value: str) -> str:
    """Escape single quotes for PostgreSQL string literals."""
    return value.replace("'", "''")


def normalize_email(value: str) -> str:
    """The EBW looks accounts up by lower(email): store and match them in lower case."""
    return (value or '').strip().lower()
