#!/usr/bin/env python3
"""
export_vault_keys.py
Exports the holder private keys of the DOME wallet (in2-wallet-core-api v2) from
its HashiCorp Vault into vault_keys.csv, the input of joiner.py.

How the source wallet stores them (in2-wallet-core-api, HashicorpAdapter and
DidKeyGeneratorServiceImpl; DOME gitops, vault cronjob):
  - secrets engine `kv`, enabled as KV **version 1** (`vault secrets enable -version=1 kv`);
  - the wallet writes with KV v2 style paths, so on v1 `data/` is a literal path
    segment: one secret per holder key at `kv/data/<did:key>`;
  - secret body: {"data": {"<did:key>": "<private JWK as a JSON string>"}}, the JWK
    with kty, crv, x, y, d and alg (ES256).
The root token is the `root` field of the Kubernetes secret wallet-vault-unseal-secret.
In SBX the keys were read with `vault login <token>` in an interactive shell and a local
loop of `kubectl exec … vault kv get` without a token, which gave empty rows when there
was no session. This script passes the token on every call, through stdin (never on a
command line), and writes nothing in the pod, whose filesystem is read-only: the key
list and the secrets come back on stdout, so nothing is copied by hand.

Two `kubectl exec` calls in total: one lists the keys, one reads them all. A wrong or
missing token stops the script (permission denied) instead of leaving empty rows.
No key material is printed; vault_keys.csv holds private keys: delete it when done.

Requires kubectl (context of the source cluster) on the machine that runs it.

Usage:
  python export_vault_keys.py                       # defaults of the DOME deployments (SBX, DEV2)
  python export_vault_keys.py --namespace <ns> --pod <vault pod> --secret <unseal secret>

The namespace, pod and secret are values of each source environment: the defaults
(namespace in2, pod wallet-vault-server-0, secret wallet-vault-unseal-secret) are those of
the DOME SBX and DEV2 deployments. Check them in the deployment of the environment that is
migrated before running it (runbook §4.1).
"""

import argparse
import base64
import csv
import json
import re
import shlex
import subprocess
import sys

OUTPUT_CSV  = 'vault_keys.csv'
OUTPUT_LIST = 'all_keys.txt'
COLUMNS = ['did_key', 'jwk_d', 'jwk_x', 'jwk_y', 'jwk_kty', 'jwk_crv', 'jwk_alg']
SEPARATOR = '@@VAULT-KEY@@'
# did:key values are multibase base58btc: safe to pass to a shell unquoted.
_DID_RE = re.compile(r'^did:key:z[1-9A-HJ-NP-Za-km-z]+$')

# Runs inside the Vault pod. The token arrives as the first stdin line. VAULT_ADDR
# is kept if the pod defines it (the DOME vault cronjob relies on that).
_POD_PRELUDE = (
    'read -r VAULT_TOKEN; export VAULT_TOKEN; '
    'export VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"; '
)


def run(cmd: list[str], stdin: str) -> str:
    # Bytes, not text mode: on Windows text mode would send CRLF and the pod's
    # `read` would keep the CR in the token and in each key.
    result = subprocess.run(cmd, input=stdin.encode('utf-8'), capture_output=True)
    if result.returncode != 0:
        # stderr of vault/kubectl never contains the token (it is not on any command line)
        sys.exit(f'ERROR ({result.returncode}): {result.stderr.decode("utf-8", "replace").strip()[:500]}')
    return result.stdout.decode('utf-8')


def read_token(args) -> str:
    if args.token_stdin:
        return sys.stdin.readline().strip()
    out = run(['kubectl', 'get', 'secret', args.secret, '-n', args.namespace,
               '-o', 'jsonpath={.data.root}'], '')
    return base64.b64decode(out.strip()).decode().strip()


def list_keys(exec_prefix: list[str], token: str, path: str) -> list[str]:
    script = _POD_PRELUDE + f'vault kv list -format=json {shlex.quote(path)}'
    keys = json.loads(run(exec_prefix + ['sh', '-c', script], token + '\n') or '[]')
    return [k for k in keys if isinstance(k, str)]


def read_secrets(exec_prefix: list[str], token: str, path: str, dids: list[str]) -> dict[str, str]:
    """Return {did: raw `vault kv get -format=json` output}."""
    script = _POD_PRELUDE + (
        'while read -r k; do '
        f'echo "{SEPARATOR} $k"; '
        f'vault kv get -format=json {shlex.quote(path)}"$k" </dev/null 2>/dev/null || echo "{{}}"; '
        'done'
    )
    out = run(exec_prefix + ['sh', '-c', script], token + '\n' + '\n'.join(dids) + '\n')
    secrets: dict[str, str] = {}
    current = None
    buffer: list[str] = []
    for line in out.splitlines():
        if line.startswith(SEPARATOR + ' '):
            if current is not None:
                secrets[current] = '\n'.join(buffer)
            current, buffer = line[len(SEPARATOR) + 1:].strip(), []
        else:
            buffer.append(line)
    if current is not None:
        secrets[current] = '\n'.join(buffer)
    return secrets


def private_jwk(did: str, raw: str) -> dict | None:
    """
    The private JWK stored for `did`. Accepts the KV v1 layout of the DOME wallet
    ({"data": {"data": {did: jwk}}}) and, just in case, a KV v2 one
    ({"data": {"data": {"data": {did: jwk}}}}).
    """
    try:
        node = json.loads(raw).get('data') or {}
    except (json.JSONDecodeError, AttributeError):
        return None
    for _ in range(3):
        if not isinstance(node, dict):
            return None
        if did in node:
            value = node[did]
            try:
                return json.loads(value) if isinstance(value, str) else value
            except json.JSONDecodeError:
                return None
        node = node.get('data')
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description='Exporta las claves privadas del Vault del wallet de DOME a vault_keys.csv.')
    parser.add_argument('--namespace', default='in2')
    parser.add_argument('--pod', default='wallet-vault-server-0')
    parser.add_argument('--secret', default='wallet-vault-unseal-secret',
                        help='Secreto de Kubernetes con el token raíz (campo root).')
    parser.add_argument('--path', default='kv/data/', help='Ruta de las claves en el Vault (por defecto kv/data/).')
    parser.add_argument('--exec', dest='exec_cmd',
                        help='Prueba local: comando que ejecuta dentro del contenedor del Vault '
                             '(p. ej. "docker exec -i vault-test"). Por defecto, kubectl exec al pod.')
    parser.add_argument('--token-stdin', action='store_true',
                        help='Lee el token de la entrada estándar en lugar del secreto de Kubernetes.')
    args = parser.parse_args()

    exec_prefix = (shlex.split(args.exec_cmd) if args.exec_cmd
                   else ['kubectl', 'exec', '-i', '-n', args.namespace, args.pod, '--'])
    token = read_token(args)
    if not token:
        sys.exit('ERROR: token vacío.')

    listed = list_keys(exec_prefix, token, args.path)
    dids = [k for k in listed if _DID_RE.match(k)]
    with open(OUTPUT_LIST, 'w', encoding='utf-8') as f:
        f.write('\n'.join(dids) + ('\n' if dids else ''))
    print(f'[vault] {len(listed)} entradas en {args.path}; {len(dids)} son did:key ({OUTPUT_LIST}).')

    secrets = read_secrets(exec_prefix, token, args.path, dids)
    problems: dict[str, list[str]] = {}
    written = 0
    with open(OUTPUT_CSV, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        for did in dids:
            jwk = private_jwk(did, secrets.get(did, ''))
            if jwk is None:
                problems.setdefault('no se pudo leer o interpretar', []).append(did)
                continue
            row = [did] + [str(jwk.get(k) or '') for k in ('d', 'x', 'y', 'kty', 'crv', 'alg')]
            writer.writerow(row)
            written += 1
            if not row[1]:
                problems.setdefault('jwk_d vacío', []).append(did)
            elif (jwk.get('kty'), jwk.get('crv'), jwk.get('alg')) != ('EC', 'P-256', 'ES256'):
                problems.setdefault('no es EC P-256 / ES256', []).append(did)

    print(f'[output] {OUTPUT_CSV}: {written} claves.')
    if problems:
        print('[aviso] Claves a revisar (generate_migration.py descarta las que no tienen d):')
        for reason, items in problems.items():
            print(f'  {len(items):5d}  {reason}')
            for did in items[:20]:
                print(f'         {did}')
    else:
        print('[ok] Todas las claves tienen d y son EC P-256 / ES256.')


if __name__ == '__main__':
    main()
