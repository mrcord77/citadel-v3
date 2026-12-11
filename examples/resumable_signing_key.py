"""Resume native software signing-key creation using a stable operation ID.
CITADEL_API_TOKEN supplies the existing Manage credential; it is never printed.
Use --status to inspect the original operation without advancing it.
"""
import argparse
import json
import os
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


urlopen = build_opener(_NoRedirect()).open

SIGNING_TYPES = ('Signing','MlDsa87','EcdsaP256','EcdsaP384','EcdsaSecp256k1',
                 'RsaPss3072Sha256','RsaPkcs13072Sha256','Ed25519','SlhDsaSha2128s')


def operation_request(base, token, operation, body=None):
    if not operation or len(operation)>128 or any(not(c.isascii() and (c.isalnum() or c in '-_')) for c in operation):
        raise ValueError('operation must contain 1..128 ASCII letters/digits/hyphens/underscores')
    parts=urlsplit(base)
    if parts.scheme not in ('http','https') or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError('expected HTTP(S) server base URL without credentials/query/fragment')
    if parts.scheme!='https' and parts.hostname not in ('127.0.0.1','localhost','::1'):
        raise ValueError('HTTPS is required beyond loopback')
    path='/api/keys' if body is not None else '/api/v2/kms/key-creation-operations/'+quote(operation,safe='')
    headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
    if body is not None:headers['Idempotency-Key']=operation
    req=Request(base.rstrip('/')+path,method='POST' if body is not None else 'GET',headers=headers,
                data=None if body is None else json.dumps(body).encode())
    try:
        response=urlopen(req,timeout=120)
    except HTTPError as error:
        response=error
    with response:
        code=response.status;value=json.loads(response.read() or b'null')
    if code not in (200,201):raise RuntimeError(f'Citadel returned HTTP {code}: {value}')
    return value


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-url',default='http://127.0.0.1:8080');p.add_argument('--operation',required=True)
    p.add_argument('--status',action='store_true');p.add_argument('--parent');p.add_argument('--name')
    p.add_argument('--key-type',choices=SIGNING_TYPES);p.add_argument('--policy-id');args=p.parse_args()
    token=os.environ.get('CITADEL_API_TOKEN')
    if not token:p.error('CITADEL_API_TOKEN is required')
    body=None
    if not args.status:
        if not args.parent or not args.name or not args.key_type:p.error('--parent, --name and --key-type are required for creation/resume')
        body=dict(name=args.name,key_type=args.key_type,parent_id=args.parent)
        if args.policy_id:body['policy_id']=args.policy_id
    print(json.dumps(operation_request(args.base_url,token,args.operation,body),indent=2))
