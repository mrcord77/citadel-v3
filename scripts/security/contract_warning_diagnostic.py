"""Observe provisioned functional fixtures against the actual default API contract.

Records sanitized JSON, hashes and schema verdicts. Credential and assertion-token values are redacted.
Existing fixtures retain their semantic assertions; generated-data warnings are
mapped individually and do not become security or whole-API coverage claims.
"""
import argparse, functools, hashlib, importlib, json, re, tempfile, urllib.error, urllib.parse, urllib.request
from pathlib import Path
import jsonschema, yaml
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012


def warnings(path):
    if path.suffix=='.json':
        snapshot=json.loads(path.read_text());groups={row['operation']:row['warnings'] for row in snapshot['operations']}
        for category, field in [('missing_fixture','missing_fixture_memberships'), ('mostly_rejected','mostly_rejected_memberships'), ('authentication','authentication_memberships')]:
            if field in snapshot:
                assert sum(category in v for v in groups.values())==snapshot[field]
        assert len(groups)==len(snapshot['operations'])
        return groups
    groups={};name=None
    for line in path.read_text().splitlines():
        if line.startswith('Missing test data:'):name='missing_fixture'
        elif line.startswith('Schema validation mismatch:'):name='mostly_rejected'
        elif line.startswith('  - ') and name:
            groups.setdefault(line[4:].strip(),[]).append(name)
        elif line.startswith('=================================== SUMMARY'):break
    assert sum('missing_fixture' in v for v in groups.values())==42
    assert sum('mostly_rejected' in v for v in groups.values())==49
    return groups


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('api',type=Path);parser.add_argument('cli',type=Path);parser.add_argument('warning_log',type=Path);parser.add_argument('results',type=Path)
    parser.add_argument('--suite',action='append',default=[],choices=['g40','ed25519','ecdsa','aes','mac','rsa','core','records','versions','signing-budget','location','native-import'])
    parser.add_argument('--min-positive-operations',type=int,default=None)
    parser.add_argument('--observe-only',action='store_true')
    args=parser.parse_args();out=args.results;out.mkdir(parents=True,exist_ok=False)
    warned=warnings(args.warning_log);root=Path(__file__).parent
    from write_default_openapi import write_default_contract
    spec=root/'openapi.contract-fixtures.yaml';write_default_contract(spec)
    snapshot=out/'contract';snapshot.mkdir()
    for name in (spec.name,'openapi.yaml','kms_collections_openapi.yaml','kms_metadata_postgres_openapi.yaml'):
        (snapshot/name).write_bytes((root/name).read_bytes())
    doc=yaml.safe_load(spec.read_text());operations=[]
    def expand(value,base):
        while '$ref' in value:
            filename,fragment=value['$ref'].split('#',1)
            source=(base.parent/filename).resolve() if filename else base
            value=yaml.safe_load(source.read_text())
            for segment in fragment.lstrip('/').split('/'):
                value=value[urllib.parse.unquote(segment).replace('~1','/').replace('~0','~')]
            base=source
        return value,base
    for path,item in doc['paths'].items():
        item,item_file=expand(item,spec)
        expression='^'+re.sub(r'\{([^}]+)\}',lambda m:'(?P<'+m[1]+'>[^/]+)',path)+'$'
        for method,operation in item.items():
            if method in {'get','post','put','patch','delete'}:
                operations.append((method.upper(),path,re.compile(expression),item,operation,item_file.resolve().as_uri()))
    operations.sort(key=lambda r:r[1].count('{'))
    @functools.lru_cache(maxsize=8)
    def load(uri):return yaml.safe_load(Path(urllib.parse.unquote(urllib.parse.urlparse(uri).path)).read_text())
    base_uri=spec.resolve().as_uri()
    registry=Registry(retrieve=lambda uri:Resource.from_contents(load(uri),default_specification=DRAFT202012)).with_resource(base_uri,Resource.from_contents(doc,default_specification=DRAFT202012))
    def dereference(value,base=base_uri):
        while '$ref' in value:
            ref=urllib.parse.urljoin(base,value['$ref'])
            value=registry.resolver(base_uri=base).lookup(ref).contents
            base=ref.split('#',1)[0]
        return value,base
    def absolute_refs(value,base):
        if isinstance(value,dict):return {k:urllib.parse.urljoin(base,v) if k=='$ref' else absolute_refs(v,base) for k,v in value.items()}
        if isinstance(value,list):return [absolute_refs(v,base) for v in value]
        return value
    sensitive = {'api_key','key_hash','access_token','refresh_token','authorization','master_key','master_key_hex','secret_key_hex','private_key','private_key_hex','assertion','assertion_json','sealed_claims_hex','token','signature','signature_hex','signature_b64'}
    def sanitized(value, redacted, path='$'):
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                location = path + '.' + key
                if key.lower() in sensitive:
                    redacted.append(location)
                    result[key] = '[redacted]'
                else:
                    result[key] = sanitized(item, redacted, location)
            return result
        if isinstance(value, list):
            return [sanitized(item, redacted, path+'['+str(index)+']') for index,item in enumerate(value)]
        return value
    def message_json(raw):
        if raw is None:
            return None, []
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None, []
        redacted=[]
        return sanitized(parsed,redacted),redacted
    records=[];suite='setup'
    @functools.lru_cache(maxsize=512)
    def validator(serialized,base):
        return jsonschema.Draft202012Validator(absolute_refs(json.loads(serialized),base),registry=registry,format_checker=jsonschema.FormatChecker())
    def errors(schema,value,base=base_uri):
        return [dict(keyword=e.validator,instance_path=list(e.absolute_path),schema_path=list(e.absolute_schema_path),constraint=e.validator_value if e.validator in ('type','pattern','minLength','maxLength','minimum','maximum','enum') else None) for e in validator(json.dumps(schema,sort_keys=True),base).iter_errors(value)]
    def observe(req,status,raw):
        parsed=urllib.parse.urlparse(req.full_url);method=req.get_method()
        for verb,path,pattern,item,operation,context_base in operations:
            match=pattern.fullmatch(urllib.parse.unquote(parsed.path))
            if verb!=method or not match:continue
            key=method+' '+path
            if key not in warned:return
            request_errors=[]
            parameters=item.get('parameters',[])+operation.get('parameters',[])
            for parameter in parameters:
                parameter,parameter_base=dereference(parameter,context_base)
                location=parameter.get('in');name=parameter['name'];values=match.groupdict() if location=='path' else {k:v[-1] for k,v in urllib.parse.parse_qs(parsed.query).items()} if location=='query' else {}
                if location not in ('path','query'):continue
                if name not in values:
                    if parameter.get('required'):request_errors.append(dict(parameter=name,keyword='required'))
                    continue
                value=values[name];schema=parameter.get('schema',{})
                resolved,_=dereference(schema,parameter_base)
                if resolved.get('type')=='integer':
                    try:value=int(value)
                    except ValueError:pass
                if resolved.get('type')=='boolean' and value in ('true','false'):value=value=='true'
                request_errors += [dict(parameter=name,**e) for e in errors(schema,value,parameter_base)]
            payload=req.data
            body=operation.get('requestBody')
            if body:
                body,body_base=dereference(body,context_base)
                if payload is None:
                    if body.get('required'):request_errors.append(dict(keyword='body-required'))
                else:
                    try:request_errors+=errors(body.get('content',{}).get('application/json',{}).get('schema',{}),json.loads(payload),body_base)
                    except (json.JSONDecodeError,UnicodeDecodeError):request_errors.append(dict(keyword='body-json'))
            response_errors=[]
            response=operation.get('responses',{}).get(str(status),operation.get('responses',{}).get('default'))
            if response is None:response_errors=[dict(keyword='undocumented-status')]
            else:
                response,response_base=dereference(response,context_base)
                schema=response.get('content',{}).get('application/json',{}).get('schema')
                if schema is not None:
                    try:response_errors=errors(schema,json.loads(raw),response_base)
                    except (json.JSONDecodeError,UnicodeDecodeError):response_errors=[dict(keyword='response-json')]
            request_json,request_redactions=message_json(payload)
            response_json,response_redactions=message_json(raw)
            records.append(dict(suite=suite,operation=key,path=parsed.path,status=status,request_sha256=hashlib.sha256(payload or b'').hexdigest(),response_sha256=hashlib.sha256(raw).hexdigest(),request_schema_errors=request_errors,response_schema_errors=response_errors,request_json=request_json,response_json=response_json,request_redactions=request_redactions,response_redactions=response_redactions))
            return
    original=urllib.request.urlopen
    def instrument(req,*a,**kw):
        try:response=original(req,*a,**kw)
        except urllib.error.HTTPError as error:
            read=error.read
            def read_error(*args,code=error.code,**kwargs):
                raw=read(*args,**kwargs)
                if hasattr(req,'full_url'):observe(req,code,raw)
                return raw
            error.read=read_error
            raise
        read=response.read
        def read_response(*args,**kwargs):
            raw=read(*args,**kwargs)
            if hasattr(req,'full_url'):observe(req,response.status,raw)
            return raw
        response.read=read_response
        return response
    urllib.request.urlopen=instrument
    # Import only after instrumentation so each fixture's urlopen alias is observed.
    configurations={
        'g40':('g40_live_authorization',lambda m,p:m.exercise(args.api.resolve(),args.cli.resolve(),p,contract_reads=True)),
        'ed25519':('ed25519_signing',lambda m,p:m.exercise(str(args.api.resolve()),str(args.cli.resolve()),p)),
        'ecdsa':('ecdsa_signing',lambda m,p:m.exercise(str(args.api.resolve()),str(args.cli.resolve()),p)),
        'aes':('managed_aes_recovery',lambda m,p:m.exercise(str(args.api.resolve()),str(args.cli.resolve()),p)),
        'mac':('mac_recovery',lambda m,p:m.exercise(str(args.api.resolve()),p,'hmac-sha256')),
        'core':('contract_core_fixtures',lambda m,p:m.exercise(str(args.api.resolve()),str(args.cli.resolve()),p)),
        'records':('record_migration',lambda m,p:(m.run(str(args.api.resolve()),str(args.cli.resolve()),p),dict(result='PASS'))[1]),
        'rsa':('rsa_oaep',lambda m,p:m.exercise(str(args.api.resolve()),str(args.cli.resolve()),p)),
        'versions':('version_metadata',lambda m,p:(m.exercise(args.api.resolve(),p),dict(result='PASS'))[1]),
        'signing-budget':('signing_budget_inventory',lambda m,p:m.run(str(args.api.resolve()),str(args.cli.resolve()),p)),
        'location':('location_checkpoint',lambda m,p:m.prepare(args.api.resolve(),args.cli.resolve(),p,p/'package')),
        'native-import':('contract_native_import_fixture',lambda m,p:m.exercise(str(args.api.resolve()),str(args.cli.resolve()),p)),
    }
    results=[]
    try:
        for suite in args.suite or list(configurations):
            module,run=configurations[suite];before=len(records)
            with tempfile.TemporaryDirectory(prefix='citadel-contract-') as temporary:
                result=run(importlib.import_module(module),Path(temporary))
            assert result['result']=='PASS',(suite,result.get('result'))
            results.append(dict(suite=suite,result='PASS',observed_warning_requests=len(records)-before))
            (out/(suite+'.observations.json')).write_text(json.dumps(records[before:],indent=2)+'\n')
    finally:
        urllib.request.urlopen=original
        mapping=[]
        for operation,groups in sorted(warned.items()):
            observed=[r for r in records if r['operation']==operation];positive=[r for r in observed if 200<=r['status']<300]
            mapping.append(dict(operation=operation,warnings=groups,observed=len(observed),positive=len(positive),positive_request_schema_mismatches=sum(bool(r['request_schema_errors']) for r in positive),positive_response_schema_mismatches=sum(bool(r['response_schema_errors']) for r in positive),suites=sorted(set(r['suite'] for r in positive)),decision='PROVISIONED_POSITIVE' if positive else 'NO_POSITIVE_YET'))
        (out/'observations.json').write_text(json.dumps(records,indent=2)+'\n')
        (out/'mapping.json').write_text(json.dumps(mapping,indent=2)+'\n')
        (out/'receipt.json').write_text(json.dumps(dict(result='INCOMPLETE',api_sha256=hashlib.sha256(args.api.read_bytes()).hexdigest(),cli_sha256=hashlib.sha256(args.cli.read_bytes()).hexdigest(),warning_operations=len(warned),warning_memberships=sum(len(v) for v in warned.values()),positive_operations=sum(r['positive']>0 for r in mapping),suites=results),indent=2)+'\n')
        spec.unlink(missing_ok=True)
    receipt=json.loads((out/'receipt.json').read_text())
    positive=[r for r in records if 200<=r['status']<300]
    request_gaps=sum(bool(r['request_schema_errors']) for r in positive)
    response_gaps=sum(bool(r['response_schema_errors']) for r in positive)
    minimum=args.min_positive_operations if args.min_positive_operations is not None else (61 if not args.suite else 0)
    receipt.update(result='PASS' if not request_gaps and not response_gaps and receipt['positive_operations']>=minimum else 'FAIL',observed_warning_requests=len(records),positive_warning_requests=len(positive),positive_request_schema_mismatches=request_gaps,positive_response_schema_mismatches=response_gaps,minimum_positive_operations=minimum,warning_input_sha256=hashlib.sha256(args.warning_log.read_bytes()).hexdigest())
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    if not args.observe_only: assert receipt['result']=='PASS',receipt
    print(json.dumps(receipt))

if __name__=='__main__':main()