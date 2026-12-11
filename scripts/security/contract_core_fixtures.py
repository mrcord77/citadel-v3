"""Provision core objects so documented operations reach their intended logic."""
import hashlib,hmac,json,os,secrets,subprocess
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from replica_revocation import server


def exercise(api,cli,root):
    master,admin=secrets.token_bytes(32),secrets.token_hex(32)
    env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000')
    for variable,name in [('CITADEL_REVOCATION_DIR','journal'),('CITADEL_CHECKPOINT_DIR','checkpoint')]:
        path=root/name;path.mkdir();env[variable]=str(path)
    data=root/'data'
    subprocess.run([cli,'backup','init-revocations'],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True,check=True)
    checks=[]
    def call(method,path,body=None,expected=(200,),token=None,operation=None):
        headers={'Authorization':'Bearer '+(admin if token is None else token),'Content-Type':'application/json'}
        if operation:headers['Idempotency-Key']=operation
        req=Request(f'http://127.0.0.1:{port}{path}',method=method,headers=headers,data=None if body is None else json.dumps(body).encode())
        try:response=urlopen(req,timeout=30)
        except HTTPError as e:response=e
        with response:code=response.status;raw=response.read()
        try:value=json.loads(raw or b'null')
        except json.JSONDecodeError:value={'non_json_response':True}
        assert code in expected,(method,path,code,expected,value)
        checks.append(dict(method=method,path=path,status=code));return value
    def key(kind,parent=None):
        body=dict(name='contract fixture',key_type=kind)
        if parent:body['parent_id']=parent
        kid=call('POST','/api/keys',body,(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
    with server(api,data,env) as port:
        domain=key('Domain',key('Root'));kek=key('KeyEncrypting',domain);dek=key('DataEncrypting',kek);signer=key('Signing',kek)
        payload=dict(plaintext='Contract original invoice \u0000 USD',aad='billing',context='tenant-contract')
        blob=call('POST',f'/api/keys/{dek}/encrypt',payload)
        assert call('POST','/api/decrypt',dict(blob=blob,aad=payload['aad'],context=payload['context']))['plaintext']==payload['plaintext']
        signed=call('POST',f'/api/keys/{signer}/sign',dict(payload_hex='00ff0102'))
        verification=dict(key_id=signer,key_version=signed['key_version'],payload_hex='00ff0102',signature_hex=signed['signature_hex'])
        assert call('POST','/api/verify',verification)['valid'] is True
        assert call('POST','/api/verify',dict(verification,payload_hex='00ff0103'))['valid'] is False
        assert call('GET',f'/api/keys/{signer}/verifying-key')['verifying_key_bytes']==1952
        for sealed in [False,True]:
            body=dict(signing_key_id=signer,ttl_secs=60,public_claims={'aud':'contract-lab','subject':'synthetic invoice'})
            if sealed:
                sealed_blob=call('POST',f'/api/keys/{dek}/encrypt',payload)
                body.update(sealed_claims_hex=sealed_blob['ciphertext_hex'],sealed_claims_key_id=dek,sealed_claims_key_version=1)
            assertion=call('POST','/api/assertions/issue',body)
            result=call('POST','/api/assertions/verify',dict(assertion=assertion,signing_key_id=signer))
            assert result['valid'] is True and result['has_sealed_claims']==sealed
            missing=call('POST','/api/assertions/verify',dict(assertion=assertion,signing_key_id='0'*32),(404,))
            assert 'valid' not in missing
            tampered=dict(assertion,public_claims={'aud':'altered contract claim'})
            assert call('POST','/api/assertions/verify',dict(assertion=tampered,signing_key_id=signer),(422,))['valid'] is False
            if sealed:
                recovered=dict(sealed_blob,key_id=assertion['sealed_claims_key_id'],key_version=assertion['sealed_claims_key_version'],ciphertext_hex=assertion['sealed_claims_hex'])
                assert call('POST','/api/decrypt',dict(blob=recovered,aad=payload['aad'],context=payload['context']))['plaintext']==payload['plaintext']
            call('POST','/api/assertions/verify',dict(assertion_json=json.dumps(assertion)),(422,))
        call('POST','/api/threat/event',dict(kind='ExternalAdvisory',severity=0,detail='contract synthetic control'))
        call('POST','/api/threat/event',dict(kind='not-a-threat-kind',severity=0),(400,))
        call('POST','/api/threat/event',dict(kind='ExternalAdvisory',severity=0,unexpected=True),(422,))
        created=call('POST','/api/keys',dict(name='operation fixture',key_type='DataEncrypting',parent_id=kek),(201,),operation='contract-create')
        operation=call('GET','/api/v2/kms/key-creation-operations/contract-create')
        assert operation['result']=={'key_id':created['key_id']} and operation['operation_id']=='contract-create'
        credential=call('POST','/api/auth/keys',dict(name='checkpoint fixture',scopes=['read'],allowed_domains=[domain]),(201,))
        response=call('PUT','/api/v1/revocations/credentials/'+credential['key_id'],expected=(200,202))
        assert response['target']=='credential'
        assert call('GET','/api/v1/revocations/credentials/'+credential['key_id'])['target']=='credential'
        call('GET','/api/keys/'+kek,expected=(401,),token=credential['api_key'])
        revoked=key('DataEncrypting',kek)
        assert call('PUT','/api/v1/revocations/keys/'+revoked,expected=(200,202))['target']=='key'
        assert call('GET','/api/v1/revocations/keys/'+revoked)['target']=='key'
        call('POST',f'/api/keys/{revoked}/encrypt',payload,(400,403))
        assert call('POST','/api/v2/kms/external-connection/verify',{},(404,))['error']=='external connection not configured'
    return dict(result='PASS',checks=checks,external_profile='unconfigured default404 only; successful external probe requires a separately configured real provider')