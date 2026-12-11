#!/usr/bin/env python3
"""Operation-based OpenBao Transit custody; keys stay in the remote service.

One bounded JSON request on stdin. No credentials or plaintext in argv/logs.
Only fixed, operator-owned HTTPS configuration is accepted; never redirects.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from urllib.parse import urlsplit
from urllib.request import Request,build_opener,HTTPSHandler,HTTPRedirectHandler,ProxyHandler

LIMIT=128*1024
PROVIDER='openbao-transit-v1'
CANARY_AAD=b'Citadel OpenBao wrapping identity v1'


def require(value,message):
    if not value:raise ValueError(message)


def unique(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'duplicate JSON field');result[key]=value
    return result


def private_file(value):
    path=Path(value)
    require(path.is_absolute() and path.resolve(strict=True)==path,'expected canonical absolute private path')
    for parent in path.parents:
        info=parent.stat()
        require(info.st_uid in (0,os.geteuid()) and (not info.st_mode & 0o022 or info.st_uid==0 and info.st_mode & stat.S_ISVTX),'untrusted configuration parent')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and not info.st_mode & 0o077 and info.st_size<=LIMIT,'expected owner-private single-link regular file')
        data=source.read(LIMIT+1);require(len(data)<=LIMIT,'input exceeds bound');return data


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

def b64(value):return base64.b64encode(value).decode('ascii')

def unb64(value):
    require(isinstance(value,str),'invalid base64');return base64.b64decode(value,validate=True)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


class Transit:
    def __init__(self,path):
        config=json.loads(private_file(path),object_pairs_hook=unique)
        require(set(config)=={'format','endpoint','ca_file','ca_sha256','token_file','mount','wrapping_key','mac_key'},'invalid external provider configuration')
        require(config['format']=='citadel-openbao-transit-v1','unsupported external provider format')
        endpoint=config['endpoint'];require(isinstance(endpoint,str),'invalid endpoint')
        parsed=urlsplit(endpoint)
        require(parsed.scheme=='https' and parsed.hostname and parsed.username is None and parsed.password is None and parsed.path in ('','/') and not parsed.query and not parsed.fragment,'expected fixed HTTPS provider origin')
        require(re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',config['mount']) is not None,'invalid transit mount')
        ca=private_file(config['ca_file'])
        require(re.fullmatch('[0-9a-f]{64}',config['ca_sha256']) is not None and hashlib.sha256(ca).hexdigest()==config['ca_sha256'],'external CA fingerprint differs')
        token=private_file(config['token_file']).decode('ascii').rstrip('\n')
        require(token and not any(ord(c)<33 or ord(c)>126 for c in token),'invalid provider token')
        for kind in ('wrapping_key','mac_key'):
            entry=config[kind]
            fields={'name','version','canary_ciphertext','canary_plaintext_hex'} if kind=='wrapping_key' else {'name','version','canary_input_hex','canary_mac_hex'}
            require(isinstance(entry,dict) and set(entry)==fields,'invalid pinned external key reference')
            require(re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',entry['name']) is not None and type(entry['version']) is int and 1<=entry['version']<=2147483647,'invalid key name/version')
        require(config['wrapping_key']['name']!=config['mac_key']['name'],'external key purposes must differ')
        wrap=config['wrapping_key'];mac=config['mac_key']
        self.ciphertext(wrap['canary_ciphertext'],wrap['version'])
        for value in (wrap['canary_plaintext_hex'],mac['canary_input_hex'],mac['canary_mac_hex']):
            require(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None,'invalid public continuity canary')
        context=ssl.create_default_context(cadata=ca.decode('ascii'))
        self.client=build_opener(ProxyHandler({}),NoRedirect,HTTPSHandler(context=context))
        self.config=config;self.token=token;self.origin=endpoint.rstrip('/')
        binding={k:config[k] for k in ('format','endpoint','ca_sha256','mount','wrapping_key','mac_key')}
        self.identity=hashlib.sha256(canonical(binding)).hexdigest()

    def call(self,operation,name,body=None):
        path='/v1/'+self.config['mount']+'/'+operation+'/'+name
        request=Request(self.origin+path,method='GET' if body is None else 'POST',data=None if body is None else canonical(body),headers={'X-Vault-Token':self.token,'Content-Type':'application/json'})
        with self.client.open(request,timeout=3) as response:
            require(response.status==200,'external operation unavailable')
            value=response.read(LIMIT+1);require(len(value)<=LIMIT,'external response exceeds bound')
        result=json.loads(value,object_pairs_hook=unique)
        require(isinstance(result,dict) and isinstance(result.get('data'),dict),'invalid external response')
        return result['data']

    @staticmethod
    def ciphertext(value,version):
        prefix='vault:v'+str(version)+':'
        require(isinstance(value,str) and value.startswith(prefix),'external ciphertext version differs')
        raw=unb64(value[len(prefix):]);require(28<=len(raw)<=49152,'invalid external ciphertext length')
        return value

    def metadata(self,entry,kind):
        value=self.call('keys',entry['name'])
        require(value.get('name')==entry['name'] and value.get('type')==kind,'external key identity/type differs')
        require(value.get('exportable') is False and value.get('allow_plaintext_backup') is False and value.get('deletion_allowed') is False and value.get('derived') is False,'external custody policy differs')
        require(type(value.get('latest_version')) is int and value['latest_version']>=entry['version'],'pinned external key version unavailable')
        if kind=='aes256-gcm96':require(str(entry['version']) in value.get('keys',{}),'pinned wrapping key version unavailable')
        else:require(value.get('key_size')==32,'external HMAC key size differs')
        for field in ('min_decryption_version','min_encryption_version'):
            require(type(value.get(field)) is int and value[field]<=entry['version'],'pinned external key version disabled')

    def raw_mac(self,value):
        entry=self.config['mac_key']
        result=self.call('hmac',entry['name']+'/sha2-256',dict(input=b64(value),key_version=entry['version']))['hmac']
        prefix='vault:v'+str(entry['version'])+':'
        require(isinstance(result,str) and result.startswith(prefix),'external MAC version differs')
        raw=unb64(result[len(prefix):]);require(len(raw)==32,'invalid external MAC length');return raw

    def raw_unwrap(self,ciphertext,aad):
        entry=self.config['wrapping_key'];self.ciphertext(ciphertext,entry['version'])
        return unb64(self.call('decrypt',entry['name'],dict(ciphertext=ciphertext,associated_data=b64(aad)))['plaintext'])

    def verify(self):
        wrap=self.config['wrapping_key'];mac=self.config['mac_key']
        self.metadata(wrap,'aes256-gcm96');self.metadata(mac,'hmac')
        require(hmac.compare_digest(self.raw_unwrap(wrap['canary_ciphertext'],CANARY_AAD),bytes.fromhex(wrap['canary_plaintext_hex'])),'external wrapping key continuity failed')
        require(hmac.compare_digest(self.raw_mac(bytes.fromhex(mac['canary_input_hex'])),bytes.fromhex(mac['canary_mac_hex'])),'external MAC key continuity failed')

    def execute(self,request):
        require(isinstance(request,dict),'invalid operation request')
        request=dict(request)
        operation=request.get('operation')
        expected=request.pop('expected_identity',None)
        require((operation=='probe' and expected is None) or (isinstance(expected,str) and hmac.compare_digest(expected,self.identity)),'external configured identity differs from captured identity')
        fields={'operation'} if operation=='probe' else {'operation','message_hex'} if operation=='mac' else {'operation','key_id','version','plaintext_hex' if operation=='wrap' else 'ciphertext_hex'}
        require(operation in ('probe','mac','wrap','unwrap') and set(request)==fields,'unsupported external operation or fields')
        self.verify()
        result=dict(identity=self.identity)
        if operation=='probe':return dict(provider=PROVIDER,identity=self.identity,hardware_backed=False,non_exportable=True)
        if operation=='mac':
            value=bytes.fromhex(request['message_hex']);require(len(value)<=49152,'MAC input exceeds bound')
            result['mac_hex']=self.raw_mac(value).hex();return result
        require(isinstance(request['key_id'],str) and re.fullmatch('[0-9a-f]{32}',request['key_id']) is not None and type(request['version']) is int and 1<=request['version']<=4294967295,'invalid Citadel key reference')
        aad=b'Citadel external root key v1\x00'+canonical(dict(identity=self.identity,key_id=request['key_id'],version=request['version']))
        if operation=='wrap':
            plain=bytes.fromhex(request['plaintext_hex']);require(1<=len(plain)<=32768,'wrapping input exceeds bound')
            entry=self.config['wrapping_key']
            ciphertext=self.call('encrypt',entry['name'],dict(plaintext=b64(plain),associated_data=b64(aad),key_version=entry['version']))['ciphertext']
            self.ciphertext(ciphertext,entry['version']);result['ciphertext_hex']=ciphertext.encode('ascii').hex()
        else:
            value=bytes.fromhex(request['ciphertext_hex']).decode('ascii')
            plain=self.raw_unwrap(value,aad);require(1<=len(plain)<=32768,'invalid unwrapped material length');result['plaintext_hex']=plain.hex()
        return result


def main():
    require(len(sys.argv)==2,'usage: external_kms_provider.py OWNER_PRIVATE_CONFIG')
    data=sys.stdin.buffer.read(LIMIT+1);require(len(data)<=LIMIT,'request exceeds bound')
    request=json.loads(data,object_pairs_hook=unique)
    result=Transit(sys.argv[1]).execute(request)
    sys.stdout.write(json.dumps(result,separators=(',',':'))+'\n')


if __name__=='__main__':
    try:main()
    except Exception:
        # Deliberately exclude remote response bodies, tokens and private input.
        sys.stderr.write('external custody operation unavailable\n');sys.exit(1)