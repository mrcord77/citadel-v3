"""Live Java/Python stored-record interoperability over verified local TLS.

Requires pinned Java classes, Gson and annotation jars, a JDK, native API/CLI,
OpenSSL and keytool. Uses disposable public fixtures; no insecure TLS switch.
"""
import argparse,contextlib,hashlib,hmac,http.client,http.server,json,os,secrets,ssl,subprocess,threading
from pathlib import Path
from replica_revocation import request,server


def run(api,cli,java_home,classes,dependencies,root,*,dotnet=None):
    client_name = ".NET" if dotnet else "Java"
    client_tag = "dotnet" if dotnet else "java"
    root.mkdir(mode=0o700)
    checks=[];data=root/'data';token=secrets.token_hex(32);master=secrets.token_bytes(32)
    env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,token.encode(),hashlib.sha256).hexdigest(),CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000')
    for name,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
        (root/name).mkdir();env[var]=str(root/name)
    subprocess.run([str(cli),'backup','init-revocations'],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True,check=True)
    def command(args):
        result=subprocess.run(list(map(str,args)),capture_output=True)
        assert result.returncode==0,(args[:2],result.stderr[-1000:])
    command(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-days','2','-subj','/CN=Citadel public test CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',root/'ca.key','-out',root/'ca.pem'])
    command(['openssl','req','-new','-newkey','rsa:3072','-nodes','-subj','/CN=localhost','-keyout',root/'server.key','-out',root/'server.csr'])
    (root/'extensions').write_text('subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    command(['openssl','x509','-req','-in',root/'server.csr','-CA',root/'ca.pem','-CAkey',root/'ca.key','-CAcreateserial','-days','2','-extfile',root/'extensions','-out',root/'server.pem'])
    if not dotnet:
        command([java_home/'bin/keytool','-importcert','-noprompt','-alias','citadel-public-test','-storetype','PKCS12','-keystore',root/'trust.p12','-storepass','public-test-only','-file',root/'ca.pem'])
    upstream=None;mode='proxy';seen=[];sink_hits=[]
    class Sink(http.server.BaseHTTPRequestHandler):
        def do_POST(self):sink_hits.append(self.headers.get('Authorization'));self.send_response(200);self.end_headers()
        def log_message(self,*args):pass
    sink=http.server.ThreadingHTTPServer(('127.0.0.1',0),Sink);threading.Thread(target=sink.serve_forever,daemon=True).start()
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.path)
            body=self.rfile.read(int(self.headers['Content-Length']))
            if mode=='proxy':
                connection=http.client.HTTPConnection('127.0.0.1',upstream,timeout=30)
                connection.request('POST',self.path,body,{'Authorization':self.headers.get('Authorization',''),'Content-Type':'application/json'})
                response=connection.getresponse();status=response.status;payload=response.read();connection.close()
            elif mode=='redirect':status=307;payload=b'{}'
            elif mode=='malformed':status=200;payload=b'{"plaintext":123}'
            elif mode=='trailing':status=200;payload=b'{"plaintext":"ok"} {}'
            elif mode=='oversize':status=200;payload=b' '* (4*1024*1024+1)
            elif mode=='wrong-key':status=200;payload=json.dumps({'key_id':'f'*32}).encode()
            else:raise AssertionError(mode)
            self.send_response(status)
            if mode=='redirect':self.send_header('Location',f'http://127.0.0.1:{sink.server_port}/stolen')
            self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers()
            try:self.wfile.write(payload)
            except (BrokenPipeError,ConnectionResetError,ssl.SSLError):pass
        def log_message(self,*args):pass
    tls=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/'server.pem',root/'server.key');tls.socket=ctx.wrap_socket(tls.socket,server_side=True)
    threading.Thread(target=tls.serve_forever,daemon=True).start()
    origin=f'https://localhost:{tls.server_port}'
    def client(operation,kid,credential,*,success=True,trusted=True,url=None,**body):
        env=dict(os.environ,CITADEL_ORIGIN=url or origin,CITADEL_CREDENTIAL=credential,CITADEL_KEY_ID=kid)
        if dotnet:
            invocation=list(map(str,dotnet))
            if trusted:env['SSL_CERT_FILE']=str(root/'ca.pem')
            else:env.pop('SSL_CERT_FILE',None)
        else:
            invocation=[str(java_home/'bin/java')]
            if trusted:invocation += ['-Djavax.net.ssl.trustStore='+str(root/'trust.p12'),'-Djavax.net.ssl.trustStorePassword=public-test-only']
            invocation += ['-cp',os.pathsep.join(map(str,[classes,*dependencies])),'org.citadel.examples.RecordDemo']
        result=subprocess.run(invocation,env=env,input=json.dumps(dict(operation=operation,**body)).encode(),capture_output=True,timeout=45)
        assert (result.returncode==0)==success,(operation,result.returncode,result.stderr[-2000:])
        checks.append(dict(client=client_name,operation=operation,passed=True,expected='success' if success else 'denied',mode=mode))
        print(('DOTNET_CHECK ' if dotnet else 'JAVA_CHECK ')+json.dumps(checks[-1]),flush=True)
        return json.loads(result.stdout) if success else None
    def call(method,path,body=None,credential=None,expected=200):
        status,result=request(upstream,method,path,token if credential is None else credential,body)
        assert status==expected,(method,path,status,result)
        return result
    def key(kind,parent=None):
        value=dict(name=client_name+' public test',key_type=kind)
        if parent:value['parent_id']=parent
        kid=call('POST','/api/keys',value,expected=201)['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
    try:
        with server(str(api),data,env) as upstream:
            top=key('Root');domain=key('Domain',top);parent=key('KeyEncrypting',domain);kid=key('DataEncrypting',parent);other=key('DataEncrypting',parent)
            identity=call('POST','/api/auth/keys',dict(name=client_name+' application',scopes=['record-write','record-read'],allowed_domains=[domain]),expected=201);worker=identity['api_key']
            reader=call('POST','/api/auth/keys',dict(name=client_name+' read-only',scopes=['read'],allowed_domains=[domain]),expected=201)['api_key']
            rid='invoice-東京-🧪';fields=dict(record=rid,aad='["tenant-one","invoice\\42", "患者"]',context='citadel-'+client_tag+'-record-v1')
            plaintext='Public test record\x00 patient 306: Καλημέρα 🧪'
            # Independent Python client uses its verified TLS stack and existing public contract.
            import sys
            sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'examples'))
            import managed_objects
            old_cert=os.environ.get('SSL_CERT_FILE');os.environ['SSL_CERT_FILE']=str(root/'ca.pem')
            try:post=managed_objects.http_client(origin,worker)
            finally:
                if old_cert is None:os.environ.pop('SSL_CERT_FILE',None)
                else:os.environ['SSL_CERT_FILE']=old_cert
            from urllib.parse import quote
            enc=f'/api/v1/keys/{kid}/records/{quote(rid,safe="")}/encrypt';dec=f'/api/v1/records/{quote(rid,safe="")}/decrypt'
            py_blob=post(enc,dict(plaintext=plaintext,aad=fields['aad'],context=fields['context']))
            assert client('decrypt',kid,worker,blob=py_blob,**fields)['plaintext']==plaintext
            client_blob=client('encrypt',kid,worker,plaintext=plaintext,**fields)
            assert post(dec,dict(blob=client_blob,aad=fields['aad'],context=fields['context']))['plaintext']==plaintext
            assert client('decrypt',kid,worker,blob=client_blob,**fields)['plaintext']==plaintext
            for value in ('', 'x'*4096):
                blob=client('encrypt',kid,worker,plaintext=value,**fields);assert post(dec,dict(blob=blob,aad=fields['aad'],context=fields['context']))['plaintext']==value
            for change in ({'record':'wrong-record'},{'aad':'wrong-aad'},{'context':'wrong-context'}):client('decrypt',kid,worker,success=False,blob=client_blob,**dict(fields,**change))
            client('decrypt',other,worker,success=False,blob=client_blob,**fields)
            damaged=json.loads(json.dumps(client_blob));damaged['ciphertext']=damaged.get('ciphertext','')+'AA'
            # Change an authenticated field present in the actual blob rather than an ignored extra.
            for field in ('ciphertext_hex','envelope_hex','data_hex','ciphertext'):
                if field in client_blob:
                    damaged=json.loads(json.dumps(client_blob));value=damaged[field];damaged[field]=('00' if value[:2]!='00' else '01')+value[2:];break
            else:raise AssertionError(('unknown record blob contract',list(client_blob)))
            client('decrypt',kid,worker,success=False,blob=damaged,**fields)
            client('encrypt',kid,reader,success=False,plaintext=plaintext,**fields)
            for invalid in ('', '.', '..', '😀'*65, chr(0xd800)):
                before=len(seen);client('encrypt',kid,worker,success=False,plaintext=plaintext,**dict(fields,record=invalid));assert len(seen)==before
            for field,value in [('plaintext','x'*(1024*1024+1)),('plaintext',123),('aad','x'*65537),('context','x'*4097)]:
                body=dict(fields,plaintext=plaintext);body[field]=value
                before=len(seen);client('encrypt',kid,worker,success=False,**body);assert len(seen)==before
            client('decrypt',kid,worker,success=False,trusted=False,blob=client_blob,**fields)
            client('decrypt',kid,worker,success=False,url=f'https://127.0.0.1:{tls.server_port}',blob=client_blob,**fields)
            client('decrypt',kid,worker,success=False,url=f'http://localhost:{tls.server_port}',blob=client_blob,**fields)
            for failure in ('redirect','malformed','trailing','oversize'):
                mode=failure;client('decrypt',kid,worker,success=False,blob=client_blob,**fields)
            assert not sink_hits,'credential followed redirect'
            mode='wrong-key';client('encrypt',kid,worker,success=False,plaintext=plaintext,**fields);mode='proxy'
            primary=call('GET',f'/api/v2/kms/keys/{kid}/primary');call('POST',f'/api/v2/kms/keys/{kid}/rotate',dict(expected_revision=primary['primary_revision']))
            assert client('decrypt',kid,worker,blob=client_blob,**fields)['plaintext']==plaintext
            rotated=client('encrypt',kid,worker,plaintext=plaintext,**fields);assert post(dec,dict(blob=rotated,aad=fields['aad'],context=fields['context']))['plaintext']==plaintext
        # Native process is stopped, then restarted on the retained store.
        with server(str(api),data,env) as upstream:
            assert client('decrypt',kid,worker,blob=py_blob,**fields)['plaintext']==plaintext
            assert client('decrypt',kid,worker,blob=client_blob,**fields)['plaintext']==plaintext
            assert client('decrypt',kid,worker,blob=rotated,**fields)['plaintext']==plaintext
            call('DELETE','/api/auth/keys/'+identity['key_id'])
            client('decrypt',kid,worker,success=False,blob=client_blob,**fields)
            call('POST',f'/api/keys/{kid}/revoke',dict(reason='public client test'))
            client('decrypt',kid,token,success=False,blob=client_blob,**fields)
        (root/'client-results.json').write_text(json.dumps(dict(checks=checks,client=client_name,redirect_sink_hits=len(sink_hits),**{'python_'+client_tag+'_both_directions': True},exact_unicode_and_nul=True,rotation_historical=True,restart_exact=True,credential_and_key_denied=True,api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),key_id=kid,record=rid,python_blob=py_blob,**{client_tag+'_blob':client_blob},rotated_blob=rotated),indent=2)+'\n')
    finally:tls.shutdown();tls.server_close();sink.shutdown();sink.server_close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('api','cli','java-home','classes','gson','annotations','results'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();run(a.api,a.cli,a.java_home,a.classes,[a.gson,a.annotations],a.results)