"""Native 65/87 signature behavior, independent verifiers and retained restore."""
import hashlib,hmac,json,os,secrets,shutil,subprocess,sys,tempfile
from pathlib import Path
from replica_revocation import request,server
from clean_restore_guest import create


def environment(root,master,admin):
    env={k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production",CITADEL_REPLAY_STORE="file",CITADEL_MASTER_KEY=master,
       CITADEL_API_KEY_HASH=hmac.new(bytes.fromhex(master),admin.encode(),hashlib.sha256).hexdigest(),
       CITADEL_REVOCATION_DIR=str(root/"journal"),CITADEL_CHECKPOINT_DIR=str(root/"checkpoint"),
       CITADEL_API_KEYS_PATH=str(root/"credentials.json"),CITADEL_RATE_LIMIT_RPS="1000",CITADEL_RATE_LIMIT_BURST="10000")
    return env


def independent(root,rust,circl,public,message,signed,valid=True):
    fixture=dict(algorithm=public["algorithm"],public_key_hex=public["public_key_hex"],payload_hex=message.hex(),signature_hex=signed["signature_hex"],expected_valid=valid)
    target=root/"verify.json";target.write_text(json.dumps(fixture))
    for executable in [rust,circl]:subprocess.run([executable,str(target)],check=True,capture_output=True)
    for fmt in ["DER","PEM"]:
        payload=bytes.fromhex(public["der"]["public_key_hex"]) if fmt=="DER" else public["pem"]["public_key_pem"].encode()
        key=root/("public."+fmt.lower());key.write_bytes(payload)
        (root/"message").write_bytes(message);(root/"signature").write_bytes(bytes.fromhex(signed["signature_hex"]))
        result=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-keyform",fmt,"-inkey",str(key),"-rawin","-in",str(root/"message"),"-sigfile",str(root/"signature")],capture_output=True)
        assert result.returncode==(0 if valid else 1),(fmt,result.returncode,result.stderr)
    return 4


def exercise(api,cli,rust,circl,root,export=None):
    master,admin=secrets.token_hex(32),secrets.token_hex(24)
    env=environment(root,master,admin);data=root/"data"
    for name in ["journal","checkpoint"]:(root/name).mkdir()
    def offline(where,*args):subprocess.run([cli,*args],env=dict(env,CITADEL_DATA_DIR=str(where)),check=True,capture_output=True)
    offline(data,"backup","init-revocations")
    bootstrap=dict(env);bootstrap.pop("CITADEL_API_KEYS_PATH")
    with server(api,data,bootstrap):pass
    (data/"api-keys.json").rename(root/"credentials.json")
    checks=[];cases=[];revoked=[];samples=[]
    with server(api,data,env) as port:
        def call(method,path,body=None,token=admin,status=200):
            code,value=request(port,method,path,token,body);assert code==status,(method,path,code,value);checks.append(dict(method=method,path=path,status=code));return value
        domain=create(port,admin,"domain","Domain",create(port,admin,"top","Root"));parent=create(port,admin,"parent","KeyEncrypting",domain)
        signer=call("POST","/api/auth/keys",dict(name="invoice signer",scopes=["sign"],allowed_domains=[domain]),status=201)
        reader=call("POST","/api/auth/keys",dict(name="invoice reader",scopes=["read"],allowed_domains=[domain]),status=201)
        temporary=call("POST","/api/auth/keys",dict(name="withdrawn signer",scopes=["sign"],allowed_domains=[domain]),status=201)
        message=b"invoice 317: exactly USD 24.19\0\xff"
        for kind,algorithm,raw_size,sig_size,der_size,pem_size in [("Signing","ml-dsa-65",1952,3309,1974,2726),("MlDsa87","ml-dsa-87",2592,4627,2614,3595)]:
            kid=create(port,admin,kind,kind,parent);versions=[]
            for version in [1,2]:
                if version==2:call("POST",f"/api/keys/{kid}/rotate",{})
                signed=call("POST",f"/api/keys/{kid}/sign",dict(payload_hex=message.hex()),signer["api_key"]);assert signed["key_version"]==version and len(bytes.fromhex(signed["signature_hex"]))==sig_size
                base=f"/api/v2/kms/keys/{kid}/versions/{version}/public-key"
                public=call("GET",base+"?checksum=crc32c",token=reader["api_key"]);assert public["algorithm"]==algorithm and public["public_key_bytes"]==raw_size
                public["der"]=call("GET",base+"?format=spki-der",token=reader["api_key"]);public["pem"]=call("GET",base+"?format=spki-pem",token=reader["api_key"])
                assert public["der"]["public_key_bytes"]==der_size and public["pem"]["public_key_bytes"]==pem_size
                assert independent(root,rust,circl,public,message,signed)==4
                independent(root,rust,circl,public,message+b"changed",signed,False)
                versions.append(dict(public=public,signed=signed));samples.append(dict(key_id=kid,**versions[-1]))
            for case in versions:
                verified=call("POST","/api/verify",dict(key_id=kid,key_version=case["signed"]["key_version"],signature_hex=case["signed"]["signature_hex"],payload_hex=message.hex()),reader["api_key"]);assert verified["valid"] is True
            call("POST",f"/api/keys/{kid}/sign",dict(payload_hex=message.hex()),reader["api_key"],403)
            # Keep this rotated key active as a recovery canary; withdraw a distinct peer.
            withdrawn=create(port,admin,"withdrawn",kind,parent);call("POST",f"/api/keys/{withdrawn}/sign",dict(payload_hex=message.hex()),temporary["api_key"])
            revoked.append(withdrawn);cases.append(dict(key_id=kid,versions=versions))
    archive=root/"backup.ctdlbak";offline(data,"backup","create",str(archive));offline(data,"backup","verify",str(archive))
    with server(api,data,env) as port:
        for kid in revoked:
            code,value=request(port,"POST",f"/api/keys/{kid}/revoke",admin,dict(reason="authority withdrawn"));assert code==200,(code,value)
        code,value=request(port,"DELETE","/api/auth/keys/"+temporary["key_id"],admin,None);assert code==200,(code,value)
    package=export or root/"package";package.mkdir(parents=True)
    shutil.copy2(archive,package/"backup.ctdlbak");shutil.copy2(root/"credentials.json",package/"credentials.json")
    for name in ["journal","checkpoint"]:shutil.copytree(root/name,package/name)
    (package/"custody.json").write_text(json.dumps(dict(master=master,admin=admin)))
    (package/"cases.json").write_text(json.dumps(dict(cases=cases,revoked=revoked,revoked_credential=temporary["api_key"],message_hex=message.hex())))
    restored=restore(api,cli,rust,circl,root/"restore-check",package,False)
    return dict(result="PASS",http=checks,samples=samples,restore=restored,openssl=subprocess.check_output(["openssl","version"],text=True).strip(),api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())


def restore(api,cli,rust,circl,root,package,detached=True):
    if detached:assert not Path("/source/state").exists()
    root.mkdir();retained=root/"retained";shutil.copytree(package,retained)
    custody=json.loads((retained/"custody.json").read_text());cases=json.loads((retained/"cases.json").read_text());env=environment(retained,**custody)
    subprocess.run([cli,"backup","restore",str(retained/"backup.ctdlbak")],env=dict(env,CITADEL_DATA_DIR=str(root/"data")),check=True,capture_output=True)
    checked=[];message=bytes.fromhex(cases["message_hex"])
    with server(api,root/"data",env) as port:
        for case in cases["cases"]:
            kid=case["key_id"]
            for version in case["versions"]:
                number=version["signed"]["key_version"];code,public=request(port,"GET",f"/api/v2/kms/keys/{kid}/versions/{number}/public-key?checksum=crc32c",custody["admin"],None);assert code==200
                assert public["public_key_hex"]==version["public"]["public_key_hex"]
                independent(root,rust,circl,version["public"],message,version["signed"]);checked.append(dict(key_id=kid,version=number,result="historical-signature-verified"))
            code,signed=request(port,"POST",f"/api/keys/{kid}/sign",custody["admin"],dict(payload_hex=message.hex()));assert code==200 and signed["key_version"]==2
            independent(root,rust,circl,case["versions"][-1]["public"],message,signed);checked.append(dict(key_id=kid,result="new-restored-signature-verified"))
            code,denied=request(port,"POST",f"/api/keys/{kid}/sign",cases["revoked_credential"],dict(payload_hex=message.hex()));assert code==401 and "signature_hex" not in denied;checked.append(dict(result="revoked-credential-denied"))
        for kid in cases["revoked"]:
            code,denied=request(port,"POST",f"/api/keys/{kid}/sign",custody["admin"],dict(payload_hex=message.hex()));assert code in (400,403) and "signature_hex" not in denied;checked.append(dict(key_id=kid,result="revoked-key-denied"))
    return dict(result="PASS",source_disk_absent=detached,checks=checked)


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        result=restore(*sys.argv[1:5],root/"restore",Path(sys.argv[7])) if len(sys.argv)>6 and sys.argv[6]=="--restore-package" else exercise(*sys.argv[1:5],root,Path(sys.argv[7]) if len(sys.argv)>6 else None)
    Path(sys.argv[5]).write_text(json.dumps(result,indent=2)+"\n")
