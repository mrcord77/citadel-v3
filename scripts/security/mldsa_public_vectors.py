"""Run pinned published empty-context vectors through independent installed verifiers."""
import base64,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
from mldsa_parameters import independent


def tlv(tag,data):
    size=len(data)
    length=bytes([size]) if size<128 else bytes([0x80+(size.bit_length()+7)//8])+size.to_bytes((size.bit_length()+7)//8,"big")
    return bytes([tag])+length+data


def exercise(fixture,rust,circl,root):
    source=json.loads(fixture.read_text());checks=[]
    for case in source["signatures"]:
        algorithm=case["parameter_set"].lower();raw=bytes.fromhex(case["pk"])
        oid=bytes.fromhex("6086480165030403")+bytes([18 if algorithm=="ml-dsa-65" else 19])
        der=tlv(0x30,tlv(0x30,tlv(0x06,oid))+tlv(0x03,b"\0"+raw))
        encoded=base64.b64encode(der).decode();pem="-----BEGIN PUBLIC KEY-----\n"+"\n".join(encoded[i:i+64] for i in range(0,len(encoded),64))+"\n-----END PUBLIC KEY-----\n"
        public=dict(algorithm=algorithm,public_key_hex=raw.hex(),der=dict(public_key_hex=der.hex()),pem=dict(public_key_pem=pem))
        message=bytes.fromhex(case["message"]);signed=dict(signature_hex=case["signature"])
        independent(root,rust,circl,public,message,signed)
        independent(root,rust,circl,public,message+b"altered",signed,False)
        altered=bytearray.fromhex(case["signature"]);altered[0]^=1
        independent(root,rust,circl,public,message,dict(signature_hex=altered.hex()),False)
        checks.append(dict(algorithm=algorithm,tcId=case["tcId"],deterministic=case["deterministic"],valid_and_message_signature_negatives="PASS",verifier_results=12))
    assert len(checks)==4
    return dict(result="PASS",checks=checks,fixture_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest(),openssl=subprocess.check_output(["openssl","version"],text=True).strip(),rust_sha256=hashlib.sha256(Path(rust).read_bytes()).hexdigest(),circl_sha256=hashlib.sha256(Path(circl).read_bytes()).hexdigest())


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:result=exercise(Path(sys.argv[1]),sys.argv[2],sys.argv[3],Path(tmp))
    Path(sys.argv[4]).write_text(json.dumps(result,indent=2)+"\n")
