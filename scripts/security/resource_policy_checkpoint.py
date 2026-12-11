"""Exercise a retained policy checkpoint across publication failure and stale restore."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

import publish_resource_policy as publisher
from replica_revocation import request, server


def exercise(api, cli, root, package=None):
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    data = root / "data"
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(), CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000")
    for name,var in [("journal","CITADEL_REVOCATION_DIR"),("revocations-current","CITADEL_CHECKPOINT_DIR")]:
        (root/name).mkdir(mode=0o700)
        env[var] = str(root/name)
    for name in ("policy","retained-policy-current"):
        (root/name).mkdir(mode=0o700)
    policy = root/"policy/current.json"
    checkpoint = root/"retained-policy-current/checkpoint.json"
    candidate = root/"candidate.json"
    calls, checks, publications, timestamp_cases = [], [], [], []

    def offline(directory, *args):
        result = subprocess.run([cli,"backup",*args], env=dict(env,CITADEL_DATA_DIR=str(directory)), capture_output=True)
        assert result.returncode == 0, result.stderr

    def call(method,path,body=None,token=None,expected=200):
        code,value = request(port,method,path,token or admin,body)
        calls.append([method,path,code])
        assert code == expected, (method,path,code,expected,value)
        if code >= 400 and isinstance(value,dict):
            assert "plaintext_hex" not in value
        return value

    def key(kind,parent=None):
        body = dict(name="checkpoint-invoice",key_type=kind)
        if parent:
            body["parent_id"] = parent
        kid = call("POST","/api/keys",body,expected=201)["key_id"]
        call("POST",f"/api/keys/{kid}/activate",{})
        return kid

    def prepare(revision,rules):
        candidate.write_text(json.dumps(dict(revision=revision,rules=rules)))
        candidate.chmod(0o600)
        return candidate.read_bytes()

    def publish(mode):
        value = publisher.publish(mode,api,candidate,policy,checkpoint,data)
        publications.append(value)
        return value

    def refused_start(directory):
        result = subprocess.run([api], env=dict(env,CITADEL_DATA_DIR=str(directory),CITADEL_PORT="0"), capture_output=True,timeout=15)
        assert result.returncode != 0
        message = result.stderr.decode(errors="replace")
        assert "resource policy does not match current operator checkpoint" in message
        return dict(exit=result.returncode,stderr=message)

    offline(data,"init-revocations")
    with server(api,data,env):
        pass
    credentials = root/"credentials.json"
    (data/"api-keys.json").rename(credentials)
    env["CITADEL_API_KEYS_PATH"] = str(credentials)
    invoice = b"retained policy invoice 991\0USD\xff"
    aad = b"billing"
    body = dict(plaintext_hex=invoice.hex(),aad_hex=aad.hex())
    with server(api,data,env) as port:
        tenant = key("Domain",key("Root"))
        kek = key("KeyEncrypting",tenant)
        native = key("Symmetric",kek)
        workers = [call("POST","/api/auth/keys",dict(name=name,scopes=["read","manage","data-encrypt","data-decrypt"],allowed_domains=[tenant]),expected=201) for name in ("withdrawn-principal","allowed-peer")]
        path = "/api/v2/kms"
        for kind,identifier in [("tenants",tenant),("projects","billing"),("locations","lab"),("key-rings","invoices"),("keys",native)]:
            path += "/"+kind
            call("POST",path,dict(id=identifier),expected=201)
            path += "/"+identifier
        encrypt = f"/api/v2/kms/keys/{native}/symmetric-encrypt"
        decrypt = f"/api/v2/kms/keys/{native}/symmetric-decrypt"
        blob = call("POST",encrypt,body,workers[0]["api_key"])
    archive = root/"before-denial.ctdlbak"
    offline(data,"create-native",str(archive))
    old = prepare(1,[])
    publish("init")
    env.update(CITADEL_RESOURCE_POLICY_PATH=str(policy),CITADEL_RESOURCE_POLICY_CHECKPOINT=str(checkpoint))
    deny = [dict(resource=f"tenants/{tenant}/projects/billing",principal=workers[0]["key_id"],effect="deny")]
    read = dict(blob=blob,aad_hex=aad.hex())
    def exact_peer():
        assert call("POST",decrypt,read,workers[1]["api_key"]) == dict(plaintext_hex=invoice.hex())
    with server(api,data,env) as port:
        exact_peer()
        current = prepare(2,deny)
        publish("advance")
        call("POST",encrypt,body,workers[0]["api_key"],403)
        call("POST",decrypt,read,workers[0]["api_key"],400)
        exact_peer()
    policy.write_bytes(old)
    policy.chmod(0o600)
    stale_start = refused_start(data)
    restored = root/"restored"
    offline(restored,"restore-native",str(archive))
    stale_restore = refused_start(restored)
    checks.append("Old policy and stale native archive refused with retained current checkpoint")
    policy.write_bytes(current)
    policy.chmod(0o600)
    data = restored
    with server(api,data,env) as port:
        exact_peer()
        call("POST",decrypt,read,workers[0]["api_key"],400)
        checks.append("Allowed peer recovered exact original invoice after source archive restore")
        next_body = prepare(3,deny)
        original_publish = publisher.atomic_publish
        def interrupt(path,*args,**kwargs):
            if path == policy:
                raise OSError("injected policy replacement failure after retained checkpoint")
            return original_publish(path,*args,**kwargs)
        with patch.object(publisher,"atomic_publish",side_effect=interrupt):
            try:
                publish("advance")
            except OSError:
                pass
            else:
                raise AssertionError("publication cut was missed")
        assert json.loads(checkpoint.read_bytes())["revision"] == 3 and policy.read_bytes() == current
        call("POST",encrypt,body,workers[1]["api_key"],503)
        call("POST",decrypt,read,workers[0]["api_key"],400)
        checks.append("Interrupted publication refused use until matching policy was published")
        publish("advance")
        exact_peer()
        call("POST",encrypt,body,workers[0]["api_key"],403)
        checks.append("Identical publication retry completed retained checkpoint without dropping denial")
        for revision,rules in [(2,deny),(3,[])]:
            prepare(revision,rules)
            before = checkpoint.read_bytes(),policy.read_bytes()
            try:
                publish("advance")
            except ValueError:
                pass
            else:
                raise AssertionError("nonmonotonic publication accepted")
            assert (checkpoint.read_bytes(),policy.read_bytes()) == before
        checks.append("Publisher refused rollback and same-revision mutation")
        for timestamp in ["2026-W50-4T12:00:00+00:00", "20261210T120000+00:00", "2026-12-10T12:00:00+24:00", "2026-12-10T12:00:61Z", "2026-12-10T12:00:60.123456789Z", "2026-12-10T12:00:59.1234567890Z", "2026-12-10T12:00:00+23:59"]:
            invalid = [dict(deny[0],not_before=timestamp)]
            prepare(4,invalid)
            verified = subprocess.run([api,"--validate-resource-policy",str(candidate)],capture_output=True)
            before = checkpoint.read_bytes(),policy.read_bytes()
            if verified.returncode != 0:
                try:
                    publish("advance")
                except subprocess.CalledProcessError:
                    pass
                else:
                    raise AssertionError(("native-rejected candidate was published",timestamp))
            else:
                assert json.loads(verified.stdout)["sha256"] == hashlib.sha256(candidate.read_bytes()).hexdigest()
            assert (checkpoint.read_bytes(),policy.read_bytes()) == before
            timestamp_cases.append(dict(timestamp=timestamp,native_accepted=verified.returncode==0,authorities_unchanged=True))
        assert any(not case["native_accepted"] for case in timestamp_cases)
        checks.append("Native-rejected timestamp candidates left both authority files byte-identical")

        prepare(3,deny)
        command = [sys.executable,str(Path(publisher.__file__)),"advance","--api",api,"--candidate",str(candidate),"--policy",str(policy),"--checkpoint",str(checkpoint),"--data-dir",str(data)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            concurrent = list(pool.map(lambda _:subprocess.run(command,capture_output=True),range(8)))
        assert all(result.returncode == 0 for result in concurrent)
        assert all(json.loads(result.stdout) == publications[-1] for result in concurrent)
        exact_peer()
        call("POST",encrypt,body,workers[0]["api_key"],403)
        retained = checkpoint.read_bytes()
        checkpoint.unlink()
        call("POST",encrypt,body,workers[1]["api_key"],503)
        checkpoint.write_bytes(retained)
        checkpoint.chmod(0o600)
        for bad in [b'{"revision":3,"sha256":"00"}',b'{"revision":3,"revision":3,"sha256":"00"}',b'{}']:
            checkpoint.write_bytes(bad)
            call("POST",encrypt,body,workers[1]["api_key"],503)
        checkpoint.write_bytes(retained)
        checkpoint.chmod(0o666)
        call("POST",encrypt,body,workers[1]["api_key"],503)
        checkpoint.chmod(0o600)
        checkpoint.unlink()
        os.mkfifo(checkpoint,0o600)
        call("POST",encrypt,body,workers[1]["api_key"],503)
        checkpoint.unlink()
        alias = checkpoint.with_suffix(".saved")
        alias.write_bytes(retained)
        alias.chmod(0o600)
        checkpoint.symlink_to(alias)
        call("POST",encrypt,body,workers[1]["api_key"],503)
        checkpoint.unlink()
        alias.unlink()
        checkpoint.write_bytes(retained)
        checkpoint.chmod(0o600)
        exact_peer()
        checks.append("Missing, malformed, mutable and nonregular checkpoint inputs refused live requests")
    next_body = prepare(4,deny)
    with patch.object(publisher,"atomic_publish",side_effect=interrupt):
        try:
            publish("advance")
        except OSError:
            pass
        else:
            raise AssertionError("restart publication cut was missed")
    partial_start = refused_start(data)
    publish("advance")
    checks.append("Partial checkpoint-first publication refused startup and resumed by identical retry")
    with server(api,data,env) as port:
        exact_peer()
        call("POST",decrypt,read,workers[0]["api_key"],400)
    policy.write_bytes(old)
    final_stale_start = refused_start(data)
    policy.write_bytes(next_body)
    policy.chmod(0o600)
    with server(api,data,env) as port:
        exact_peer()
        call("POST",decrypt,read,workers[0]["api_key"],400)
    result = dict(result="PASS",http=calls,checks=checks,concurrent_publishers=8,publications=publications,timestamp_cases=timestamp_cases,
                startup_refusals=[stale_start,stale_restore,partial_start,final_stale_start],original_invoice_exact=True,
                withdrawn_principal_denied=True,api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                scope="Optional operator-retained current policy checkpoint, single-writer native file API")
    if package is not None:
        package.mkdir(mode=0o700)
        fixture = dict(master=master.hex(),admin=admin,worker=workers[0]["api_key"],peer=workers[1]["api_key"],
                       old_policy_hex=old.hex(),current_policy_hex=next_body.hex(),read=read,body=body,
                       encrypt=encrypt,decrypt=decrypt,plaintext_hex=invoice.hex())
        (package/"fixture.json").write_text(json.dumps(fixture))
        for name,path in [("native.ctdlbak",archive),("credentials.json",credentials),("current-policy.json",policy),("current-checkpoint.json",checkpoint),("journal",root/"journal"),("revocations-current",root/"revocations-current")]:
            if path.is_dir():
                shutil.copytree(path,package/name)
            else:
                shutil.copy2(path,package/name)
        (package/"inventory.json").write_text(json.dumps({str(path.relative_to(package)):hashlib.sha256(path.read_bytes()).hexdigest() for path in package.rglob("*") if path.is_file()}))
        os.sync()
    return result


def restore_package(api,cli,root,package):
    assert not Path("/source").exists(), "source disk must be absent"
    inventory = json.loads((package/"inventory.json").read_text())
    assert {str(path.relative_to(package)) for path in package.rglob("*") if path.is_file()} == set(inventory)|{"inventory.json"}
    for name,digest in inventory.items():
        assert hashlib.sha256((package/name).read_bytes()).hexdigest() == digest
    retained = root/"retained"
    shutil.copytree(package,retained)
    fixture = json.loads((retained/"fixture.json").read_text())
    master = bytes.fromhex(fixture["master"])
    env = {key:value for key,value in os.environ.items() if not key.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production",CITADEL_MASTER_KEY=master.hex(),CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master,fixture["admin"].encode(),hashlib.sha256).hexdigest(),
               CITADEL_API_KEYS_PATH=str(retained/"credentials.json"),CITADEL_REVOCATION_DIR=str(retained/"journal"),
               CITADEL_CHECKPOINT_DIR=str(retained/"revocations-current"),
               CITADEL_RESOURCE_POLICY_PATH=str(retained/"current-policy.json"),
               CITADEL_RESOURCE_POLICY_CHECKPOINT=str(retained/"current-checkpoint.json"))
    data = root/"data"
    subprocess.run([cli,"backup","restore-native",str(retained/"native.ctdlbak")],env=dict(env,CITADEL_DATA_DIR=str(data)),check=True,capture_output=True)
    policy = retained/"current-policy.json"
    policy.write_bytes(bytes.fromhex(fixture["old_policy_hex"]))
    policy.chmod(0o600)
    refused = subprocess.run([api],env=dict(env,CITADEL_DATA_DIR=str(data),CITADEL_PORT="0"),capture_output=True,timeout=15)
    assert refused.returncode != 0
    refusal = refused.stderr.decode(errors="replace")
    assert "resource policy does not match current operator checkpoint" in refusal
    policy.write_bytes(bytes.fromhex(fixture["current_policy_hex"]))
    policy.chmod(0o600)
    checked = []
    for restart in (False,True):
        with server(api,data,env) as port:
            code,value = request(port,"POST",fixture["decrypt"],fixture["peer"],fixture["read"])
            assert code == 200 and value == dict(plaintext_hex=fixture["plaintext_hex"])
            checked.append("allowed-peer-original-invoice-exact")
            code,value = request(port,"POST",fixture["decrypt"],fixture["worker"],fixture["read"])
            assert code == 400 and "plaintext_hex" not in value
            checked.append("withdrawn-principal-decrypt-denied")
            code,value = request(port,"POST",fixture["encrypt"],fixture["worker"],fixture["body"])
            assert code == 403 and "blob" not in value
            checked.append("withdrawn-principal-encrypt-denied")
    return dict(result="PASS",source_disk_absent=True,stale_policy_start_refused=refused.returncode,startup_stderr=refusal,
                checks=checked,api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                original_invoice_exact=True,withdrawn_principal_denied=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api")
    parser.add_argument("cli")
    parser.add_argument("output",type=Path)
    parser.add_argument("--package",type=Path)
    parser.add_argument("--restore-package",type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("requires assertions")
    os.umask(0o077)
    api,cli = str(Path(args.api).resolve()),str(Path(args.cli).resolve())
    with tempfile.TemporaryDirectory(prefix="citadel-policy-checkpoint-") as directory:
        if args.restore_package:
            result = restore_package(api,cli,Path(directory),args.restore_package)
        else:
            result = exercise(api,cli,Path(directory),args.package)
    args.output.write_text(json.dumps(result,indent=2)+"\n")
