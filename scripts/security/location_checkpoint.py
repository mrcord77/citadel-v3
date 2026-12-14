"""Retained logical-location policy and scoped execution inventory; synthetic fixtures only."""
import argparse,copy,hashlib,json,os,shutil,subprocess,sys,tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from location_admission import Trial,environment,prepare as legacy_prepare
from replica_revocation import server

HERE=Path(__file__).resolve().parent

def startup_refused(t,label):
 before=t.snapshot()
 result=subprocess.run([str(t.api)],env=dict(t.env,CITADEL_DATA_DIR=str(t.data),CITADEL_PORT="0"),capture_output=True,timeout=20)
 assert result.returncode!=0 and b"key handle" in result.stderr,(label,result.returncode,result.stderr)
 assert before==t.snapshot(),label
 return dict(label=label,result="REFUSED_WITH_UNCHANGED_PROTECTED_STATE",exit=result.returncode)


def publish(t,candidate,policy,anchor,mode="advance",success=True):
 args=[sys.executable,str(HERE/"publish_resource_policy.py"),mode,"--policy-kind","key-handle","--api",str(t.api),"--candidate",str(candidate),"--policy",str(policy),"--checkpoint",str(anchor),"--data-dir",str(t.data)]
 result=subprocess.run(args,capture_output=True,timeout=25)
 assert (result.returncode==0)==success,(result.returncode,result.stderr)
 return result


def prepare(api,cli,root,package):
 legacy=root/"legacy";legacy.mkdir();inputs=root/"legacy-package"
 legacy_result=legacy_prepare(api,cli,legacy,inputs)
 cases=json.loads((inputs/"cases.json").read_text());custody=json.loads((inputs/"custody.json").read_text())
 legacy_env=environment(legacy,custody["master"],custody["admin"])
 legacy_env.update(CITADEL_API_KEYS_PATH=str(legacy/"credentials.json"),CITADEL_KEY_HANDLE_POLICY=str(legacy/"policy.json"))
 legacy_trial=Trial(api,cli,legacy,legacy_env,custody["admin"])
 with server(api,legacy_trial.data,legacy_env) as legacy_trial.port:
  before=legacy_trial.snapshot();legacy_profile=legacy_trial.call("GET",cases["handle"]+"/execution-profile",token=cases["worker"]);assert before==legacy_trial.snapshot()
  assert legacy_profile["policy_revision"] is None and not legacy_profile["checkpoint_enrolled"]
 env=environment(root,custody["master"],custody["admin"])
 for name in ["journal","checkpoint"]:shutil.copytree(inputs/name,root/name,dirs_exist_ok=True)
 shutil.copy2(inputs/"credentials.json",root/"credentials.json");env["CITADEL_API_KEYS_PATH"]=str(root/"credentials.json")
 t=Trial(api,cli,root,env,custody["admin"]);t.offline("backup","restore-native",str(inputs/"native.ctdlbak"))
 with server(api,t.data,env) as t.port:
  withdrawn=t.call("POST","/api/auth/keys",dict(name="withdrawn location worker",scopes=["key-handle"],allowed_domains=[cases["config"]["grants"][0]["ring"].split('/')[1]]),expected=(201,))
  reader=t.call("POST","/api/auth/keys",dict(name="read-only observer",scopes=["read"],allowed_domains=[cases["config"]["grants"][0]["ring"].split('/')[1]]),expected=(201,))
 config=copy.deepcopy(cases["config"]);config.update(revision=1,deployment_location="lab-b");config["execution_admission"]["role"]="fallback"
 config["grants"].append(dict(principal=withdrawn["key_id"],ring=config["grants"][0]["ring"],parent_key=cases["parent"]))
 config["native_key_subtrees"]={cases["parent"]:config["grants"][0]["ring"]}
 policy=root/"policy.json";authority=root/"location-authority";authority.mkdir(mode=0o700);anchor=authority/"current.json";candidate=root/"candidate.json"
 candidate.write_text(json.dumps(config));publish(t,candidate,policy,anchor,"init")
 old_policy=policy.read_bytes();env.update(CITADEL_KEY_HANDLE_POLICY=str(policy),CITADEL_KEY_HANDLE_POLICY_CHECKPOINT=str(anchor))
 handle=cases["handle"];worker=cases["worker"];profile=handle+"/execution-profile";read=dict(blob=cases["blob"],aad_hex=cases["aad_hex"]);body=dict(plaintext_hex=cases["plaintext_hex"],aad_hex=cases["aad_hex"])
 samples=[];denials=[];controls=[]
 direct=f"/api/v2/kms/keys/{cases['kid']}/symmetric-decrypt"
 with server(api,t.data,env) as t.port:
  before=t.snapshot();report=t.call("GET",profile,token=worker);assert before==t.snapshot()
  assert report["provider"]=="native-software-aes256gcm" and report["provider_basis"]=="implementation-selected"
  assert report["asserted_execution_location"]=="lab-b" and report["logical_home_location"]=="lab-a" and report["location_basis"]=="operator-asserted"
  assert report["checkpoint_enrolled"] and report["policy_revision"]==1 and report["physical_residency"]=="not-attested" and report["external_holdings"]=="not-enumerated"
  samples.append(report)
  assert t.call("POST",direct,read)["plaintext_hex"]==cases["plaintext_hex"]
  t.call("GET",profile,token=reader["api_key"],expected=(403,));t.call("GET",profile,token=withdrawn["api_key"],expected=(403,))
  assert t.call("POST",handle+"/decrypt",read,worker)["plaintext_hex"]==cases["plaintext_hex"]
  other=handle.rsplit('/',1)[0]+"/withdrawn";t.call("POST",other,{},withdrawn["api_key"])
  other_blob=t.call("POST",other+"/encrypt",body,withdrawn["api_key"])
  assert t.call("POST",other+"/decrypt",dict(blob=other_blob,aad_hex=cases["aad_hex"]),withdrawn["api_key"])["plaintext_hex"]==cases["plaintext_hex"]
  t.call("DELETE","/api/auth/keys/"+withdrawn["key_id"])
  t.call("GET",other+"/execution-profile",token=withdrawn["api_key"],expected=(401,))
  # Retain authority first, then install a policy withdrawing this fallback.
  denied=copy.deepcopy(config);denied["revision"]=2;denied["execution_admission"]["routes"][0]["fallback_locations"]=[]
  candidate.write_text(json.dumps(denied));publish(t,candidate,policy,anchor)
  denials.append(t.denied("changed-live-policy",handle+"/decrypt",read,worker,(503,)))
  t.call("GET",profile,token=worker,expected=(503,))
 policy.write_bytes(old_policy);controls.append(startup_refused(t,"old-policy-current-checkpoint"))
 candidate.write_text(json.dumps(denied));publish(t,candidate,policy,anchor)
 with server(api,t.data,env) as t.port:
  denials.append(t.denied("withdrawn-location-after-restart",handle+"/decrypt",read,worker))
  denials.append(t.denied("withdrawn-location-direct-admin-decrypt",direct,read,None,(400,)))
  denials.append(t.denied("withdrawn-location-direct-admin-rotate",f"/api/keys/{cases['kid']}/rotate",{},None))
  t.call("GET",profile,token=worker,expected=(403,))
 # Re-authorize explicitly at a newer revision, then exercise all checkpoint outages.
 config["revision"]=3;candidate.write_text(json.dumps(config));publish(t,candidate,policy,anchor)
 with server(api,t.data,env) as t.port:
  assert t.call("POST",direct,read)["plaintext_hex"]==cases["plaintext_hex"]
  assert t.call("POST",handle+"/decrypt",read,worker)["plaintext_hex"]==cases["plaintext_hex"]
  current=anchor.read_bytes()
  for label,payload in [("missing",None),("malformed",b"{}"),("older",json.dumps(dict(revision=1,sha256=hashlib.sha256(old_policy).hexdigest())).encode())]:
   if payload is None:anchor.unlink()
   else:anchor.write_bytes(payload)
   denials.append(t.denied("checkpoint-"+label,handle+"/decrypt",read,worker,(503,)))
   denials.append(t.denied("direct-checkpoint-"+label,direct,read,None,(400,)))
   t.call("GET",f"/api/keys/{cases['kid']}",expected=(503,))
   t.call("GET",profile,token=worker,expected=(503,));anchor.write_bytes(current)
  assert t.call("POST",handle+"/decrypt",read,worker)["plaintext_hex"]==cases["plaintext_hex"]
 before=(policy.read_bytes(),anchor.read_bytes())
 for invalid in [dict(config,revision=0),dict(config,revision=2),dict(config,revision=3,deployment_location="lab-c")]:
  candidate.write_text(json.dumps(invalid));publish(t,candidate,policy,anchor,success=False);assert before==(policy.read_bytes(),anchor.read_bytes())
 config["revision"]=4;candidate.write_text(json.dumps(config))
 with ThreadPoolExecutor(max_workers=8) as pool:
  results=list(pool.map(lambda _:publish(t,candidate,policy,anchor),range(8)))
 assert all(result.returncode==0 for result in results)
 # A real operator-process exit after retained publication but before policy rename.
 config["revision"]=5;candidate.write_text(json.dumps(config))
 script="import os,sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);import publish_resource_policy as p;original=p.atomic_publish;destination=Path(sys.argv[4]);p.atomic_publish=lambda path,*args,**kw: os._exit(47) if path==destination else original(path,*args,**kw);p.publish('advance',Path(sys.argv[2]),Path(sys.argv[3]),destination,Path(sys.argv[5]),Path(sys.argv[6]),policy_kind='key-handle')"
 cut=subprocess.run([sys.executable,"-c",script,str(HERE),str(api),str(candidate),str(policy),str(anchor),str(t.data)],capture_output=True,timeout=25);assert cut.returncode==47,cut.stderr
 controls.append(startup_refused(t,"partial-publication"));publish(t,candidate,policy,anchor)
 with server(api,t.data,env) as t.port:
  assert t.call("POST",handle+"/decrypt",read,worker)["plaintext_hex"]==cases["plaintext_hex"]
  fresh=t.call("POST",handle+"/encrypt",body,worker);assert t.call("POST",handle+"/decrypt",dict(blob=fresh,aad_hex=cases["aad_hex"]),worker)["plaintext_hex"]==cases["plaintext_hex"]
  before=t.snapshot();samples.append(t.call("GET",profile,token=worker));assert before==t.snapshot()
  t.call("POST",other+"/decrypt",dict(blob=other_blob,aad_hex=cases["aad_hex"]),withdrawn["api_key"],(401,))
 package.mkdir(parents=True);t.offline("backup","create-native",str(package/"native.ctdlbak"));shutil.copy2(inputs/"native.ctdlbak",package/"old-native.ctdlbak")
 for name in ["credentials.json"]:shutil.copy2(root/name,package/name)
 for name in ["journal","checkpoint"]:shutil.copytree(root/name,package/name)
 (package/"policy.json").write_bytes(policy.read_bytes());(package/"current.json").write_bytes(anchor.read_bytes());(package/"old-policy.json").write_bytes(old_policy)
 cases.update(other=other,other_blob=other_blob,withdrawn=withdrawn["api_key"],source_boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
 (package/"cases.json").write_text(json.dumps(cases));(package/"custody.json").write_text(json.dumps(custody))
 return dict(result="PASS",scope="retained named-native-handle logical policy, not physical residency",http=t.checks,denials=denials,startup_controls=controls,concurrent_publishers=8,partial_exit=47,inventory_samples=[legacy_profile]+samples,legacy_compatibility=legacy_result,api_sha256=hashlib.sha256(api.read_bytes()).hexdigest())


def restore(api,cli,root,package,*,process_only=False):
 assert not Path('/source/state').exists();retained=root/'retained';shutil.copytree(package,retained)
 custody=json.loads((retained/'custody.json').read_text());cases=json.loads((retained/'cases.json').read_text());boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 distinct_boots=boot!=cases['source_boot']
 if not process_only:
  assert distinct_boots, 'source and recovery require different boot IDs'
 env=environment(root,**custody)
 for name in ['journal','checkpoint']:shutil.copytree(retained/name,root/name,dirs_exist_ok=True)
 env.update(CITADEL_API_KEYS_PATH=str(retained/'credentials.json'),CITADEL_KEY_HANDLE_POLICY=str(root/'policy.json'),CITADEL_KEY_HANDLE_POLICY_CHECKPOINT=str(root/'current.json'))
 t=Trial(api,cli,root,env,custody['admin']);t.offline('backup','restore-native',str(retained/'old-native.ctdlbak'))
 (root/'policy.json').write_bytes((retained/'old-policy.json').read_bytes());(root/'current.json').write_bytes((retained/'current.json').read_bytes());control=startup_refused(t,'old-store-old-policy-current-authority')
 # A distinct restored data directory uses the current qualified recovery package.
 t.data=root/'current-data';t.offline('backup','restore-native',str(retained/'native.ctdlbak'));(root/'policy.json').write_bytes((retained/'policy.json').read_bytes())
 with server(api,t.data,env) as t.port:
  before=t.snapshot();report=t.call('GET',cases['handle']+'/execution-profile',token=cases['worker']);assert before==t.snapshot();assert report['policy_revision']==5 and report['checkpoint_enrolled']
  assert t.call('POST',cases['handle']+'/decrypt',dict(blob=cases['blob'],aad_hex=cases['aad_hex']),cases['worker'])['plaintext_hex']==cases['plaintext_hex']
  t.call('GET',cases['other']+'/execution-profile',token=cases['withdrawn'],expected=(401,))
  t.call('POST',cases['other']+'/decrypt',dict(blob=cases['other_blob'],aad_hex=cases['aad_hex']),cases['withdrawn'],(401,))
 return dict(result='PASS',distinct_boots=distinct_boots,source_disk_absent=None if process_only else True,scope='fresh process directory' if process_only else 'source-detached VM',old_store_policy_refused=control,exact_original_message=True,revoked_credential_denied=True,inventory=report,http=t.checks)


if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ['api','cli','receipt']:parser.add_argument(name,type=Path)
 mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument('--prepare-package',type=Path);mode.add_argument('--restore-package',type=Path);mode.add_argument('--reopen-package',type=Path);args=parser.parse_args()
 with tempfile.TemporaryDirectory(prefix='citadel-location-checkpoint-') as temporary:
  root=Path(temporary);result=prepare(args.api.resolve(),args.cli.resolve(),root,args.prepare_package) if args.prepare_package else restore(args.api.resolve(),args.cli.resolve(),root,args.restore_package or args.reopen_package,process_only=args.reopen_package is not None)
 args.receipt.write_text(json.dumps(result,indent=2)+'\n')
