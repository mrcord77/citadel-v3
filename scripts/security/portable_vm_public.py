"""Export only allowlisted public outcomes from disposable VM rehearsals."""
import argparse,hashlib,json,re,subprocess
from pathlib import Path


def collect_signing(results, include_slh=False, slh_reference=None):
    from signing_provisioning import PROFILES, SLH
    expected={profile[0] for profile in PROFILES}
    if include_slh:
        expected.add(SLH[0])
    count=len(expected)
    prepared=json.loads((results/'signing-create.json').read_bytes())
    recovered=json.loads((results/'signing-create-restored.json').read_bytes())
    required=('source_disk_absent','native_archive_restored','exact_material_preserved',
              'no_extra_keys','withdrawn_key_denied','revoked_creator_denied')
    if (prepared['result']!='PASS' or recovered['result']!='PASS'
            or set(prepared['profiles'])!=expected or set(recovered['profiles'])!=expected
            or prepared['completed']!=count or prepared['material_committed_reserved']!=count
            or prepared['real_post_material_process_cuts']!=count
            or not all(recovered[key] is True for key in required)):
        raise ValueError('signing recovery controls failed')
    outcome={'profiles':count,'completed_before_backup':count,'pending_at_backup':count,
             'restore_http_operations':len(recovered['http']),**dict.fromkeys(required,True)}
    if not include_slh:
        return outcome
    rows=recovered['checks']
    if (len(rows)!=count*4 or recovered['unauthorized_signer_denials']!=count*4
            or recovered['withdrawn_signing_denials']!=2):
        raise ValueError('ninth signing authorization controls failed')
    tags={profile[0]:profile[1] for profile in PROFILES+(SLH,)}
    for profile in expected:
        observed={(row['operation'],row['restart']) for row in rows if row['profile']==profile}
        tag=tags[profile]
        if observed!={('complete-'+tag,False),('pending-'+tag,False),('complete-'+tag,True),('pending-'+tag,True)}:
            raise ValueError('completed and pending profile coverage is incomplete')
    if slh_reference is None:
        raise ValueError('independent SLH verifier is required')
    environment=(results/'environment.txt').read_text()
    matches=[digest for digest,name in re.findall(r'^([0-9a-f]{64})\s+(.+)$',environment,re.M)
             if Path(name).name=='slh-go-reference']
    if len(matches)!=1 or hashlib.sha256(slh_reference.read_bytes()).hexdigest()!=matches[0]:
        raise ValueError('independent guest verifier identity is unavailable')
    import os
    from slh_reference import evp_verifier
    os.environ['CITADEL_SLH_GO_REFERENCE']=str(slh_reference)
    verify,implementation=evp_verifier()
    vectors=prepared['public_slh_vectors']+[row['verification'] for row in rows if row['profile']==SLH[0]]
    if len(vectors)!=5:
        raise ValueError('public SLH signature coverage is incomplete')
    public_vectors=[]
    for vector in vectors:
        if (vector['method']!=implementation or vector['valid'] is not True
                or any(vector[key] is not True for key in
                       ('changed_message_rejected','altered_signature_rejected','nonempty_context_rejected'))):
            raise ValueError('independent SLH controls did not pass inside the guest')
        public=bytes.fromhex(vector['public_key_hex'])
        signature=bytes.fromhex(vector['signature_hex'])
        message=bytes.fromhex(vector['message_hex'])
        if (len(public)!=32 or len(signature)!=7856 or vector['context_hex']!=''
                or message!=b'original native signing recovery\x00\xff'):
            raise ValueError('invalid public SLH vector')
        altered=signature[:-1]+bytes([signature[-1]^1])
        if (verify(public,signature,message) is not True
                or verify(public,signature,message+b'changed') is not False
                or verify(public,altered,message) is not False
                or verify(public,signature,message,b'changed-context') is not False):
            raise ValueError('independent host verification of guest output failed')
        public_vectors.append({key:vector[key] for key in
                               ('public_key_hex','signature_hex','message_hex','context_hex')})
    outcome.update(unauthorized_signer_denials=recovered['unauthorized_signer_denials'],
                   withdrawn_signing_denials=recovered['withdrawn_signing_denials'],
                   independent_slh_verifier=implementation,reference_verifier_sha256=matches[0],
                   independent_host_verification_checks=len(public_vectors)*4,
                   public_slh_vectors=public_vectors,
                   restored_operations=[{key:row[key] for key in
                                         ('profile','operation','initial_status','restart')} for row in rows])
    return outcome


def collect(results,manifest):
    outcome={'schema_version':1,'result':'FAILED','profile':'logical-location checkpoint clean restore',
             'network':'QEMU -nic none; guest loopback only','private_fixture_material_uploaded':False}
    failures=[]
    outcome['diagnostics']={}
    try:
        inputs=json.loads(manifest.read_text())
        outcome['input_provenance']={k:inputs[k] for k in ('source','kernel_release','python','module_load_order','package_versions')}
        outcome['inputs_manifest_sha256']=hashlib.sha256(manifest.read_bytes()).hexdigest()
    except (OSError,ValueError,KeyError):failures.append('input manifest unavailable or invalid')
    try:
        environment_bytes=(results/'environment.txt').read_bytes()
        environment='\n'.join(environment_bytes.decode('utf8').splitlines())
        accel=re.search(r'^accel=(kvm|tcg)$',environment,re.M)
        if not accel:raise ValueError('accelerator absent')
        binary_hashes={}
        for digest,name in re.findall(r'^([0-9a-f]{64})\s+(.+)$',environment,re.M):
            label=Path(name).name
            if label in ('citadel-api','citadel'):binary_hashes[label]=digest
        if set(binary_hashes)!= {'citadel-api','citadel'}:raise ValueError('binary identities absent')
        outcome['executed_binaries']=binary_hashes
        outcome['accelerator']=accel[1]
        outcome['environment_sha256']=hashlib.sha256(environment_bytes).hexdigest()
    except (OSError,ValueError,TypeError):failures.append('executed accelerator receipt missing')
    boots=[];phase_results={}
    for phase in ('prepare','restore'):
        try:
            serial_bytes=(results/(phase+'.serial.log')).read_bytes()
            text=serial_bytes.decode('utf8',errors='replace')
            markers=[]
            for text_marker,label in [('Kernel panic','kernel_panic'),('ModuleNotFoundError:','python_module_missing'),('ImportError:','python_import_error'),('AssertionError:','python_assertion_failed'),('FileNotFoundError:','python_file_missing'),('PermissionError:','python_permission_error')]:
                if text_marker in text:markers.append(label)
            locations=[{'file':Path(name).name,'line':int(line)} for name,line in re.findall(r'File "(/[A-Za-z0-9_/.-]+\.py)", line ([0-9]+)',text)]
            outcome['diagnostics'][phase]={'markers':markers,'source_locations':locations[-12:]}
            found=re.findall(r'^GUEST_BOOT=([0-9a-f-]{36})\r?$',text,re.M)
            exited=re.findall(r'^CLEAN_RESTORE_GUEST_EXIT=(\d+)\r?$',text,re.M)
            if len(found)!=1 or exited!=['0']:raise ValueError('guest outcome absent')
            boots+=found;phase_results[phase]={'boot_id':found[0],'guest_exit':0,'serial_sha256':hashlib.sha256(serial_bytes).hexdigest()}
        except (OSError,ValueError,TypeError):failures.append(phase+' did not produce one successful guest boot')
    outcome['phases']=phase_results
    outcome['distinct_guest_boots']=len(boots)==2 and len(set(boots))==2
    if not outcome['distinct_guest_boots']:failures.append('distinct guest boot control failed')
    try:
        prepare_path=results/'location-checkpoint.json';restore_path=results/'location-checkpoint-restore.json'
        prepared=json.loads(prepare_path.read_text());restored=json.loads(restore_path.read_text())
        required=('source_disk_absent','distinct_boots','exact_original_message','revoked_credential_denied')
        if prepared.get('result')!='PASS' or restored.get('result')!='PASS' or any(restored.get(key) is not True for key in required):raise ValueError('functional outcome failed')
        outcome['prepare']={'result':'PASS','http_checks':len(prepared.get('http',[])),'denial_controls':len(prepared.get('denials',[])),'startup_controls':len(prepared.get('startup_controls',[])),'receipt_sha256':hashlib.sha256(prepare_path.read_bytes()).hexdigest()}
        outcome['restore']={'result':'PASS',**{k:True for k in required},'http_checks':len(restored.get('http',[])),'receipt_sha256':hashlib.sha256(restore_path.read_bytes()).hexdigest()}
    except (OSError,ValueError,TypeError):failures.append('location checkpoint functional receipt missing or failed')
    outcome['failures']=failures
    if not failures:outcome['result']='PASS'
    return outcome

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--signing',action='store_true');p.add_argument('--signing-slh',action='store_true');p.add_argument('--slh-reference',type=Path);p.add_argument('--results',type=Path,required=True);p.add_argument('--inputs-manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    if a.signing_slh and (not a.signing or a.slh_reference is None):
        p.error('signing-slh requires signing and the independently built slh-reference')
    value=collect(a.results,a.inputs_manifest)
    if a.signing:
        try:
            value['signing_recovery']=collect_signing(a.results,a.signing_slh,a.slh_reference)
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            value['failures'].append('signing restore receipt missing or failed')
            value['result']='FAILED'
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(value,indent=2)+'\n')
    print(json.dumps(value,indent=2));raise SystemExit(0 if value['result']=='PASS' else 1)
