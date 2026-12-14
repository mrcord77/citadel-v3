"""Export only allowlisted public outcomes from disposable VM rehearsals."""
import argparse,hashlib,json,re
from pathlib import Path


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
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--signing',action='store_true');p.add_argument('--results',type=Path,required=True);p.add_argument('--inputs-manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    value=collect(a.results,a.inputs_manifest)
    if a.signing:
        try:
            prep=json.loads((a.results/'signing-create.json').read_bytes())
            recovered=json.loads((a.results/'signing-create-restored.json').read_bytes())
            checks=['source_disk_absent','native_archive_restored','exact_material_preserved','no_extra_keys',
                    'withdrawn_key_denied','revoked_creator_denied']
            if (prep['result'] != 'PASS' or recovered['result'] != 'PASS' or
                prep['completed'] != 8 or prep['material_committed_reserved'] != 8 or
                prep['real_post_material_process_cuts'] != 8 or
                len(set(recovered['profiles'])) != 8 or not all(recovered[k] is True for k in checks)):
                raise ValueError('failed signing recovery')
            value['signing_recovery']={'profiles':8,'completed_before_backup':8,'pending_at_backup':8,
                                      'restore_http_operations':len(recovered['http']), **dict.fromkeys(checks, True)}
        except (OSError, KeyError, TypeError, ValueError):
            value['failures'].append('signing restore receipt missing or failed')
            value['result']='FAILED'
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(value,indent=2)+'\n')
    print(json.dumps(value,indent=2));raise SystemExit(0 if value['result']=='PASS' else 1)
