"""Validate the complete public receipt transported from a source-detached guest."""
import argparse,base64,hashlib,json,re
from pathlib import Path

def decode(serial):
    chunks={};total=None;hashes=[]
    for line in serial.splitlines():
        match=re.fullmatch(r'SIGNING_CREATION_RESTORE_CHUNK (\d+)/(\d+) ([A-Za-z0-9+/=]{1,120})',line)
        if match:
            index,count=int(match[1]),int(match[2])
            if count<1 or count>10000 or index>=count or index in chunks or total not in (None,count):raise ValueError('invalid/duplicate receipt chunk')
            total=count;chunks[index]=match[3]
        elif line.startswith('SIGNING_CREATION_RESTORE_CHUNK '):raise ValueError('malformed receipt chunk')
        match=re.fullmatch(r'SIGNING_CREATION_RESTORE_SHA256 ([0-9a-f]{64})',line)
        if match:hashes.append(match[1])
    if total is None or set(chunks)!=set(range(total)) or len(hashes)!=1:raise ValueError('missing/ambiguous receipt transport')
    body=base64.b64decode(''.join(chunks[i] for i in range(total)),validate=True)
    if hashlib.sha256(body).hexdigest()!=hashes[0]:raise ValueError('receipt SHA256 mismatch')
    value=json.loads(body)
    if value.get('result')!='PASS' or value.get('source_disk_absent') is not True:raise ValueError('guest did not report a source-detached restore pass')
    return body

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('serial',type=Path);p.add_argument('receipt',type=Path);a=p.parse_args()
    if a.receipt.exists():raise FileExistsError('use a new receipt destination')
    a.receipt.write_bytes(decode(a.serial.read_text()))
