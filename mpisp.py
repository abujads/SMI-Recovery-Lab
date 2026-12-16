"""Exact captured FYMTC2 MPISP workflow. Donor-only, no arbitrary uploads.
An accepted transport operation does not guarantee RAM-only effects.
"""
import hashlib, time
from pathlib import Path
from native_flash import (Session, execute_sequence, HANDSHAKE, REQUEST, IDENTIFY,
                          rom_model, scan_windows, verify_selection)
from recovery import parse_identify
FULL_SHA='20208238f44e69d483e49bf4ae94632a428565233b48650f80fae5f51072dc00'
PAYLOAD_SHA='0a3214521f6d961cab4302f86797c3adb7330720c2de4a484753ee3e15d8c686'
CONFIRM_UPLOAD='UPLOAD TO SACRIFICIAL SSD'
NAND='9BC3482510000000'
PREP=bytes.fromhex('f1270000000000000100000000000000')+bytes(496)
EXEC=bytes.fromhex('f1280000000000000100000000000000')+bytes(496)
UPLOAD_CDB=bytes.fromhex('8516260000007800aa00550000e0ca00')
SOURCE='02_MPISP_Upload and easy tool opretions .pcapng, frames 183–305'
WARNING='Experimental, exact donor profile only. Write-direction vendor transfers and loader execution may alter NAND or destroy data. No retries, no patient SSD, no ROM Debug.'

def sha(b):return hashlib.sha256(b).hexdigest()
def inspect_loader(path):
    with open(path,'rb') as f: b=f.read(62465)
    if len(b)!=62464 or sha(b)!=FULL_SHA or sha(b[1024:])!=PAYLOAD_SHA:
        raise ValueError('Not the exact captured V1102A MPISP2259.bin (size or SHA-256 mismatch). No hardware command sent.')
    return b,dict(loader_filename=Path(path).name,loader_bytes=len(b),loader_sha256=sha(b),payload_bytes=len(b[1024:]),payload_sha256=sha(b[1024:]),header_bytes=1024,capture_match=True,source=SOURCE,warning=WARNING)

def validate_file(path):return inspect_loader(path)[1]

def masked(raw):return raw[:46]+raw[54:]
def check_flash(r):
    if not r.get('operation_ok'):raise RuntimeError('ROM Flash ID preflight failed: '+r.get('error','unknown'))
    records=r['bank_records']
    if [x['bank_slot'] for x in records]!=[0,1,2,3] or any(x['full_id']!=NAND for x in records) or r['empty_records']!=12:
        raise RuntimeError('NAND bank profile mismatch; loader not sent')

# Separate exchange functions permit deterministic tests without any hardware.
def run_upload(exchange,send,payload,report,settle=lambda:None):
    events=[]; stage='ROM Flash ID preflight'; began=False
    result=dict(report,operation_ok=False,stage=stage,commands=events,loader_transfer_attempted=False,execution_attempted=False)
    def step(cdb,data=None):
        try:
            raw,event=exchange(cdb) if data is None else send(cdb,data)
            event=dict(event,stage=stage)
            if data is not None:event['payload_sha256']=sha(data)
            events.append(event);return raw
        except Exception as e:
            events.append(dict(stage=stage,cdb_hex=cdb.hex(),error=str(e),completion='not established'));raise
    def setstage(s):
        nonlocal stage
        stage=s;result['stage']=s
    try:
        if len(payload)!=61440 or sha(payload)!=PAYLOAD_SHA:raise RuntimeError('Payload fingerprint mismatch')
        flash=execute_sequence(exchange)
        events.extend(dict(e,stage=stage) for e in flash.get('commands',[]));result['flash_preflight']=flash
        check_flash(flash)
        raw_flash=bytes.fromhex(flash['raw_flash_hex'])[:512]
        setstage('Prepare loader transfer')
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            if len(raw)!=512 or masked(raw)!=masked(raw_flash) or (i>0 and raw[46:54]!=b'SM2259XA'):
                raise RuntimeError(f'Unexpected pre-transfer handshake response {i+1}; loader not sent')
        result['loader_transfer_attempted']=True
        step(REQUEST,PREP)
        setstage('Transfer 120-sector MPISP payload')
        step(UPLOAD_CDB,payload)
        setstage('Verify staged payload response')
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            if len(raw)!=512 or raw[46:54]!=b'SM2259XA' or masked(raw)!=masked(payload[:512]):
                raise RuntimeError(f'Staged payload verification failed at response {i+1}; execution not sent')
        result['staged_first_sector_verified']=True
        setstage('Execute captured MPISP sequence')
        result['execution_attempted']=True
        step(REQUEST,EXEC);step(REQUEST,payload[:512]);settle()
        setstage('Verify MPISP response signature')
        # Capture resumes at the second handshake address after the trigger.
        for i,cdb in enumerate(HANDSHAKE[1:]):
            raw=step(cdb)
            if len(raw)!=512 or raw[:5]!=b'MPISP' or raw[46:54]!=b'SM2259XA':
                raise RuntimeError(f'MPISP mode not confirmed at response {i+1}; no retry')
        result['mpisp_signature_verified']=True
        setstage('Read post-load ATA IDENTIFY')
        ident=parse_identify(step(IDENTIFY));result['post_load_identify']=ident
        if ident['model']!='SM2256AB-XX-YYYYYYYY' or ident['reported_capacity_bytes']!=2147483648 or ident['firmware']!='20141211':
            raise RuntimeError('MPISP signature seen, but post-load IDENTIFY differs from expected profile')
        result.update(operation_ok=True,stage='MPISP mode verified',warning=WARNING+' No user-data recovery established.')
    except Exception as e:result['error']=str(e);result['warning']=WARNING+' Stopped without retry; device state may have changed.'
    return result

class LoaderSession(Session):
    def __init__(self,number,payload):
        if len(payload)!=61440 or sha(payload)!=PAYLOAD_SHA:raise ValueError('Wrong payload')
        self.payload=payload;super().__init__(number)
    def send(self,cdb,data):
        if not ((cdb==UPLOAD_CDB and data==self.payload) or (cdb==REQUEST and data in (PREP,EXEC,self.payload[:512]))):raise ValueError('Not in exact captured upload profile')
        return self._exchange(cdb,len(data),data)

def live_upload(selected,path,confirmation):
    if confirmation!=CONFIRM_UPLOAD:raise RuntimeError('Sacrificial SSD confirmation required')
    b,report=inspect_loader(path)
    disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB' or not rom_model(disk['model']) or not isinstance(disk['capacity_bytes'],int) or not 0<disk['capacity_bytes']<=1073741824:raise RuntimeError('Expected USB XT2 ROM device')
    with LoaderSession(disk['number'],b[1024:]) as s:
        r=run_upload(s.exchange,s.send,b[1024:],report,lambda:time.sleep(0.3))
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}'
    return r
