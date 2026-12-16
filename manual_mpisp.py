"""Operator-selected 61 KiB MPISP, using the captured XT2 transport.
SM2258XT and non-captured NAND/loader combinations are experimental.
No exact hash, firmware revision or NAND ID allowlist. No automatic retry.
"""
import re, time
from pathlib import Path
from recovery import parse_identify, regular
from native_flash import Session, HANDSHAKE, REQUEST, RESPONSE, IDENTIFY, decode_flash
from mpisp import PREP, EXEC, UPLOAD_CDB, masked, sha, FULL_SHA, CONFIRM_UPLOAD, SOURCE
from transport import scan_windows, verify_selection
WARNING='Experimental manual MPISP selection. Only the original XT2/YMTC sequence has been hardware tested. Other NANDs, binaries and SM2258XT are unverified. Write-direction transfers and execution may alter NAND or destroy data. Expendable SSD only. No automatic retry.'
PROFILES={'XT2':(r'SM59XT2A-[0-9A-Z-]+',(b'SM2259XA',)), '2258-class':(r'SM2258AB-[0-9A-Z-]+',(b'DigitalT',b'SM2258AA'))}

def rom_family(model):
    model=re.sub(r'\s+','',str(model)).upper()
    return next((name for name,(pattern,_) in PROFILES.items() if re.fullmatch(pattern,model)),None)

def inspect_loader(path):
    p=regular(path)
    with p.open('rb') as f:b=f.read(62465)
    if len(b)!=62464:raise ValueError('Only the observed 62,464-byte MPISP container (1,024-byte header + 61,440-byte payload) is supported. Other formats need research.')
    if not (b[:2]==b'\xf1\x27' or b[16:18]==b'\xf1\x27'):raise ValueError('Unrecognized MPISP container header. No hardware command sent.')
    payload=b[1024:]
    if payload in (bytes(61440),b'\xff'*61440):raise ValueError('Empty loader payload')
    hints=[x.decode() for x in (b'SM2259XA',b'SM2258AA',b'DigitalT',b'SM2258') if x in payload]
    return b,dict(loader_filename=p.name,loader_bytes=len(b),loader_sha256=sha(b),payload_bytes=len(payload),payload_sha256=sha(payload),header_bytes=1024,capture_match=sha(b)==FULL_SHA,firmware_revision_check='Not enforced',nand_id_allowlist='Not enforced; operator selects compatible loader',loader_signature_hints=hints,source=SOURCE,warning=WARNING)

def validate_file(path):return inspect_loader(path)[1]

def run_manual(exchange,send,payload=None,report=None,settle=lambda:None):
    r=dict(report or {},manual_mpisp=payload is not None,operation_ok=False,stage='ROM IDENTIFY',commands=[],loader_transfer_attempted=False,execution_attempted=False,warning=WARNING)
    def step(cdb,data=None):
        try:
            raw,event=exchange(cdb) if data is None else send(cdb,data)
            event=dict(event,stage=r['stage'])
            if data is not None:event['payload_sha256']=sha(data)
            r['commands'].append(event);return raw
        except Exception as e:
            r['commands'].append(dict(stage=r['stage'],cdb_hex=cdb.hex(),direction='OUT' if data is not None else 'IN',transfer_bytes=len(data) if data is not None else 0,error=str(e),completion='not established'));raise
    try:
        if payload is not None and (len(payload)!=61440 or payload in (bytes(61440),b'\xff'*61440)):raise ValueError('Invalid payload')
        ident=parse_identify(step(IDENTIFY));r['live_identify']=ident
        family=rom_family(ident['model']);r['controller_profile']=family
        if not family or ident['logical_sector_bytes']!=512 or not 0<=ident['reported_capacity_bytes']<=1073741824 or not ident['serial']:
            raise RuntimeError('Expected a supported SMI ROM model and small placeholder capacity; no mailbox sent')
        # The SM2258AB ROM model is documented externally; the XT2 handshake is only an experimental candidate there.
        allowed=PROFILES[family][1];sig=None
        r['stage']='ROM handshake'
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb);r['last_handshake_hex']=raw.hex()
            if len(raw)!=512 or raw[46:54] not in allowed or (sig is not None and raw[46:54]!=sig):raise RuntimeError(f'Handshake {i+1}: controller signature mismatch; no mailbox sent')
            sig=raw[46:54];probe=parse_identify(raw)
            if rom_family(probe['model'])!=family or probe['serial']!=ident['serial']:raise RuntimeError('ROM identity changed; no mailbox sent')
        r['controller_signature']=sig.decode();r['stage']='ROM Flash ID'
        step(REQUEST);flash_raw=step(RESPONSE);r['raw_flash_hex']=flash_raw.hex()
        flash=decode_flash(flash_raw);flash['profile']=family+' / candidate ROM table layout';r['flash_preflight']=flash
        r['unique_ids']=flash['unique_ids'];r['nand_ids']=flash['unique_ids'];r['bank_records']=flash['bank_records'];r['populated_records']=flash['populated_records'];r['empty_records']=flash['empty_records']
        if payload is None:
            r.update(operation_ok=True,stage='ROM Flash ID complete',profile=flash['profile'],device_model=ident['model'],transport='SAT-16');return r
        r['stage']='Prepare loader transfer'
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb);r['last_handshake_hex']=raw.hex()
            if len(raw)!=512 or masked(raw)!=masked(flash_raw[:512]) or (i>0 and raw[46:54]!=sig):raise RuntimeError(f'Unexpected pre-transfer handshake {i+1}; loader not sent')
        r['loader_transfer_attempted']=True;step(REQUEST,PREP)
        r['stage']='Transfer 120-sector MPISP payload';step(UPLOAD_CDB,payload)
        r['stage']='Verify staged payload response'
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb);r['last_handshake_hex']=raw.hex()
            if len(raw)!=512 or raw[46:54]!=sig or masked(raw)!=masked(payload[:512]):raise RuntimeError(f'Staged payload verification failed at response {i+1}; execution not sent')
        r['staged_first_sector_verified']=True;r['stage']='Execute MPISP sequence';r['execution_attempted']=True
        step(REQUEST,EXEC);step(REQUEST,payload[:512]);settle()
        r['stage']='Verify MPISP response signature'
        for i,cdb in enumerate(HANDSHAKE[1:]):
            raw=step(cdb);r['last_handshake_hex']=raw.hex()
            if len(raw)!=512 or raw[:5]!=b'MPISP' or raw[46:54]!=sig:raise RuntimeError(f'MPISP mode not confirmed at response {i+1}; no retry')
        r['mpisp_signature_verified']=True;r['stage']='Read post-load ATA IDENTIFY'
        post=parse_identify(step(IDENTIFY));r['post_load_identify']=post
        if rom_family(post['model']) or post['logical_sector_bytes']!=512:raise RuntimeError('Post-load IDENTIFY inconsistent with MPISP mode')
        r.update(operation_ok=True,stage='MPISP signature verified; user-data recovery not established')
    except Exception as e:r['error']=str(e)
    return r

class ManualSession(Session):
    def __init__(self,number,payload=None):self.payload=payload;super().__init__(number)
    def send(self,cdb,data):
        if self.payload is None or not ((cdb==UPLOAD_CDB and data==self.payload) or (cdb==REQUEST and data in (PREP,EXEC,self.payload[:512]))):raise ValueError('Transfer outside manual MPISP profile')
        return self._exchange(cdb,len(data),data)

def live_upload(selected,path,confirmation):
    if confirmation!=CONFIRM_UPLOAD:raise RuntimeError('Warning confirmation required')
    b,report=inspect_loader(path);disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB':raise RuntimeError('Manual loader transport requires USB SAT-16')
    with ManualSession(disk['number'],b[1024:]) as s:r=run_manual(s.exchange,s.send,b[1024:],report,lambda:time.sleep(.3))
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}';r['transport']='SAT-16';return r

def live_flash(selected,confirmation):
    from native_flash import CONFIRM
    if confirmation!=CONFIRM:raise RuntimeError('Warning confirmation required')
    disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB':raise RuntimeError('Experimental ROM Flash ID requires USB SAT-16')
    with ManualSession(disk['number']) as s:r=run_manual(s.exchange,s.send)
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}';return r
