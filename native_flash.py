"""Experimental XT2 ROM-only SAT-16 Flash ID; based on one captured profile.
The mailbox transfer is ATA WRITE DMA, not guaranteed non-destructive.
Do not run on patient media. No loader upload, arbitrary commands or retries.
"""
import ctypes as C
import hashlib, re, sys, time
from pathlib import Path
from recovery import parse_identify
from transport import SPT, scan_windows, verify_selection, identify_cdb
from catalog import find_nand

# Exact CDBs observed at frames 61–103 of 01_ROM_FlashID.pcapng.
HANDSHAKE=tuple(bytes.fromhex(x) for x in (
 '85152e0000000100aa00550000e0c800',
 '85152e0000000100aa00000000e0c800',
 '85152e00000001000000aa0000e0c800',
 '85152e00000001005500000000e0c800',
 '85152e00000001000000550000e0c800',
 '85152e0000000100aa00550000e0c800'))
REQUEST=bytes.fromhex('8516260000000100aa00550000e0ca00')
RESPONSE=bytes.fromhex('85152e0000000400aa00550000e0c800')
REQUEST_DATA=bytes.fromhex('f020')+bytes(510)
IDENTIFY=identify_cdb(16)
ROM_MODEL='SM59XT2A-80-10000001'
CONFIRM='SACRIFICIAL SSD'
SOURCE='01_ROM_FlashID.pcapng, frames 61–106; repeated at 253–298 and 415–460'

def rom_model(s): return re.sub(r'\s+','',str(s)).upper()==ROM_MODEL

def decode_flash(raw):
    if len(raw)!=2048: raise ValueError('Expected 2048-byte XT2 ROM Flash ID response')
    if raw[:4]!=b'\x08\x00\x00\x00': raise ValueError('Unexpected XT2 ROM response header; not decoded')
    records=[]; empty=0; match_cache={}
    for slot,off in enumerate(range(0x30,0xb0,8)):
        v=raw[off:off+8]; key=v[:6].hex().upper()
        if v[:6] in (bytes(6),b'\xff'*6): empty+=1; continue
        if key not in match_cache:
            match_cache[key]=[dict(name=m['name'],archive=m['archive'],line=m['line']) for m in find_nand(key)['matches']]
        records.append(dict(bank_slot=slot,offset=f'0x{off:02X}',full_id=v.hex().upper(),id6=key,catalog_matches=match_cache[key]))
    if not records: raise ValueError('No populated NAND records in expected ROM table')
    return dict(profile='SM2259XA / XT2 ROM (G suffix not established)',populated_records=len(records),empty_records=empty,unique_ids=sorted(match_cache),bank_records=records,raw_flash_hex=raw.hex(),sha256=hashlib.sha256(raw).hexdigest(),warning='Bank records are not a physical die count. Flash database matches do not prove loader compatibility.')

def ata_sense(sense):
    # Descriptor-format sense, ATA Return Descriptor 0x09, length >=12.
    if len(sense)<8 or sense[0]&0x7f not in (0x72,0x73):return None
    end=min(len(sense),8+sense[7]); i=8
    while i+2<=end:
        n=sense[i+1]+2
        if i+n>end:break
        if sense[i]==9 and n>=14:return (sense[i+13],sense[i+3])
        i+=n
    return None

def check_status(scsi,sense,require_ata):
    ata=ata_sense(sense)
    if scsi not in (0,2):raise RuntimeError(f'SCSI status 0x{scsi:02X}')
    if scsi==2 and (not ata or sense[1]&0xf not in (0,1) or sense[2:4]!=b'\x00\x1d'):
        raise RuntimeError('Unexpected CHECK CONDITION: '+sense.hex())
    if require_ata and ata is None:raise RuntimeError('ATA return descriptor absent; stop rather than assume success')
    if ata and (ata[0]&0xa9 or not ata[0]&0x40):raise RuntimeError(f'ATA not ready or error: status={ata[0]:02X}, error={ata[1]:02X}')
    return ata

class Session:
    """Only fixed capture-profile CDBs; a single disk handle for all steps."""
    def __init__(self,number):
        if sys.platform!='win32':raise RuntimeError('Live Flash ID requires Windows')
        from ctypes import wintypes as W
        self.W=W; k=self.k=C.WinDLL('kernel32',use_last_error=True)
        k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
        k.DeviceIoControl.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p];k.DeviceIoControl.restype=W.BOOL
        k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
        self.handle=k.CreateFileW(rf'\\.\PhysicalDrive{number}',0xC0000000,3,None,3,0,None)
        if self.handle==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
    def __enter__(self):return self
    def __exit__(self,*args):self.k.CloseHandle(self.handle)
    def exchange(self,cdb):
        if cdb not in (*HANDSHAKE,REQUEST,RESPONSE,IDENTIFY):raise ValueError('CDB not in fixed profile')
        outbound=cdb==REQUEST; length=2048 if cdb==RESPONSE else 512
        return self._exchange(cdb,length,REQUEST_DATA if outbound else None)
    def _exchange(self,cdb,length,payload=None):
        outbound=payload is not None
        if outbound and len(payload)!=length:raise ValueError("Payload length mismatch")
        head=C.sizeof(SPT); sense=head; data=(head+64+511)//512*512
        buf=C.create_string_buffer(data+length); h=SPT.from_buffer(buf)
        h.Length=head;h.CdbLength=16;h.SenseInfoLength=64;h.DataIn=0 if outbound else 1;h.DataTransferLength=length;h.TimeOutValue=5;h.DataBufferOffset=data;h.SenseInfoOffset=sense
        for i,x in enumerate(cdb):h.Cdb[i]=x
        if outbound:C.memmove(C.addressof(buf)+data,payload,length)
        done=self.W.DWORD(); start=time.monotonic()
        if not self.k.DeviceIoControl(self.handle,0x4D004,buf,len(buf),buf,len(buf),C.byref(done),None):raise C.WinError(C.get_last_error())
        if done.value<head:raise RuntimeError('Truncated SCSI header')
        sn=bytes(buf[sense:min(sense+64,sense+h.SenseInfoLength,done.value)])
        ata=check_status(h.ScsiStatus,sn,cdb!=IDENTIFY)
        if h.DataTransferLength!=length or (not outbound and done.value<data+length):raise RuntimeError('Incomplete transfer')
        raw=b'' if outbound else bytes(buf[data:data+length])
        event=dict(cdb_hex=cdb.hex(),direction='OUT (vendor mailbox)' if outbound else 'IN',transfer_bytes=length,scsi_status=h.ScsiStatus,ata_status=f'0x{ata[0]:02X}' if ata else None,ata_error=f'0x{ata[1]:02X}' if ata else None,elapsed_ms=round((time.monotonic()-start)*1000),sense_hex=sn.hex())
        return raw,event

def execute_sequence(exchange):
    log=[]; ident=None; checks=[]
    def step(cdb):
        try:raw,event=exchange(cdb)
        except Exception as exc:
            log.append(dict(cdb_hex=cdb.hex(),error=str(exc),completion='not established'));raise
        log.append(event);return raw
    try:
        ident=parse_identify(step(IDENTIFY))
        checks=[
            dict(field='Model',actual=ident['model'],expected=ROM_MODEL,passed=rom_model(ident['model'])),
            dict(field='Firmware revision',actual=ident['firmware'],expected='20210308',passed=ident['firmware']=='20210308'),
            dict(field='Logical sector bytes',actual=ident['logical_sector_bytes'],expected=512,passed=ident['logical_sector_bytes']==512),
            dict(field='Reported capacity bytes',actual=ident['reported_capacity_bytes'],expected='1–1073741824',passed=0<ident['reported_capacity_bytes']<=1073741824)]
        if not all(c['passed'] for c in checks):
            raise RuntimeError('Live IDENTIFY does not match captured XT2 ROM profile: '+', '.join(c['field'] for c in checks if not c['passed'])+'; no mailbox request sent')
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            if len(raw)!=512 or raw[46:54]!=b'SM2259XA':raise RuntimeError(f'Handshake {i+1}: missing SM2259XA signature; no mailbox request sent')
            probe=parse_identify(raw)
            if not rom_model(probe['model']) or probe['serial']!=ident['serial']:raise RuntimeError('Handshake identity changed; no mailbox request sent')
        step(REQUEST)
        result=decode_flash(step(RESPONSE))
        result.update(device_model=ident['model'],controller_signature='SM2259XA',transport='SAT-16',commands=log,source=SOURCE,operation_ok=True)
        return result
    except Exception as e:
        attempted=any(c.get('cdb_hex')==REQUEST.hex() for c in log)
        result=dict(operation_ok=False,error=str(e),mailbox_attempted=attempted,commands=log,warning=('Stopped without retry. A failed or interrupted mailbox transfer may have changed device state; inspect log before continuing.' if attempted else 'No mailbox request attempted. Stopped without retry.'))
        if ident is not None:
            result['live_identify']={k:v for k,v in ident.items() if k!='identify_hex'}
            result['identify_hex']=ident['identify_hex']
            result['rom_profile_checks']=checks
        return result

def live_flash(selected,confirmation):
    if confirmation!=CONFIRM:raise RuntimeError('Sacrificial SSD confirmation required')
    disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB' or not rom_model(disk['model']) or not isinstance(disk['capacity_bytes'],int) or not 0<disk['capacity_bytes']<=1073741824:
        raise RuntimeError('Only the captured USB XT2 ROM model and placeholder capacity are allowed. No MPISP or normal mode.')
    with Session(disk['number']) as s: result=execute_sequence(s.exchange)
    result['device']=rf'\\.\PhysicalDrive{disk["number"]}'
    return result

def decode_file(path):
    with open(path,'rb') as f:raw=f.read(2049)
    return decode_flash(raw)
