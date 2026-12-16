"""Windows disk enumeration and IDENTIFY-only USB SAT transport."""
import ctypes as C
import json, sys, subprocess, os
from recovery import parse_identify, identify_windows

SCAN_SCRIPT = """$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-Disk | Select-Object Number,FriendlyName,SerialNumber,BusType,Size,IsBoot,IsSystem,IsOffline,OperationalStatus,UniqueId,Path | ConvertTo-Json -Depth 4 -Compress"""

def normalize_disks(raw):
    rows=json.loads(raw or '[]')
    if rows is None: return []
    if isinstance(rows,dict): rows=[rows]
    if not isinstance(rows,list): raise ValueError('Unexpected Get-Disk result')
    out=[]
    for x in rows:
        n=x.get('Number'); bus=str(x.get('BusType','Unknown')); bus={'3':'ATA','7':'USB','11':'SATA','17':'NVMe'}.get(bus,bus)
        if not isinstance(n,int) or n<0: continue
        serial=str(x.get('SerialNumber') or '').strip(); uid=str(x.get('UniqueId') or '').strip(); path=str(x.get('Path') or '').strip()
        allowed=(x.get('IsBoot') is False and x.get('IsSystem') is False and bus.upper() in ('USB','SATA','ATA') and n<=255 and bool(serial or uid or path))
        out.append(dict(number=n,model=str(x.get('FriendlyName') or ''),serial=serial,bus=bus,capacity_bytes=x.get('Size'),boot=x.get('IsBoot'),system=x.get('IsSystem'),offline=x.get('IsOffline'),operational_status=x.get('OperationalStatus'),unique_id=uid,path=path,probe_allowed=allowed))
    return sorted(out,key=lambda r:r['number'])

def scan_windows():
    if sys.platform!='win32': raise RuntimeError('Drive scanning requires Windows.')
    ps=os.path.join(os.environ.get('SystemRoot',r'C:\Windows'),'System32','WindowsPowerShell','v1.0','powershell.exe')
    p=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',SCAN_SCRIPT],capture_output=True,encoding='utf-8',errors='replace',timeout=30,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if p.returncode: raise RuntimeError(p.stderr.strip() or 'Get-Disk failed')
    return {'drives':normalize_disks(p.stdout.strip()),'warning':'Windows disk enumeration only; no explicit ATA command sent. USB model may be bridge name. No controller detection without further evidence.'}

def verify_selection(selected, rows):
    match=next((r for r in rows if r['number']==selected['number']),None)
    if not match or not selected['probe_allowed'] or not match['probe_allowed']: raise RuntimeError('Disk absent, unsupported or protected. Rescan.')
    if any(match[k]!=selected[k] for k in ('serial','unique_id','path','bus','model','capacity_bytes')): raise RuntimeError('Disk identity changed. Rescan before probing.')
    return match

class SPT(C.Structure):
    _fields_=[('Length',C.c_uint16),('ScsiStatus',C.c_uint8),('PathId',C.c_uint8),('TargetId',C.c_uint8),('Lun',C.c_uint8),('CdbLength',C.c_uint8),('SenseInfoLength',C.c_uint8),('DataIn',C.c_uint8),('DataTransferLength',C.c_uint32),('TimeOutValue',C.c_uint32),('DataBufferOffset',C.c_size_t),('SenseInfoOffset',C.c_uint32),('Cdb',C.c_uint8*16)]

def identify_cdb(length):
    # PIO data-in, T_DIR=1, BYT_BLOK=1, T_LENGTH=sector count, one sector.
    if length==16: return bytes.fromhex('85 08 0E 00 00 00 01 00 00 00 00 00 00 00 EC 00')
    if length==12: return bytes.fromhex('A1 08 0E 00 01 00 00 00 00 EC 00 00')
    raise ValueError('Only SAT16 or SAT12 IDENTIFY allowed')

def build_spt(length):
    cdb=identify_cdb(length); head=C.sizeof(SPT); sense=head; data=(sense+64+511)//512*512
    buf=C.create_string_buffer(data+512); h=SPT.from_buffer(buf)
    h.Length=head; h.CdbLength=length; h.SenseInfoLength=64; h.DataIn=1; h.DataTransferLength=512; h.TimeOutValue=5; h.DataBufferOffset=data; h.SenseInfoOffset=sense
    for i,b in enumerate(cdb): h.Cdb[i]=b
    return buf,h,data,sense

def decode_sat(buf,h,data,sense,returned):
    if h.ScsiStatus!=0: raise RuntimeError(f'SCSI status 0x{h.ScsiStatus:02X}; sense={bytes(buf[sense:sense+min(64,h.SenseInfoLength)]).hex()}')
    if h.DataTransferLength!=512 or returned<data+512: raise RuntimeError('Incomplete SAT IDENTIFY response')
    return parse_identify(bytes(buf[data:data+512]))

def identify_usb(number,length=16):
    if sys.platform!='win32': raise RuntimeError('USB SAT requires Windows')
    if not isinstance(number,int) or not 0<=number<=255: raise ValueError('Invalid disk number')
    from ctypes import wintypes as W
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE]; k.CreateFileW.restype=W.HANDLE
    k.DeviceIoControl.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]; k.DeviceIoControl.restype=W.BOOL
    k.CloseHandle.argtypes=[W.HANDLE]; k.CloseHandle.restype=W.BOOL
    path=rf'\\.\PhysicalDrive{number}'
    handle=k.CreateFileW(path,0xC0000000,3,None,3,0,None)
    if handle==C.c_void_p(-1).value: raise C.WinError(C.get_last_error())
    try:
        buf,h,data,sense=build_spt(length); done=W.DWORD()
        if not k.DeviceIoControl(handle,0x4D004,buf,len(buf),buf,len(buf),C.byref(done),None): raise C.WinError(C.get_last_error())
        r=decode_sat(buf,h,data,sense,done.value); r.update(device=path,transport=f'SAT-{length}',cdb_hex=identify_cdb(length).hex(),scsi_status=h.ScsiStatus); return r
    finally:k.CloseHandle(handle)

def probe_selected(selected, method):
    disk=verify_selection(selected,scan_windows()['drives'])
    if method=='Auto': method='SAT-16' if disk['bus'].upper()=='USB' else 'Native ATA'
    if method=='Native ATA' and disk['bus'].upper()=='USB': raise RuntimeError('Select SAT-16 or SAT-12 for USB.')
    if method.startswith('SAT-') and disk['bus'].upper()!='USB': raise RuntimeError('SAT options limited to USB in this release.')
    if method=='Native ATA': r=identify_windows(disk['number']); r['transport']=method
    elif method in ('SAT-16','SAT-12'): r=identify_usb(disk['number'],int(method[4:]))
    else: raise ValueError('Unknown transport')
    r['windows_disk']=disk
    return r
