"""Independent SMI recovery research workbench. No vendor commands or flash writes."""
import argparse, ctypes as C, hashlib, json, math, os, re, struct, sys
from collections import Counter
from pathlib import Path

CONTROLLERS = ('SM2258','SM2258XT','SM2259XT','SM2259XT2','SM2259XT2G','SM2259XT3G')

def parse_identify(raw):
    if len(raw) != 512 or raw in (b'\x00'*512,b'\xff'*512):
        raise ValueError('Invalid ATA IDENTIFY response')
    w=struct.unpack('<256H',raw)
    def text(a,b):
        return b''.join(struct.pack('>H',i) for i in w[a:b]).decode('ascii','replace').strip(' \x00')
    lba48=(w[83]&0xc400)==0x4400
    sectors=sum(w[100+i]<<(16*i) for i in range(4)) if lba48 else w[60]+(w[61]<<16)
    sector_size=512
    if w[106]&0xd000==0x5000:
        sector_size=2*(w[117]+(w[118]<<16))
        if sector_size<512: raise ValueError('Invalid logical sector size')
    return dict(model=text(27,47),serial=text(10,20),firmware=text(23,27),lba48=lba48,sectors=sectors,logical_sector_bytes=sector_size,reported_capacity_bytes=sectors*sector_size,identify_hex=raw.hex(),warning='Reported capacity may be a ROM placeholder; controller and NAND type are not proven by IDENTIFY.')

class ATA(C.Structure):
    _fields_=[('Length',C.c_uint16),('AtaFlags',C.c_uint16),('PathId',C.c_uint8),('TargetId',C.c_uint8),('Lun',C.c_uint8),('ReservedAsUchar',C.c_uint8),('DataTransferLength',C.c_uint32),('TimeOutValue',C.c_uint32),('ReservedAsUlong',C.c_uint32),('DataBufferOffset',C.c_size_t),('PreviousTaskFile',C.c_uint8*8),('CurrentTaskFile',C.c_uint8*8)]


def identify_windows(number):
    if sys.platform!='win32': raise RuntimeError('Live IDENTIFY requires Windows; use identify-file for offline testing.')
    if not 0<=number<=255: raise ValueError('PhysicalDrive number must be 0–255')
    from ctypes import wintypes as W
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE]; k.CreateFileW.restype=W.HANDLE
    k.DeviceIoControl.argtypes=[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]; k.DeviceIoControl.restype=W.BOOL
    k.CloseHandle.argtypes=[W.HANDLE]; k.CloseHandle.restype=W.BOOL
    path=rf'\\.\PhysicalDrive{number}'
    # Windows IOCTL requires read/write handle access even for this read-only command.
    h=k.CreateFileW(path,0xC0000000,3,None,3,0,None)
    if h==C.c_void_p(-1).value: raise C.WinError(C.get_last_error())
    try:
        off=C.sizeof(ATA); buf=C.create_string_buffer(off+512); a=ATA.from_buffer(buf)
        a.Length=off; a.AtaFlags=2; a.DataTransferLength=512; a.TimeOutValue=5; a.DataBufferOffset=off
        a.CurrentTaskFile[1]=1; a.CurrentTaskFile[5]=0xA0; a.CurrentTaskFile[6]=0xEC
        done=W.DWORD()
        ok=k.DeviceIoControl(h,0x4D02C,buf,off,buf,len(buf),C.byref(done),None)
        if not ok: raise C.WinError(C.get_last_error())
        status=int(a.CurrentTaskFile[6]); error=int(a.CurrentTaskFile[0])
        if status&0xA9 or a.DataTransferLength!=512 or done.value<off+512:
            raise RuntimeError(f'Incomplete ATA response: status={status:02X}, error={error:02X}, bytes={done.value}')
        result=parse_identify(bytes(buf[off:off+512])); result.update(device=path,ata_status=f'{status:02X}',ata_error=f'{error:02X}'); return result
    finally: k.CloseHandle(h)

def regular(path):
    p=Path(path)
    if not p.is_file(): raise ValueError('Select an existing regular file, not a physical drive.')
    return p

def sha256(path):
    h=hashlib.sha256()
    with regular(path).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def inspect_dump(path,page=16384,spare=0,pages_per_block=0,samples=128,offset=0):
    p=regular(path); size=p.stat().st_size; stride=page+spare
    if not 512<=page<=65536 or not 0<=spare<=65536 or not 0<=pages_per_block<=100000 or not 1<=samples<=4096 or not 0<=offset<=size: raise ValueError('Invalid geometry or sample count')
    count,tail=divmod(size-offset,stride)
    if not count: raise ValueError('No full page records for chosen geometry')
    n=min(count,samples); indices=[i*(count-1)//max(1,n-1) for i in range(n)]
    rows=[]; zero=ff=0
    with p.open('rb') as f:
        for i in indices:
            f.seek(offset+i*stride); b=f.read(stride)
            if len(b)!=stride: raise IOError('Short read; file may have changed')
            data=b[:page]; c=Counter(data); ent=-sum((v/page)*math.log2(v/page) for v in c.values())
            z=c.get(0,0)==page; e=c.get(255,0)==page; zero+=z; ff+=e
            row=dict(page_index=i,file_offset=offset+i*stride,entropy_bits=round(ent,4),all_zero=z,all_ff=e,data_prefix=data[:32].hex(),spare_prefix=b[page:page+64].hex(),page_sha256=hashlib.sha256(data).hexdigest())
            if pages_per_block: row.update(block_index=i//pages_per_block,page_in_block=i%pages_per_block)
            rows.append(row)
    return dict(path=str(p),file_bytes=size,page_bytes=page,spare_bytes=spare,record_bytes=stride,offset=offset,full_records=count,trailing_bytes=tail,pages_per_block=pages_per_block,sampled=n,zero_pages=zero,ff_pages=ff,mean_entropy=round(sum(r['entropy_bits'] for r in rows)/n,4),records=rows,warning='Assumes linear fixed-size records. Samples do not prove ECC validity, TLC decoding, encryption, physical addressing or FTL mapping.')

def inventory(folder):
    root=Path(folder)
    if not root.is_dir(): raise ValueError('Select a directory')
    rows=[]; errors=[]
    for p in sorted(root.rglob('*')):
        if not p.is_file() or p.is_symlink() or p.suffix.lower() not in {'.bin','.ata','.lod','.rom','.fw','.isp','.hex','.ini','.cfg','.set','.dat','.smi'}: continue
        try:
            name=str(p.relative_to(root)); ctrl=next((c for c in sorted(CONTROLLERS,key=len,reverse=True) if c in name.upper()),None)
            rows.append(dict(path=name,bytes=p.stat().st_size,sha256=sha256(p),controller_filename_hint=ctrl,firmware_filename_hints=re.findall(r'(?<![A-Z0-9])[A-Z]\d{4}[A-Z]\d?(?![A-Z0-9])',name.upper()),role_hint='ROMDEBUG' if 'ROMDEBUG' in name.upper().replace('_','').replace('-','') else 'MPISP' if 'MPISP' in name.upper() else None,validated=False))
        except OSError as e: errors.append(dict(path=str(p),error=str(e)))
    return dict(root=str(root),resources=rows,errors=errors,warning='Filename hints are not compatibility evidence. No resource is executed or uploaded.')

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    a=sub.add_parser('identify'); a.add_argument('disk',type=int); a.add_argument('--confirm',action='store_true',required=True)
    a=sub.add_parser('identify-file'); a.add_argument('file')
    a=sub.add_parser('dump'); a.add_argument('file'); a.add_argument('--page',type=int,default=16384); a.add_argument('--spare',type=int,default=0); a.add_argument('--pages-per-block',type=int,default=0); a.add_argument('--samples',type=int,default=128); a.add_argument('--offset',type=int,default=0)
    a=sub.add_parser('inventory'); a.add_argument('folder')
    a=sub.add_parser('hash'); a.add_argument('file')
    args=p.parse_args()
    try:
        if args.cmd=='identify':
            from transport import scan_windows, probe_selected
            selected=next((d for d in scan_windows()['drives'] if d['number']==args.disk),None)
            if not selected or not selected['probe_allowed']: raise RuntimeError('Disk absent, unsupported or protected.')
            result=probe_selected(selected,'Auto')
        elif args.cmd=='identify-file': result=parse_identify(regular(args.file).read_bytes())
        elif args.cmd=='dump': result=inspect_dump(args.file,args.page,args.spare,args.pages_per_block,args.samples,args.offset)
        elif args.cmd=='inventory': result=inventory(args.folder)
        else: result={'sha256':sha256(args.file)}
        print(json.dumps(result,indent=2)); return 0
    except Exception as e: print(f'ERROR: {e}',file=sys.stderr); return 1
if __name__=='__main__': sys.exit(main())
