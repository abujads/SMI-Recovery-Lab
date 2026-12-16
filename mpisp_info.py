"""Fixed XT2 MPISP donor-profile diagnostics; no ROM Debug, no arbitrary commands.
F020 and F004 are write-direction mailbox requests, not guaranteed read-only.
Evidence: 02_MPISP_Upload and easy tool opretions .pcapng, frames 309–356, 411–458.
"""
import hashlib, re
from native_flash import Session, IDENTIFY, HANDSHAKE, REQUEST, RESPONSE, REQUEST_DATA, rom_model
from transport import scan_windows, verify_selection
from recovery import parse_identify
from catalog import find_nand
from mpisp import NAND

CONFIRM_INFO='MPISP LAB WARNING ACCEPTED'
INFO_REQUEST=b'\xf0\x04'+bytes(510)
INFO_RESPONSE=bytes.fromhex('85152e0000000200aa00550000e0c800')
MPINFO_REQUEST=bytes.fromhex('f00a0001000000000101b5')+bytes(501)
MPINFO_RESPONSE=bytes.fromhex('85152e0000000900aa00550000e0c800')
MPINFO_SOURCE='02_MPISP_Upload and easy tool opretions .pcapng, frames 723–768 (request 761, response 767); repeated in both captures'
assert hashlib.sha256(MPINFO_REQUEST).hexdigest()=='324f139ffaa1e213e09e3e40c81377d41731d2c86b2bafe27264dae1d5b2ba54'
SOURCE='02_MPISP_Upload and easy tool opretions .pcapng, frames 309–356 and 411–458'
WARNING='Experimental write-direction mailbox requests may alter NAND or data. Expendable SSD only; no automatic retry.'

def mode_hint(ident):
    if rom_model(ident['model']) and ident['firmware']=='20210308' and 0<ident['reported_capacity_bytes']<=1073741824:
        return 'ROM-like (IDENTIFY only)'
    if ident['model']=='SM2256AB-XX-YYYYYYYY' and ident['firmware']=='20141211' and ident['reported_capacity_bytes']==2147483648:
        return 'MPISP-like (IDENTIFY only)'
    return 'Other / unverified'

def mpisp_ident(ident):
    return mode_hint(ident)=='MPISP-like (IDENTIFY only)' and ident['logical_sector_bytes']==512 and ident['serial']=='(03)5526888-20080228'

def decode_flash(raw):
    if len(raw)!=2048 or raw[:6]!=bytes.fromhex('010020002301') or raw[24:36]!=b'DeBugInf8Die':
        raise ValueError('Unexpected MPISP F020 response format; no geometry inferred')
    tables=[];matches={}
    for start in (0x200,0x400):
        rows=[]
        for slot in range(64):
            off=start+slot*8; v=raw[off:off+8]
            if v in (bytes(8),b'\xff'*8):continue
            key=v[:6].hex().upper()
            if key not in matches:matches[key]=[m['name'] for m in find_nand(key)['matches']]
            rows.append(dict(slot=slot,offset=f'0x{off:03X}',full_id=v.hex().upper(),id6=key))
        tables.append(rows)
    if not tables[0]:raise ValueError('No populated records in primary MPISP table')
    return dict(primary_records=tables[0],secondary_records=tables[1],primary_count=len(tables[0]),secondary_count=len(tables[1]),catalog_matches=matches,raw_flash_hex=raw.hex(),flash_sha256=hashlib.sha256(raw).hexdigest())

def exact_nand(r):
    for name in ('primary_records','secondary_records'):
        records=r[name]
        if [x['slot'] for x in records]!=list(range(16)) or any(x['full_id']!=NAND for x in records):
            raise RuntimeError('MPISP NAND record profile differs from capture; drive-info request not sent')

def decode_info(raw):
    if len(raw)!=1024 or raw[:6]!=bytes.fromhex('010004002301') or raw[24:45]!=b'DeBugInfreadDriveInfo' or raw[512:522]!=b'SM2259PARA':
        raise ValueError('Unexpected F004 header or missing SM2259PARA tag')
    if raw[0x2f0:0x2f8].hex().upper()!=NAND:raise ValueError('Parameter NAND ID differs from captured profile')
    # These locations equal the PC-3000 log values in this one capture; field semantics unproven.
    candidates={name:dict(offset=f'0x{off:03X}',value=int.from_bytes(raw[off:off+2],'little')) for name,off in [('blocks_per_chip_candidate',0x232),('pages_per_block_candidate',0x23d),('page_bytes_candidate',0x282)]}
    return dict(parameter_tag='SM2259PARA',parameter_nand_id=raw[0x2f0:0x2f8].hex().upper(),geometry_candidates=candidates,raw_info_hex=raw.hex(),info_sha256=hashlib.sha256(raw).hexdigest(),original_firmware='Not established by F020/F004; diagnostic revision is not original ISP',geometry_note='Candidate offsets correlated with the PC-3000 YMTC log, not independently decoded or suitable for automatic configuration.')

def decode_mpinfo(raw):
    if len(raw)!=4608 or raw[:16]!=b'MPINFO'+bytes(10):
        raise ValueError('Unexpected MPINFO length or tag')
    def field(start,end):
        data=raw[start:end].split(b'\x00',1)[0].rstrip(b' ')
        if not data or any(x<32 or x>126 for x in data):
            raise ValueError(f'Invalid MPINFO text at 0x{start:X}')
        return data.decode('ascii')
    serial=field(0x10,0x24); model=field(0x70,0x98); nand=field(0xc0,0x100)
    fw=field(0x140,0x150)
    if not re.fullmatch(r'[A-Z][0-9]{4}[A-Z][0-9] 00FYMTC2',fw):
        raise ValueError('Unexpected MPINFO firmware-family field for captured FYMTC2 profile')
    if not nand.startswith('YMTC,256Gbit,YMN08TE1B1HC3B'):
        raise ValueError('MPINFO NAND string differs from captured donor family')
    return dict(original_firmware=fw.split()[0],original_firmware_family=fw.split()[1],original_model=model,original_serial=serial,mpinfo_nand_description=nand,mpinfo_source=MPINFO_SOURCE,mpinfo_sha256=hashlib.sha256(raw).hexdigest(),raw_mpinfo_hex=raw.hex(),mpinfo_note='Fields decoded from returned MPINFO metadata, not proof of running ISP or ROM Debug compatibility. NAND string is not a voltage measurement.')

class InfoSession(Session):
    def exchange(self,cdb):
        if cdb==INFO_RESPONSE:return self._exchange(cdb,1024)
        if cdb==MPINFO_RESPONSE:return self._exchange(cdb,4608)
        return super().exchange(cdb)
    def request(self,payload):
        if payload not in (REQUEST_DATA,INFO_REQUEST,MPINFO_REQUEST):raise ValueError('Unsupported request')
        return self._exchange(REQUEST,512,payload)

def run_info(exchange,send,include_mpinfo=False):
    r=dict(operation_ok=False,stage='IDENTIFY',commands=[],source=SOURCE,warning=WARNING,mailbox_attempted=False)
    def step(cdb,payload=None):
        try:
            raw,event=exchange(cdb) if payload is None else send(payload)
            r['commands'].append(dict(event,stage=r['stage']))
            return raw
        except Exception as e:
            r['commands'].append(dict(cdb_hex=cdb.hex(),stage=r['stage'],error=str(e),completion='not established'));raise
    def handshake():
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            if len(raw)!=512 or raw[:5]!=b'MPISP' or raw[46:54]!=b'SM2259XA':
                raise RuntimeError(f'MPISP signature check failed at handshake {i+1}; stopped')
    try:
        ident=parse_identify(step(IDENTIFY));r['live_identify']={k:v for k,v in ident.items() if k!='identify_hex'}
        r['mode_hint']=mode_hint(ident)
        if not mpisp_ident(ident):raise RuntimeError('Live IDENTIFY does not match captured MPISP donor profile. No mailbox request sent.')
        r['stage']='MPISP signature check';handshake();r.update(controller_signature='SM2259XA',mode='MPISP verified by signature')
        r['stage']='MPISP Flash ID';r['mailbox_attempted']=True;step(REQUEST,REQUEST_DATA)
        r.update(decode_flash(step(RESPONSE)));exact_nand(r)
        r['stage']='MPISP drive information preflight';handshake()
        r['stage']='MPISP drive information';step(REQUEST,INFO_REQUEST);r.update(decode_info(step(INFO_RESPONSE)))
        if include_mpinfo:
            r['stage']='MPINFO signature preflight';handshake()
            r['stage']='MPINFO metadata request';step(REQUEST,MPINFO_REQUEST)
            raw=step(MPINFO_RESPONSE);r['raw_mpinfo_hex']=raw.hex();r.update(decode_mpinfo(raw))
        r['stage']='MPINFO information complete' if include_mpinfo else 'MPISP information complete';r['operation_ok']=True
    except Exception as e:r['error']=str(e)
    return r

def live_info(selected,confirmation,include_mpinfo=False):
    if confirmation!=CONFIRM_INFO:raise RuntimeError('Warning confirmation required')
    disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB' or not (rom_model(disk['model']) or disk['model']=='SM2256AB-XX-YYYYYYYY'):
        raise RuntimeError('Expected captured USB ROM/MPISP enumeration profile; rescan')
    if disk['capacity_bytes'] not in (1073479680,1073741824,2147483648):raise RuntimeError('Unexpected Windows capacity; rescan')
    with InfoSession(disk['number']) as s:r=run_info(s.exchange,s.request,include_mpinfo)
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}';r['transport']='SAT-16';return r
