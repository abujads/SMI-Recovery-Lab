"""Manual XT2 FYMTC2 debug experiment, based on unsuccessful captured ROM sequence.
No fixed loader hash or firmware revision gate. No DBG success claim or auto retry.
"""
import hashlib, time
from pathlib import Path
from zipfile import ZipFile
from native_flash import Session, HANDSHAKE, REQUEST, IDENTIFY, execute_sequence, rom_model
from mpisp import PREP, EXEC, check_flash, masked, NAND
from transport import scan_windows, verify_selection
from recovery import parse_identify
from romdebug import reconstruct_observed, CAPTURE_PAYLOAD_SHA

PARAM_PREP=bytes.fromhex('f1270000000000000840')+bytes(502)
PARAM_CDB=bytes.fromhex('8516260000000500aa00550000e0ca00')
DEBUG_CDB=bytes.fromhex('8516260000007f00aa00550000e0ca00')
WARNING='Experimental ROM Debug from fresh ROM only. Earlier captured executions reset to ROM. No proven DBG success signature. May destroy data; expendable SSD only. No automatic retry.'
def sha(b):return hashlib.sha256(b).hexdigest()

class UnsupportedDebugProfile(ValueError):
    def __init__(self, report):
        self.report = report
        super().__init__(report['error'])


def inspect_debug_candidate(path):
    """Offline only. Markers are file-content hints, not controller identification."""
    p = Path(path)
    size = p.stat().st_size
    with p.open('rb') as f:
        b = f.read(4 * 1024 * 1024 + 1)
    if len(b) > 4 * 1024 * 1024 or len(b) != size:
        raise ValueError('Debug file exceeds offline inspection limit or changed during read')
    payload = b[1024:]
    markers = [m.decode('ascii') for m in (b'SM2259XA', b'SM2258AA', b'SM2258XT', b'SM2258', b'DigitalT') if m in payload]
    layout = len(b) == 66048 and (b[:2] == b'\xf1\x27' or b[16:18] == b'\xf1\x27')
    xt2_marker = b'SM2259XA' in payload
    r = dict(loader=p.name, loader_bytes=len(b), loader_sha256=sha(b),
             payload_bytes=len(payload), payload_sha256=sha(payload),
             marker_hints=markers, xt2_layout_matches=layout, xt2_marker_present=xt2_marker,
             profile='XT2 candidate' if xt2_marker else 'Unverified / other controller',
             marker_note='File markers do not establish controller, NAND or execution compatibility.',
             stage='Offline debug BIN inspection', hardware_access_attempted=False,
             debug_transfer_attempted=False, execution_attempted=False, reset_issued=False,
             live_profile_eligible=layout and xt2_marker)
    return b, r


def load_candidate(path):
    b, r = inspect_debug_candidate(path)
    if not r['live_profile_eligible']:
        r['operation_ok'] = False
        r['error'] = ('Selected BIN does not match the XT2 profile. SM2258XT / other live Loader 2 profiles are not established; no device access or transfer.'
                      if not r['xt2_marker_present'] else
                      'XT2 candidate has an unsupported container layout; no device access or transfer.')
        raise UnsupportedDebugProfile(r)
    payload = b[1024:]
    return payload,dict(loader=Path(path).name,loader_sha256=sha(b),payload_sha256=sha(payload),payload_bytes=len(payload),matches_old_capture=sha(payload)==CAPTURE_PAYLOAD_SHA,firmware_revision_check='Not enforced; operator selects loader',warning=WARNING)

def read_parameters(path):
    resources={}
    with ZipFile(path) as z:
        for key,suffix,size in [('parameter','Linux File/paramtable.bin',1024),('cid','DriveSetting/MP_CIDtable.bin',128),('seed','Linux File/SeedTable.bin',4608)]:
            matches=[i for i in z.infolist() if i.filename.replace('\\','/').endswith('/'+suffix) or i.filename==suffix]
            if len(matches)!=1 or matches[0].file_size!=size:raise ValueError('Missing/ambiguous/unsupported parameter resource: '+suffix)
            resources[key]=z.read(matches[0])
    if resources['parameter'][0xf0:0xf8].hex().upper()!=NAND:raise ValueError('Parameter NAND ID does not match supported FYMTC2 profile')
    return reconstruct_observed(resources)

class DebugSession(Session):
    def __init__(self,number,payload,parameter):
        self.payload=payload;self.parameter=parameter;super().__init__(number)
    def send(self,cdb,data):
        if not ((cdb==PARAM_CDB and data==self.parameter) or (cdb==DEBUG_CDB and data==self.payload) or (cdb==REQUEST and data in (PARAM_PREP,PREP,EXEC,self.payload[:512]))):raise ValueError('Unexpected debug transfer')
        return self._exchange(cdb,len(data),data)

def run_debug(exchange,send,payload,parameter,report,settle=lambda:None):
    r=dict(report,operation_ok=False,stage='ROM Flash ID preflight',commands=[],debug_transfer_attempted=False,execution_attempted=False,dbg_verified=False,warning=WARNING)
    def step(cdb,data=None):
        try:
            raw,event=exchange(cdb) if data is None else send(cdb,data)
            event=dict(event,stage=r['stage'])
            if data is not None:event['payload_sha256']=sha(data)
            r['commands'].append(event);return raw
        except Exception as e:
            r['commands'].append(dict(stage=r['stage'],cdb_hex=cdb.hex(),error=str(e),completion='not established'));raise
    def handshake(expected,allow_first_unsigned=False):
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            if len(raw)!=512 or masked(raw)!=masked(expected) or (not (allow_first_unsigned and i==0) and raw[46:54]!=b'SM2259XA'):
                raise RuntimeError('Staged first-sector/handshake mismatch; stopped before next transfer')
    try:
        if len(payload)!=65024 or len(parameter)!=2560 or not parameter.startswith(b'SM2259PARA') or parameter[0xf0:0xf8].hex().upper()!=NAND:raise ValueError('Invalid debug resources')
        flash=execute_sequence(exchange);r['commands'].extend(dict(x,stage=r['stage']) for x in flash.get('commands',[]));check_flash(flash)
        r['stage']='Complete captured post-Flash-ID handshake'
        base=bytes.fromhex(flash['raw_flash_hex'])[:512]
        for cdb in HANDSHAKE[1:]:
            raw=step(cdb)
            if len(raw)!=512 or raw[46:54]!=b'SM2259XA' or masked(raw)!=masked(base):raise RuntimeError('Unexpected post-Flash-ID response')
        r['stage']='Prepare parameter transfer';handshake(base,True)
        r['debug_transfer_attempted']=True;step(REQUEST,PARAM_PREP);step(PARAM_CDB,parameter)
        r['stage']='Verify parameter first sector';handshake(parameter[:512]);r['parameter_first_sector_verified']=True
        r['stage']='Transfer selected debug loader';step(REQUEST,PREP);step(DEBUG_CDB,payload)
        r['stage']='Verify loader first sector';handshake(payload[:512]);r['loader_first_sector_verified']=True
        r['stage']='Execute debug candidate';r['execution_attempted']=True;step(REQUEST,EXEC);step(REQUEST,payload[:512]);settle()
        r['stage']='Post-execution IDENTIFY';ident=parse_identify(step(IDENTIFY));r['post_load_identify']=ident
        if rom_model(ident['model']):raise RuntimeError('Controller returned to ROM; DBG not initialized')
        r['stage']='Execution attempted; DBG unverified';r['error']='Post-execution response received, but no verified DBG signature is available. Do not proceed to NAND access.'
    except Exception as e:r['error']=str(e)
    return r

def live_debug(selected,loader_path,package_path):
    payload,report=load_candidate(loader_path);parameter=read_parameters(package_path)
    report.update(parameter_package=Path(package_path).name,parameter_sha256=sha(parameter))
    disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB' or not rom_model(disk['model']) or not isinstance(disk['capacity_bytes'],int) or not 0<disk['capacity_bytes']<=1073741824:raise RuntimeError('Fresh USB XT2 ROM mode required; power cycle and rescan. Direct MPISP-to-DBG path unverified.')
    with DebugSession(disk['number'],payload,parameter) as s:r=run_debug(s.exchange,s.send,payload,parameter,report,lambda:time.sleep(.3))
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}';return r
