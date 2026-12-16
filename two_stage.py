"""Experimental in-place XT2 FYMTC2 Loader 2 from a running MPISP session.
Transfer format is based on ROM captures; applicability in MPISP is a hypothesis.
No reset, reconnect, ROM fallback, retry, or unverified DBG success claim.
"""
from pathlib import Path
import time
from manual_debug import UnsupportedDebugProfile, load_candidate, read_parameters, sha, DebugSession, PARAM_PREP, PARAM_CDB, DEBUG_CDB
from mpisp_info import InfoSession, run_info, mode_hint, mpisp_ident
from native_flash import HANDSHAKE, REQUEST, IDENTIFY, rom_model
from transport import scan_windows, verify_selection
from recovery import parse_identify
from mpisp import NAND, PREP, EXEC, masked

WARNING = ('Experimental in-place Loader 2: the staging/execute format was observed in ROM, not validated in MPISP. '
           'Vendor transfers can destroy data. Expendable SSD only. No reset, power cycle, retry or ROM fallback is issued. '
           'Loader execution itself can reset or change the device. DBG success signature is not established.')

def compare_sector(raw, expected):
    """Preserve observed bytes; ignore only documented signature insertion for comparison."""
    differences=[dict(offset=f'0x{i:03X}',expected=f'{b:02X}',actual=f'{a:02X}')
                 for i,(a,b) in enumerate(zip(raw,expected)) if a!=b and not 46<=i<54]
    match=len(raw)==len(expected)==512 and not differences
    if match and raw[46:54]==b'SM2259XA':kind='Expected sector with controller signature'
    elif raw[:5]==b'MPISP' and raw[46:54]==b'SM2259XA':kind='MPISP signature response (not staged sector)'
    elif raw.startswith(b'SM2259PARA'):kind='Parameter-tagged response, content or signature differs'
    elif raw==bytes(len(raw)) and raw:kind='All zero response'
    else:kind='Unclassified response'
    return dict(response_type=kind,expected_bytes=len(expected),actual_bytes=len(raw),
                controller_signature=raw[46:54].decode('ascii','replace'),
                difference_count=len(differences),length_matches=len(raw)==len(expected),
                masked_match=match,expected_sha256=sha(expected),actual_sha256=sha(raw),
                first_differences=differences[:16],all_differences=differences,
                actual_hex=raw.hex(),expected_hex=expected.hex())


def inspect_state(exchange, parameter):
    """One IDENTIFY and one data-in read, no mailbox OUT or execution."""
    r=dict(two_stage=True,operation_ok=False,stage='Inspect current Loader 2 state',
           reset_required=False,reset_issued=False,debug_transfer_attempted=False,
           execution_attempted=False,dbg_verified=False,commands=[],
           warning='Diagnostic snapshot only. No outbound mailbox, reset or loader transfer. Vendor reads are not proven side-effect free. Snapshot may differ from original failed response.')
    try:
        raw,event=exchange(IDENTIFY);r['commands'].append(dict(event,stage='Current IDENTIFY'))
        ident=parse_identify(raw);r['current_identify']=ident
        if not mpisp_ident(ident):raise RuntimeError('Current IDENTIFY not MPISP; no vendor read sent')
        raw,event=exchange(HANDSHAKE[0]);r['commands'].append(dict(event,stage='Single data-in handshake snapshot'))
        r['staged_readback']=compare_sector(raw,parameter[:512]);r['operation_ok']=True
        r['stage']='Diagnostic snapshot captured; no DBG verification'
    except Exception as e:r['error']=str(e)
    return r


def live_inspect_state(selected,package=None):
    parameter=read_parameters(package) if package is not None else (Path(__file__).parent / "sample-mpisp-signature.bin").read_bytes()
    disk=verify_selection(selected,scan_windows()['drives'])
    if disk['bus'].upper()!='USB' or not (rom_model(disk['model']) or disk['model']=='SM2256AB-XX-YYYYYYYY') or disk['capacity_bytes'] not in (1073479680,1073741824,2147483648):
        raise RuntimeError('Unsupported USB XT2 enumeration')
    with InfoSession(disk['number']) as s:r=inspect_state(s.exchange,parameter)
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}'
    r['comparison_reference']='Package parameter first sector' if package is not None else 'Recorded MPISP signature sector (not a parameter block)'
    return r


class InPlaceSession(InfoSession):
    def __init__(self, number, payload, parameter):
        self.payload = payload
        self.parameter = parameter
        super().__init__(number)
    send = DebugSession.send


def run_inplace(exchange, request, send, payload, parameter, report, settle=lambda: None):
    r=dict(report, two_stage=True, operation_ok=False, stage='Loader 2: verify running MPISP',
           reset_required=False, reset_issued=False, loader1_verified=False, commands=[],
           debug_transfer_attempted=False, execution_attempted=False, dbg_verified=False,
           parameter_upload_enabled=parameter is not None, parameter_transfer_attempted=False,
           parameter_source='Separate parameter block' if parameter is not None else 'Existing MPISP state; no separate parameter upload',
           warning=WARNING + (' Separate parameter staging omitted; adequacy of existing parameters is unverified.' if parameter is None else ''))
    def step(cdb, data=None):
        try:
            raw,event = exchange(cdb) if data is None else send(cdb,data)
            event=dict(event, stage=r['stage'])
            if data is not None: event['payload_sha256']=sha(data)
            r['commands'].append(event)
            return raw
        except Exception as e:
            r['commands'].append(dict(stage=r['stage'],cdb_hex=cdb.hex(),error=str(e),completion='not established'))
            raise
    def signature_handshake():
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            if len(raw)!=512 or raw[:5]!=b'MPISP' or raw[46:54]!=b'SM2259XA':
                raise RuntimeError(f'Active MPISP signature missing at handshake {i+1}; no debug staging started')
    def staged_handshake(expected):
        for i,cdb in enumerate(HANDSHAKE):
            raw=step(cdb)
            comparison=compare_sector(raw,expected)
            r['staged_readback']=dict(comparison,handshake_index=i+1,stage=r['stage'])
            if len(raw)!=512 or raw[46:54]!=b'SM2259XA' or masked(raw)!=masked(expected):
                raise RuntimeError(f'Staged first-sector response mismatch at handshake {i+1}; stopped, no further transfer or execution')
    try:
        if len(payload)!=65024 or b'SM2259XA' not in payload or (parameter is not None and (len(parameter)!=2560 or not parameter.startswith(b'SM2259PARA') or parameter[0xf0:0xf8].hex().upper()!=NAND)):
            raise ValueError('Invalid debug resources')
        # Same open device handle for metadata, staging and execution. No ROM preflight.
        info=run_info(exchange,request,True)
        r['loader1_diagnostics']=info
        r['commands'].extend(dict(e,stage='Loader 1 preflight / '+e.get('stage','?')) for e in info.get('commands',[]))
        if not info.get('operation_ok') or info.get('mode')!='MPISP verified by signature':
            raise RuntimeError('Loader 1 must be running: '+info.get('error','MPISP mode not verified'))
        if info.get('parameter_nand_id')!=NAND or info.get('original_firmware_family')!='00FYMTC2':
            raise RuntimeError('Running MPISP NAND or firmware family differs from supported FYMTC2 profile')
        for k in ('original_firmware','original_firmware_family','parameter_nand_id','original_model','original_serial'):r[k]=info[k]
        r['loader1_verified']=True
        r['stage']='Verify live MPISP immediately before staging';signature_handshake()
        if parameter is not None:
            r['stage']='Experimental in-place parameter staging';r['parameter_transfer_attempted']=True
            step(REQUEST,PARAM_PREP);step(PARAM_CDB,parameter)
            r['stage']='Verify staged parameter first sector';staged_handshake(parameter[:512]);r['parameter_first_sector_verified']=True
        r['stage']='Experimental in-place debug loader staging';r['debug_transfer_attempted']=True
        step(REQUEST,PREP);step(DEBUG_CDB,payload)
        r['stage']='Verify staged debug first sector';staged_handshake(payload[:512]);r['loader_first_sector_verified']=True
        r['stage']='Execute debug candidate without reset';r['execution_attempted']=True
        step(REQUEST,EXEC);step(REQUEST,payload[:512]);settle()
        r['stage']='Post-execution IDENTIFY';ident=parse_identify(step(IDENTIFY));r['post_load_identify']=ident
        if rom_model(ident['model']):raise RuntimeError('Device returned to ROM during candidate execution; no reset was issued by software. DBG not verified.')
        if mpisp_ident(ident):raise RuntimeError('IDENTIFY remains MPISP-like; DBG not verified. No further commands sent.')
        r['stage']='Execution attempted; state unverified'
        r['error']='Post-execution IDENTIFY received; no validated DBG signature. Do not proceed to NAND or translator operations.'
    except Exception as e:r['error']=str(e)
    return r


def live_stage2(selected, loader, package=None):
    try:
        payload,candidate=load_candidate(loader)
    except UnsupportedDebugProfile as exc:
        return exc.report
    parameter=read_parameters(package) if package is not None else None
    if parameter is not None:
        candidate.update(parameter_package=Path(package).name,parameter_sha256=sha(parameter))
    disk=verify_selection(selected,scan_windows()['drives'])
    # Windows may retain ROM enumeration after Loader 1. Require live MPISP IDENTIFY and signature instead.
    if disk['bus'].upper()!='USB' or not (rom_model(disk['model']) or disk['model']=='SM2256AB-XX-YYYYYYYY') or disk['capacity_bytes'] not in (1073479680,1073741824,2147483648):
        raise RuntimeError('Unsupported USB XT2 enumeration; rescan and select the expendable SSD with Loader 1 running.')
    with InPlaceSession(disk['number'],payload,parameter) as s:
        r=run_inplace(s.exchange,s.request,s.send,payload,parameter,candidate,lambda:time.sleep(.3))
    r['device']=rf'\\.\PhysicalDrive{disk["number"]}'
    return r
