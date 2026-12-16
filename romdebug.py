"""ROM Debug preparation only. Never sends a debug loader or parameter block.
The reconstructed parameter layout is from an unsuccessful capture, not a validated recipe.
"""
import hashlib, json
from pathlib import Path
from zipfile import ZipFile
from mpisp_info import live_info, CONFIRM_INFO

EXPECTED={
 'loader':('Firmware/2259/YMTC/00/MPISP2259_ROMDEBUG.bin',66048,'89510b37c4f99f8243a5307fd9ead5793d397d4ec5fcb584e78d4d274b2544b4'),
 'mpisp':('Firmware/2259/YMTC/MPISP2259.bin',62464,'20208238f44e69d483e49bf4ae94632a428565233b48650f80fae5f51072dc00'),
 'parameter':('Linux File/paramtable.bin',1024,'206d2c4e292585384f149b774db09b467aa14ebd6f84a069caf797e24a1011e6'),
 'cid':('DriveSetting/MP_CIDtable.bin',128,'230a25c5a165ee679581cd82824afa34ca4b52294e54363b77217ecead87ea20'),
 'seed':('Linux File/SeedTable.bin',4608,None),
}
def sha(b):return hashlib.sha256(b).hexdigest()
CAPTURE_PARAMETER_SHA='0fc70700a7550d803604c936955e64be81aabfc4a465b5c6ad43739f0c3d7e98'
CAPTURE_PAYLOAD_SHA='9d0c098d0b58737933c0fc6d7d24aa2f491d91e3f7097055a56a38122e2c0dd2'
def read_package(path):
    resources={}; info={}
    with ZipFile(path) as z:
        for name,(suffix,size,digest) in EXPECTED.items():
            matches=[i for i in z.infolist() if i.filename.replace('\\','/').endswith('/'+suffix) or i.filename==suffix]
            if len(matches)!=1 or matches[0].file_size!=size:raise ValueError('Missing, ambiguous or wrong size: '+suffix)
            b=z.read(matches[0]); actual=sha(b)
            if digest and actual!=digest:raise ValueError('Unexpected resource fingerprint: '+suffix)
            resources[name]=b;info[name]={'file':suffix,'bytes':len(b),'sha256':actual}
    return resources,info

def reconstruct_observed(resources):
    p,c,s=resources['parameter'],resources['cid'],resources['seed']
    if (len(p),len(c),len(s))!=(1024,128,4608) or not p.startswith(b'SM2259PARA'):raise ValueError('Invalid resource lengths or tag')
    return p[:0x100]+c+p[0x180:]+bytes(0x150)+s[:1024]+bytes(0xb0)

def compare_parameters(live, factory, observed):
    if len(live)!=512 or not live.startswith(b'SM2259PARA'):raise ValueError('Invalid live parameter segment')
    def diff(a,b):return sum(x!=y for x,y in zip(a,b))
    return {'compared_bytes':512,'differences_vs_factory':diff(live,factory[:512]),'differences_vs_observed_transfer':diff(live,observed[:512]),'regions':[{'offset':f'0x{i:03X}','bytes':128,'differences_vs_factory':diff(live[i:i+128],factory[i:i+128]),'differences_vs_observed_transfer':diff(live[i:i+128],observed[i:i+128])} for i in range(0,512,128)]}

def analyze_package(path, live=None):
    r,files=read_package(path); loader=r['loader']; observed=reconstruct_observed(r)
    if sha(loader[1024:])!=CAPTURE_PAYLOAD_SHA or loader[-16:]!=b'COD_MPISP_Q0209_':raise ValueError('Debug payload or tag mismatch')
    if sha(observed)!=CAPTURE_PARAMETER_SHA:raise ValueError('Reconstructed parameter block does not match recorded attempt')
    out=dict(romdebug_preflight=True,operation_ok=True,stage='Offline package verified',package=Path(path).name,loader_tag=loader[-16:].decode(),loader_bytes=len(loader),payload_bytes=len(loader)-1024,payload_sha256=sha(loader[1024:]),parameter_bytes=len(observed),parameter_sha256=sha(observed),captured_parameter_match=True,captured_payload_match=True,resource_files=files,layout=[{'offset':'0x000–0x0FF','source':'paramtable.bin'},{'offset':'0x100–0x17F','source':'MP_CIDtable.bin'},{'offset':'0x180–0x3FF','source':'paramtable.bin'},{'offset':'0x400–0x54F','source':'zero padding'},{'offset':'0x550–0x94F','source':'SeedTable.bin first 1024 bytes'},{'offset':'0x950–0x9FF','source':'zero padding'}],source='All-in-one USB capture: data frames 5261 and 5721 (parameters), 5309 (Q0209 payload); failed DBG initialization',debug_upload_enabled=False,warning='Byte match proves reconstruction of a prior attempt, not working DBG initialization. No debug commands sent.')
    out['trace_evidence']=json.loads(Path(__file__).with_name('debug-trace-evidence.json').read_text(encoding='utf-8'))
    if live is not None:
        out['live_diagnostics']=live
        if not live.get('operation_ok'):out.update(operation_ok=False,error='Existing MPINFO read failed; no debug transfer attempted');return out
        if live.get('original_firmware')!='V1011B0' or live.get('original_firmware_family')!='00FYMTC2' or live.get('parameter_nand_id')!='9BC3482510000000':
            out.update(operation_ok=False,error='Live firmware or NAND does not match the package profile');return out
        out.update(stage='Live metadata and package profile matched',original_firmware=live['original_firmware'],original_firmware_family=live['original_firmware_family'],parameter_nand_id=live['parameter_nand_id'],parameter_comparison=compare_parameters(bytes.fromhex(live['raw_info_hex'])[512:],r['parameter'],observed))
        live_bytes=bytes.fromhex(live['raw_info_hex'])[512:]
        out['parameter_byte_differences']=[{'offset':f'0x{i:03X}','live':f'{a:02X}','factory':f'{b:02X}','recorded_debug':f'{c:02X}'} for i,(a,b,c) in enumerate(zip(live_bytes,r['parameter'][:512],observed[:512])) if a!=b or a!=c]
    return out

def live_preflight(selected,path):
    analyze_package(path) # validate before touching hardware
    return analyze_package(path,live_info(selected,CONFIRM_INFO,True))
