"""Offline evidence audit for the supplied USBPcap capture. Never accesses a device.
Frame-specific decoder, not a general USB/UAS parser. Exact source hash required.
"""
import hashlib, json, struct, sys
from pathlib import Path
CAPTURE_SHA='60fb5f87921f4744f8ffcd01769e45610bbbae9ee06d5142535423c51ff2f523'
ATTEMPTS=((5183,5261,5267,5309,5315,5355,5357,5359,5391),
          (5643,5721,5727,5769,5775,5815,5817,5819,5851))
def sha(b):return hashlib.sha256(b).hexdigest()
def frames(raw):
    if sha(raw)!=CAPTURE_SHA:raise ValueError('Not the exact audited capture; no frame-index assumptions applied')
    pos=0; n=0; out={}; needed={v for row in ATTEMPTS for v in row}
    while pos<len(raw):
        if pos+12>len(raw):raise ValueError('Truncated block')
        kind,size=struct.unpack_from('<II',raw,pos)
        if size<12 or size%4 or pos+size>len(raw) or struct.unpack_from('<I',raw,pos+size-4)[0]!=size:raise ValueError('Invalid block length')
        if kind==6:
            n+=1
            if n in needed:
                cap=struct.unpack_from('<I',raw,pos+20)[0]
                if cap>size-32:raise ValueError('Truncated packet')
                b=raw[pos+28:pos+28+cap]; h=int.from_bytes(b[:2],'little')
                if not 27<=h<=len(b):raise ValueError('Invalid USBPcap header')
                out[n]=b[h:]
        pos+=size
    if set(out)!=needed:raise ValueError('Missing required frames')
    return out

def masked_match(a,b):
    return len(a)==len(b)==512 and a[46:54]==b'SM2259XA' and a[:46]+a[54:]==b[:46]+b[54:]

def audit(path):
    raw=Path(path).read_bytes(); f=frames(raw); result=[]
    for rom,par,par_echo,loader,loader_echo,trigger,trigger_data,enum,inquiry in ATTEMPTS:
        p,l=f[par],f[loader]; ep,el=f[par_echo],f[loader_echo]; model=f[inquiry][8:36].decode('ascii').strip()
        if len(p)!=2560 or not p.startswith(b'SM2259PARA') or len(l)!=65024 or len(f[rom])!=2048 or len(f[trigger])!=32 or f[enum]!=bytes.fromhex('8006000100001200') or len(f[inquiry])!=36:
            raise ValueError('Unexpected recorded frame structure')
        result.append(dict(parameter_frame=par,parameter_sha256=sha(p),parameter_first_sector_matches=masked_match(ep,p[:512]),loader_frame=loader,loader_sha256=sha(l),loader_first_sector_matches=masked_match(el,l[:512]),trigger_frame=trigger,trigger_payload_matches=f[trigger_data]==l[:512],first_usb_descriptor_request_frame=enum,inquiry_frame=inquiry,post_trigger_inquiry=model,rom_flash_id_before=f[rom][48:56].hex().upper(),acknowledgment='No status IU observed before re-enumeration in this capture',dbg_verified=False))
    return dict(source=Path(path).name,source_sha256=sha(raw),attempts=result,scope='Fixed-frame offline audit; staged readback covers only first 512 bytes excluding signature insertion at 0x2E–0x35; no proof of full RAM contents or why execution reset.',conclusion='Both observed execution attempts were followed by USB enumeration and ROM-model inquiry. A successful DBG transition is not documented. Do not treat these attempts as a validated loader recipe.')
if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('Usage: py -3 debug_trace.py "all in one sm2259xt2.pcapng"')
    print(json.dumps(audit(sys.argv[1]),indent=2))
