"""Offline Flash ID report importer and experimental response decoder.
No device access, vendor command execution or third-party binary execution.
"""
import re, json, hashlib, argparse
from pathlib import Path
from catalog import find_nand

ALIASES={'SM2259XA':'SM2259XT2','SM2259X3':'SM2259XT3','DigitalT':'SM2258'}

def parse_report(text):
    result={'controller_reported':None,'controller_family_hint':None,'rom_mode_reported':None,'ids':[],'fields':{},'warnings':[]}
    for line in text.splitlines():
        m=re.match(r'^\s*(Bank\s*(\d+)|FlashID)\s*:\s*(.*)$',line,re.I)
        if m:
            parts=re.match(r'^\s*((?:0x[0-9a-fA-F]{1,2}\s*,\s*){5,7}0x[0-9a-fA-F]{1,2})(?:\s*-\s*(.*))?\s*$',m[3])
            if not parts:
                result['warnings'].append('Unparsed ID line: '+line);continue
            data=bytes(int(x,16) for x in parts[1].split(',')); key=data[:6].hex().upper()
            empty=all(x==0 for x in data[:6]) or all(x==255 for x in data[:6])
            result['ids'].append({'bank':int(m[2]) if m[2] else None,'full_id':data.hex().upper(),'id6':key,'reported_nand':parts[2], 'empty_pattern':empty,'catalog_matches':[] if empty else find_nand(key)['matches']})
            continue
        m=re.match(r'^\s*Controller\s*:\s*(.+)$',line,re.I)
        if m:
            val=m[1].strip(); result['controller_reported']=val
            result['rom_mode_reported']=bool(re.search(r'\bROM Mode\b',val,re.I))
            result['controller_family_hint']=next((v for k,v in ALIASES.items() if val.startswith(k)),None)
        elif ':' in line:
            k,v=line.split(':',1); k=k.strip(); v=v.strip()
            if k:result['fields'].setdefault(k,[]).append(v)
        if re.search(r'failed|not found|\berror\b',line,re.I):result['warnings'].append(line)
    result['warnings'].append('Reported identities and six-byte catalog matches are not proof of loader compatibility. No hardware commands sent.')
    return result

def import_report(path):
    raw=Path(path).read_bytes()
    if len(raw)>4*1024*1024:raise ValueError('Report exceeds 4 MiB')
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')):text=raw.decode('utf-16')
    else:
        try:text=raw.decode('utf-8-sig')
        except UnicodeDecodeError:text=raw.decode('cp1251',errors='replace')
    result=parse_report(text); result.update(source_sha256=hashlib.sha256(raw).hexdigest(),source=str(path));return result

def decode_candidate_response(raw):
    if len(raw)!=512:raise ValueError('Expected exactly 512 bytes')
    if raw in (bytes(512),b'\xff'*512):raise ValueError('Empty response')
    # Static evidence: 403858–40386f copies 8 bytes from response+0x2e;
    # 4038b5–4038ce checks SM or Di, 4038f6–4039a1 checks exact signatures.
    sig=raw[0x2e:0x36]; name=sig.decode('ascii','replace')
    return {'signature_offset':46,'signature_hex':sig.hex().upper(),'signature_text':name,'known_alias':ALIASES.get(name),'recognized_prefix':sig[:2] in (b'SM',b'Di'),'sha256':hashlib.sha256(raw).hexdigest(),'warning':'Static-derived decoder for this response branch only. Not ATA IDENTIFY; not proof of ROM state or G-suffix. No hardware validation.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('file');p.add_argument('--response',action='store_true');a=p.parse_args()
    print(json.dumps(decode_candidate_response(Path(a.file).read_bytes()) if a.response else import_report(a.file),indent=2,ensure_ascii=False))
if __name__=='__main__':main()
