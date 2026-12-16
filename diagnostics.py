"""Offline diagnostic log comparison. Never sends commands to hardware."""
import argparse, hashlib, json, re
from pathlib import Path
from collections import Counter
from flashid import parse_report
from recovery import regular

FIELD = re.compile(r'^\s*(.*?)\s*\.{2,}\s*:\s*(.*?)\s*$')
NAND = re.compile(r'^(?:0x)?([0-9a-f]{12,16})$',re.I)

def parse_log(text):
    if re.search(r'^v0\.\d+',text,re.M):
        return {'tool':'SMI Flash ID','report':parse_report(text)}
    tool='MRT' if 'Firmware working mode' in text else 'PC-3000' if 'Firmware mode' in text else 'Easy Tools' if re.search(r'Easy\s*Tools|ROM Debug Code Mode|MPISP Code Mode',text,re.I) else 'unknown'
    fields={}; events=[]; attempts=[]; pages=[]; current=None; service=[]
    for n,line in enumerate(text.splitlines(),1):
        m=FIELD.match(line)
        if not m and re.search(r'block:.*page:',line,re.I):
            m=re.match(r'^\s*(.*?page:\s*0x[0-9a-f]+)\s*:\s*(.+)$',line,re.I)
        if not m and tool=='Easy Tools':
            m=re.match(r'^\s*(Controller|NAND ID|Flash ID|Model|Firmware|Mode|Firmware version|Capacity|Vendor)\s*:\s*(.*?)\s*$',line,re.I)
        if m:
            k,v=m.groups(); k=k.strip().rstrip(':').strip(); v=v.strip()
            if tool=='Easy Tools':
                k=next((x for x in ('Controller','NAND ID','Flash ID','Model','Firmware','Mode','Firmware version','Capacity','Vendor') if x.casefold()==k.casefold()),k)
            if k in ('MPISP code name','Default Loader Name'):
                current={'line':n,'loader':v,'page_outcomes':{}}; attempts.append(current)
            if k in ('Controller','Master Controller model','Chips id','Chip id','Vendor','Type','Flash type','Chip capacity','Channels','Chips (Total)','Planes per chip','LUNs per chip','Blocks per chip','Pages per block','Page size','channel number','Chip number per channel','Chip layers','Number of logical units','Number of chip storage blocks','Number of pages per storage block','Firmware version (Internal)','Model','Firmware','Firmware mode','Firmware working mode','Mode','NAND ID','Flash ID','Firmware version','Capacity'):
                fields.setdefault(k,[]).append({'line':n,'value':v})
            if 'block:' in k and 'page:' in k:
                pages.append({'line':n,'address':k,'outcome':v})
                if current:
                    d=current['page_outcomes'];d[v]=d.get(v,0)+1
            if 'block:' in k and 'page:' not in k and re.match(r'^[0-9A-F]{2} \(',v):
                service.append({'line':n,'address':k,'type':v})
        if re.search(r'Loader uploading|Loading default Loader|Execute Loader code|Calling executable code|LOADER Name|Load loader|Config Package|Firmware mode|Firmware working mode|Firmware version \(Internal\)|Microcode reading|Seed table reading|SSD parameters reading|Reassigned block table|relocation|CP table|Reading CP|CP list|ISP reading|MPINFO reading|Translator|SSD Start error|reset\.\.\.|number of detected chips|number of chips|Invalid sectors per regions|Firmware not loaded|Operation aborted|Test interrupted|Service area scanning|ROM Debug Code Mode|MPISP Code Mode|ROM Code Mode',line,re.I) and 'page:' not in line:
            events.append({'line':n,'text':line.strip()})
    return {'tool':tool,'fields':fields,'loader_attempts':attempts,'events':events,'physical_page_outcomes':dict(Counter(p['outcome'] for p in pages)),'service_blocks':service,'warning':'Tool-reported results only. Loader execution does not establish physical or logical access. No hardware commands sent.'}

def import_log(path):
    p=regular(path)
    with p.open('rb') as f: raw=f.read(8*1024*1024+1)
    if len(raw)>8*1024*1024: raise ValueError('Diagnostic file exceeds 8 MiB')
    text=raw.decode('utf-16') if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else raw.decode('utf-8-sig',errors='replace')
    result=parse_log(text);result.update(source=p.name,sha256=hashlib.sha256(raw).hexdigest());return result

def compare(paths):
    return {'reports':[import_log(p) for p in paths], 'warning':'Reports are not merged into a single patient identity. Compare by NAND ID, original serial and firmware; family labels may differ.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('files',nargs='+');a=p.parse_args();print(json.dumps(compare(a.files),indent=2,ensure_ascii=False))
if __name__=='__main__':main()
