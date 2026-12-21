"""Offline case report, acquisition coverage validation and automatic FAT extraction."""
import csv, json, hashlib
from pathlib import Path
from translator import _regular, _stamp
from disk_image import inspect_image
from extractor import FAT, extract_fat, carve


def coverage_summary(path, image_size, sector):
    p,_=_regular(path); end=present=missing=unacquired=0; rows=0
    with p.open('r',encoding='utf-8-sig',newline='') as f:
        r=csv.DictReader(f); fields=r.fieldnames or []
        if {'byte_offset','byte_length','status'}<=set(fields): keys=('byte_offset','byte_length');unit=1;good='read';bad='zero_placeholder';absent='not_acquired'
        elif {'lba','sector_count','status'}<=set(fields):keys=('lba','sector_count');unit=sector;good='MAPPED';bad='MISSING_ZERO_PLACEHOLDER';absent=None
        else:raise ValueError('Unsupported coverage CSV format')
        for row in r:
            try:a,n=(int(row[k])*unit for k in keys)
            except (ValueError,TypeError):raise ValueError('Invalid coverage range') from None
            state=row['status'];rows+=1
            if a!=end or n<=0 or unacquired:raise ValueError('Coverage must be contiguous, ordered and nonempty; unacquired range must be last')
            if state==good:present+=n
            elif state==bad:missing+=n
            elif absent is not None and state==absent:unacquired+=n
            else:raise ValueError(f'Unknown coverage status: {state}')
            end+=n
    if not rows or present+missing!=image_size:raise ValueError('Coverage file does not match image length')
    return dict(coverage_file=str(p),declared_bytes=end,read_or_mapped_bytes=present,placeholder_bytes=missing,unacquired_bytes=unacquired,coverage_percent=round(100*present/end,6),all_ranges_present=(missing+unacquired==0),warning='Coverage describes the acquisition or mapping report, not proof of physical data integrity.')


def recover_case(image, output, sector=512, do_carve=False, progress=None):
    p,s=_regular(image); out=Path(output); out.mkdir(exist_ok=False)
    result=dict(case_recovery=True,image=str(p),image_bytes=s.st_size,output=str(out.resolve()),operation_ok=False,volumes=[],warning='Offline allocated FAT extraction and optional contiguous carving only. No native SMI decoder. Image coverage does not certify individual recovered files.')
    try:
        side=Path(str(p)+'.coverage.csv')
        if side.exists():result['coverage']=coverage_summary(side,s.st_size,sector)
        else:result['coverage']={'status':'unknown: no adjacent coverage CSV','all_ranges_present':None}
        if progress:progress('Hashing input image …')
        h=hashlib.sha256()
        with p.open('rb') as f:
            for b in iter(lambda:f.read(4*1024*1024),b''):h.update(b)
        result['image_sha256']=h.hexdigest()
        if _stamp(p.stat())!=_stamp(s):raise IOError('Image changed during hashing')
        info=inspect_image(p,sector);result['partition_report']=info
        volumes=info['partitions'] or [{'offset_bytes':0,'length_bytes':s.st_size,'filesystem_hint':info['whole_image_filesystem_hint']}]
        with p.open('rb') as f:
            for i,v in enumerate(volumes,1):
                entry=dict(volume=i,offset_bytes=v['offset_bytes'],filesystem_hint=v['filesystem_hint']);result['volumes'].append(entry)
                if v['filesystem_hint']!='FAT':entry.update(status='not_processed',reason='Automatic case extraction supports FAT signatures only; use optional TSK manually for other filesystems');continue
                try:
                    fs=FAT(f,v['offset_bytes'],s.st_size)
                    if fs.volume>v['length_bytes']:raise ValueError('FAT BPB exceeds partition boundary')
                    entry['extraction']=extract_fat(p,v['offset_bytes'],out/f'volume_{i:03d}',progress);entry['status']='processed' if entry['extraction']['operation_ok'] else 'partial'
                except (OSError,ValueError,RuntimeError) as e:entry.update(status='failed',error=str(e))
        if do_carve:result['carving']=carve(p,out/'carved',progress=progress)
        if _stamp(p.stat())!=_stamp(s):raise IOError('Image changed during recovery; outputs cannot be trusted')
        result['operation_ok']=bool(result['volumes']) and all(v['status']=='processed' for v in result['volumes']) and result['coverage']['all_ranges_present'] is not False and (not do_carve or result['carving'].get('operation_ok',True))
        if not result['operation_ok']:result['error']='Case incomplete: review coverage, skipped volumes and extraction results.'
    except Exception as e:result['error']=str(e)
    finally:
        with (out/'case_report.json').open('x',encoding='utf8') as f:json.dump(result,f,indent=2)
    return result
