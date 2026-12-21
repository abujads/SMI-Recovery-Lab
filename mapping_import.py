"""Offline importer for documented fixed-size mapping exports. No native SMI format inferred."""
import csv
import json
import sqlite3
import tempfile
from pathlib import Path
from translator import _regular, _stamp, _output_path, reconstruct, MAX_BYTES


def build_from_export(metadata, data, profile, output=None, progress=None):
    """Build from an explicitly documented export layout; all addresses are byte offsets or LBAs.

    Sequence ordering is unsigned, non-wrapping, and optional. Equal winning
    sequence with different physical locations is a conflict, never a guess.
    """
    m, ms = _regular(metadata); d, ds = _regular(data); p, ps = _regular(profile)
    if ps.st_size > 65536: raise ValueError('Profile exceeds 64 KiB')
    cfg = json.loads(p.read_text(encoding='utf-8'))
    if not isinstance(cfg, dict) or cfg.get('format') != 'documented-fixed-record-v1':
        raise ValueError('A documented fixed-record-v1 export profile is required')
    if not isinstance(cfg.get('layout_reference'), str) or not cfg['layout_reference'].strip():
        raise ValueError('Supply the documented layout reference')
    def integer(key, low, high, default=None):
        n=cfg.get(key,default)
        if type(n) is not int or not low<=n<=high: raise ValueError(f'Invalid profile field: {key}')
        return n
    stride=integer('record_bytes',1,65536); start=integer('start_offset',0,ms.st_size,0)
    sector=integer('sector_bytes',512,4096)
    if sector not in (512,4096): raise ValueError('Invalid sector size')
    total=integer('total_sectors',1,MAX_BYTES//sector)
    count=integer('sectors_per_record',1,total)
    order=cfg.get('byte_order')
    if order not in ('little','big'): raise ValueError('Specify little or big byte order')
    def field(name, required=True):
        spec=cfg.get(name)
        if spec is None and not required:return None
        if not isinstance(spec,list) or len(spec)!=2 or any(type(x) is not int for x in spec):raise ValueError(f'Invalid field: {name}')
        off,n=spec
        if off<0 or n not in (1,2,4,8) or off+n>stride:raise ValueError(f'Out of record: {name}')
        return off,n
    lba_f=field('lba_field'); off_f=field('byte_offset_field'); seq_f=field('sequence_field',False)
    valid_f=field('valid_field',False)
    valid_value=integer('valid_value',0,(1<<(8*valid_f[1]))-1) if valid_f else None
    if seq_f and cfg.get('sequence_order')!='unsigned_nonwrapping':raise ValueError('Only explicitly non-wrapping sequence order is supported')
    ranges=[x for x in (lba_f,off_f,seq_f,valid_f) if x]
    if any(a<b+bn and b<a+an for i,(a,an) in enumerate(ranges) for b,bn in ranges[i+1:]):raise ValueError('Overlapping profile fields')
    skip_blank=cfg.get('skip_all_zero_or_ff',False)
    if type(skip_blank) is not bool: raise ValueError('skip_all_zero_or_ff must be boolean')
    records,tail=divmod(ms.st_size-start,stride)
    if not records or tail:raise ValueError('Metadata contains no records or a truncated record')
    if output is not None:_output_path(output)
    def readval(rec, spec):
        a,n=spec;return int.from_bytes(rec[a:a+n],order)
    accepted=blank=invalid=0
    with tempfile.TemporaryDirectory(prefix='smi-export-') as temp:
        db=sqlite3.connect(str(Path(temp)/'records.sqlite'))
        try:
            db.execute('CREATE TABLE candidates(lba INTEGER, seq BLOB, off INTEGER, PRIMARY KEY(lba,seq,off)) WITHOUT ROWID')
            with m.open('rb') as f:
                f.seek(start)
                for i in range(records):
                    rec=f.read(stride)
                    if len(rec)!=stride:raise IOError('Short metadata read')
                    if skip_blank and (rec==bytes(stride) or rec==b'\xff'*stride):blank+=1;continue
                    if valid_f and readval(rec,valid_f)!=valid_value:invalid+=1;continue
                    lba=readval(rec,lba_f); off=readval(rec,off_f); seq=readval(rec,seq_f) if seq_f else 0
                    if lba+count>total or off+count*sector>ds.st_size:raise ValueError(f'Record {i}: logical or physical bounds violation')
                    db.execute('INSERT OR IGNORE INTO candidates VALUES (?,?,?)',(lba,seq.to_bytes(8,'big'),off));accepted+=1
                    if progress and i%100000==0:progress(f'Importing documented records: {i:,}/{records:,}')
            db.commit()
            if not accepted:raise ValueError('No valid mapping records')
            unique=db.execute('SELECT count(*) FROM candidates').fetchone()[0]
            mp=Path(temp)/'decoded.csv'; winners=conflicts=stale=0; prev=None; winning_seq=None
            with mp.open('w',newline='',encoding='utf8') as f:
                w=csv.writer(f);w.writerow(('lba','sector_count','source','offset'))
                for lba,seq,off in db.execute('SELECT lba,seq,off FROM candidates ORDER BY lba,seq DESC,off'):
                    if lba!=prev:
                        w.writerow((lba,count,str(d),off));winners+=1;prev=lba;winning_seq=seq
                    elif seq==winning_seq:conflicts+=1
                    else:stale+=1
            summary=dict(documented_mapping_import=True,layout_reference=cfg['layout_reference'],metadata_records=records,accepted_records=accepted,blank_records=blank,invalid_records=invalid,duplicate_records=accepted-unique,stale_records=stale,winning_records=winners,winning_conflicts=conflicts,native_smi_decoder=False,warning='Only a documented fixed-record export layout is supported. Source data must already be ECC-corrected and decoded. No live translator rebuild.')
            if conflicts:return dict(summary,operation_ok=False,image_created=False,error='Conflicting locations share the winning sequence; no image created')
            for path,stamp in ((m,ms),(d,ds),(p,ps)):
                if _stamp(path.stat())!=_stamp(stamp):raise IOError('Input changed during import')
            result=reconstruct(mp,sector,total,output,progress)
            result.pop('map_path',None)
            summary.update(result);summary['metadata_path']=str(m);summary['profile_path']=str(p)
            summary['warning']='Documented export only; not a native SMI decoder. Coverage does not establish ECC validity or recovered-data integrity.'
            return summary
        finally:db.close()
