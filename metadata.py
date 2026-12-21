"""Read-only analysis of exported metadata files; no native SMI format assumptions."""
import hashlib
import math
from collections import Counter
from pathlib import Path
from translator import _regular, _stamp

MAX_SAMPLE = 4 * 1024 * 1024


def _digest(p, stamp):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    if _stamp(p.stat()) != stamp:
        raise IOError('Input changed during analysis')
    return h.hexdigest()


def inspect_metadata(path, record_bytes=512, offset=0, max_records=128):
    p, st = _regular(path)
    stamp = _stamp(st)
    if not 1 <= record_bytes <= 65536 or not 0 <= offset <= st.st_size:
        raise ValueError('Invalid record size or start offset')
    if not 1 <= max_records <= 4096:
        raise ValueError('Invalid sample count')
    count, tail = divmod(st.st_size-offset, record_bytes)
    n = min(count, max_records, MAX_SAMPLE//record_bytes)
    if not n:
        raise ValueError('No complete records at specified offset')
    columns = [Counter() for _ in range(min(record_bytes, 64))]
    seen = Counter(); zero = ff = 0; examples=[]
    with p.open('rb') as f:
        for k in range(n):
            i = k*(count-1)//(n-1) if n>1 else 0
            pos = offset+i*record_bytes
            f.seek(pos); b = f.read(record_bytes)
            if len(b)!=record_bytes: raise IOError('Short record')
            h = hashlib.sha256(b).hexdigest(); seen[h]+=1
            z = not any(b); e = b == b'\xff'*len(b)
            zero+=z; ff+=e
            for col,v in zip(columns,b): col[v]+=1
            if len(examples)<24:
                entropy=-sum((v/len(b))*math.log2(v/len(b)) for v in Counter(b).values())
                examples.append(dict(index=i,offset=pos,sha256=h,zero=z,ff=e,entropy_bits=round(entropy,4),prefix_hex=b[:64].hex()))
    return dict(metadata_inspection=True,path=str(p),bytes=st.st_size,sha256=_digest(p,stamp),record_bytes=record_bytes,start_offset=offset,complete_records=count,trailing_bytes=tail,sampled_records=n,zero_records=zero,ff_records=ff,duplicate_sample_records=n-len(seen),constant_prefix_positions=[dict(offset=i,value_hex=f'{next(iter(c)):02X}') for i,c in enumerate(columns) if len(c)==1],examples=examples,native_mapping_decoded=False,warning='Sampling assumes the operator-supplied record size. Constant bytes and duplicate records are observations, not identified CP fields or valid mappings.')


def compare_metadata(a,b,record_bytes=512):
    if not 1 <= record_bytes <= 65536: raise ValueError('Invalid record size')
    p,s=_regular(a); q,t=_regular(b); stamp=_stamp(s); other=_stamp(t)
    same=changed=diffbytes=0; examples=[]
    common=min(s.st_size,t.st_size)
    with p.open('rb') as f,q.open('rb') as g:
        for pos in range(0,common,record_bytes):
            n=min(record_bytes,common-pos); x=f.read(n); y=g.read(n)
            if len(x)!=n or len(y)!=n: raise IOError('Short input read')
            if x==y: same+=1; continue
            changed+=1
            d=sum(i!=j for i,j in zip(x,y)); diffbytes+=d
            if len(examples)<32:
                first=next(i for i,(u,v) in enumerate(zip(x,y)) if u!=v)
                examples.append(dict(record_index=pos//record_bytes,file_offset=pos,changed_bytes=d,first_difference_offset=pos+first))
    return dict(metadata_comparison=True,file_a=str(p),file_b=str(q),bytes_a=s.st_size,bytes_b=t.st_size,sha256_a=_digest(p,stamp),sha256_b=_digest(q,other),record_bytes=record_bytes,common_bytes=common,identical_chunks=same,changed_chunks=changed,changed_common_bytes=diffbytes,unpaired_bytes=abs(s.st_size-t.st_size),examples=examples,warning='Compares same file offsets, including a partial final common record. Does not infer newer or valid copies, align shifted records, or decode a native translator.')


def translator_evidence(paths):
    """Report observed log lines, not inferred operation success."""
    import re
    patterns = {
        'debug_mode': r'firmware (?:working )?mode\s*\.*\s*:\s*DBG\b|ROM Debug Code Mode',
        'logical_access': r'logical access is possible',
        'service_area': r'service area scanning|reading service blocks|\b(?:E1 \(Def Tbl\)|05 \(Wear Tbl\))',
        'cp': r'\b(?:reading CP|CP table|CP list)\b',
        'remapping': r'reassigned block table|relocation table',
        'translator': r'\btranslator\b',
        'errors': r'SSD Start error|operation aborted|test interrupted|\bBSY\b|ECC error',
    }
    reports=[]
    for path in paths:
        p, st=_regular(path)
        if st.st_size>8*1024*1024: raise ValueError('Log exceeds 8 MiB')
        with p.open('rb') as f: raw=f.read(8*1024*1024+1)
        if len(raw)>8*1024*1024 or _stamp(p.stat())!=_stamp(st): raise IOError('Log changed or exceeds limit')
        txt=raw.decode('utf-16') if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else raw.decode('utf-8-sig',errors='replace')
        counts={k:0 for k in patterns}; examples={k:[] for k in patterns}
        for i,line in enumerate(txt.splitlines(),1):
            for k,pat in patterns.items():
                if re.search(pat,line,re.I):
                    counts[k]+=1
                    if len(examples[k])<12: examples[k].append(dict(line=i,text=line.strip()[:500]))
        reports.append(dict(file=p.name,sha256=hashlib.sha256(raw).hexdigest(),matched_line_counts=counts,evidence=examples))
    return dict(translator_evidence=True,reports=reports,warning='Log excerpts are not binary metadata or proof of successful reconstruction. Match counts include failures and repeated attempts; different logs remain separate.')
