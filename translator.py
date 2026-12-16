"""Offline logical translator from explicit, decoded mappings. Never opens a device."""
import csv
import os
import sqlite3
import shutil
import stat
import tempfile
from pathlib import Path
from contextlib import ExitStack
from collections import OrderedDict

MAX_BYTES = (1 << 63) - 1
FIELDS = ('lba', 'sector_count', 'source', 'offset')


def _regular(path):
    p = Path(path)
    if str(p).startswith(('\\\\.\\', '\\\\?\\GLOBALROOT', '/dev/')):
        raise ValueError('Device paths are not supported')
    p = p.resolve(strict=True)
    s = p.stat()
    if not stat.S_ISREG(s.st_mode):
        raise ValueError(f'Not a regular file: {p}')
    return p, s


def _stamp(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns


def _num(v, name):
    try:
        v = str(v).strip()
        n = int(v, 16 if v.lower().startswith('0x') else 10)
    except (TypeError, ValueError):
        raise ValueError(f'Invalid {name}: {v!r}') from None
    if not 0 <= n <= MAX_BYTES:
        raise ValueError(f'{name} out of range')
    return n


def _load(db, mapping, sector_size, total_sectors):
    db.execute('CREATE TABLE extents (lba INTEGER, n INTEGER, src TEXT, off INTEGER, PRIMARY KEY(lba,n,src,off)) WITHOUT ROWID')
    sources = {}
    rows = duplicates = 0
    with mapping.open('r', encoding='utf-8-sig', newline='') as f:
        rd = csv.DictReader(f)
        if not rd.fieldnames or len(rd.fieldnames) != 4 or set(rd.fieldnames) != set(FIELDS):
            raise ValueError('CSV header must be lba,sector_count,source,offset')
        for row in rd:
            try:
                if None in row or any(row[k] is None for k in FIELDS):
                    raise ValueError('Missing or extra CSV fields')
                lba = _num(row['lba'], 'lba')
                n = _num(row['sector_count'], 'sector_count')
                off = _num(row['offset'], 'offset')
                if n == 0 or lba+n > total_sectors:
                    raise ValueError('Extent is empty or exceeds logical capacity')
                name = row['source'].strip()
                if not name:
                    raise ValueError('Empty source filename')
                # Resolve paths relative to the map, cache only known source files.
                p = Path(name)
                if not p.is_absolute():
                    p = mapping.parent / p
                key = str(p)
                if key not in sources:
                    if len(sources) >= 1024:
                        raise ValueError('More than 1024 source filenames')
                    p, s = _regular(p)
                    if p == mapping or _stamp(s)[:2] == _stamp(mapping.stat())[:2]:
                        raise ValueError('Mapping CSV cannot be a data source')
                    sources[key] = (str(p), _stamp(s))
                src, stamp = sources[key]
                if off+n*sector_size > stamp[2]:
                    raise ValueError('Extent exceeds source file length')
                cur = db.execute('INSERT OR IGNORE INTO extents VALUES (?,?,?,?)', (lba,n,src,off))
                rows += 1
                duplicates += int(cur.rowcount == 0)
            except (ValueError, OSError) as e:
                raise ValueError(f'CSV line {rd.line_num}: {e}') from e
    db.commit()
    if not rows:
        raise ValueError('Mapping is empty')
    return sources, rows, duplicates


def _scan(db, total):
    end = 0
    mapped = missing = conflicts = 0
    gap_ranges = overlap_examples = 0
    examples = []
    for lba,n,src,off in db.execute('SELECT lba,n,src,off FROM extents ORDER BY lba,n,src,off'):
        if lba > end:
            missing += lba-end
            gap_ranges += 1
        if lba < end:
            conflicts += 1
            if len(examples) < 20:
                examples.append({'lba':lba,'sector_count':n,'prior_covered_end_exclusive':end,'source':src,'offset':off})
        new_end = lba+n
        mapped += max(0,new_end-max(end,lba))
        end = max(end,new_end)
    if end < total:
        missing += total-end
        gap_ranges += 1
    return mapped, missing, gap_ranges, conflicts, examples


def _unchanged(mapping, stamp, sources):
    if _stamp(mapping.stat()) != stamp:
        raise IOError('Mapping changed during processing')
    for p,s in set(sources.values()):
        if _stamp(Path(p).stat()) != s:
            raise IOError(f'Source changed during processing: {p}')


def _output_path(path):
    p = Path(path)
    if str(p).startswith(('\\\\.\\', '\\\\?\\', '/dev/')):
        raise ValueError('Output must be a new regular file, not a device')
    p = p.parent.resolve(strict=True) / p.name
    if p.exists() or p.is_symlink():
        raise FileExistsError(f'Output already exists: {p}')
    return p


def reconstruct(mapping_path, sector_size, total_sectors, output=None, progress=None):
    """Validate a decoded map, optionally create logical image and coverage CSV.

    No overlap is resolved by guessing. Gaps are explicitly zero-filled and
    explicitly recorded in coverage CSV. Source data must already be decoded.
    """
    if sector_size not in (512,4096):
        raise ValueError('Logical sector size must be 512 or 4096')
    total_sectors = _num(total_sectors,'total sectors')
    if not total_sectors or total_sectors*sector_size > MAX_BYTES:
        raise ValueError('Invalid logical capacity')
    mapping, ms = _regular(mapping_path)
    stamp = _stamp(ms)
    with tempfile.TemporaryDirectory(prefix='smi-map-') as tmp, ExitStack() as stack:
        db = sqlite3.connect(str(Path(tmp)/'map.sqlite'))
        stack.callback(db.close)
        if progress:progress("Indexing mapping CSV …")
        sources, rows, duplicates = _load(db,mapping,sector_size,total_sectors)
        if progress:progress("Checking logical coverage and overlaps …")
        mapped,missing,gaps,conflicts,examples = _scan(db,total_sectors)
        _unchanged(mapping,stamp,sources)
        result = dict(translator_reconstruction=True,operation_ok=not bool(conflicts),map_path=str(mapping),
            logical_sector_bytes=sector_size,total_sectors=total_sectors,logical_image_bytes=total_sectors*sector_size,
            input_rows=rows,duplicate_rows=duplicates,unique_extents=rows-duplicates,
            source_files=len(set(sources.values())),mapped_sectors=mapped,missing_sectors=missing,
            coverage_percent=round(100*mapped/total_sectors,6),gap_ranges=gaps,overlapping_extents=conflicts,
            conflict_examples=examples,image_created=False,hardware_access_attempted=False,
            warning='Coverage describes the supplied map only, not data integrity. Native SMI CP/FTL decoding, ECC, descrambling and decryption are not implemented.')
        if conflicts:
            result['error']='Overlapping mappings detected. Resolve conflicts in the source map; no image created.'
            return result
        if output is None:
            return result
        out = _output_path(output)
        coverage = _output_path(str(out)+'.coverage.csv')
        if shutil.disk_usage(out.parent).free < total_sectors*sector_size:
            raise OSError("Insufficient free space for full logical image (coverage CSV also requires space)")
        created=[]
        handles=OrderedDict()
        try:
            with ExitStack() as files:
                dest=files.enter_context(out.open('xb'));created.append(out)
                report=files.enter_context(coverage.open('x',encoding='utf-8',newline=''));created.append(coverage)
                writer=csv.writer(report);writer.writerow(('lba','sector_count','status','source','offset'))
                end=0
                zero=bytes(4*1024*1024)
                def fill(n):
                    remaining=n*sector_size
                    while remaining:
                        count=min(remaining,len(zero));dest.write(zero[:count]);remaining-=count
                last_percent=-1
                for lba,n,src,off in db.execute('SELECT lba,n,src,off FROM extents ORDER BY lba,n,src,off'):
                    if lba>end:
                        writer.writerow((end,lba-end,'MISSING_ZERO_PLACEHOLDER','',''))
                        dest.seek(end*sector_size);fill(lba-end)
                    if src not in handles:
                        if len(handles)>=16:
                            _, old=handles.popitem(last=False);old.close()
                        handles[src]=open(src,'rb')
                    f=handles[src];handles.move_to_end(src)
                    f.seek(off);dest.seek(lba*sector_size)
                    remaining=n*sector_size
                    while remaining:
                        chunk=f.read(min(remaining,4*1024*1024))
                        if not chunk:raise IOError(f'Short read: {src}')
                        dest.write(chunk);remaining-=len(chunk)
                    writer.writerow((lba,n,'MAPPED',src,off));end=lba+n
                    percent=int(100*end/total_sectors)
                    if progress and percent!=last_percent:
                        progress(f'Writing logical image: {percent}%');last_percent=percent
                if end<total_sectors:
                    writer.writerow((end,total_sectors-end,'MISSING_ZERO_PLACEHOLDER','',''))
                    dest.seek(end*sector_size);fill(total_sectors-end)
                dest.truncate(total_sectors*sector_size)
                dest.flush();report.flush()
                _unchanged(mapping,stamp,sources)
        except BaseException:
            for p in reversed(created):
                try:p.unlink()
                except OSError:pass
            raise
        finally:
            for f in handles.values():f.close()
        result.update(image_created=True,image_path=str(out),coverage_path=str(coverage),
                      missing_sector_fill='00 (placeholder, not recovered data)')
        return result


if __name__=='__main__':
    import argparse,json
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mapping');parser.add_argument('--sector-size',type=int,default=512)
    parser.add_argument('--total-sectors',type=int,required=True);parser.add_argument('--output')
    args=parser.parse_args()
    try:
        result=reconstruct(args.mapping,args.sector_size,args.total_sectors,args.output)
        print(json.dumps(result,indent=2));raise SystemExit(0 if result['operation_ok'] else 2)
    except (ValueError,OSError,sqlite3.Error) as e:
        parser.exit(1,f'ERROR: {e}\n')
