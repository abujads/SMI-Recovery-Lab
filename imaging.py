"""Standard read-only logical acquisition; never issues vendor commands or writes to source."""
import csv, hashlib, os, shutil, subprocess, sys, json, time
from pathlib import Path
from recovery import regular
from transport import scan_windows, verify_selection

CHUNK=1024*1024

def acquire(reader, size, output, progress=None, chunk=CHUNK, skip=False):
    if size<=0 or chunk<=0: raise ValueError('Invalid source length or chunk')
    out=Path(output).resolve(); coverage=Path(str(out)+'.coverage.csv')
    if not out.parent.is_dir(): raise ValueError('Output directory does not exist')
    if out.exists() or coverage.exists(): raise FileExistsError('Choose a new image filename')
    if shutil.disk_usage(out.parent).free<size: raise OSError('Insufficient free space for full image')
    done=good=bad=0; consecutive=0; error=None; h=hashlib.sha256(); last=0
    with out.open('xb') as f:
        with coverage.open('x',newline='',encoding='utf8') as c:
            w=csv.writer(c); w.writerow(['byte_offset','byte_length','status','error'])
            while done<size:
                n=min(chunk,size-done)
                try:
                    reader.seek(done); data=reader.read(n)
                    if len(data)!=n: raise OSError(f'Short read ({len(data)}/{n})')
                except OSError as e:
                    error=str(e); consecutive+=1
                    if not skip or consecutive>=8:
                        w.writerow([done,size-done,'not_acquired',error]); break
                    data=bytes(n); bad+=n; state='zero_placeholder'
                else:
                    consecutive=0; good+=n; state='read'
                f.write(data); h.update(data); w.writerow([done,n,state,error if state!='read' else '']); done+=n
                if progress and (time.monotonic()-last>0.5 or done==size):
                    progress(f'Imaging: {done/size:.1%} | read {good:,} bytes | missing {bad:,} bytes'); last=time.monotonic()
    complete=(done==size and bad==0)
    return dict(acquisition=True,operation_ok=complete,output=str(out),coverage_csv=str(coverage),requested_bytes=size,image_bytes=done,read_bytes=good,placeholder_bytes=bad,unacquired_bytes=size-done,sha256=h.hexdigest(),error=None if complete else error or 'Partial image contains missing data',warning='Read-only acquisition. Zero placeholders are not recovered data. Partial image may contain incomplete files. No automatic retry, reset, or firmware operations.')

def copy_image(source, output, progress=None):
    src=regular(source).resolve(); out=Path(output).resolve()
    if src==out: raise ValueError('Source and destination must differ')
    with src.open('rb') as r: return acquire(r,src.stat().st_size,out,progress)

def destination_disk(output):
    # Local drive-letter paths only; disallow mounted-volume/reparse-point directories.
    path=Path(output).absolute(); parent=path.parent
    if not parent.is_dir() or not path.drive or len(path.drive)!=2 or path.drive[1]!=':' or not path.drive[0].isascii() or not path.drive[0].isalpha():
        raise ValueError('Choose an existing local drive-letter destination directory')
    for p in [parent,*parent.parents]:
        if getattr(p.lstat(),'st_file_attributes',0)&0x400: raise ValueError('Destination directory contains a reparse point; choose a direct local path')
    letter=path.drive[0].upper()
    ps=os.path.join(os.environ.get('SystemRoot',r'C:\Windows'),'System32','WindowsPowerShell','v1.0','powershell.exe')
    script=f"$ErrorActionPreference='Stop'; @(Get-Partition -DriveLetter '{letter}' | Select-Object -ExpandProperty DiskNumber) | ConvertTo-Json -Compress"
    r=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,timeout=30,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if r.returncode: raise RuntimeError('Cannot establish destination physical disk: '+r.stderr.strip())
    x=json.loads(r.stdout); x=x if isinstance(x,list) else [x]
    if len(x)!=1 or not isinstance(x[0],int): raise RuntimeError('Destination disk is ambiguous')
    return x[0]

def image_disk(selected,output,limit,skip=False,progress=None):
    if sys.platform!='win32': raise RuntimeError('Live imaging requires Windows')
    d=verify_selection(selected,scan_windows()['drives']); size=d['capacity_bytes']
    if not isinstance(size,int) or size<=0 or not isinstance(limit,int) or not 0<limit<=size or limit%4096: raise ValueError('Select a positive 4096-byte-aligned length within the Windows-reported capacity')
    if destination_disk(output)==d['number']: raise ValueError('Destination must be on a different physical disk')
    # Use a read-only Windows handle via Python, no SCSI passthrough or write commands.
    with open(rf'\\.\PhysicalDrive{d["number"]}','rb',buffering=0) as r:
        verify_selection(d,scan_windows()['drives'])
        return acquire(r,limit,output,progress,skip=skip)
