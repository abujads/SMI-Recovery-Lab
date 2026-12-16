"""Offline file extraction from regular logical image files. No live disk writes."""
import csv, hashlib, re, struct, zlib, time
from pathlib import Path
from recovery import regular

BLOCK=1024*1024

def safe_name(name):
    name=re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', str(name)).strip(' .')[:120] or '_'
    if name.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(1,10)],*[f'LPT{i}' for i in range(1,10)]}: name='_'+name
    return name

def new_folder(path):
    p=Path(path).resolve(); p.mkdir(exist_ok=False); return p

class FAT:
    def __init__(self,f,offset,size):
        self.f=f; self.off=offset; self.size=size
        if offset<0 or offset+512>size:raise ValueError('Boot offset outside image')
        b=self.read(0,512)
        self.bps,self.spc,self.reserved,self.nfat,self.roots,self.small,self.media,self.fatsmall=struct.unpack_from('<HBHBHHBH',b,11)
        self.total=self.small or struct.unpack_from('<I',b,32)[0]
        self.fatsec=self.fatsmall or struct.unpack_from('<I',b,36)[0]
        if b[510:512]!=b'\x55\xaa' or self.bps not in (512,1024,2048,4096) or self.spc not in (1,2,4,8,16,32,64,128) or not self.reserved or not 1<=self.nfat<=4 or not self.fatsec or not self.total or self.total*self.bps>size-offset:raise ValueError('Invalid or truncated FAT BPB')
        self.volume=self.total*self.bps; self.rootsec=(self.roots*32+self.bps-1)//self.bps; self.rootpos=(self.reserved+self.nfat*self.fatsec)*self.bps
        self.first=self.rootpos+self.rootsec*self.bps; self.cs=self.bps*self.spc; self.count=(self.volume-self.first)//self.cs
        if self.count<1:raise ValueError('Invalid FAT data area')
        self.kind=12 if self.count<4085 else 16 if self.count<65525 else 32
        if self.kind==32 and (self.roots or self.fatsmall):raise ValueError('Invalid FAT32 BPB')
        if self.kind!=32 and not self.roots:raise ValueError('Missing fixed root directory')
        self.rootcl=struct.unpack_from('<I',b,44)[0]&0xfffffff if self.kind==32 else None
        if (self.count+2)*self.kind>self.fatsec*self.bps*8:raise ValueError('FAT table too short')
    def read(self,off,n):
        if off<0 or n<0 or self.off+off+n>self.size or (hasattr(self,'volume') and off+n>self.volume):raise ValueError('Read outside FAT volume')
        self.f.seek(self.off+off); b=self.f.read(n)
        if len(b)!=n:raise IOError('Short image read')
        return b
    def chain(self,c):
        seen=set(); eoc={12:0xff8,16:0xfff8,32:0xffffff8}[self.kind]; reserved=eoc-8
        while True:
            if c<2 or c>self.count+1 or c>=reserved or c in seen:raise ValueError('Invalid or cyclic FAT cluster chain')
            seen.add(c); yield c
            pos=c*self.kind//8; n=4 if self.kind==32 else 2
            if pos+n>self.fatsec*self.bps:raise ValueError('FAT entry outside table')
            v=int.from_bytes(self.read(self.reserved*self.bps+pos,n),'little')
            if self.kind==12:v=(v>>4 if c%2 else v)&0xfff
            elif self.kind==32:v&=0xfffffff
            if v>=eoc:return
            c=v
    def clusters(self,c):
        for x in self.chain(c):yield self.read(self.first+(x-2)*self.cs,self.cs)
    def directory(self,c=None):
        chunks=[self.read(self.rootpos,self.rootsec*self.bps)] if c is None and self.kind!=32 else self.clusters(self.rootcl if c is None else c)
        for b in chunks:
            for i in range(0,len(b),32):
                e=b[i:i+32]
                if len(e)<32 or e[0]==0:return
                attr=e[11]
                if e[0]==0xe5 or attr==0x0f or attr&8:continue
                name=e[:8].decode('cp437','replace').rstrip(' '); ext=e[8:11].decode('cp437','replace').rstrip(' ')
                if name in ('.','..'):continue
                name=name+('.'+ext if ext else ''); cl=struct.unpack_from('<H',e,26)[0]
                if self.kind==32:cl|=(struct.unpack_from('<H',e,20)[0]&0xfff)<<16
                yield name, bool(attr&16), cl,struct.unpack_from('<I',e,28)[0]
    def file(self,cl,size):
        remaining=size
        if not remaining:return
        for b in self.clusters(cl):
            n=min(remaining,len(b));yield b[:n];remaining-=n
            if remaining==0:return
        raise IOError('FAT chain shorter than recorded file size')

def extract_fat(image,offset,output,progress=None,max_entries=100000):
    p=regular(image); size=p.stat().st_size; ok=failed=0; total=0; errors=[]
    with p.open('rb') as f:
        fs=FAT(f,offset,size); root=new_folder(output); seen=set(); entries=0
        with (root/'manifest.csv').open('x',encoding='utf-8-sig',newline='') as manifest:
            w=csv.writer(manifest);w.writerow(['original_path','output_path','bytes','status','sha256','error'])
            def visit(cl,rel,dest,depth):
                nonlocal ok,failed,total,entries
                if depth>64 or (cl is not None and cl in seen):raise ValueError('Directory depth limit or repeated FAT directory cluster')
                if cl is not None:seen.add(cl)
                for name,isdir,c,n in fs.directory(cl):
                    entries+=1
                    if entries>max_entries:raise ValueError('Directory entry safety limit reached')
                    target=dest/f'{entries:08d}_{safe_name(name)}'; orig=rel+'/'+name
                    if isdir:
                        target.mkdir();
                        try:visit(c,orig,target,depth+1)
                        except (ValueError,OSError) as e:
                            failed+=1;w.writerow([orig,str(target.relative_to(root)),0,'directory_error','',str(e)])
                        continue
                    h=hashlib.sha256(); written=0
                    try:
                        with target.open('xb') as o:
                            for b in fs.file(c,n):o.write(b);h.update(b);written+=len(b)
                        ok+=1;total+=written;w.writerow([orig,str(target.relative_to(root)),written,'extracted',h.hexdigest(),''])
                    except (OSError,ValueError) as e:
                        failed+=1; target.unlink(missing_ok=True);w.writerow([orig,str(target.relative_to(root)),written,'failed','',str(e)])
                    if progress and entries%100==0:progress(f'FAT extraction: {ok:,} files; {failed:,} errors')
            visit(None,'',root,0)
    return dict(file_extraction=True,filesystem=f'FAT{fs.kind}',output=str(root),extracted_files=ok,failed_entries=failed,bytes_written=total,operation_ok=failed==0,error='Some entries could not be extracted' if failed else None,warning='Allocated files only; FAT short names only, no deleted-file recovery. Manifest records original short paths. No source modification.')

def extract_tsk(image,offset,output,progress=None,max_entries=100000):
    try:import pytsk3
    except ImportError:raise RuntimeError('Optional pytsk3 is not installed. See README; built-in FAT extraction and carving do not need it.')
    p=regular(image); size=p.stat().st_size
    if not 0<=offset<size:raise ValueError('Offset outside image')
    img=pytsk3.Img_Info(str(p.resolve())); fs=pytsk3.FS_Info(img,offset=offset); root=new_folder(output); seen=set(); entries=ok=failed=total=0
    with (root/'manifest.csv').open('x',encoding='utf-8-sig',newline='') as manifest:
        w=csv.writer(manifest);w.writerow(['original_path','output_path','bytes','status','sha256','error'])
        def visit(directory,rel,dest,depth):
            nonlocal entries,ok,failed,total
            if depth>64:raise ValueError('Directory depth limit reached')
            for e in directory:
                name=e.info.name.name.decode('utf8','replace') if e.info.name else ''
                if name in ('','.','..') or not e.info.meta or not (e.info.meta.flags&pytsk3.TSK_FS_META_FLAG_ALLOC):continue
                m=e.info.meta; entries+=1
                if entries>max_entries:raise ValueError('Directory entry safety limit reached')
                orig=rel+'/'+name; target=dest/f'{entries:08d}_{safe_name(name)}'
                if m.type==pytsk3.TSK_FS_META_TYPE_DIR:
                    if m.addr in seen:continue
                    seen.add(m.addr);target.mkdir()
                    try:visit(e.as_directory(),orig,target,depth+1)
                    except (OSError,RuntimeError,ValueError) as err:failed+=1;w.writerow([orig,str(target.relative_to(root)),0,'directory_error','',str(err)])
                elif m.type==pytsk3.TSK_FS_META_TYPE_REG:
                    written=0;h=hashlib.sha256()
                    try:
                        if not 0<=m.size<=size:raise ValueError('Invalid file size')
                        with target.open('xb') as o:
                            while written<m.size:
                                n=min(BLOCK,m.size-written); b=e.read_random(written,n)
                                if len(b)!=n:raise IOError('Short file read')
                                o.write(b);h.update(b);written+=n
                        ok+=1;total+=written;w.writerow([orig,str(target.relative_to(root)),written,'extracted',h.hexdigest(),''])
                    except (OSError,RuntimeError,ValueError) as err:failed+=1;target.unlink(missing_ok=True);w.writerow([orig,str(target.relative_to(root)),written,'failed','',str(err)])
                if progress and entries%100==0:progress(f'Filesystem extraction: {ok:,} files; {failed:,} errors')
        visit(fs.open_dir(path='/'),'',root,0)
    return dict(file_extraction=True,filesystem='The Sleuth Kit (pytsk3)',output=str(root),extracted_files=ok,failed_entries=failed,bytes_written=total,operation_ok=failed==0,error='Some entries could not be extracted' if failed else None,warning='Allocated regular files, default data stream only. Filesystem support depends on installed pytsk3. No deleted-file recovery, ACLs or alternate streams.')

SIGNATURES={b'\x89PNG\r\n\x1a\n':'png',b'\xff\xd8\xff':'jpg',b'%PDF-':'pdf'}

def png_end(f,start,limit):
    f.seek(start+8); first=True
    while f.tell()+12<=limit:
        h=f.read(8)
        if len(h)!=8:return None
        n,t=struct.unpack('>I4s',h)
        if n>32*1024*1024 or f.tell()+n+4>limit or (first and (t!=b'IHDR' or n!=13)):return None
        first=False; crc=zlib.crc32(t); remaining=n
        while remaining:
            b=f.read(min(BLOCK,remaining))
            if not b:return None
            crc=zlib.crc32(b,crc); remaining-=len(b)
        check=f.read(4)
        if len(check)!=4 or crc!=int.from_bytes(check,'big'):return None
        if t==b'IEND':return f.tell() if n==0 else None
    return None

def marker_end(f,start,limit,kind):
    marker=b'\xff\xd9' if kind=='jpg' else b'%%EOF'; pos=start+3; tail=b'';f.seek(pos)
    while pos<limit:
        b=f.read(min(BLOCK,limit-pos))
        if not b:break
        j=(tail+b).find(marker)
        if j>=0:return pos-len(tail)+j+len(marker)
        tail=(tail+b)[-(len(marker)-1):];pos+=len(b)
    return None

def carve(image,output,max_file=32*1024*1024,progress=None,max_candidates=100000):
    if not 1024<=max_file<=256*1024*1024:raise ValueError('Maximum candidate size out of bounds')
    p=regular(image);size=p.stat().st_size;root=new_folder(output); count=0; tested=0; pos=0; next_allowed=0; total=0;last=0
    with p.open('rb') as scan,p.open('rb') as read,(root/'manifest.csv').open('x',encoding='utf-8',newline='') as m:
        w=csv.writer(m);w.writerow(['source_offset','length','type','confidence','filename','sha256'])
        while pos<size:
            scan.seek(pos);b=scan.read(min(BLOCK+7,size-pos)); hits=[]
            for sig,kind in SIGNATURES.items():
                i=b.find(sig)
                while 0<=i<min(BLOCK,size-pos):hits.append((pos+i,kind));i=b.find(sig,i+1)
            for start,kind in sorted(hits):
                if start<next_allowed:continue
                tested+=1
                if tested>max_candidates:raise ValueError('Candidate safety limit reached; partial results retained')
                limit=min(size,start+max_file); end=png_end(read,start,limit) if kind=='png' else marker_end(read,start,limit,kind)
                if end is None:continue
                name=f'{start:016X}.{kind}';h=hashlib.sha256();read.seek(start);n=end-start
                with (root/name).open('xb') as out:
                    left=n
                    while left:
                        data=read.read(min(BLOCK,left))
                        if not data:raise IOError('Short read during extraction')
                        out.write(data);h.update(data);left-=len(data)
                count+=1;total+=n;next_allowed=end;w.writerow([start,n,kind,'PNG chunk CRCs verified' if kind=='png' else 'unverified contiguous signature candidate',name,h.hexdigest()])
            pos+=BLOCK
            if progress and time.monotonic()-last>0.5:progress(f'Carving {min(pos,size)/max(1,size):.1%}: {count} candidates');last=time.monotonic()
    return dict(carving=True,output=str(root),candidates=count,bytes_written=total,warning='Contiguous JPEG/PDF signature candidates may be incomplete or false positives; PNG chunk CRC validation is not full image decoding. No fragmentation reconstruction or original names. Source must be a logical image, not raw scrambled NAND.')
