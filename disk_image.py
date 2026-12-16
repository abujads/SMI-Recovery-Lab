"""Inspect logical images (MBR/GPT) without modifying the image."""
import struct,zlib,uuid
from recovery import regular

def inspect_image(path,sector=512):
    if sector not in (512,4096): raise ValueError('Sector must be 512 or 4096')
    p=regular(path); size=p.stat().st_size; count=size//sector; parts=[]; notes=[]
    def add(start,n,kind,name=''):
        if start<0 or n<=0 or start+n>count:
            notes.append(f'Partition {kind} out of image bounds: {start}+{n}'); return
        parts.append(dict(start_lba=start,sectors=n,offset_bytes=start*sector,length_bytes=n*sector,type=kind,name=name))
    with p.open('rb') as f:
        m=f.read(sector)
        if len(m)<512: raise ValueError('Image too short')
        f.seek(sector); g=f.read(sector)
        scheme='unknown / unpartitioned'
        if g[:8]==b'EFI PART':
            scheme='GPT'; hlen,crc=struct.unpack_from('<II',g,12)
            if not 92<=hlen<=sector: raise ValueError('Invalid GPT header length')
            h=bytearray(g[:hlen]); h[16:20]=bytes(4)
            if zlib.crc32(h)!=crc: raise ValueError('GPT header CRC mismatch')
            lba,n,entrysize,crc=struct.unpack_from('<QIII',g,72)
            if not 1<=n<=16384 or not 128<=entrysize<=4096 or n*entrysize>16*1024*1024 or lba*sector+n*entrysize>size: raise ValueError('Invalid GPT table geometry')
            f.seek(lba*sector); table=f.read(n*entrysize)
            if len(table)!=n*entrysize or zlib.crc32(table)!=crc: raise ValueError('GPT partition array CRC mismatch')
            for i in range(n):
                e=table[i*entrysize:(i+1)*entrysize]
                if e[:16]==bytes(16):continue
                a,b=struct.unpack_from('<QQ',e,32); add(a,b-a+1,str(uuid.UUID(bytes_le=e[:16])),e[56:128].decode('utf-16le','replace').split('\0')[0])
        elif m[510:512]==b'\x55\xaa':
            scheme='MBR / boot-sector signature'
            for i in range(4):
                e=m[446+i*16:462+i*16]; typ=e[4]; start,n=struct.unpack_from('<II',e,8)
                if not typ or not n:continue
                if typ==0xee:notes.append('Protective MBR without valid primary GPT');continue
                if typ in (5,15,133):notes.append('Extended MBR partition: EBR traversal not implemented');continue
                add(start,n,f'MBR 0x{typ:02X}')
        def hint(offset):
            f.seek(offset); b=f.read(512)
            if b[3:11]==b'NTFS    ':return 'NTFS'
            if b[3:11]==b'EXFAT   ':return 'exFAT'
            if b[82:90]==b'FAT32   ' or b[54:62] in (b'FAT12   ',b'FAT16   '):return 'FAT'
            if b[:4]==b'XFSB':return 'XFS'
            return 'Unknown (signature only)'
        for x in parts:x['filesystem_hint']=hint(x['offset_bytes'])
        whole=hint(0)
        if whole!='Unknown (signature only)':notes.append('Whole-image boot sector also has a filesystem signature; use offset 0 for superfloppy images')
    return dict(image=str(p),image_bytes=size,logical_sector_bytes=sector,partition_scheme=scheme,partitions=parts,whole_image_filesystem_hint=whole,notes=notes,warning='Primary partition structures only. Signatures are not proof of valid filesystems. No repair or write operations.')
