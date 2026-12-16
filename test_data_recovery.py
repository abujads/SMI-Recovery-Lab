import io,struct,tempfile,unittest,zlib
from pathlib import Path
from imaging import acquire,copy_image
from disk_image import inspect_image
from extractor import extract_fat,carve,safe_name

def make_fat():
    # Small FAT12 volume: boot, FAT, 1 root sector, then data.
    b=bytearray(100*512); b[0:3]=b'\xeb\x3c\x90'; b[3:11]=b'MSDOS5.0';struct.pack_into('<HBHBHHBH',b,11,512,1,1,1,16,100,0xf8,1)
    b[54:62]=b'FAT12   ';b[510:512]=b'\x55\xaa';b[512:517]=b'\xf8\xff\xff\xff\x0f'; b[1024:1035]=b'HELLO   TXT';b[1035]=32;struct.pack_into('<H',b,1024+26,2);struct.pack_into('<I',b,1024+28,5);b[1536:1541]=b'hello';return bytes(b)
def chunk(t,d):return struct.pack('>I',len(d))+t+d+struct.pack('>I',zlib.crc32(t+d))
def png():return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\xff\x00\x00'))+chunk(b'IEND',b'')
class Broken(io.BytesIO):
    def read(self,n):
        if self.tell()==4:raise OSError('test unreadable range')
        return super().read(n)
class RecoveryTests(unittest.TestCase):
    def setUp(self):self.t=tempfile.TemporaryDirectory();self.p=Path(self.t.name)
    def tearDown(self):self.t.cleanup()
    def test_copy(self):
        src=self.p/'a';src.write_bytes(b'abc');r=copy_image(src,self.p/'b');self.assertTrue(r['operation_ok']);self.assertEqual((self.p/'b').read_bytes(),b'abc')
    def test_skip(self):
        r=acquire(Broken(b'abcdefghijkl'),12,self.p/'b',chunk=4,skip=True);self.assertFalse(r['operation_ok']);self.assertEqual(r['placeholder_bytes'],4);self.assertEqual((self.p/'b').read_bytes(),b'abcd'+bytes(4)+b'ijkl')
    def test_stop(self):
        r=acquire(Broken(b'abcdefghijkl'),12,self.p/'b',chunk=4);self.assertEqual(r['unacquired_bytes'],8);self.assertEqual((self.p/'b').read_bytes(),b'abcd')
    def test_no_overwrite(self):
        (self.p/'b').write_bytes(b'keep');
        with self.assertRaises(FileExistsError):acquire(io.BytesIO(b'x'),1,self.p/'b')
        self.assertEqual((self.p/'b').read_bytes(),b'keep')
    def test_partition_and_fat(self):
        b=bytearray(512)+make_fat();b[510:512]=b'\x55\xaa';b[450]=1;struct.pack_into('<II',b,454,1,100);src=self.p/'disk.img';src.write_bytes(b)
        report=inspect_image(src);self.assertEqual(report['partitions'][0]['offset_bytes'],512);self.assertEqual(report['partitions'][0]['filesystem_hint'],'FAT')
        r=extract_fat(src,512,self.p/'out');self.assertEqual(r['extracted_files'],1);self.assertEqual((self.p/'out'/'00000001_HELLO.TXT').read_bytes(),b'hello')
    def test_carve(self):
        data=png();src=self.p/'disk';src.write_bytes(b'x'*17+data+b'gap'+b'%PDF-1.4\n%%EOF'+b'gap'+b'\xff\xd8\xff123\xff\xd9');r=carve(src,self.p/'out');self.assertEqual(r['candidates'],3);self.assertEqual((self.p/'out'/'0000000000000011.png').read_bytes(),data)
    def test_bad_png(self):
        data=bytearray(png());data[20]^=1;src=self.p/'disk';src.write_bytes(data);self.assertEqual(carve(src,self.p/'out')['candidates'],0)
    def test_safe_name(self):self.assertEqual(safe_name('CON'),'_CON');self.assertNotIn('/',safe_name('../bad'))
if __name__=='__main__':unittest.main()
