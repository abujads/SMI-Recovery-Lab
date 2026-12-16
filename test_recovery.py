import unittest,tempfile,struct,ctypes
from pathlib import Path
from recovery import parse_identify,inspect_dump,inventory,ATA
class Tests(unittest.TestCase):
    def test_identify(self):
        w=[0]*256
        for i in range(20):w[27+i]=int.from_bytes(b'SM2259XT2G'.ljust(40)[2*i:2*i+2],'big')
        w[83]=0x4400; w[100]=1000
        r=parse_identify(struct.pack('<256H',*w)); self.assertEqual(r['model'],'SM2259XT2G');self.assertEqual(r['reported_capacity_bytes'],512000)
    def test_invalid(self):
        with self.assertRaises(ValueError):parse_identify(b'\0'*512)
    def test_dump(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.bin';p.write_bytes(b'\0'*512+b'1234'+b'\xff'*512+b'5678'+b'!')
            r=inspect_dump(p,512,4,2,10); self.assertEqual((r['full_records'],r['trailing_bytes'],r['zero_pages'],r['ff_pages']),(2,1,1,1));self.assertEqual(r['records'][1]['spare_prefix'],'35363738')
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'SM2259XT2G_ROMDEBUG_X0731A.bin';p.write_bytes(b'abc');r=inventory(d)['resources'][0];self.assertEqual(r['controller_filename_hint'],'SM2259XT2G');self.assertFalse(r['validated'])
    def test_abi(self):self.assertEqual(ctypes.sizeof(ATA),48 if ctypes.sizeof(ctypes.c_void_p)==8 else 40)
if __name__=='__main__':unittest.main()
