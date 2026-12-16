import unittest,json,ctypes as C
from transport import *
class TransportTests(unittest.TestCase):
    def row(self,**kw):
        return dict(Number=2,FriendlyName='Donor',SerialNumber='123',BusType='USB',Size=128000000000,IsBoot=False,IsSystem=False,**kw)
    def test_scan_single(self):
        r=normalize_disks(json.dumps(self.row()))[0]; self.assertTrue(r['probe_allowed']); self.assertEqual(r['number'],2)
    def test_system_protection(self):
        for key in ('IsBoot','IsSystem'):
            r=self.row(); r[key]=True; self.assertFalse(normalize_disks(json.dumps(r))[0]['probe_allowed'])
    def test_unknown_protection(self):
        r=self.row(); del r['IsBoot']; self.assertFalse(normalize_disks(json.dumps(r))[0]['probe_allowed'])
    def test_changed_identity(self):
        r=normalize_disks(json.dumps(self.row()))[0]; new=dict(r,serial='456')
        with self.assertRaises(RuntimeError):verify_selection(r,[new])
    def test_cdb(self):
        self.assertEqual(identify_cdb(16),bytes.fromhex('85080e0000000100000000000000ec00')); self.assertEqual(identify_cdb(12),bytes.fromhex('a1080e000100000000ec0000'))
    def test_spt(self):
        b,h,d,s=build_spt(16); self.assertEqual(h.Length,C.sizeof(SPT)); self.assertEqual(d%512,0); self.assertEqual(h.DataIn,1); self.assertEqual(h.DataTransferLength,512)
    def test_short_response(self):
        b,h,d,s=build_spt(16)
        with self.assertRaises(RuntimeError):decode_sat(b,h,d,s,d+1)
    def test_scsi_failure(self):
        b,h,d,s=build_spt(12); h.ScsiStatus=2
        with self.assertRaises(RuntimeError):decode_sat(b,h,d,s,len(b))
if __name__=='__main__':unittest.main()
