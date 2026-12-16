import unittest
from pathlib import Path
from mpisp_info import *
from logview import render_report,render_hex
P=Path(__file__).parent
class InfoTests(unittest.TestCase):
    def setUp(self):
        self.ident=(P/'sample-mpisp-identify.bin').read_bytes();self.sig=(P/'sample-mpisp-signature.bin').read_bytes();self.flash=(P/'sample-mpisp-flash-id.bin').read_bytes();self.info=(P/'sample-mpisp-drive-info.bin').read_bytes()
    def simulate(self, bad=None):
        calls=[];sends=[]
        def exchange(cdb):
            calls.append(cdb)
            raw={IDENTIFY:self.ident,RESPONSE:self.flash,INFO_RESPONSE:self.info}.get(cdb,self.sig)
            if bad==len(calls):raw=bytes(len(raw))
            return raw,dict(cdb_hex=cdb.hex())
        def send(payload):
            sends.append(payload);calls.append(REQUEST);return b'',dict(cdb_hex=REQUEST.hex())
        return run_info(exchange,send),calls,sends
    def test_capture_replay(self):
        r,c,s=self.simulate();self.assertTrue(r['operation_ok'],r.get('error'));self.assertEqual(c,[IDENTIFY,*HANDSHAKE,REQUEST,RESPONSE,*HANDSHAKE,REQUEST,INFO_RESPONSE]);self.assertEqual(s,[REQUEST_DATA,INFO_REQUEST]);self.assertEqual(r['primary_count'],16);self.assertEqual(r['secondary_count'],16);self.assertEqual(r['parameter_tag'],'SM2259PARA')
    def test_geometry(self):
        r=decode_info(self.info);self.assertEqual([v['value'] for v in r['geometry_candidates'].values()],[1006,2304,16384]);self.assertIn('Not established',r['original_firmware'])
    def test_stop_wrong_ident(self):
        r,c,s=self.simulate(1);self.assertFalse(r['operation_ok']);self.assertEqual(c,[IDENTIFY]);self.assertFalse(s)
    def test_stop_wrong_signature(self):
        r,c,s=self.simulate(4);self.assertFalse(r['operation_ok']);self.assertFalse(s)
    def test_stop_wrong_flash(self):
        r,c,s=self.simulate(9);self.assertFalse(r['operation_ok']);self.assertEqual(s,[REQUEST_DATA])
    def test_stop_second_handshake(self):
        r,c,s=self.simulate(12);self.assertFalse(r['operation_ok']);self.assertEqual(s,[REQUEST_DATA])
    def test_wrong_info(self):
        r,c,s=self.simulate(17);self.assertFalse(r['operation_ok']);self.assertEqual(s,[REQUEST_DATA,INFO_REQUEST])
    def test_render(self):
        r,_,_=self.simulate();l=render_report('test',r);self.assertIn('MPISP CONTROLLER INFORMATION',l);self.assertIn('SM2259PARA',l);self.assertNotIn(r['raw_info_hex'],l);self.assertIn('MPISP F004 DRIVE INFO',render_hex(r))
    def test_nand_mismatch(self):
        b=bytearray(self.flash);b[0x200]=0xad
        with self.assertRaises(RuntimeError):exact_nand(decode_flash(b))
    def test_confirmation(self):
        with self.assertRaises(RuntimeError):live_info({},'no')
if __name__=='__main__':unittest.main()
