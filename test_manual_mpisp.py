import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import manual_mpisp as m
from test_native_flash import identify_fixture,flash_fixture
from native_flash import IDENTIFY,HANDSHAKE,REQUEST,RESPONSE
from logview import render_report,render_hex

class ManualTests(unittest.TestCase):
    def fixture(self,model='SM59XT2A-80-10000001',sig=b'SM2259XA',nand='453ca5937e510000',fail=None,flash_only=False):
        payload=bytes(range(256))*240
        flash=bytearray(flash_fixture());flash[0x30:0x38]=bytes.fromhex(nand);flash[0x38:0x50]=bytes(24);flash=bytes(flash)
        mark=lambda b:b[:46]+sig+b[54:]
        ident=identify_fixture(model=model)
        post=identify_fixture(model='SM2256AB-XX-YYYYYYYY')
        raws=[ident,*[mark(ident)]*6,b'',flash,flash[:512],*[mark(flash[:512])]*5,b'',b'',*[mark(payload[:512])]*6,b'',b'',*[mark(b'MPISP'+bytes(507))]*5,post]
        calls=[];writes=[]
        def ex(cdb,data=None):
            i=len(calls);calls.append(cdb)
            if data is not None:writes.append(data)
            if i==fail:raise OSError('simulated I/O error')
            return raws[i],dict(cdb_hex=cdb.hex(),direction='IN' if data is None else 'OUT',transfer_bytes=len(raws[i]) if data is None else len(data))
        r=m.run_manual(ex,ex,None if flash_only else payload,{});return r,calls,writes
    def test_other_nand(self):
        r,c,w=self.fixture();self.assertTrue(r['operation_ok'],r.get('error'));self.assertEqual(r['nand_ids'],['453CA5937E51']);self.assertTrue(r['execution_attempted']);self.assertEqual(len(c),31);self.assertIn('MANUAL LOADER 1',render_report('test',r));self.assertIn('LAST HANDSHAKE',render_hex(r))
    def test_58_candidate(self):
        r,c,w=self.fixture('SM2258AB-80-10000000',b'DigitalT');self.assertTrue(r['operation_ok'],r.get('error'));self.assertEqual(r['controller_profile'],'2258-class')
    def test_58_flash(self):
        r,c,w=self.fixture('SM2258AB-10-00M01000',b'SM2258AA',flash_only=True);self.assertTrue(r['operation_ok']);self.assertEqual(len(c),9);self.assertIn('453CA5937E51',render_report('test',r))
    def test_wrong_signature(self):
        r,c,w=self.fixture(sig=b'BAD SIGN');self.assertFalse(r['operation_ok']);self.assertNotIn(REQUEST,c);self.assertFalse(w)
    def test_normal_reject(self):
        r,c,w=self.fixture('Samsung SSD');self.assertFalse(r['operation_ok']);self.assertEqual(c,[IDENTIFY]);self.assertFalse(w)
    def test_error_no_execute(self):
        r,c,w=self.fixture(fail=16);self.assertFalse(r['operation_ok']);self.assertFalse(r['execution_attempted']);self.assertIn('simulated I/O error',render_report('test',r))
    def test_new_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'other.bin';p.write_bytes(b'\xf1\x27'+bytes(1022)+bytes(range(256))*240)
            r=m.validate_file(p);self.assertFalse(r['capture_match']);self.assertEqual(r['firmware_revision_check'],'Not enforced')
    def test_bad_structure(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'other.bin';p.write_bytes(bytes(62464))
            with self.assertRaises(ValueError):m.validate_file(p)
    def test_protected_selection(self):
        with patch.object(m,'scan_windows',return_value={'drives':[]}):
            with self.assertRaises(RuntimeError):m.live_flash({'number':0,'probe_allowed':False},'SACRIFICIAL SSD')
