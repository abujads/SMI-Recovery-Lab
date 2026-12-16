import unittest, hashlib, tempfile
from pathlib import Path
from unittest.mock import patch
import mpisp as m
from native_flash import IDENTIFY,HANDSHAKE,REQUEST,RESPONSE
from test_native_flash import identify_fixture,flash_fixture

class UploadTests(unittest.TestCase):
    def test_command_fingerprints(self):
        self.assertEqual(m.sha(m.PREP),'7c90d99b6f2ece8005889f68d2d34f62c9e76b1e68f657c71e25ce3a9e66c198')
        self.assertEqual(m.sha(m.EXEC),'b8aec860a499e47d16d8b50efee94e7eb46a773fd0824a94093d0018a10b4da1')
    def test_invalid_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'MPISP2259.bin';p.write_bytes(bytes(62464))
            with self.assertRaises(ValueError):m.validate_file(p)
    def test_confirmation(self):
        with self.assertRaises(RuntimeError):m.live_upload({},'missing','yes')
    def simulate(self,fail=None):
        payload=bytes(range(256))*240;flash=flash_fixture();sig=b'SM2259XA'
        def mark(b):return b[:46]+sig+b[54:]
        post=bytearray(identify_fixture(model='SM2256AB-XX-YYYYYYYY'))
        post[46:54]=b'02412111';post[120:124]=(4194304).to_bytes(4,'little')
        raw=[identify_fixture(),*[identify_fixture(True)]*6,b'',flash,flash[:512],*[mark(flash[:512])]*5,b'',b'',*[mark(payload[:512])]*6,b'',b'',*[mark(b'MPISP'+bytes(507))]*5,bytes(post)]
        expected=[IDENTIFY,*HANDSHAKE,REQUEST,RESPONSE,*HANDSHAKE,REQUEST,m.UPLOAD_CDB,*HANDSHAKE,REQUEST,REQUEST,*HANDSHAKE[1:],IDENTIFY]
        calls=[];sends=[]
        def x(c,d=None):
            i=len(calls);calls.append(c);self.assertEqual(c,expected[i]);
            if d is not None:sends.append(d)
            return (bytes(512) if i==fail else raw[i]),dict(cdb_hex=c.hex())
        with patch.object(m,'PAYLOAD_SHA',m.sha(payload)):
            r=m.run_upload(x,x,payload,{})
        return r,calls,sends,payload
    def test_success(self):
        r,c,s,p=self.simulate();self.assertTrue(r['operation_ok'],r.get('error'));self.assertEqual(s,[m.PREP,p,m.EXEC,p[:512]]);self.assertTrue(r['mpisp_signature_verified'])
    def test_stop_before_transfer(self):
        r,c,s,p=self.simulate(10);self.assertFalse(r['operation_ok']);self.assertEqual(s,[]);self.assertFalse(r['loader_transfer_attempted'])
    def test_stop_before_execution(self):
        r,c,s,p=self.simulate(18);self.assertFalse(r['operation_ok']);self.assertEqual(s,[m.PREP,p]);self.assertFalse(r['execution_attempted'])
    def test_stop_after_execution(self):
        r,c,s,p=self.simulate(25);self.assertFalse(r['operation_ok']);self.assertTrue(r['execution_attempted']);self.assertFalse(r.get('mpisp_signature_verified',False))
if __name__=='__main__':unittest.main()
