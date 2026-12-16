import unittest
from pathlib import Path
from mpisp_info import *
from logview import render_report,render_hex
P=Path(__file__).parent

def fixture():
    b=bytearray(4608)
    b[:6]=b'MPINFO';b[0x10:0x24]=b'TEST123456789012    ';b[0x70:0x98]=b'Test SSD'.ljust(40,b' ')
    n=b'YMTC,256Gbit,YMN08TE1B1HC3B(1V8)(SM2259XT)';b[0xc0:0xc0+len(n)]=n
    b[0x140:0x150]=b'V1234A0 00FYMTC2';return bytes(b)
class MpinfoTests(unittest.TestCase):
    def test_decode(self):
        r=decode_mpinfo(fixture());self.assertEqual(r['original_firmware'],'V1234A0');self.assertEqual(r['original_model'],'Test SSD')
    def test_bad_length(self):
        with self.assertRaises(ValueError):decode_mpinfo(fixture()[:-1])
    def test_bad_tag(self):
        with self.assertRaises(ValueError):decode_mpinfo(b'X'+fixture()[1:])
    def test_bad_family(self):
        b=bytearray(fixture());b[0x14a]=ord('Z')
        with self.assertRaises(ValueError):decode_mpinfo(b)
    def test_bad_model(self):
        b=bytearray(fixture());b[0x70]=255
        with self.assertRaises(ValueError):decode_mpinfo(b)
    def simulate(self,bad=None):
        samples={IDENTIFY:'sample-mpisp-identify.bin',RESPONSE:'sample-mpisp-flash-id.bin',INFO_RESPONSE:'sample-mpisp-drive-info.bin'};sig=(P/'sample-mpisp-signature.bin').read_bytes();calls=[];sends=[]
        def exchange(cdb):
            calls.append(cdb);raw=fixture() if cdb==MPINFO_RESPONSE else (P/samples[cdb]).read_bytes() if cdb in samples else sig
            if len(calls)==bad:raw=bytes(len(raw))
            return raw,dict(cdb_hex=cdb.hex())
        def send(payload):sends.append(payload);calls.append(REQUEST);return b'',dict(cdb_hex=REQUEST.hex())
        return run_info(exchange,send,True),calls,sends
    def test_sequence(self):
        r,c,s=self.simulate();self.assertTrue(r['operation_ok'],r.get('error'));self.assertEqual(c,[IDENTIFY,*HANDSHAKE,REQUEST,RESPONSE,*HANDSHAKE,REQUEST,INFO_RESPONSE,*HANDSHAKE,REQUEST,MPINFO_RESPONSE]);self.assertEqual(s,[REQUEST_DATA,INFO_REQUEST,MPINFO_REQUEST]);self.assertEqual(r['original_firmware'],'V1234A0')
    def test_stop_preflight(self):
        r,c,s=self.simulate(18);self.assertFalse(r['operation_ok']);self.assertEqual(s,[REQUEST_DATA,INFO_REQUEST])
    def test_bad_response_retained(self):
        r,c,s=self.simulate(25);self.assertFalse(r['operation_ok']);self.assertEqual(len(r['raw_mpinfo_hex']),9216)
    def test_render(self):
        r,c,s=self.simulate();self.assertIn('ORIGINAL MPINFO METADATA',render_report('test',r));self.assertIn('MPINFO METADATA',render_hex(r));self.assertNotIn(r['raw_mpinfo_hex'],render_report('test',r))
if __name__=='__main__':unittest.main()
