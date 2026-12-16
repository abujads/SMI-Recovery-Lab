import unittest, hashlib
from native_flash import *
from logview import render_report,render_hex

def identify_fixture(signature=False,model=ROM_MODEL):
    raw=bytearray(512)
    def ata_text(offset,size,s):
        b=s.encode().ljust(size,b' ');raw[offset:offset+size]=bytes(y for i in range(0,size,2) for y in (b[i+1],b[i]))
    ata_text(20,20,'TEST-SERIAL');ata_text(54,40,model);ata_text(46,8,'20210308')
    raw[120:124]=(2096640).to_bytes(4,'little')
    if signature:raw[46:54]=b'SM2259XA'
    return bytes(raw)

def flash_fixture():
    r=bytearray(2048);r[0]=8
    for i in range(16):r[0x30+i*8:0x38+i*8]=(bytes.fromhex('9bc3482510000000') if i<4 else bytes.fromhex('ffffffffffff0000'))
    return bytes(r)

class NativeTests(unittest.TestCase):
    def test_payload(self):self.assertEqual(hashlib.sha256(REQUEST_DATA).hexdigest(),'121f30d8422c26a7173a278ad57354323fb83023f0e2581f6b00bbda8417e7cb')
    def test_decode(self):
        r=decode_flash(flash_fixture());self.assertEqual(r['populated_records'],4);self.assertEqual(r['empty_records'],12);self.assertEqual(r['unique_ids'],['9BC348251000']);self.assertTrue(any('YMN08TE1B1HC3B' in m['name'] for m in r['bank_records'][0]['catalog_matches']))
    def test_wrong_length(self):
        with self.assertRaises(ValueError):decode_flash(bytes(512))
    def test_wrong_header(self):
        with self.assertRaises(ValueError):decode_flash(bytes(2048))
    def test_empty(self):
        with self.assertRaises(ValueError):decode_flash(b'\x08'+bytes(2047))
    def test_status(self):
        sense=bytes.fromhex('7201001d0000000e090c0100000000aa00550000e050');self.assertEqual(check_status(2,sense,True),(0x50,0))
        with self.assertRaises(RuntimeError):check_status(0,b'',True)
        with self.assertRaises(RuntimeError):check_status(2,sense[:-1]+b'\x51',True)
        with self.assertRaises(RuntimeError):check_status(2,sense[:1]+b'\x05'+sense[2:],True)
    def mock(self,fail_at=None,wrong_model=False):
        calls=[]
        def exchange(cdb):
            calls.append(cdb);n=len(calls)
            if n==1:raw=identify_fixture(model='NOT A ROM DRIVE' if wrong_model else ROM_MODEL)
            elif n==fail_at:raw=bytes(512)
            elif cdb==REQUEST:raw=b''
            elif cdb==RESPONSE:raw=flash_fixture()
            else:raw=identify_fixture(True)
            return raw,dict(cdb_hex=cdb.hex())
        return calls,exchange
    def test_sequence(self):
        calls,ex=self.mock();r=execute_sequence(ex);self.assertTrue(r['operation_ok']);self.assertEqual(calls,[IDENTIFY,*HANDSHAKE,REQUEST,RESPONSE])
    def test_block_normal(self):
        calls,ex=self.mock(wrong_model=True);r=execute_sequence(ex);self.assertFalse(r['operation_ok']);self.assertEqual(calls,[IDENTIFY])
    def test_profile_failure_details(self):
        calls,ex=self.mock(wrong_model=True);r=execute_sequence(ex)
        self.assertFalse(r['mailbox_attempted']);self.assertEqual(r['live_identify']['model'],'NOT A ROM DRIVE')
        self.assertEqual([x['field'] for x in r['rom_profile_checks'] if not x['passed']],['Model'])
        self.assertEqual(calls,[IDENTIFY]);self.assertIn('No mailbox request attempted',r['warning'])
        self.assertIn('[ERROR] Model:',render_report('test',r));self.assertIn('512 bytes',render_hex(r))
    def test_mpisp_profile_rejected(self):
        raw=bytearray(identify_fixture(model='SM2256AB-XX-YYYYYYYY'))
        raw[46:54]=b'02142111';raw[120:124]=(4194304).to_bytes(4,'little')
        calls=[]
        def ex(cdb):
            calls.append(cdb);return bytes(raw),dict(cdb_hex=cdb.hex())
        r=execute_sequence(ex);self.assertFalse(r['operation_ok']);self.assertEqual(calls,[IDENTIFY])
        self.assertEqual([x['field'] for x in r['rom_profile_checks'] if not x['passed']],['Model','Firmware revision','Reported capacity bytes'])
        self.assertIn('MPISP-like',render_report('test',r));self.assertFalse(r['mailbox_attempted'])
    def test_signature_gate(self):
        calls,ex=self.mock(fail_at=4);r=execute_sequence(ex);self.assertFalse(r['operation_ok']);self.assertNotIn(REQUEST,calls)
    def test_no_retry(self):
        calls=[]
        def ex(cdb):
            calls.append(cdb);raise RuntimeError('mock timeout')
        r=execute_sequence(ex);self.assertFalse(r['operation_ok']);self.assertEqual(len(calls),1);self.assertEqual(r['commands'][0]['completion'],'not established')
    def test_log(self):
        r=decode_flash(flash_fixture());self.assertIn('Bank 00',render_report('test',r));self.assertNotIn(r['raw_flash_hex'],render_report('test',r));self.assertIn('00000030',render_hex(r));self.assertIn('[FAILED]',render_report('test',{'operation_ok':False,'error':'oops'}))
    def test_confirm(self):
        with self.assertRaises(RuntimeError):live_flash({},'yes')
if __name__=='__main__':unittest.main()
