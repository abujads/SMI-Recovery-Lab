import unittest,tempfile
from pathlib import Path
from zipfile import ZipFile
from test_native_flash import identify_fixture,flash_fixture
from manual_debug import *
class ManualDebugTests(unittest.TestCase):
    def test_different_loader_hashes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'candidate.bin'
            for x in (b'A',b'B'):
                p.write_bytes(b'\xf1\x27'+bytes(1022)+b'SM2259XA'+x+bytes(65015))
                payload,r=load_candidate(p);self.assertEqual(len(payload),65024);self.assertFalse(r['matches_old_capture'])
            p.write_bytes(bytes(66048))
            with self.assertRaises(ValueError):load_candidate(p)
    def test_other_controller_offline_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'SM2258_candidate.bin'
            p.write_bytes(b'\xf1\x27'+bytes(1022)+b'SM2258AA'+bytes(65016))
            _, report=inspect_debug_candidate(p)
            self.assertIn('SM2258AA',report['marker_hints'])
            self.assertFalse(report['live_profile_eligible'])
            self.assertFalse(report['hardware_access_attempted'])
            with self.assertRaises(UnsupportedDebugProfile) as caught:load_candidate(p)
            self.assertFalse(caught.exception.report['debug_transfer_attempted'])

    def test_unsupported_profile_stops_before_device_scan(self):
        from two_stage import live_stage2
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'SM2258_candidate.bin'
            p.write_bytes(b'SM2258XT'+bytes(2048))
            with patch('two_stage.scan_windows') as scan, patch('two_stage.InPlaceSession') as session:
                report=live_stage2({},p)
                scan.assert_not_called();session.assert_not_called()
            self.assertFalse(report['operation_ok'])
            self.assertFalse(report['execution_attempted'])

    def test_parameter_wrong_nand(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.zip'
            with ZipFile(p,'w') as z:
                z.writestr('Linux File/paramtable.bin',b'SM2259PARA'+bytes(1014));z.writestr('DriveSetting/MP_CIDtable.bin',bytes(128));z.writestr('Linux File/SeedTable.bin',bytes(4608))
            with self.assertRaisesRegex(ValueError,'NAND'):read_parameters(p)
    def simulate(self,fail=None):
        payload=b'SM2259XA'+bytes(65016);p=bytearray(b'SM2259PARA'+bytes(2550));p[0xf0:0xf8]=bytes.fromhex(NAND);p=bytes(p)
        flash=flash_fixture();mark=lambda b:b[:46]+b'SM2259XA'+b[54:]
        raw=[identify_fixture(),*[identify_fixture(True)]*6,b'',flash,*[mark(flash[:512])]*5,flash[:512],*[mark(flash[:512])]*5,b'',b'',*[mark(p[:512])]*6,b'',b'',*[mark(payload[:512])]*6,b'',b'',identify_fixture()]
        sent=[];calls=[]
        def x(c,d=None):
            i=len(calls);calls.append(c)
            if d is not None:sent.append(d)
            return (bytes(512) if i==fail else raw[i]),dict(cdb_hex=c.hex())
        r=run_debug(x,x,payload,p,{})
        return r,sent,payload,p
    def test_rom_return_is_failure(self):
        r,s,p,param=self.simulate();self.assertTrue(r['execution_attempted'],r);self.assertFalse(r['operation_ok']);self.assertIn('returned to ROM',r['error']);self.assertEqual(s,[PARAM_PREP,param,PREP,p,EXEC,p[:512]])
    def test_bad_parameter_echo_stops(self):
        r,s,p,param=self.simulate(22);self.assertFalse(r['execution_attempted']);self.assertEqual(s,[PARAM_PREP,param]);self.assertFalse(r['operation_ok'])
    def test_bad_loader_echo_stops(self):
        r,s,p,param=self.simulate(30);self.assertFalse(r['execution_attempted']);self.assertEqual(s,[PARAM_PREP,param,PREP,p]);self.assertFalse(r['operation_ok'])
