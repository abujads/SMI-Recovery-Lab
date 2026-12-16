import unittest
from pathlib import Path
from unittest.mock import patch
from two_stage import *
from mpisp_info import RESPONSE,INFO_RESPONSE,MPINFO_RESPONSE,REQUEST_DATA,INFO_REQUEST,MPINFO_REQUEST
from test_mpinfo import fixture
from test_native_flash import identify_fixture

P=Path(__file__).parent
class DirectStage2Tests(unittest.TestCase):
    def setUp(self):
        self.payload=b'SM2259XA'+bytes(65016)
        p=bytearray(b'SM2259PARA'+bytes(2550));p[0xf0:0xf8]=bytes.fromhex(NAND);self.param=bytes(p)
        self.sig=(P/'sample-mpisp-signature.bin').read_bytes()
        self.ident=(P/'sample-mpisp-identify.bin').read_bytes()
    def simulate(self, failure=None, post=None, loader_only=False):
        mark=lambda b:b[:46]+b'SM2259XA'+b[54:]
        samples={IDENTIFY:self.ident,RESPONSE:(P/'sample-mpisp-flash-id.bin').read_bytes(),INFO_RESPONSE:(P/'sample-mpisp-drive-info.bin').read_bytes(),MPINFO_RESPONSE:fixture()}
        calls=[];writes=[];staged=None
        def read(cdb):
            calls.append(cdb)
            if cdb==IDENTIFY and len(calls)>25:raw=self.ident if post is None else post
            elif cdb in samples:raw=samples[cdb]
            else:raw=self.sig if staged is None else mark(staged[:512])
            if failure==len(calls):raw=bytes(len(raw))
            return raw,dict(cdb_hex=cdb.hex())
        def send(cdb,data):
            nonlocal staged
            calls.append(cdb);writes.append(data)
            if cdb in (PARAM_CDB,DEBUG_CDB):staged=data
            return b'',dict(cdb_hex=cdb.hex())
        r=run_inplace(read,lambda b:send(REQUEST,b),send,self.payload,None if loader_only else self.param,{})
        return r,calls,writes
    def test_direct_sequence_no_reset(self):
        r,c,w=self.simulate();self.assertTrue(r['loader1_verified'],r);self.assertTrue(r['execution_attempted'],r);self.assertFalse(r['reset_issued']);self.assertFalse(r['reset_required']);self.assertFalse(r['operation_ok']);self.assertFalse(r['dbg_verified']);self.assertEqual(r['original_firmware'],'V1234A0');self.assertEqual(w,[REQUEST_DATA,INFO_REQUEST,MPINFO_REQUEST,PARAM_PREP,self.param,PREP,self.payload,EXEC,self.payload[:512]])
        self.assertEqual(c,[IDENTIFY,*HANDSHAKE,REQUEST,RESPONSE,*HANDSHAKE,REQUEST,INFO_RESPONSE,*HANDSHAKE,REQUEST,MPINFO_RESPONSE,*HANDSHAKE,REQUEST,PARAM_CDB,*HANDSHAKE,REQUEST,DEBUG_CDB,*HANDSHAKE,REQUEST,REQUEST,IDENTIFY])
    def test_wrong_mode_stops(self):
        r,c,w=self.simulate(1);self.assertFalse(r['loader1_verified']);self.assertFalse(w);self.assertEqual(c,[IDENTIFY])
    def test_lost_mpisp_stops(self):
        r,c,w=self.simulate(27);self.assertFalse(r['debug_transfer_attempted']);self.assertEqual(w,[REQUEST_DATA,INFO_REQUEST,MPINFO_REQUEST])
    def test_bad_parameter_echo(self):
        r,c,w=self.simulate(34);self.assertFalse(r['execution_attempted']);self.assertEqual(w[-2:],[PARAM_PREP,self.param]);self.assertFalse(r['operation_ok'])
    def test_bad_loader_echo(self):
        r,c,w=self.simulate(42);self.assertFalse(r['execution_attempted']);self.assertEqual(w[-2:],[PREP,self.payload])
    def test_rom_after_execution_no_retry(self):
        r,c,w=self.simulate(post=identify_fixture());self.assertTrue(r['execution_attempted']);self.assertFalse(r['operation_ok']);self.assertIn('returned to ROM',r['error']);self.assertFalse(r['reset_issued']);self.assertEqual(c[-1],IDENTIFY)
    def test_invalid_resource_no_commands(self):
        def bad(*a):self.fail('command issued')
        r=run_inplace(bad,bad,bad,b'invalid',self.param,{});self.assertFalse(r['operation_ok']);self.assertFalse(r['commands'])
    def test_live_same_handle(self):
        disk=dict(number=1,model='SM59XT2A-80-10000001',serial='b',unique_id='u',path='p',bus='USB',capacity_bytes=1073741824,probe_allowed=True)
        with patch('two_stage.load_candidate',return_value=(self.payload,{})),patch('two_stage.read_parameters',return_value=self.param),patch('two_stage.scan_windows',return_value={'drives':[disk]}),patch('two_stage.InPlaceSession') as cls,patch('two_stage.run_inplace',return_value={}) as run:
            live_stage2(disk,'debug.bin','package.zip');cls.assert_called_once_with(1,self.payload,self.param);run.assert_called_once()

class ReadbackTests(unittest.TestCase):
    setUp=DirectStage2Tests.setUp
    simulate=DirectStage2Tests.simulate
    # Reuse setup only; inherited tests also exercise unchanged sequence.
    def test_snapshot_no_writes(self):
        calls=[]
        def exchange(cdb):
            calls.append(cdb);return (self.ident if cdb==IDENTIFY else self.sig),{}
        r=inspect_state(exchange,self.param)
        self.assertTrue(r['operation_ok']);self.assertEqual(calls,[IDENTIFY,HANDSHAKE[0]])
        self.assertIn('MPISP signature',r['staged_readback']['response_type']);self.assertFalse(r['execution_attempted'])
    def test_snapshot_wrong_mode(self):
        calls=[]
        def exchange(cdb):calls.append(cdb);return identify_fixture(),{}
        r=inspect_state(exchange,self.param);self.assertFalse(r['operation_ok']);self.assertEqual(calls,[IDENTIFY])
    def test_failed_readback_preserved(self):
        r,c,w=self.simulate(34);d=r['staged_readback'];self.assertEqual(d['actual_hex'],'00'*512);self.assertEqual(d['expected_hex'],self.param[:512].hex());self.assertFalse(r['execution_attempted'])
        from logview import render_hex,render_report
        self.assertIn('ACTUAL STAGED RESPONSE',render_hex(r));self.assertIn('STAGED SECTOR COMPARISON',render_report('Test',r))
    def test_signature_mask(self):
        raw=self.param[:46]+b'SM2259XA'+self.param[54:512]
        d=compare_sector(raw,self.param[:512]);self.assertTrue(d['masked_match']);self.assertEqual(d['difference_count'],0)

class LoaderOnlyTests(unittest.TestCase):
    setUp=DirectStage2Tests.setUp
    simulate=DirectStage2Tests.simulate
    def test_no_parameter_upload_or_reset(self):
        r,c,w=self.simulate(loader_only=True)
        self.assertTrue(r['loader1_verified'],r)
        self.assertFalse(r['parameter_upload_enabled'])
        self.assertFalse(r['parameter_transfer_attempted'])
        self.assertTrue(r['debug_transfer_attempted'])
        self.assertTrue(r['execution_attempted'])
        self.assertFalse(r['dbg_verified'])
        self.assertFalse(r['reset_issued'])
        self.assertEqual(w,[REQUEST_DATA,INFO_REQUEST,MPINFO_REQUEST,PREP,self.payload,EXEC,self.payload[:512]])
        self.assertNotIn(PARAM_CDB,c)
        self.assertEqual(c,[IDENTIFY,*HANDSHAKE,REQUEST,RESPONSE,*HANDSHAKE,REQUEST,INFO_RESPONSE,*HANDSHAKE,REQUEST,MPINFO_RESPONSE,*HANDSHAKE,REQUEST,DEBUG_CDB,*HANDSHAKE,REQUEST,REQUEST,IDENTIFY])
    def test_loader_echo_mismatch_stops(self):
        r,c,w=self.simulate(failure=34,loader_only=True)
        self.assertFalse(r['execution_attempted'])
        self.assertFalse(r['parameter_transfer_attempted'])
        self.assertEqual(w[-2:],[PREP,self.payload])
        self.assertIn('mismatch',r['error'])
        self.assertEqual(r['staged_readback']['actual_hex'],'00'*512)
    def test_live_loader_only_never_reads_package(self):
        disk=dict(number=1,model='SM59XT2A-80-10000001',serial='b',unique_id='u',path='p',bus='USB',capacity_bytes=1073741824,probe_allowed=True)
        with patch('two_stage.load_candidate',return_value=(self.payload,{})),patch('two_stage.read_parameters') as read,patch('two_stage.scan_windows',return_value={'drives':[disk]}),patch('two_stage.InPlaceSession') as cls,patch('two_stage.run_inplace',return_value={}) as run:
            live_stage2(disk,'debug.bin');read.assert_not_called();cls.assert_called_once_with(1,self.payload,None);self.assertIsNone(run.call_args.args[4])
    def test_inspect_no_package(self):
        disk=dict(number=1,model='SM59XT2A-80-10000001',serial='b',unique_id='u',path='p',bus='USB',capacity_bytes=1073741824,probe_allowed=True)
        with patch('two_stage.read_parameters') as read,patch('two_stage.scan_windows',return_value={'drives':[disk]}),patch('two_stage.InfoSession'),patch('two_stage.inspect_state',return_value={}) as inspect:
            r=live_inspect_state(disk);read.assert_not_called();self.assertEqual(inspect.call_args.args[1],self.sig);self.assertIn('not a parameter block',r['comparison_reference'])
