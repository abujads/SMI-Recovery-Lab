import unittest
from logview import render_report, render_hex, mode_hint, manual_upload_status

class LogTests(unittest.TestCase):
    def test_identify_readable(self):
        r=dict(model='SM2256AB-XX-YYYYYYYY', firmware='20141211', reported_capacity_bytes=2147483648, scsi_status=0, identify_hex='00'*512, transport='SAT-16')
        text=render_report('Identify',r,timestamp='2026-12-16 14:00:00')
        self.assertIn('2,048.00 MiB',text); self.assertIn('0x00 (GOOD)',text); self.assertIn('MPISP-like',text); self.assertNotIn('"model"',text); self.assertNotIn(r['identify_hex'],text)
        self.assertEqual(r['identify_hex'],'00'*512)
    def test_scan_protection(self):
        text=render_report('Scan',{'drives':[{'number':0,'bus':'NVMe','probe_allowed':False},{'number':1,'bus':'USB','probe_allowed':True}]})
        self.assertIn('Protected / unsupported',text); self.assertIn('PhysicalDrive1',text); self.assertIn('Probe allowed',text)
    def test_error(self):
        self.assertIn('[ERROR] Timeout',render_report('Identify','Timeout',False))
        self.assertNotIn('[OK]',render_report('Identify','Timeout',False))
    def test_hex(self):
        text=render_hex({'identify_hex':bytes(range(256)).hex()*2})
        self.assertIn('512 bytes',text); self.assertIn('000001F0',text); self.assertIn('00 01 02',text)
    def test_nested(self):
        text=render_report('Catalog',{'packages':[{'archive':'test.zip','members_verified':1,'resources':[]}],'warning':'Not hardware validated.'})
        self.assertIn('test.zip',text); self.assertIn('None',text); self.assertIn('[NOTE]',text)
    def test_mode(self):
        self.assertIn('ROM-like',mode_hint('SM59XT2A-80-10000001')); self.assertIsNone(mode_hint('Unknown SSD'))

    def test_manual_outcomes(self):
        r=dict(manual_mpisp=True,operation_ok=False,warning='test',error='signature mismatch',commands=[])
        self.assertEqual(manual_upload_status(r),'Loader transfer not attempted')
        r['loader_transfer_attempted']=True
        self.assertIn('preparation attempted',manual_upload_status(r))
        r['commands'].append(dict(stage='Transfer 120-sector MPISP payload',direction='OUT'))
        self.assertIn('Payload transfer returned',manual_upload_status(r))
        r['execution_attempted']=True
        self.assertIn('completion and device state uncertain',manual_upload_status(r))
        r['commands'] += [dict(stage='Execute MPISP sequence',direction='OUT')]*2
        self.assertIn('running MPISP not verified',manual_upload_status(r))
        text=render_report('Upload',r)
        self.assertIn('post-execution error is not proof',text)
        self.assertNotIn('[FAILED] Operation stopped',text)
        self.assertIn('[ERROR] signature mismatch',text)
        self.assertFalse(r['operation_ok'])
        r['mpisp_signature_verified']=True
        self.assertIn('final IDENTIFY',manual_upload_status(r))
        r['operation_ok']=True
        self.assertEqual(manual_upload_status(r),'MPISP verified')

    def test_manual_failed_execution_not_counted(self):
        r=dict(manual_mpisp=True,execution_attempted=True,commands=[dict(stage='Execute MPISP sequence',direction='OUT'),dict(stage='Execute MPISP sequence',direction='OUT',error='timeout')])
        self.assertIn('completion and device state uncertain',manual_upload_status(r))
