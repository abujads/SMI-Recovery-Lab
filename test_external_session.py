import unittest, tempfile
from pathlib import Path
from unittest.mock import patch
from external_session import attach, import_evidence, inventory_exports
from logview import render_report, render_hex

class ExternalTests(unittest.TestCase):
    @patch('external_session.probe_selected')
    def test_handoff(self, probe):
        probe.return_value={'model':'SILICONMOTION SM2246XT','identify_hex':'00'*512}
        r=attach({},'SAT-16','SM2258XT','ROM Debug','Easy Tools','AD5C292A0190')
        self.assertTrue(r['operation_ok']);self.assertFalse(r['mode_independently_verified']);self.assertFalse(r['loader_upload_attempted']);self.assertFalse(r['reset_attempted'])
        self.assertEqual(r['identity']['model'],'SILICONMOTION SM2246XT');probe.assert_called_once_with({},'SAT-16')
        self.assertIn('OPERATOR REPORTED',render_report('Attach',r));self.assertIn('512 bytes',render_hex(r))
    @patch('external_session.probe_selected',side_effect=RuntimeError('BUSY'))
    def test_failure_preserves_metadata(self,probe):
        r=attach({},'Auto','SM2258','ROM Debug','MRT');self.assertFalse(r['operation_ok']);self.assertEqual(r['error'],'BUSY');self.assertEqual(r['reported_mode'],'ROM Debug');self.assertIn('[FAILED]',render_report('Attach',r));probe.assert_called_once()
    @patch('external_session.probe_selected')
    def test_bad_id(self,probe):
        with self.assertRaises(ValueError):attach({},'Auto','SM2258','ROM Debug','MRT','bad')
        probe.assert_not_called()
    def test_log_and_export(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.txt';p.write_text('Easy Tools\nController: SM2258XT\nMode: ROM Debug Code Mode\nNand ID: AD5C292A0190\n')
            r=import_evidence([p]);self.assertEqual(r['report_count'],1);self.assertEqual(r['external_reports'][0]['nand_catalog_candidates'][0]['nand_id'],'AD5C292A0190')
            old=p.read_bytes();self.assertEqual(inventory_exports([p])['exported_resources'][0]['bytes'],len(old));self.assertEqual(p.read_bytes(),old)
    def test_unpadded_page(self):
        from diagnostics import parse_log
        r=parse_log('Firmware mode..... : ROM\nchannel: 0; chip: 0; block: 0x0000; page: 0x0004: Page is empty')
        self.assertEqual(r['physical_page_outcomes'],{'Page is empty':1})
    def test_smi_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'flash.txt';p.write_text('v0.569a\nBank00: 0xAD, 0x5C, 0x29, 0x2A, 0x01, 0x90\n')
            self.assertEqual(import_evidence([p])['external_reports'][0]['nand_catalog_candidates'][0]['nand_id'],'AD5C292A0190')
