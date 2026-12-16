import unittest
from pathlib import Path
from romdebug import reconstruct_observed,compare_parameters,analyze_package,CAPTURE_PARAMETER_SHA,sha
from logview import render_report
from unittest.mock import patch
from tempfile import TemporaryDirectory
from zipfile import ZipFile
class DebugTests(unittest.TestCase):
    def setUp(self):
        self.resources={'parameter':b'SM2259PARA'+bytes(1014),'cid':b'c'*128,'seed':b's'*4608}
    def test_layout(self):
        b=reconstruct_observed(self.resources)
        self.assertEqual(len(b),2560);self.assertEqual(b[256:384],b'c'*128);self.assertEqual(b[0x550:0x950],b's'*1024);self.assertFalse(any(b[0x400:0x550]+b[0x950:]))
    def test_bad_tag(self):
        self.resources['parameter']=bytes(1024)
        with self.assertRaises(ValueError):reconstruct_observed(self.resources)
    def test_bad_size(self):
        self.resources['cid']=bytes(127)
        with self.assertRaises(ValueError):reconstruct_observed(self.resources)
    def test_compare(self):
        p=self.resources['parameter'];c=compare_parameters(p[:512],p,reconstruct_observed(self.resources))
        self.assertEqual(c['differences_vs_factory'],0);self.assertEqual(c['differences_vs_observed_transfer'],128)
    def test_bad_live_tag(self):
        with self.assertRaises(ValueError):compare_parameters(bytes(512),bytes(1024),bytes(2560))
    def test_missing_resources(self):
        with TemporaryDirectory() as d:
            p=Path(d)/'empty.zip'
            with ZipFile(p,'w'):pass
            with self.assertRaises(ValueError):analyze_package(p)
    def test_capture_hash_rejected(self):
        self.resources['loader']=bytes(66032)+b'COD_MPISP_Q0209_'
        with patch('romdebug.read_package',return_value=(self.resources,{})),patch('romdebug.CAPTURE_PAYLOAD_SHA',sha(self.resources['loader'][1024:])):
            with self.assertRaisesRegex(ValueError,'parameter block'):analyze_package('unused.zip')
    def test_no_upload_report(self):
        out=render_report('Prepare',dict(romdebug_preflight=True,layout=[],warning='No debug commands sent.',debug_upload_enabled=False,operation_ok=True))
        self.assertIn('NO DEBUG UPLOAD',out);self.assertIn('No debug commands sent.',out)
if __name__=='__main__':unittest.main()
